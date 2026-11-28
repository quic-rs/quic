//! Extended eBPF (`BPF_PROG_TYPE_SK_REUSEPORT`) QUIC-LB bytecode generator (with automatic
//! `bpf_skb_load_bytes` fallback for non-linear/paged skbs).

use std::fmt;

use super::EbpfInsn;

// eBPF opcodes (`include/uapi/linux/bpf_common.h` + `linux/bpf.h`).
pub(super) const BPF_LD_IMM64: u8 = 0x18;
pub(super) const BPF_LDX_W_MEM: u8 = 0x61;
pub(super) const BPF_LDX_B_MEM: u8 = 0x71;
pub(super) const BPF_LDX_DW_MEM: u8 = 0x79;
pub(super) const BPF_STX_W_MEM: u8 = 0x63;
pub(super) const BPF_STX_B_MEM: u8 = 0x73;
pub(super) const BPF_STX_DW_MEM: u8 = 0x7b;
pub(super) const BPF_ALU64_ADD_K: u8 = 0x07;
pub(super) const BPF_ALU64_ADD_X: u8 = 0x0f;
pub(super) const BPF_ALU64_OR_X: u8 = 0x4f;
pub(super) const BPF_ALU64_AND_K: u8 = 0x57;
pub(super) const BPF_ALU64_LSH_K: u8 = 0x67;
pub(super) const BPF_ALU64_RSH_K: u8 = 0x77;
pub(super) const BPF_ALU64_MOD_K: u8 = 0x97;
pub(super) const BPF_ALU64_XOR_X: u8 = 0xaf;
pub(super) const BPF_ALU64_MOV_K: u8 = 0xb7;
pub(super) const BPF_ALU64_MOV_X: u8 = 0xbf;
pub(super) const BPF_JMP_JA: u8 = 0x05;
pub(super) const BPF_JMP_JEQ_K: u8 = 0x15;
pub(super) const BPF_JMP_JGT_X: u8 = 0x2d;
pub(super) const BPF_JMP_JNE_K: u8 = 0x55;
pub(super) const BPF_JMP_JLT_K: u8 = 0xa5;
pub(super) const BPF_JMP_CALL: u8 = 0x85;
pub(super) const BPF_JMP_EXIT: u8 = 0x95;

/// `BPF_PSEUDO_MAP_FD` source register tag for `LD_IMM64`.
pub(super) const BPF_PSEUDO_MAP_FD: u8 = 1;

/// `BPF_PSEUDO_CALL` source register tag for BPF-to-BPF subprogram calls.
pub(super) const BPF_PSEUDO_CALL: u8 = 1;

/// Size of `struct udphdr` in bytes (`ctx->data` begins at `struct udphdr`).
pub(super) const UDP_HDR_LEN: usize = 8;

/// Linux eBPF helper ID for `bpf_map_lookup_elem(map, key)`.
pub const HELPER_MAP_LOOKUP_ELEM: i32 = 1;

/// Linux eBPF helper ID for `bpf_skb_load_bytes(skb, offset, to, len)`.
pub const HELPER_SKB_LOAD_BYTES: i32 = 26;

/// Linux eBPF helper ID for `bpf_sk_select_reuseport(ctx, map, &key, flags)`.
pub const HELPER_SK_SELECT_REUSEPORT: i32 = 82;

/// Return action `SK_PASS` (`1`) for `BPF_PROG_TYPE_SK_REUSEPORT`.
pub const SK_PASS: u32 = 1;

/// Structural or runtime verification failure reported by [`super::verify_ebpf_program`] or
/// [`super::eval_sk_reuseport_ebpf`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EbpfVerifyError {
    /// Program contains zero instructions.
    EmptyProgram,
    /// Program does not end with `BPF_JMP_EXIT`.
    MissingExit,
    /// Instruction references an invalid register (`> 10`) or attempts to write `r10`.
    InvalidRegister {
        /// Program counter of the offending instruction.
        pc: usize,
    },
    /// Jump target falls outside the program, jumps backward (potential loop), or hits mid-`LD_IMM64`.
    InvalidJumpTarget {
        /// Program counter of the jump instruction.
        pc: usize,
        /// Computed destination program counter.
        target: isize,
    },
    /// Instruction uses an opcode not supported by the verifier subset.
    UnsupportedOpcode {
        /// Program counter of the offending instruction.
        pc: usize,
        /// Raw eBPF opcode byte.
        code: u8,
    },
    /// Division or modulo by constant zero.
    DivisionByZero {
        /// Program counter of the offending instruction.
        pc: usize,
    },
    /// Out-of-bounds packet, map, or stack memory access caught during evaluation.
    OutOfBoundsPacketAccess {
        /// Program counter of the offending load/store.
        pc: usize,
        /// Access offset relative to the targeted region.
        offset: isize,
    },
    /// Program exceeded the verifier instruction budget without exiting.
    InstructionLimitExceeded,
}

impl fmt::Display for EbpfVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProgram => f.write_str("ebpf program is empty"),
            Self::MissingExit => f.write_str("ebpf program missing terminal exit instruction"),
            Self::InvalidRegister { pc } => write!(f, "invalid register at pc {pc}"),
            Self::InvalidJumpTarget { pc, target } => {
                write!(f, "invalid jump target {target} at pc {pc}")
            }
            Self::UnsupportedOpcode { pc, code } => {
                write!(f, "unsupported ebpf opcode 0x{code:02x} at pc {pc}")
            }
            Self::DivisionByZero { pc } => write!(f, "division by zero at pc {pc}"),
            Self::OutOfBoundsPacketAccess { pc, offset } => {
                write!(f, "out-of-bounds access (offset {offset}) at pc {pc}")
            }
            Self::InstructionLimitExceeded => f.write_str("ebpf instruction budget exceeded"),
        }
    }
}

impl std::error::Error for EbpfVerifyError {}

/// Result of executing a `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program via [`super::eval_sk_reuseport_ebpf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EbpfEvalResult {
    /// Final return value in `r0` (`SK_PASS` when invoking `bpf_sk_select_reuseport`, or core index).
    pub return_value: u64,
    /// Core index passed to `bpf_sk_select_reuseport`, if that helper was invoked.
    pub selected_core: Option<u32>,
    /// Total eBPF instructions executed.
    pub instructions_executed: usize,
}

/// Builds a complete verifier-safe `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program for plaintext QUIC-LB
/// Short & Long Header routing (`server_id % num_cores`) with automatic `bpf_skb_load_bytes`
/// fallback for non-linear/paged skbs.
///
/// # Panics
///
/// Panics if `num_cores == 0`, `num_cores > i32::MAX as u32`, or `server_id_len` is not `1`, `2`,
/// or `4`.
#[must_use]
pub fn build_sk_reuseport_ebpf_program(
    num_cores: u32,
    server_id_len: usize,
    reuseport_array_map_fd: Option<i32>,
) -> Vec<EbpfInsn> {
    assert!(
        num_cores > 0 && num_cores <= i32::MAX as u32,
        "num_cores must be in 1..=i32::MAX"
    );
    assert!(
        matches!(server_id_len, 1 | 2 | 4),
        "unsupported QUIC-LB eBPF server_id_len {server_id_len}; expected 1, 2, or 4"
    );

    const STACK_SCRATCH: i16 = -24;
    let first_byte_min = (UDP_HDR_LEN + 1) as i32;
    let short_min = (UDP_HDR_LEN + 2 + server_id_len) as i32;
    let long_min = (UDP_HDR_LEN + 7 + server_id_len) as i32;
    let min_dcid_len = (1 + server_id_len) as i32;

    let mut prog = Vec::with_capacity(96);
    let mut fallbacks = Vec::new();

    // r6 = r1 (preserve ctx pointer across helper calls).
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 6, 1, 0, 0));

    // --- 1. Load QUIC first byte (offset 8): linear fast path + bpf_skb_load_bytes slow path ---
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 2, 6, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 3, 6, 8, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_ADD_K, 4, 0, 0, first_byte_min));
    let jmp_first_slow = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JGT_X, 4, 3, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 7, 2, UDP_HDR_LEN as i16, 0));
    let jmp_first_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    let first_slow_start = prog.len();
    emit_skb_load(&mut prog, UDP_HDR_LEN as i32, STACK_SCRATCH, 1);
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 0, 0, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 7, 10, STACK_SCRATCH, 0));

    // Check Header Form bit (`quic[0] & 0x80`).
    let check_form_start = prog.len();
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 7, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0x80));
    let jmp_long_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0x80));

    // --- 2a. Short Header Path (fast linear + non-linear bpf_skb_load_bytes slow path) ---
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 2, 6, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 3, 6, 8, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_ADD_K, 4, 0, 0, short_min));
    let jmp_short_slow = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JGT_X, 4, 3, 0, 0));

    prog.push(EbpfInsn::new(
        BPF_LDX_B_MEM,
        4,
        2,
        (UDP_HDR_LEN + 1) as i16,
        0,
    ));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0xe0));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0xe0));
    emit_be_load(&mut prog, 2, (UDP_HDR_LEN + 2) as i16, server_id_len);
    let jmp_short_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    let short_slow_start = prog.len();
    emit_skb_load(
        &mut prog,
        (UDP_HDR_LEN + 1) as i32,
        STACK_SCRATCH,
        (1 + server_id_len) as i32,
    );
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 0, 0, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, STACK_SCRATCH, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0xe0));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0xe0));
    emit_be_load(&mut prog, 10, STACK_SCRATCH + 1, server_id_len);
    let jmp_short_slow_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    // --- 2b. Long Header Path (fast linear + non-linear bpf_skb_load_bytes slow path) ---
    let long_start = prog.len();
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 2, 6, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 3, 6, 8, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_ADD_K, 4, 0, 0, long_min));
    let jmp_long_slow = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JGT_X, 4, 3, 0, 0));

    prog.push(EbpfInsn::new(
        BPF_LDX_B_MEM,
        4,
        2,
        (UDP_HDR_LEN + 5) as i16,
        0,
    ));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JLT_K, 4, 0, 0, min_dcid_len));
    prog.push(EbpfInsn::new(
        BPF_LDX_B_MEM,
        4,
        2,
        (UDP_HDR_LEN + 6) as i16,
        0,
    ));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0xe0));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0xe0));
    emit_be_load(&mut prog, 2, (UDP_HDR_LEN + 7) as i16, server_id_len);
    let jmp_long_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    let long_slow_start = prog.len();
    emit_skb_load(
        &mut prog,
        (UDP_HDR_LEN + 5) as i32,
        STACK_SCRATCH,
        (2 + server_id_len) as i32,
    );
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 0, 0, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, STACK_SCRATCH, 0));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JLT_K, 4, 0, 0, min_dcid_len));
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, STACK_SCRATCH + 1, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0xe0));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0xe0));
    emit_be_load(&mut prog, 10, STACK_SCRATCH + 2, server_id_len);

    // --- 3. Modulo & Select Core ---
    let mod_start = prog.len();
    prog.push(EbpfInsn::new(BPF_ALU64_MOD_K, 0, 0, 0, num_cores as i32));
    let jmp_mod_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    // --- 4. Fallback core 0 ---
    let fallback_start = prog.len();
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, 0));

    // --- 5. Finalize / Helper Call ---
    let finish_start = prog.len();
    if let Some(map_fd) = reuseport_array_map_fd {
        prog.push(EbpfInsn::new(BPF_STX_W_MEM, 10, 0, -4, 0));
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 1, 6, 0, 0));
        prog.push(EbpfInsn::new(BPF_LD_IMM64, 2, BPF_PSEUDO_MAP_FD, 0, map_fd));
        prog.push(EbpfInsn::new(0, 0, 0, 0, 0));
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 3, 10, 0, 0));
        prog.push(EbpfInsn::new(BPF_ALU64_ADD_K, 3, 0, 0, -4));
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 4, 0, 0, 0));
        prog.push(EbpfInsn::new(
            BPF_JMP_CALL,
            0,
            0,
            0,
            HELPER_SK_SELECT_REUSEPORT,
        ));
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, SK_PASS as i32));
    }
    prog.push(EbpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0));

    patch_jump(&mut prog, jmp_first_slow, first_slow_start);
    patch_jump(&mut prog, jmp_first_done, check_form_start);
    patch_jump(&mut prog, jmp_long_idx, long_start);
    patch_jump(&mut prog, jmp_short_slow, short_slow_start);
    patch_jump(&mut prog, jmp_short_done, mod_start);
    patch_jump(&mut prog, jmp_short_slow_done, mod_start);
    patch_jump(&mut prog, jmp_long_slow, long_slow_start);
    patch_jump(&mut prog, jmp_long_done, mod_start);
    patch_jump(&mut prog, jmp_mod_done, finish_start);
    for idx in fallbacks {
        patch_jump(&mut prog, idx, fallback_start);
    }

    prog
}

fn emit_skb_load(prog: &mut Vec<EbpfInsn>, offset: i32, stack_off: i16, len: i32) {
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 1, 6, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 2, 0, 0, offset));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 3, 10, 0, 0));
    prog.push(EbpfInsn::new(
        BPF_ALU64_ADD_K,
        3,
        0,
        0,
        i32::from(stack_off),
    ));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 4, 0, 0, len));
    prog.push(EbpfInsn::new(BPF_JMP_CALL, 0, 0, 0, HELPER_SKB_LOAD_BYTES));
}

/// Emits endian-independent big-endian load of `len` bytes from `base_reg + base_off` into `r0`.
fn emit_be_load(prog: &mut Vec<EbpfInsn>, base_reg: u8, base_off: i16, len: usize) {
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 0, base_reg, base_off, 0));
    for i in 1..len {
        prog.push(EbpfInsn::new(BPF_ALU64_LSH_K, 0, 0, 0, 8));
        prog.push(EbpfInsn::new(
            BPF_LDX_B_MEM,
            5,
            base_reg,
            base_off + (i as i16),
            0,
        ));
        prog.push(EbpfInsn::new(BPF_ALU64_OR_X, 0, 5, 0, 0));
    }
}

pub(super) fn patch_jump(prog: &mut [EbpfInsn], jmp_idx: usize, target_idx: usize) {
    let rel = (target_idx as isize) - (jmp_idx as isize + 1);
    prog[jmp_idx].off = i16::try_from(rel).expect("ebpf relative jump offset fits in i16");
}

/// Generates an extended eBPF (`BPF_PROG_TYPE_SK_REUSEPORT`) program template for privileged
/// deployments using `bpf(BPF_PROG_LOAD)` + `SO_ATTACH_REUSEPORT_EBPF`.
#[must_use]
pub fn build_sk_reuseport_ebpf_template(server_id_len: usize) -> Vec<EbpfInsn> {
    let valid_len = match server_id_len {
        1 | 2 | 4 => server_id_len,
        _ => 1,
    };
    build_sk_reuseport_ebpf_program(4, valid_len, None)
}
