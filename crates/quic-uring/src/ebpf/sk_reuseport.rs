//! Extended eBPF (`BPF_PROG_TYPE_SK_REUSEPORT`) QUIC-LB bytecode generator, static structural
//! verifier, and packet-bounds-checked pure-Rust interpreter.

use std::fmt;

use super::EbpfInsn;

// eBPF opcodes (`include/uapi/linux/bpf_common.h` + `linux/bpf.h`).
const BPF_LD_IMM64: u8 = 0x18;
const BPF_LDX_B_MEM: u8 = 0x71;
const BPF_LDX_DW_MEM: u8 = 0x79;
const BPF_STX_W_MEM: u8 = 0x63;
const BPF_ALU64_ADD_K: u8 = 0x07;
const BPF_ALU64_AND_K: u8 = 0x57;
const BPF_ALU64_LSH_K: u8 = 0x67;
const BPF_ALU64_OR_X: u8 = 0x4f;
const BPF_ALU64_MOD_K: u8 = 0x97;
const BPF_ALU64_MOV_K: u8 = 0xb7;
const BPF_ALU64_MOV_X: u8 = 0xbf;
const BPF_JMP_JA: u8 = 0x05;
const BPF_JMP_JEQ_K: u8 = 0x15;
const BPF_JMP_JGT_X: u8 = 0x2d;
const BPF_JMP_JLT_K: u8 = 0xa5;
const BPF_JMP_CALL: u8 = 0x85;
const BPF_JMP_EXIT: u8 = 0x95;

/// `BPF_PSEUDO_MAP_FD` source register tag for `LD_IMM64`.
const BPF_PSEUDO_MAP_FD: u8 = 1;

/// Size of `struct udphdr` in bytes.
///
/// Per Linux UAPI `struct sk_reuseport_md` (`include/uapi/linux/bpf.h`), `ctx->data` begins at
/// the transport header (`struct udphdr` for UDP), so QUIC payload bytes start at `ctx->data + 8`.
const UDP_HDR_LEN: usize = 8;

/// Linux eBPF helper ID for `bpf_sk_select_reuseport(ctx, map, &key, flags)`.
pub const HELPER_SK_SELECT_REUSEPORT: i32 = 82;

/// Return action `SK_PASS` (`1`) for `BPF_PROG_TYPE_SK_REUSEPORT`.
pub const SK_PASS: u32 = 1;

/// Structural or runtime verification failure reported by [`verify_ebpf_program`] or
/// [`eval_sk_reuseport_ebpf`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EbpfVerifyError {
    /// Program contains zero instructions.
    EmptyProgram,
    /// Program does not end with `BPF_JMP_EXIT`.
    MissingExit,
    /// Instruction references an invalid register (`> 10`) or attempts to overwrite `r10`.
    InvalidRegister {
        /// Program counter of the offending instruction.
        pc: usize,
    },
    /// Jump target falls outside the program or jumps backward (non-DAG).
    InvalidJumpTarget {
        /// Program counter of the offending jump.
        pc: usize,
        /// Computed target index.
        target: isize,
    },
    /// Encountered an unsupported opcode or malformed wide (`LD_IMM64`) instruction.
    UnsupportedOpcode {
        /// Program counter.
        pc: usize,
        /// Raw opcode byte.
        code: u8,
    },
    /// Packet memory read occurred outside `[data, data_end)`.
    OutOfBoundsPacketAccess {
        /// Program counter.
        pc: usize,
        /// Byte offset from `data`.
        offset: isize,
    },
    /// Modulo/division by zero in bytecode.
    DivisionByZero {
        /// Program counter.
        pc: usize,
    },
    /// Execution exceeded the instruction safety bound without reaching `EXIT`.
    InstructionLimitExceeded,
}

impl fmt::Display for EbpfVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProgram => f.write_str("ebpf program is empty"),
            Self::MissingExit => f.write_str("ebpf program does not terminate with EXIT"),
            Self::InvalidRegister { pc } => write!(f, "invalid register at pc {pc}"),
            Self::InvalidJumpTarget { pc, target } => {
                write!(f, "invalid jump target {target} at pc {pc}")
            }
            Self::UnsupportedOpcode { pc, code } => {
                write!(f, "unsupported ebpf opcode 0x{code:02x} at pc {pc}")
            }
            Self::OutOfBoundsPacketAccess { pc, offset } => {
                write!(f, "out-of-bounds packet access at pc {pc} offset {offset}")
            }
            Self::DivisionByZero { pc } => write!(f, "ebpf division/modulo by zero at pc {pc}"),
            Self::InstructionLimitExceeded => f.write_str("ebpf instruction limit exceeded"),
        }
    }
}

impl std::error::Error for EbpfVerifyError {}

/// Observable result of executing a `BPF_PROG_TYPE_SK_REUSEPORT` program in
/// [`eval_sk_reuseport_ebpf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EbpfEvalResult {
    /// Final return value in `r0` (e.g. `SK_PASS` when using `bpf_sk_select_reuseport`, or
    /// selected core index in standalone mode).
    pub return_value: u64,
    /// Core index passed to `bpf_sk_select_reuseport` (`Some(core)`) if the helper was invoked,
    /// otherwise `None`.
    pub selected_core: Option<u32>,
    /// Number of eBPF instructions executed.
    pub instructions_executed: usize,
}

/// Builds a complete verifier-safe `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program for QUIC-LB
/// Short & Long Header routing (`server_id % num_cores`).
///
/// Per Linux UAPI `struct sk_reuseport_md`, `ctx->data` starts at the 8-byte UDP header
/// (`struct udphdr`), so QUIC packet bytes are read starting at offset `8`:
/// - **Short Header (`(quic[0] & 0x80) == 0`)**: config octet at `data + 9`, `server_id` at `data + 10`.
/// - **Long Header (`(quic[0] & 0x80) != 0`)**: `dcid_len` at `data + 13`, config octet at `data + 14`,
///   `server_id` at `data + 15`.
///
/// - When `reuseport_array_map_fd` is `Some(fd)`, the emitted bytecode stores the selected core
///   index onto the eBPF stack (`r10 - 4`), loads the `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` file
///   descriptor via `LD_IMM64(BPF_PSEUDO_MAP_FD)`, invokes `bpf_sk_select_reuseport` (helper
///   `#82`), and returns `SK_PASS` (`1`).
/// - When `reuseport_array_map_fd` is `None`, the program returns the selected core index in `r0`
///   directly (convenient for standalone verification and unit testing without a kernel map;
///   for production kernel attachment with `SO_ATTACH_REUSEPORT_EBPF`, always pass `Some(map_fd)`
///   so `bpf_sk_select_reuseport` selects the target socket and the program returns `SK_PASS`).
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

    let first_byte_min = (UDP_HDR_LEN + 1) as i32;
    let short_min = (UDP_HDR_LEN + 2 + server_id_len) as i32;
    let long_min = (UDP_HDR_LEN + 7 + server_id_len) as i32;
    let min_dcid_len = (1 + server_id_len) as i32;
    // Number of instructions needed to big-endian load `server_id_len` bytes into r0:
    // len=1 -> 1 insn; len=2 -> 4 insns; len=4 -> 10 insns.
    let load_sid_insns = 1 + (server_id_len - 1) * 3;

    let mut prog = Vec::with_capacity(48);

    // 0: r6 = r1 (preserve ctx pointer across helper call)
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 6, 1, 0, 0));
    // 1: r2 = *(u64 *)(r6 + 0)  -> sk_reuseport_md->data (starts at struct udphdr)
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 2, 6, 0, 0));
    // 2: r3 = *(u64 *)(r6 + 8)  -> sk_reuseport_md->data_end
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 3, 6, 8, 0));

    // Check at least 8-byte UDP header + 1 QUIC first byte exist.
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_ADD_K, 4, 0, 0, first_byte_min));
    let jmp_empty_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JGT_X, 4, 3, 0, 0));

    // Check Header Form bit (`quic[0] & 0x80` at `data + 8`).
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 2, UDP_HDR_LEN as i16, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0x80));
    let jmp_long_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0x80));

    // --- Short Header Path ---
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_ADD_K, 4, 0, 0, short_min));
    let jmp_short_oob_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JGT_X, 4, 3, 0, 0));

    // Reject QUIC-LB unroutable config_id == 7 (`(quic[1] & 0xe0) == 0xe0` at `data + 9`).
    prog.push(EbpfInsn::new(
        BPF_LDX_B_MEM,
        4,
        2,
        (UDP_HDR_LEN + 1) as i16,
        0,
    ));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0xe0));
    let jmp_short_unroutable_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0xe0));

    emit_be_load(&mut prog, (UDP_HDR_LEN + 2) as i16, server_id_len);
    let jmp_short_done_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    // --- Long Header Path ---
    let long_start = prog.len();
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_ADD_K, 4, 0, 0, long_min));
    let jmp_long_oob_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JGT_X, 4, 3, 0, 0));

    // Check DCID length `quic[5] >= 1 + server_id_len` at `data + 13`.
    prog.push(EbpfInsn::new(
        BPF_LDX_B_MEM,
        4,
        2,
        (UDP_HDR_LEN + 5) as i16,
        0,
    ));
    let jmp_long_short_dcid_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JLT_K, 4, 0, 0, min_dcid_len));

    // Reject QUIC-LB unroutable config_id == 7 (`(quic[6] & 0xe0) == 0xe0` at `data + 14`).
    prog.push(EbpfInsn::new(
        BPF_LDX_B_MEM,
        4,
        2,
        (UDP_HDR_LEN + 6) as i16,
        0,
    ));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0xe0));
    let jmp_long_unroutable_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0xe0));

    let before_long_load = prog.len();
    emit_be_load(&mut prog, (UDP_HDR_LEN + 7) as i16, server_id_len);
    debug_assert_eq!(prog.len() - before_long_load, load_sid_insns);

    // --- Modulo & Select Core ---
    let mod_start = prog.len();
    prog.push(EbpfInsn::new(BPF_ALU64_MOD_K, 0, 0, 0, num_cores as i32));
    let jmp_mod_done_idx = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    // --- Fallback core 0 ---
    let fallback_start = prog.len();
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, 0));

    // --- Finalize / Helper Call ---
    let finish_start = prog.len();
    if let Some(map_fd) = reuseport_array_map_fd {
        // *(u32 *)(r10 - 4) = r0 (selected core index on eBPF stack)
        prog.push(EbpfInsn::new(BPF_STX_W_MEM, 10, 0, -4, 0));
        // r1 = ctx (saved in r6)
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 1, 6, 0, 0));
        // r2 = reuseport_sockarray map fd (2-slot LD_IMM64 pseudo map fd)
        prog.push(EbpfInsn::new(BPF_LD_IMM64, 2, BPF_PSEUDO_MAP_FD, 0, map_fd));
        prog.push(EbpfInsn::new(0, 0, 0, 0, 0));
        // r3 = r10 - 4 (&key)
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 3, 10, 0, 0));
        prog.push(EbpfInsn::new(BPF_ALU64_ADD_K, 3, 0, 0, -4));
        // r4 = 0 (flags)
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 4, 0, 0, 0));
        // call bpf_sk_select_reuseport (#82)
        prog.push(EbpfInsn::new(
            BPF_JMP_CALL,
            0,
            0,
            0,
            HELPER_SK_SELECT_REUSEPORT,
        ));
        // return SK_PASS (1)
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, SK_PASS as i32));
    }
    prog.push(EbpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0));

    // Patch all forward jump offsets (`target - (jmp_pc + 1)`).
    patch_jump(&mut prog, jmp_empty_idx, fallback_start);
    patch_jump(&mut prog, jmp_long_idx, long_start);
    patch_jump(&mut prog, jmp_short_oob_idx, fallback_start);
    patch_jump(&mut prog, jmp_short_unroutable_idx, fallback_start);
    patch_jump(&mut prog, jmp_short_done_idx, mod_start);
    patch_jump(&mut prog, jmp_long_oob_idx, fallback_start);
    patch_jump(&mut prog, jmp_long_short_dcid_idx, fallback_start);
    patch_jump(&mut prog, jmp_long_unroutable_idx, fallback_start);
    patch_jump(&mut prog, jmp_mod_done_idx, finish_start);

    prog
}

/// Emits endian-independent big-endian load of `len` bytes from `r2 + base_off` into `r0`.
fn emit_be_load(prog: &mut Vec<EbpfInsn>, base_off: i16, len: usize) {
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 0, 2, base_off, 0));
    for i in 1..len {
        prog.push(EbpfInsn::new(BPF_ALU64_LSH_K, 0, 0, 0, 8));
        prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 5, 2, base_off + (i as i16), 0));
        prog.push(EbpfInsn::new(BPF_ALU64_OR_X, 0, 5, 0, 0));
    }
}

fn patch_jump(prog: &mut [EbpfInsn], jmp_idx: usize, target_idx: usize) {
    let rel = (target_idx as isize) - (jmp_idx as isize + 1);
    prog[jmp_idx].off = i16::try_from(rel).expect("ebpf relative jump offset fits in i16");
}

/// Generates an extended eBPF (`BPF_PROG_TYPE_SK_REUSEPORT`) program template for privileged
/// deployments using `bpf(BPF_PROG_LOAD)` + `SO_ATTACH_REUSEPORT_EBPF`.
///
/// Retained for backwards compatibility; delegates to [`build_sk_reuseport_ebpf_program`] with
/// 4 cores and standalone return mode.
#[must_use]
pub fn build_sk_reuseport_ebpf_template(server_id_len: usize) -> Vec<EbpfInsn> {
    let valid_len = match server_id_len {
        1 | 2 | 4 => server_id_len,
        _ => 1,
    };
    build_sk_reuseport_ebpf_program(4, valid_len, None)
}

/// Performs static structural verification on an eBPF instruction stream:
/// - non-empty and terminated by `BPF_JMP_EXIT`,
/// - valid register indices (`0..=10`) and no writes to read-only frame pointer `r10`,
/// - acyclic forward-only jump targets within bounds,
/// - valid 2-slot `LD_IMM64` encoding and non-zero modulo immediate.
///
/// # Errors
///
/// Returns [`EbpfVerifyError`] on the first structural violation.
pub fn verify_ebpf_program(program: &[EbpfInsn]) -> Result<(), EbpfVerifyError> {
    if program.is_empty() {
        return Err(EbpfVerifyError::EmptyProgram);
    }
    if program.last().is_none_or(|i| i.code != BPF_JMP_EXIT) {
        return Err(EbpfVerifyError::MissingExit);
    }

    // Track valid instruction boundaries so jumps cannot land on the second slot of `LD_IMM64`.
    let mut is_insn_start = vec![false; program.len()];
    let mut pc = 0usize;
    while pc < program.len() {
        is_insn_start[pc] = true;
        let insn = program[pc];
        let dst = insn.regs & 0x0f;
        let src = (insn.regs >> 4) & 0x0f;
        if dst > 10 || src > 10 {
            return Err(EbpfVerifyError::InvalidRegister { pc });
        }

        match insn.code {
            BPF_LD_IMM64 => {
                if dst == 10 {
                    return Err(EbpfVerifyError::InvalidRegister { pc });
                }
                if pc + 1 >= program.len() || program[pc + 1].code != 0 {
                    return Err(EbpfVerifyError::UnsupportedOpcode {
                        pc,
                        code: insn.code,
                    });
                }
                pc += 2;
                continue;
            }
            BPF_LDX_B_MEM | BPF_LDX_DW_MEM | BPF_ALU64_ADD_K | BPF_ALU64_AND_K
            | BPF_ALU64_LSH_K | BPF_ALU64_OR_X | BPF_ALU64_MOV_K | BPF_ALU64_MOV_X => {
                if dst == 10 {
                    return Err(EbpfVerifyError::InvalidRegister { pc });
                }
            }
            BPF_ALU64_MOD_K => {
                if dst == 10 {
                    return Err(EbpfVerifyError::InvalidRegister { pc });
                }
                if insn.imm == 0 {
                    return Err(EbpfVerifyError::DivisionByZero { pc });
                }
            }
            BPF_STX_W_MEM | BPF_JMP_CALL | BPF_JMP_EXIT => {}
            BPF_JMP_JA | BPF_JMP_JEQ_K | BPF_JMP_JGT_X | BPF_JMP_JLT_K => {
                let target = (pc as isize) + 1 + isize::from(insn.off);
                if insn.off < 0 || target < 0 || (target as usize) >= program.len() {
                    return Err(EbpfVerifyError::InvalidJumpTarget { pc, target });
                }
            }
            other => {
                return Err(EbpfVerifyError::UnsupportedOpcode { pc, code: other });
            }
        }
        pc += 1;
    }

    // Second pass: ensure every jump target lands on a valid instruction boundary.
    pc = 0;
    while pc < program.len() {
        let insn = program[pc];
        match insn.code {
            BPF_LD_IMM64 => {
                pc += 2;
                continue;
            }
            BPF_JMP_JA | BPF_JMP_JEQ_K | BPF_JMP_JGT_X | BPF_JMP_JLT_K => {
                let target = (pc as isize) + 1 + isize::from(insn.off);
                if !is_insn_start[target as usize] {
                    return Err(EbpfVerifyError::InvalidJumpTarget { pc, target });
                }
            }
            _ => {}
        }
        pc += 1;
    }

    Ok(())
}

/// Evaluates a `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program against a UDP `payload` by wrapping it
/// with a realistic non-zero 8-byte UDP header (matching Linux `struct sk_reuseport_md`, where
/// `ctx->data` begins at `struct udphdr`), with strict packet-bounds checking and simulated
/// `bpf_sk_select_reuseport` helper.
///
/// # Errors
///
/// Returns [`EbpfVerifyError`] if static verification fails or any runtime instruction performs
/// an out-of-bounds packet read or exceeds instruction limits.
pub fn eval_sk_reuseport_ebpf(
    program: &[EbpfInsn],
    payload: &[u8],
) -> Result<EbpfEvalResult, EbpfVerifyError> {
    // Non-zero synthetic UDP header (src=50000, dst=443, len=8+payload, csum=0xdead) so any
    // bytecode mistakenly reading UDP header bytes instead of QUIC payload fails immediately.
    let udp_len = (UDP_HDR_LEN + payload.len()).min(usize::from(u16::MAX)) as u16;
    let [len_hi, len_lo] = udp_len.to_be_bytes();
    let mut packet = Vec::with_capacity(UDP_HDR_LEN + payload.len());
    packet.extend_from_slice(&[0xc3, 0x50, 0x01, 0xbb, len_hi, len_lo, 0xde, 0xad]);
    packet.extend_from_slice(payload);
    eval_sk_reuseport_ebpf_raw(program, &packet)
}

/// Evaluates a `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program directly against raw `sk_reuseport_md`
/// bytes starting at `struct udphdr` (used to test truncated `< 8`-byte transport headers).
///
/// # Errors
///
/// Returns [`EbpfVerifyError`] if static verification fails or any runtime instruction performs
/// an out-of-bounds packet read or exceeds instruction limits.
pub fn eval_sk_reuseport_ebpf_raw(
    program: &[EbpfInsn],
    raw_udp_packet: &[u8],
) -> Result<EbpfEvalResult, EbpfVerifyError> {
    verify_ebpf_program(program)?;

    // Virtual address windows for context, packet data, and 512-byte stack.
    const CTX_BASE: u64 = 0x1000_0000;
    const PKT_BASE: u64 = 0x2000_0000;
    const STACK_BASE: u64 = 0x3000_0000;
    const STACK_SIZE: usize = 512;
    const MAX_INSNS: usize = 4096;

    let pkt_end = PKT_BASE + raw_udp_packet.len() as u64;
    let mut regs = [0u64; 11];
    regs[1] = CTX_BASE;
    regs[10] = STACK_BASE + STACK_SIZE as u64;
    let mut stack = [0u8; STACK_SIZE];
    let mut selected_core: Option<u32> = None;

    let mut pc = 0usize;
    let mut executed = 0usize;

    while pc < program.len() {
        if executed >= MAX_INSNS {
            return Err(EbpfVerifyError::InstructionLimitExceeded);
        }
        executed += 1;
        let insn = program[pc];
        let dst = usize::from(insn.regs & 0x0f);
        let src = usize::from((insn.regs >> 4) & 0x0f);

        match insn.code {
            BPF_LD_IMM64 => {
                let lo = u64::from(insn.imm as u32);
                let hi = u64::from(program[pc + 1].imm as u32);
                regs[dst] = lo | (hi << 32);
                pc += 2;
                continue;
            }
            BPF_LDX_DW_MEM => {
                let addr = regs[src].wrapping_add_signed(i64::from(insn.off));
                if addr == CTX_BASE {
                    regs[dst] = PKT_BASE;
                } else if addr == CTX_BASE + 8 {
                    regs[dst] = pkt_end;
                } else {
                    return Err(EbpfVerifyError::OutOfBoundsPacketAccess {
                        pc,
                        offset: isize::from(insn.off),
                    });
                }
            }
            BPF_LDX_B_MEM => {
                let addr = regs[src].wrapping_add_signed(i64::from(insn.off));
                if addr < PKT_BASE || addr >= pkt_end {
                    return Err(EbpfVerifyError::OutOfBoundsPacketAccess {
                        pc,
                        offset: (addr as isize) - (PKT_BASE as isize),
                    });
                }
                regs[dst] = u64::from(raw_udp_packet[(addr - PKT_BASE) as usize]);
            }
            BPF_STX_W_MEM => {
                let addr = regs[dst].wrapping_add_signed(i64::from(insn.off));
                if addr < STACK_BASE || addr + 4 > STACK_BASE + STACK_SIZE as u64 {
                    return Err(EbpfVerifyError::OutOfBoundsPacketAccess {
                        pc,
                        offset: isize::from(insn.off),
                    });
                }
                let off = (addr - STACK_BASE) as usize;
                stack[off..off + 4].copy_from_slice(&(regs[src] as u32).to_ne_bytes());
            }
            BPF_ALU64_ADD_K => regs[dst] = regs[dst].wrapping_add_signed(i64::from(insn.imm)),
            // Per RFC 9669 eBPF ISA, 32-bit immediates in ALU64/JMP64 are sign-extended to 64 bits.
            BPF_ALU64_AND_K => regs[dst] &= i64::from(insn.imm) as u64,
            BPF_ALU64_LSH_K => regs[dst] = regs[dst].wrapping_shl(insn.imm as u32),
            BPF_ALU64_OR_X => regs[dst] |= regs[src],
            BPF_ALU64_MOD_K => {
                let d = i64::from(insn.imm) as u64;
                if d == 0 {
                    return Err(EbpfVerifyError::DivisionByZero { pc });
                }
                regs[dst] %= d;
            }
            BPF_ALU64_MOV_K => regs[dst] = i64::from(insn.imm) as u64,
            BPF_ALU64_MOV_X => regs[dst] = regs[src],
            BPF_JMP_JA => {
                pc = ((pc as isize) + 1 + isize::from(insn.off)) as usize;
                continue;
            }
            BPF_JMP_JEQ_K => {
                if regs[dst] == (i64::from(insn.imm) as u64) {
                    pc = ((pc as isize) + 1 + isize::from(insn.off)) as usize;
                    continue;
                }
            }
            BPF_JMP_JGT_X => {
                if regs[dst] > regs[src] {
                    pc = ((pc as isize) + 1 + isize::from(insn.off)) as usize;
                    continue;
                }
            }
            BPF_JMP_JLT_K => {
                if regs[dst] < (i64::from(insn.imm) as u64) {
                    pc = ((pc as isize) + 1 + isize::from(insn.off)) as usize;
                    continue;
                }
            }
            BPF_JMP_CALL => {
                if insn.imm == HELPER_SK_SELECT_REUSEPORT {
                    if regs[1] != CTX_BASE || regs[4] != 0 {
                        return Err(EbpfVerifyError::InvalidRegister { pc });
                    }
                    let key_addr = regs[3];
                    if key_addr < STACK_BASE || key_addr + 4 > STACK_BASE + STACK_SIZE as u64 {
                        return Err(EbpfVerifyError::OutOfBoundsPacketAccess { pc, offset: 0 });
                    }
                    let off = (key_addr - STACK_BASE) as usize;
                    let key = u32::from_ne_bytes([
                        stack[off],
                        stack[off + 1],
                        stack[off + 2],
                        stack[off + 3],
                    ]);
                    selected_core = Some(key);
                    regs[0] = 0; // helper returns 0 on success
                    // Clobber caller-saved r1..=r5 per eBPF calling convention.
                    for r in &mut regs[1..=5] {
                        *r = 0xdead_beef_dead_beef;
                    }
                } else {
                    return Err(EbpfVerifyError::UnsupportedOpcode {
                        pc,
                        code: insn.code,
                    });
                }
            }
            BPF_JMP_EXIT => {
                return Ok(EbpfEvalResult {
                    return_value: regs[0],
                    selected_core,
                    instructions_executed: executed,
                });
            }
            other => {
                return Err(EbpfVerifyError::UnsupportedOpcode { pc, code: other });
            }
        }
        pc += 1;
    }

    Err(EbpfVerifyError::MissingExit)
}
