//! Static structural verifier and bounds-checked pure-Rust interpreter for
//! `BPF_PROG_TYPE_SK_REUSEPORT` eBPF programs (including `bpf_skb_load_bytes` non-linear skb
//! simulation, `BPF_MAP_TYPE_ARRAY` lookup, and BPF-to-BPF subprogram calls).

use super::EbpfInsn;
use super::sk_reuseport::{
    BPF_ALU64_ADD_K, BPF_ALU64_ADD_X, BPF_ALU64_AND_K, BPF_ALU64_LSH_K, BPF_ALU64_MOD_K,
    BPF_ALU64_MOV_K, BPF_ALU64_MOV_X, BPF_ALU64_OR_X, BPF_ALU64_RSH_K, BPF_ALU64_XOR_X,
    BPF_JMP_CALL, BPF_JMP_EXIT, BPF_JMP_JA, BPF_JMP_JEQ_K, BPF_JMP_JGT_X, BPF_JMP_JLT_K,
    BPF_JMP_JNE_K, BPF_LD_IMM64, BPF_LDX_B_MEM, BPF_LDX_DW_MEM, BPF_LDX_W_MEM, BPF_PSEUDO_CALL,
    BPF_STX_B_MEM, BPF_STX_DW_MEM, BPF_STX_W_MEM, EbpfEvalResult, EbpfVerifyError,
    HELPER_MAP_LOOKUP_ELEM, HELPER_SK_SELECT_REUSEPORT, HELPER_SKB_LOAD_BYTES, UDP_HDR_LEN,
};

/// Performs static structural verification on an eBPF instruction stream.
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
            BPF_LDX_B_MEM | BPF_LDX_W_MEM | BPF_LDX_DW_MEM | BPF_ALU64_ADD_K | BPF_ALU64_ADD_X
            | BPF_ALU64_AND_K | BPF_ALU64_LSH_K | BPF_ALU64_RSH_K | BPF_ALU64_OR_X
            | BPF_ALU64_XOR_X | BPF_ALU64_MOV_K | BPF_ALU64_MOV_X => {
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
            BPF_STX_B_MEM | BPF_STX_W_MEM | BPF_STX_DW_MEM | BPF_JMP_EXIT => {}
            BPF_JMP_CALL => {
                if src == BPF_PSEUDO_CALL {
                    let target = (pc as isize) + 1 + (insn.imm as isize);
                    if target < 0 || (target as usize) >= program.len() {
                        return Err(EbpfVerifyError::InvalidJumpTarget { pc, target });
                    }
                }
            }
            BPF_JMP_JA | BPF_JMP_JEQ_K | BPF_JMP_JGT_X | BPF_JMP_JNE_K | BPF_JMP_JLT_K => {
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

    pc = 0;
    while pc < program.len() {
        let insn = program[pc];
        let src = (insn.regs >> 4) & 0x0f;
        match insn.code {
            BPF_LD_IMM64 => {
                pc += 2;
                continue;
            }
            BPF_JMP_JA | BPF_JMP_JEQ_K | BPF_JMP_JGT_X | BPF_JMP_JNE_K | BPF_JMP_JLT_K => {
                let target = (pc as isize) + 1 + isize::from(insn.off);
                if !is_insn_start[target as usize] {
                    return Err(EbpfVerifyError::InvalidJumpTarget { pc, target });
                }
            }
            BPF_JMP_CALL if src == BPF_PSEUDO_CALL => {
                let target = (pc as isize) + 1 + (insn.imm as isize);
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
/// with a realistic non-zero 8-byte UDP header.
///
/// # Errors
///
/// Returns [`EbpfVerifyError`] if static verification or runtime bounds checking fails.
pub fn eval_sk_reuseport_ebpf(
    program: &[EbpfInsn],
    udp_payload: &[u8],
) -> Result<EbpfEvalResult, EbpfVerifyError> {
    let mut raw_udp = Vec::with_capacity(UDP_HDR_LEN + udp_payload.len());
    raw_udp.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x00, 0x20, 0xaa, 0xbb]);
    raw_udp.extend_from_slice(udp_payload);
    eval_sk_reuseport_ebpf_raw(program, &raw_udp)
}

/// Evaluates a `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program directly against a linear raw buffer
/// starting at `struct udphdr`.
///
/// # Errors
///
/// Returns [`EbpfVerifyError`] if static verification or runtime bounds checking fails.
pub fn eval_sk_reuseport_ebpf_raw(
    program: &[EbpfInsn],
    raw_udp_packet: &[u8],
) -> Result<EbpfEvalResult, EbpfVerifyError> {
    eval_sk_reuseport_ebpf_with_options(program, raw_udp_packet, raw_udp_packet.len(), &[])
}

/// Evaluates a `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program with explicit linear-head truncation
/// (`linear_len`, simulating a non-linear/paged skb that forces `bpf_skb_load_bytes`) and optional
/// simulated `BPF_MAP_TYPE_ARRAY` maps `(map_fd, value_bytes_for_key_0)`.
///
/// # Errors
///
/// Returns [`EbpfVerifyError`] if static verification or runtime bounds checking fails.
pub fn eval_sk_reuseport_ebpf_with_options(
    program: &[EbpfInsn],
    raw_udp_packet: &[u8],
    linear_len: usize,
    array_maps: &[(i32, &[u8])],
) -> Result<EbpfEvalResult, EbpfVerifyError> {
    verify_ebpf_program(program)?;

    const CTX_BASE: u64 = 0x1000_0000;
    const PKT_BASE: u64 = 0x2000_0000;
    const STACK_BASE: u64 = 0x3000_0000;
    const MAP_BASE: u64 = 0x4000_0000;
    const MAP_STRIDE: u64 = 0x0010_0000;
    const STACK_SIZE: usize = 512;
    const FRAME_SIZE: usize = 128;
    const MAX_INSNS: usize = 65_536;

    let linear_end = linear_len.min(raw_udp_packet.len());
    let pkt_end = PKT_BASE + linear_end as u64;
    let mut regs = [0u64; 11];
    regs[1] = CTX_BASE;
    regs[10] = STACK_BASE + STACK_SIZE as u64;
    let mut stack = [0u8; STACK_SIZE];
    let mut call_stack: Vec<(usize, [u64; 4], u64)> = Vec::new();
    let mut selected_core: Option<u32> = None;

    let mut pc = 0usize;
    let mut executed = 0usize;

    let read_mem = |addr: u64,
                    size: usize,
                    stack: &[u8; STACK_SIZE],
                    pc: usize|
     -> Result<u64, EbpfVerifyError> {
        let slice = if addr >= PKT_BASE && addr + size as u64 <= pkt_end {
            let off = (addr - PKT_BASE) as usize;
            &raw_udp_packet[off..off + size]
        } else if addr >= STACK_BASE && addr + size as u64 <= STACK_BASE + STACK_SIZE as u64 {
            let off = (addr - STACK_BASE) as usize;
            &stack[off..off + size]
        } else if addr >= MAP_BASE {
            let rel = addr - MAP_BASE;
            let idx = (rel / MAP_STRIDE) as usize;
            let off = (rel % MAP_STRIDE) as usize;
            let Some(&(_, data)) = array_maps.get(idx) else {
                return Err(EbpfVerifyError::OutOfBoundsPacketAccess {
                    pc,
                    offset: off as isize,
                });
            };
            if off + size > data.len() {
                return Err(EbpfVerifyError::OutOfBoundsPacketAccess {
                    pc,
                    offset: off as isize,
                });
            }
            &data[off..off + size]
        } else {
            return Err(EbpfVerifyError::OutOfBoundsPacketAccess { pc, offset: 0 });
        };
        Ok(match size {
            1 => u64::from(slice[0]),
            4 => u64::from(u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]])),
            8 => u64::from_ne_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]),
            _ => unreachable!("valid eBPF load width"),
        })
    };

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
                    regs[dst] = read_mem(addr, 8, &stack, pc)?;
                }
            }
            BPF_LDX_W_MEM => {
                let addr = regs[src].wrapping_add_signed(i64::from(insn.off));
                regs[dst] = read_mem(addr, 4, &stack, pc)?;
            }
            BPF_LDX_B_MEM => {
                let addr = regs[src].wrapping_add_signed(i64::from(insn.off));
                regs[dst] = read_mem(addr, 1, &stack, pc)?;
            }
            BPF_STX_B_MEM | BPF_STX_W_MEM | BPF_STX_DW_MEM => {
                let width = match insn.code {
                    BPF_STX_B_MEM => 1usize,
                    BPF_STX_W_MEM => 4usize,
                    _ => 8usize,
                };
                let addr = regs[dst].wrapping_add_signed(i64::from(insn.off));
                if addr < STACK_BASE || addr + width as u64 > STACK_BASE + STACK_SIZE as u64 {
                    return Err(EbpfVerifyError::OutOfBoundsPacketAccess {
                        pc,
                        offset: isize::from(insn.off),
                    });
                }
                let off = (addr - STACK_BASE) as usize;
                match width {
                    1 => stack[off] = regs[src] as u8,
                    4 => stack[off..off + 4].copy_from_slice(&(regs[src] as u32).to_ne_bytes()),
                    _ => stack[off..off + 8].copy_from_slice(&regs[src].to_ne_bytes()),
                }
            }
            BPF_ALU64_ADD_K => regs[dst] = regs[dst].wrapping_add_signed(i64::from(insn.imm)),
            BPF_ALU64_ADD_X => regs[dst] = regs[dst].wrapping_add(regs[src]),
            BPF_ALU64_AND_K => regs[dst] &= i64::from(insn.imm) as u64,
            BPF_ALU64_LSH_K => regs[dst] = regs[dst].wrapping_shl(insn.imm as u32),
            BPF_ALU64_RSH_K => regs[dst] = regs[dst].wrapping_shr(insn.imm as u32),
            BPF_ALU64_OR_X => regs[dst] |= regs[src],
            BPF_ALU64_XOR_X => regs[dst] ^= regs[src],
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
            BPF_JMP_JNE_K => {
                if regs[dst] != (i64::from(insn.imm) as u64) {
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
                if src == usize::from(BPF_PSEUDO_CALL) {
                    let saved = [regs[6], regs[7], regs[8], regs[9]];
                    call_stack.push((pc + 1, saved, regs[10]));
                    regs[10] = regs[10].saturating_sub(FRAME_SIZE as u64);
                    pc = ((pc as isize) + 1 + (insn.imm as isize)) as usize;
                    continue;
                }
                match insn.imm {
                    HELPER_SK_SELECT_REUSEPORT => {
                        if regs[1] != CTX_BASE || regs[4] != 0 {
                            return Err(EbpfVerifyError::InvalidRegister { pc });
                        }
                        let key = read_mem(regs[3], 4, &stack, pc)? as u32;
                        selected_core = Some(key);
                        regs[0] = 0;
                    }
                    HELPER_SKB_LOAD_BYTES => {
                        if regs[1] != CTX_BASE {
                            return Err(EbpfVerifyError::InvalidRegister { pc });
                        }
                        let pkt_off = regs[2] as usize;
                        let dst_addr = regs[3];
                        let len = regs[4] as usize;
                        if len == 0
                            || dst_addr < STACK_BASE
                            || dst_addr + len as u64 > STACK_BASE + STACK_SIZE as u64
                        {
                            return Err(EbpfVerifyError::OutOfBoundsPacketAccess { pc, offset: 0 });
                        }
                        if pkt_off.saturating_add(len) <= raw_udp_packet.len() {
                            let s_off = (dst_addr - STACK_BASE) as usize;
                            stack[s_off..s_off + len]
                                .copy_from_slice(&raw_udp_packet[pkt_off..pkt_off + len]);
                            regs[0] = 0;
                        } else {
                            regs[0] = (-14i64) as u64; // -EFAULT
                        }
                    }
                    HELPER_MAP_LOOKUP_ELEM => {
                        let map_fd = regs[1] as i32;
                        let key = read_mem(regs[2], 4, &stack, pc)? as u32;
                        if key == 0
                            && let Some(idx) = array_maps.iter().position(|&(fd, _)| fd == map_fd)
                        {
                            regs[0] = MAP_BASE + (idx as u64) * MAP_STRIDE;
                        } else {
                            regs[0] = 0;
                        }
                    }
                    _ => {
                        return Err(EbpfVerifyError::UnsupportedOpcode {
                            pc,
                            code: insn.code,
                        });
                    }
                }
            }
            BPF_JMP_EXIT => {
                if let Some((ret_pc, saved, prev_fp)) = call_stack.pop() {
                    regs[6] = saved[0];
                    regs[7] = saved[1];
                    regs[8] = saved[2];
                    regs[9] = saved[3];
                    regs[10] = prev_fp;
                    pc = ret_pc;
                    continue;
                }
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
