//! Classic BPF (`SO_ATTACH_REUSEPORT_CBPF`) QUIC-LB packet steering generator and evaluator.

use super::SockFilter;

// Classic BPF opcodes (`linux/filter.h`).
const BPF_LD_B_ABS: u16 = 0x30; // BPF_LD | BPF_B | BPF_ABS
const BPF_LD_H_ABS: u16 = 0x28; // BPF_LD | BPF_H | BPF_ABS
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_LD_W_LEN: u16 = 0x80; // BPF_LD | BPF_W | BPF_LEN
const BPF_ALU_AND_K: u16 = 0x54; // BPF_ALU | BPF_AND | BPF_K
const BPF_ALU_MOD_K: u16 = 0x94; // BPF_ALU | BPF_MOD | BPF_K
const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_JMP_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K
const BPF_RET_A: u16 = 0x16; // BPF_RET | BPF_A

/// Builds a verified Linux `SO_ATTACH_REUSEPORT_CBPF` program that routes QUIC datagrams carrying
/// QUIC-LB Plaintext CIDs directly to socket index `server_id % num_cores`.
///
/// For `SO_ATTACH_REUSEPORT_CBPF` on a UDP socket, Linux passes the UDP payload starting at
/// offset `0` (`pkt[0]` is the QUIC first byte):
/// - **Short Header (`(pkt[0] & 0x80) == 0`)**: DCID starts at offset `1`; QUIC-LB config octet is
///   at offset `1`, and `server_id` (`server_id_len` in `{1, 2, 4}`) starts at offset `2`.
/// - **Long Header (`(pkt[0] & 0x80) != 0`)**: `dcid_len = pkt[5]`, DCID starts at offset `6`,
///   QUIC-LB config octet is at offset `6`, and `server_id` starts at offset `7` (when
///   `dcid_len >= 1 + server_id_len` and `config_id != 7`).
/// - Unroutable/legacy packets (`config_id == 7` or short packets) fall back cleanly to core `0`.
///
/// # Panics
///
/// Panics if `num_cores == 0` or `server_id_len` is not `1`, `2`, or `4`.
#[must_use]
pub fn build_quic_lb_reuseport_cbpf(num_cores: u32, server_id_len: usize) -> Vec<SockFilter> {
    assert!(num_cores > 0, "num_cores must be >= 1");
    let ld_sid_op = match server_id_len {
        1 => BPF_LD_B_ABS,
        2 => BPF_LD_H_ABS,
        4 => BPF_LD_W_ABS,
        other => panic!("unsupported QUIC-LB BPF server_id_len {other}; expected 1, 2, or 4"),
    };
    let short_min_len = (2 + server_id_len) as u32;
    let long_min_len = (7 + server_id_len) as u32;
    let min_dcid_len = (1 + server_id_len) as u32;

    // Exact 23-instruction cBPF layout (indices 0..=22):
    //   1  -> jf to 22 (ret 0):   pc_next = 2,  jf = 20
    //   6  -> jf to 22 (ret 0):   pc_next = 7,  jf = 15
    //   9  -> jt to 22 (ret 0):   pc_next = 10, jt = 12
    //   11 -> jt/jf to 20 (mod):  pc_next = 12, j  = 8
    //   13 -> jf to 22 (ret 0):   pc_next = 14, jf = 8
    //   15 -> jf to 22 (ret 0):   pc_next = 16, jf = 6
    //   18 -> jt to 22 (ret 0):   pc_next = 19, jt = 3
    vec![
        // 0: A = packet length
        SockFilter {
            code: BPF_LD_W_LEN,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 1: if len >= 1 -> 2, else -> 22 (ret 0)
        SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 20,
            k: 1,
        },
        // 2: A = pkt[0]
        SockFilter {
            code: BPF_LD_B_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 3: A &= 0x80 (Form bit: 0 = Short, 0x80 = Long)
        SockFilter {
            code: BPF_ALU_AND_K,
            jt: 0,
            jf: 0,
            k: 0x80,
        },
        // 4: if Short -> 5, else Long -> 12
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 7,
            k: 0,
        },
        // --- Short Header (5..=11) ---
        // 5: A = len
        SockFilter {
            code: BPF_LD_W_LEN,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 6: if len >= short_min_len -> 7, else -> 22 (ret 0)
        SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 15,
            k: short_min_len,
        },
        // 7: A = pkt[1] (QUIC-LB config octet)
        SockFilter {
            code: BPF_LD_B_ABS,
            jt: 0,
            jf: 0,
            k: 1,
        },
        // 8: A &= 0xe0
        SockFilter {
            code: BPF_ALU_AND_K,
            jt: 0,
            jf: 0,
            k: 0xe0,
        },
        // 9: if config_id == 7 (0xe0) -> 22 (ret 0), else -> 10
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 12,
            jf: 0,
            k: 0xe0,
        },
        // 10: A = server_id at pkt[2..]
        SockFilter {
            code: ld_sid_op,
            jt: 0,
            jf: 0,
            k: 2,
        },
        // 11: unconditional forward jump -> 20 (mod & ret)
        SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 8,
            jf: 8,
            k: 0,
        },
        // --- Long Header (12..=19) ---
        // 12: A = len
        SockFilter {
            code: BPF_LD_W_LEN,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 13: if len >= long_min_len -> 14, else -> 22 (ret 0)
        SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 8,
            k: long_min_len,
        },
        // 14: A = pkt[5] (DCID len)
        SockFilter {
            code: BPF_LD_B_ABS,
            jt: 0,
            jf: 0,
            k: 5,
        },
        // 15: if dcid_len >= min_dcid_len -> 16, else -> 22 (ret 0)
        SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 6,
            k: min_dcid_len,
        },
        // 16: A = pkt[6] (QUIC-LB config octet)
        SockFilter {
            code: BPF_LD_B_ABS,
            jt: 0,
            jf: 0,
            k: 6,
        },
        // 17: A &= 0xe0
        SockFilter {
            code: BPF_ALU_AND_K,
            jt: 0,
            jf: 0,
            k: 0xe0,
        },
        // 18: if config_id == 7 (0xe0) -> 22 (ret 0), else -> 19
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 3,
            jf: 0,
            k: 0xe0,
        },
        // 19: A = server_id at pkt[7..]
        SockFilter {
            code: ld_sid_op,
            jt: 0,
            jf: 0,
            k: 7,
        },
        // 20: A %= num_cores
        SockFilter {
            code: BPF_ALU_MOD_K,
            jt: 0,
            jf: 0,
            k: num_cores,
        },
        // 21: return A
        SockFilter {
            code: BPF_RET_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 22: fallback return 0
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ]
}

/// Alias for [`build_quic_lb_reuseport_cbpf`] retained for backwards compatibility.
#[must_use]
pub fn build_verified_quic_lb_cbpf(num_cores: u32, server_id_len: usize) -> Vec<SockFilter> {
    build_quic_lb_reuseport_cbpf(num_cores, server_id_len)
}

/// Evaluates a classic BPF [`SockFilter`] program against a UDP `payload` in pure Rust.
///
/// Used to deterministically test and verify every jump target and boundary condition before
/// attaching the bytecode to the Linux kernel.
#[must_use]
pub fn eval_cbpf(program: &[SockFilter], payload: &[u8]) -> u32 {
    let mut a: u32 = 0;
    let mut pc: usize = 0;

    while pc < program.len() {
        let insn = program[pc];
        pc += 1;
        match insn.code {
            BPF_LD_W_LEN => a = payload.len() as u32,
            BPF_LD_B_ABS => {
                let off = insn.k as usize;
                let Some(&b) = payload.get(off) else {
                    return 0;
                };
                a = u32::from(b);
            }
            BPF_LD_H_ABS => {
                let off = insn.k as usize;
                let Some(slice) = payload.get(off..off + 2) else {
                    return 0;
                };
                a = u32::from(u16::from_be_bytes([slice[0], slice[1]]));
            }
            BPF_LD_W_ABS => {
                let off = insn.k as usize;
                let Some(slice) = payload.get(off..off + 4) else {
                    return 0;
                };
                a = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            }
            BPF_ALU_AND_K => a &= insn.k,
            BPF_ALU_MOD_K => {
                if insn.k == 0 {
                    return 0;
                }
                a %= insn.k;
            }
            BPF_JMP_JEQ_K => {
                pc += usize::from(if a == insn.k { insn.jt } else { insn.jf });
            }
            BPF_JMP_JGE_K => {
                pc += usize::from(if a >= insn.k { insn.jt } else { insn.jf });
            }
            BPF_RET_A => return a,
            BPF_RET_K => return insn.k,
            _ => return 0,
        }
    }
    0
}
