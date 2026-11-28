//! In-kernel encrypted QUIC-LB (`draft-ietf-quic-load-balancers`) `BPF_PROG_TYPE_SK_REUSEPORT`
//! eBPF bytecode generator supporting both 4-pass Feistel (`StreamCipher`) and 16-byte AES-128
//! (`BlockCipher`) routing with `bpf_skb_load_bytes` non-linear skb slow path.

use super::EbpfInsn;
use super::aes128_bpf::emit_aes128_subprogram;
use super::sk_reuseport::{
    BPF_ALU64_ADD_K, BPF_ALU64_AND_K, BPF_ALU64_LSH_K, BPF_ALU64_MOD_K, BPF_ALU64_MOV_K,
    BPF_ALU64_MOV_X, BPF_ALU64_OR_X, BPF_ALU64_RSH_K, BPF_ALU64_XOR_X, BPF_JMP_CALL, BPF_JMP_EXIT,
    BPF_JMP_JA, BPF_JMP_JEQ_K, BPF_JMP_JGT_X, BPF_JMP_JNE_K, BPF_LD_IMM64, BPF_LDX_B_MEM,
    BPF_LDX_DW_MEM, BPF_PSEUDO_CALL, BPF_PSEUDO_MAP_FD, BPF_STX_B_MEM, BPF_STX_DW_MEM,
    BPF_STX_W_MEM, HELPER_MAP_LOOKUP_ELEM, HELPER_SK_SELECT_REUSEPORT, HELPER_SKB_LOAD_BYTES,
    SK_PASS, UDP_HDR_LEN, patch_jump,
};

/// Main program stack layout (all negative offsets from `r10`).
const STACK_KEY_OFF: i16 = -4;
const STACK_CID_OFF: i16 = -32; // 20 bytes: [config_octet, payload[0..19]]
const STACK_PRF_OFF: i16 = -48; // 16 bytes: AES block input/output
const STACK_SCRATCH_OFF: i16 = -80; // 32 bytes: bpf_skb_load_bytes slow-path buffer

/// Encryption mode compiled into an in-kernel `SK_REUSEPORT` QUIC-LB eBPF program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicLbCryptoMode {
    /// QUIC-LB 4-pass Feistel stream cipher (`cid_payload_len = server_id_len + nonce_len`,
    /// `2 <= cid_payload_len <= 19`).
    FourPassFeistel {
        /// Total encrypted CID payload length excluding the leading config octet (`server_id_len + nonce_len`).
        cid_payload_len: usize,
    },
    /// QUIC-LB single-pass 16-byte AES-128 block cipher (`server_id_len + nonce_len == 16`).
    BlockCipher,
}

impl QuicLbCryptoMode {
    /// Returns the encrypted CID payload length in bytes (excluding the config octet).
    #[must_use]
    pub const fn cid_payload_len(self) -> usize {
        match self {
            Self::FourPassFeistel { cid_payload_len } => cid_payload_len,
            Self::BlockCipher => 16,
        }
    }

    /// Returns `true` if the AES-128 map table must contain inverse decryption tables.
    #[must_use]
    pub const fn uses_decrypt_table(self) -> bool {
        matches!(self, Self::BlockCipher)
    }
}

/// Builds a verifier-safe `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program that decrypts QUIC-LB Short
/// and Long Header Destination Connection IDs directly inside the Linux kernel (supporting both
/// 4-pass Feistel and 16-byte BlockCipher modes, plus `bpf_skb_load_bytes` non-linear skb slow
/// path) and steers packets to `server_id % num_cores`.
///
/// # Panics
///
/// Panics if `num_cores` is out of `1..=i32::MAX`, `config_id >= 7`, `server_id_len` is not
/// `1`, `2`, or `4`, or `mode.cid_payload_len()` is outside `server_id_len + 1..=19`.
#[must_use]
pub fn build_encrypted_quic_lb_ebpf_program(
    num_cores: u32,
    config_id: u8,
    server_id_len: usize,
    mode: QuicLbCryptoMode,
    aes_table_map_fd: i32,
    reuseport_array_map_fd: Option<i32>,
) -> Vec<EbpfInsn> {
    assert!(
        num_cores > 0 && num_cores <= i32::MAX as u32,
        "num_cores must be in 1..=i32::MAX"
    );
    assert!(config_id < 7, "QUIC-LB routable config_id must be in 0..=6");
    assert!(
        matches!(server_id_len, 1 | 2 | 4),
        "unsupported server_id_len {server_id_len}; expected 1, 2, or 4"
    );
    let payload_len = mode.cid_payload_len();
    assert!(
        payload_len > server_id_len && payload_len <= 19,
        "cid_payload_len {payload_len} must be in {}..=19",
        server_id_len + 1
    );
    let cid_len = 1 + payload_len;

    let mut prog = Vec::with_capacity(1400);
    let mut fallbacks = Vec::new();

    // r6 = ctx (preserved across all helper & subprogram calls).
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 6, 1, 0, 0));

    // --- 1. Load QUIC first byte (offset 8) with linear fast path + bpf_skb_load_bytes slow path ---
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 2, 6, 0, 0)); // r2 = ctx->data
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 3, 6, 8, 0)); // r3 = ctx->data_end
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(
        BPF_ALU64_ADD_K,
        4,
        0,
        0,
        (UDP_HDR_LEN + 1) as i32,
    ));
    let jmp_first_slow = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JGT_X, 4, 3, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 7, 2, UDP_HDR_LEN as i16, 0));
    let jmp_first_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    let first_slow_start = prog.len();
    emit_skb_load_bytes(&mut prog, UDP_HDR_LEN as i32, STACK_SCRATCH_OFF, 1);
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 0, 0, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 7, 10, STACK_SCRATCH_OFF, 0));

    let check_form_start = prog.len();
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 7, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0x80));
    let jmp_long_header = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 4, 0, 0, 0x80));

    // --- 2a. Short Header: load `cid_len` bytes at offset `UDP_HDR_LEN + 1` into `STACK_CID_OFF` ---
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 2, 6, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 3, 6, 8, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(
        BPF_ALU64_ADD_K,
        4,
        0,
        0,
        (UDP_HDR_LEN + 1 + cid_len) as i32,
    ));
    let jmp_short_slow = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JGT_X, 4, 3, 0, 0));
    for i in 0..cid_len {
        prog.push(EbpfInsn::new(
            BPF_LDX_B_MEM,
            4,
            2,
            (UDP_HDR_LEN + 1 + i) as i16,
            0,
        ));
        prog.push(EbpfInsn::new(
            BPF_STX_B_MEM,
            10,
            4,
            STACK_CID_OFF + i as i16,
            0,
        ));
    }
    let jmp_short_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    let short_slow_start = prog.len();
    emit_skb_load_bytes(
        &mut prog,
        (UDP_HDR_LEN + 1) as i32,
        STACK_CID_OFF,
        cid_len as i32,
    );
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 0, 0, 0, 0));
    let jmp_short_slow_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    // --- 2b. Long Header: verify `dcid_len == cid_len` at offset 13, load `cid_len` at offset 14 ---
    let long_start = prog.len();
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 2, 6, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 3, 6, 8, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 4, 2, 0, 0));
    prog.push(EbpfInsn::new(
        BPF_ALU64_ADD_K,
        4,
        0,
        0,
        (UDP_HDR_LEN + 6 + cid_len) as i32,
    ));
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
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 4, 0, 0, cid_len as i32));
    for i in 0..cid_len {
        prog.push(EbpfInsn::new(
            BPF_LDX_B_MEM,
            4,
            2,
            (UDP_HDR_LEN + 6 + i) as i16,
            0,
        ));
        prog.push(EbpfInsn::new(
            BPF_STX_B_MEM,
            10,
            4,
            STACK_CID_OFF + i as i16,
            0,
        ));
    }
    let jmp_long_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    let long_slow_start = prog.len();
    emit_skb_load_bytes(
        &mut prog,
        (UDP_HDR_LEN + 5) as i32,
        STACK_SCRATCH_OFF,
        (1 + cid_len) as i32,
    );
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 0, 0, 0, 0));
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, STACK_SCRATCH_OFF, 0));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 4, 0, 0, cid_len as i32));
    for i in 0..cid_len {
        prog.push(EbpfInsn::new(
            BPF_LDX_B_MEM,
            4,
            10,
            STACK_SCRATCH_OFF + 1 + i as i16,
            0,
        ));
        prog.push(EbpfInsn::new(
            BPF_STX_B_MEM,
            10,
            4,
            STACK_CID_OFF + i as i16,
            0,
        ));
    }

    // --- 3. Verify QUIC-LB config_id matches expected slot ---
    let decrypt_start = prog.len();
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, STACK_CID_OFF, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_RSH_K, 4, 0, 0, 5));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JNE_K, 4, 0, 0, i32::from(config_id)));

    // --- 4. Look up AES-128 T-tables & round keys from `BPF_MAP_TYPE_ARRAY` key 0 ---
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, 0));
    prog.push(EbpfInsn::new(BPF_STX_W_MEM, 10, 0, STACK_KEY_OFF, 0));
    prog.push(EbpfInsn::new(
        BPF_LD_IMM64,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        aes_table_map_fd,
    ));
    prog.push(EbpfInsn::new(0, 0, 0, 0, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 2, 10, 0, 0));
    prog.push(EbpfInsn::new(
        BPF_ALU64_ADD_K,
        2,
        0,
        0,
        i32::from(STACK_KEY_OFF),
    ));
    prog.push(EbpfInsn::new(BPF_JMP_CALL, 0, 0, 0, HELPER_MAP_LOOKUP_ELEM));
    fallbacks.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_JEQ_K, 0, 0, 0, 0));
    // r9 = PTR_TO_MAP_VALUE (callee-saved across subprogram calls).
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 9, 0, 0, 0));

    // --- 5. Decrypt CID payload at `STACK_CID_OFF + 1 .. STACK_CID_OFF + 1 + payload_len` ---
    let mut subprog_calls = Vec::new();
    let cid_body = STACK_CID_OFF + 1;
    match mode {
        QuicLbCryptoMode::FourPassFeistel { cid_payload_len } => {
            let n = cid_payload_len;
            let half = n / 2;
            let is_odd = n % 2 == 1;
            for pass in [4u8, 3, 2, 1] {
                // Zero-initialize all 16 bytes of `prf_in` at `STACK_PRF_OFF`.
                prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, 0));
                prog.push(EbpfInsn::new(BPF_STX_DW_MEM, 10, 0, STACK_PRF_OFF, 0));
                prog.push(EbpfInsn::new(BPF_STX_DW_MEM, 10, 0, STACK_PRF_OFF + 8, 0));
                prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, n as i32));
                prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 0, STACK_PRF_OFF + 14, 0));
                prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, i32::from(pass)));
                prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 0, STACK_PRF_OFF + 15, 0));

                if pass % 2 == 1 {
                    // Odd pass: PRF input = L, XOR PRF output into R.
                    for i in 0..half {
                        prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, cid_body + i as i16, 0));
                        prog.push(EbpfInsn::new(
                            BPF_STX_B_MEM,
                            10,
                            4,
                            STACK_PRF_OFF + i as i16,
                            0,
                        ));
                    }
                    if is_odd {
                        prog.push(EbpfInsn::new(
                            BPF_LDX_B_MEM,
                            4,
                            10,
                            cid_body + half as i16,
                            0,
                        ));
                        prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0xf0));
                        prog.push(EbpfInsn::new(
                            BPF_STX_B_MEM,
                            10,
                            4,
                            STACK_PRF_OFF + half as i16,
                            0,
                        ));
                    }
                    emit_call_aes(&mut prog, &mut subprog_calls);
                    if is_odd {
                        prog.push(EbpfInsn::new(
                            BPF_LDX_B_MEM,
                            4,
                            10,
                            cid_body + half as i16,
                            0,
                        ));
                        prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 5, 10, STACK_PRF_OFF, 0));
                        prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 5, 0, 0, 0x0f));
                        prog.push(EbpfInsn::new(BPF_ALU64_XOR_X, 4, 5, 0, 0));
                        prog.push(EbpfInsn::new(
                            BPF_STX_B_MEM,
                            10,
                            4,
                            cid_body + half as i16,
                            0,
                        ));
                        for i in 0..half {
                            let dst_off = cid_body + (half + 1 + i) as i16;
                            prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, dst_off, 0));
                            prog.push(EbpfInsn::new(
                                BPF_LDX_B_MEM,
                                5,
                                10,
                                STACK_PRF_OFF + (1 + i) as i16,
                                0,
                            ));
                            prog.push(EbpfInsn::new(BPF_ALU64_XOR_X, 4, 5, 0, 0));
                            prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 4, dst_off, 0));
                        }
                    } else {
                        for i in 0..half {
                            let dst_off = cid_body + (half + i) as i16;
                            prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, dst_off, 0));
                            prog.push(EbpfInsn::new(
                                BPF_LDX_B_MEM,
                                5,
                                10,
                                STACK_PRF_OFF + i as i16,
                                0,
                            ));
                            prog.push(EbpfInsn::new(BPF_ALU64_XOR_X, 4, 5, 0, 0));
                            prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 4, dst_off, 0));
                        }
                    }
                } else {
                    // Even pass: PRF input = R, XOR PRF output into L.
                    if is_odd {
                        prog.push(EbpfInsn::new(
                            BPF_LDX_B_MEM,
                            4,
                            10,
                            cid_body + half as i16,
                            0,
                        ));
                        prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 4, 0, 0, 0x0f));
                        prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 4, STACK_PRF_OFF, 0));
                        for i in 0..half {
                            prog.push(EbpfInsn::new(
                                BPF_LDX_B_MEM,
                                4,
                                10,
                                cid_body + (half + 1 + i) as i16,
                                0,
                            ));
                            prog.push(EbpfInsn::new(
                                BPF_STX_B_MEM,
                                10,
                                4,
                                STACK_PRF_OFF + (1 + i) as i16,
                                0,
                            ));
                        }
                    } else {
                        for i in 0..half {
                            prog.push(EbpfInsn::new(
                                BPF_LDX_B_MEM,
                                4,
                                10,
                                cid_body + (half + i) as i16,
                                0,
                            ));
                            prog.push(EbpfInsn::new(
                                BPF_STX_B_MEM,
                                10,
                                4,
                                STACK_PRF_OFF + i as i16,
                                0,
                            ));
                        }
                    }
                    emit_call_aes(&mut prog, &mut subprog_calls);
                    for i in 0..half {
                        let dst_off = cid_body + i as i16;
                        prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, dst_off, 0));
                        prog.push(EbpfInsn::new(
                            BPF_LDX_B_MEM,
                            5,
                            10,
                            STACK_PRF_OFF + i as i16,
                            0,
                        ));
                        prog.push(EbpfInsn::new(BPF_ALU64_XOR_X, 4, 5, 0, 0));
                        prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 4, dst_off, 0));
                    }
                    if is_odd {
                        let dst_off = cid_body + half as i16;
                        prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, dst_off, 0));
                        prog.push(EbpfInsn::new(
                            BPF_LDX_B_MEM,
                            5,
                            10,
                            STACK_PRF_OFF + half as i16,
                            0,
                        ));
                        prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 5, 0, 0, 0xf0));
                        prog.push(EbpfInsn::new(BPF_ALU64_XOR_X, 4, 5, 0, 0));
                        prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 4, dst_off, 0));
                    }
                }
            }
        }
        QuicLbCryptoMode::BlockCipher => {
            for i in 0..16i16 {
                prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 4, 10, cid_body + i, 0));
                prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 4, STACK_PRF_OFF + i, 0));
            }
            emit_call_aes(&mut prog, &mut subprog_calls);
            for i in 0..server_id_len {
                prog.push(EbpfInsn::new(
                    BPF_LDX_B_MEM,
                    4,
                    10,
                    STACK_PRF_OFF + i as i16,
                    0,
                ));
                prog.push(EbpfInsn::new(BPF_STX_B_MEM, 10, 4, cid_body + i as i16, 0));
            }
        }
    }

    // --- 6. Load big-endian `server_id` from `cid_body` and compute `r0 % num_cores` ---
    prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 0, 10, cid_body, 0));
    for i in 1..server_id_len {
        prog.push(EbpfInsn::new(BPF_ALU64_LSH_K, 0, 0, 0, 8));
        prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 5, 10, cid_body + i as i16, 0));
        prog.push(EbpfInsn::new(BPF_ALU64_OR_X, 0, 5, 0, 0));
    }
    prog.push(EbpfInsn::new(BPF_ALU64_MOD_K, 0, 0, 0, num_cores as i32));
    let jmp_mod_done = prog.len();
    prog.push(EbpfInsn::new(BPF_JMP_JA, 0, 0, 0, 0));

    // --- 7. Fallback core 0 ---
    let fallback_start = prog.len();
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, 0));

    // --- 8. Finalize / Select reuseport socket ---
    let finish_start = prog.len();
    if let Some(map_fd) = reuseport_array_map_fd {
        prog.push(EbpfInsn::new(BPF_STX_W_MEM, 10, 0, STACK_KEY_OFF, 0));
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 1, 6, 0, 0));
        prog.push(EbpfInsn::new(BPF_LD_IMM64, 2, BPF_PSEUDO_MAP_FD, 0, map_fd));
        prog.push(EbpfInsn::new(0, 0, 0, 0, 0));
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 3, 10, 0, 0));
        prog.push(EbpfInsn::new(
            BPF_ALU64_ADD_K,
            3,
            0,
            0,
            i32::from(STACK_KEY_OFF),
        ));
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

    // --- 9. BPF-to-BPF Subprogram: `aes128_block(r1 = blk_ptr, r2 = table_map_ptr)` ---
    let subprog_start = prog.len();
    emit_aes128_subprogram(&mut prog, mode.uses_decrypt_table());

    // Patch all forward jumps and subprogram call relative offsets.
    patch_jump(&mut prog, jmp_first_slow, first_slow_start);
    patch_jump(&mut prog, jmp_first_done, check_form_start);
    patch_jump(&mut prog, jmp_long_header, long_start);
    patch_jump(&mut prog, jmp_short_slow, short_slow_start);
    patch_jump(&mut prog, jmp_short_done, decrypt_start);
    patch_jump(&mut prog, jmp_short_slow_done, decrypt_start);
    patch_jump(&mut prog, jmp_long_slow, long_slow_start);
    patch_jump(&mut prog, jmp_long_done, decrypt_start);
    patch_jump(&mut prog, jmp_mod_done, finish_start);
    for idx in fallbacks {
        patch_jump(&mut prog, idx, fallback_start);
    }
    for call_idx in subprog_calls {
        let rel = (subprog_start as isize) - (call_idx as isize + 1);
        prog[call_idx].imm = i32::try_from(rel).expect("subprogram call offset fits in i32");
    }

    prog
}

fn emit_skb_load_bytes(prog: &mut Vec<EbpfInsn>, offset: i32, stack_off: i16, len: i32) {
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

fn emit_call_aes(prog: &mut Vec<EbpfInsn>, call_sites: &mut Vec<usize>) {
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 1, 10, 0, 0));
    prog.push(EbpfInsn::new(
        BPF_ALU64_ADD_K,
        1,
        0,
        0,
        i32::from(STACK_PRF_OFF),
    ));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 2, 9, 0, 0));
    call_sites.push(prog.len());
    prog.push(EbpfInsn::new(BPF_JMP_CALL, 0, BPF_PSEUDO_CALL, 0, 0));
}
