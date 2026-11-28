//! FIPS-197 AES-128 T-table map builder and branchless BPF-to-BPF subprogram emitter for
//! in-kernel encrypted QUIC-LB (`draft-ietf-quic-load-balancers`) eBPF steering.

use super::EbpfInsn;
use super::sk_reuseport::{
    BPF_ALU64_ADD_X, BPF_ALU64_AND_K, BPF_ALU64_LSH_K, BPF_ALU64_MOV_K, BPF_ALU64_MOV_X,
    BPF_ALU64_OR_X, BPF_ALU64_RSH_K, BPF_ALU64_XOR_X, BPF_JMP_EXIT, BPF_LDX_B_MEM, BPF_LDX_DW_MEM,
    BPF_LDX_W_MEM, BPF_STX_B_MEM, BPF_STX_DW_MEM, BPF_STX_W_MEM,
};

/// Byte size of the single-entry `BPF_MAP_TYPE_ARRAY` value holding AES-128 T-tables (`4 * 1024`),
/// S-box / InvS-box (`256`), and 44 expanded `u32` round keys (`176`).
pub const AES128_TABLE_MAP_VALUE_SIZE: u32 = 4096 + 256 + 176;

const OFF_TE0: i16 = 0;
const OFF_TE1: i16 = 1024;
const OFF_TE2: i16 = 2048;
const OFF_TE3: i16 = 3072;
const OFF_SBOX: i16 = 4096;
const OFF_RK: i16 = 4352;

/// Standard FIPS-197 AES S-box.
#[rustfmt::skip]
const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
const fn gf_xtime(a: u8) -> u8 {
    (a << 1) ^ if (a & 0x80) != 0 { 0x1b } else { 0 }
}

#[inline]
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = gf_xtime(a);
        b >>= 1;
        i += 1;
    }
    p
}

fn expand_aes128_round_keys(key: &[u8; 16]) -> [u32; 44] {
    let mut rk = [0u32; 44];
    for i in 0..4 {
        rk[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    for i in 4..44 {
        let mut temp = rk[i - 1];
        if i % 4 == 0 {
            let b = temp.to_be_bytes();
            temp = u32::from_be_bytes([
                AES_SBOX[usize::from(b[1])] ^ RCON[i / 4 - 1],
                AES_SBOX[usize::from(b[2])],
                AES_SBOX[usize::from(b[3])],
                AES_SBOX[usize::from(b[0])],
            ]);
        }
        rk[i] = rk[i - 4] ^ temp;
    }
    rk
}

fn inv_mix_column(w: u32) -> u32 {
    let [b0, b1, b2, b3] = w.to_be_bytes();
    let r0 = gf_mul(0x0e, b0) ^ gf_mul(0x0b, b1) ^ gf_mul(0x0d, b2) ^ gf_mul(0x09, b3);
    let r1 = gf_mul(0x09, b0) ^ gf_mul(0x0e, b1) ^ gf_mul(0x0b, b2) ^ gf_mul(0x0d, b3);
    let r2 = gf_mul(0x0d, b0) ^ gf_mul(0x09, b1) ^ gf_mul(0x0e, b2) ^ gf_mul(0x0b, b3);
    let r3 = gf_mul(0x0b, b0) ^ gf_mul(0x0d, b1) ^ gf_mul(0x09, b2) ^ gf_mul(0x0e, b3);
    u32::from_be_bytes([r0, r1, r2, r3])
}

/// Builds the 4,528-byte `BPF_MAP_TYPE_ARRAY` lookup value containing FIPS-197 AES-128 T-tables,
/// final-round S-box, and pre-expanded round keys for `key`.
///
/// Pass `decrypt = false` for [`super::QuicLbCryptoMode::FourPassFeistel`] (which invokes AES-128
/// encrypt on passes 4, 3, 2, 1) and `decrypt = true` for [`super::QuicLbCryptoMode::BlockCipher`].
#[must_use]
pub fn build_aes128_ebpf_map_value(key: &[u8; 16], decrypt: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(AES128_TABLE_MAP_VALUE_SIZE as usize);

    let mut inv_sbox = [0u8; 256];
    for (i, &s) in AES_SBOX.iter().enumerate() {
        inv_sbox[usize::from(s)] = i as u8;
    }

    let mut t0 = [0u32; 256];
    for (i, slot) in t0.iter_mut().enumerate() {
        if !decrypt {
            let s = AES_SBOX[i];
            *slot = u32::from_be_bytes([gf_mul(2, s), s, s, gf_mul(3, s)]);
        } else {
            let s = inv_sbox[i];
            *slot = u32::from_be_bytes([
                gf_mul(0x0e, s),
                gf_mul(0x09, s),
                gf_mul(0x0d, s),
                gf_mul(0x0b, s),
            ]);
        }
    }

    // Write T0, T1, T2, T3 in native endian so eBPF `LDX_W_MEM` loads exact u32 values.
    for shift in [0u32, 8, 16, 24] {
        for &w in &t0 {
            out.extend_from_slice(&w.rotate_right(shift).to_ne_bytes());
        }
    }
    if !decrypt {
        out.extend_from_slice(&AES_SBOX);
    } else {
        out.extend_from_slice(&inv_sbox);
    }

    let enc_rk = expand_aes128_round_keys(key);
    let rk = if !decrypt {
        enc_rk
    } else {
        // Equivalent Inverse Cipher round key schedule (FIPS-197 §5.3.5).
        let mut dec_rk = [0u32; 44];
        for r in 0..=10 {
            let src_r = 10 - r;
            for c in 0..4 {
                let w = enc_rk[src_r * 4 + c];
                dec_rk[r * 4 + c] = if (1..=9).contains(&r) {
                    inv_mix_column(w)
                } else {
                    w
                };
            }
        }
        dec_rk
    };
    for &w in &rk {
        out.extend_from_slice(&w.to_ne_bytes());
    }
    debug_assert_eq!(out.len(), AES128_TABLE_MAP_VALUE_SIZE as usize);
    out
}

/// Emits branchless FIPS-197 AES-128 T-table block cipher as a BPF-to-BPF subprogram:
/// `r1 = PTR_TO_STACK (16-byte block mutated in place)`, `r2 = PTR_TO_MAP_VALUE (4528-byte table)`.
pub(super) fn emit_aes128_subprogram(prog: &mut Vec<EbpfInsn>, is_decrypt: bool) {
    const SUB_BLK_PTR: i16 = -8;
    const SUB_T0: i16 = -16;
    const SUB_T1: i16 = -20;
    const SUB_T2: i16 = -24;
    const SUB_T3: i16 = -28;
    const SUB_S3: i16 = -32;

    // Save `blk_ptr` to stack, keep `map_ptr` in `r9`.
    prog.push(EbpfInsn::new(BPF_STX_DW_MEM, 10, 1, SUB_BLK_PTR, 0));
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 9, 2, 0, 0));

    // Load 4 big-endian u32 columns from `blk_ptr` and XOR with initial round key `rk[0..4]`.
    // State words live in `r6` (s0), `r7` (s1), `r8` (s2), and `[r10 + SUB_S3]` (s3).
    for col in 0..4usize {
        let off = (col * 4) as i16;
        prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 0, 1, off, 0));
        for b in 1..4i16 {
            prog.push(EbpfInsn::new(BPF_ALU64_LSH_K, 0, 0, 0, 8));
            prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 3, 1, off + b, 0));
            prog.push(EbpfInsn::new(BPF_ALU64_OR_X, 0, 3, 0, 0));
        }
        prog.push(EbpfInsn::new(
            BPF_LDX_W_MEM,
            3,
            9,
            OFF_RK + (col * 4) as i16,
            0,
        ));
        prog.push(EbpfInsn::new(BPF_ALU64_XOR_X, 0, 3, 0, 0));
        match col {
            0 => prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 6, 0, 0, 0)),
            1 => prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 7, 0, 0, 0)),
            2 => prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 8, 0, 0, 0)),
            _ => prog.push(EbpfInsn::new(BPF_STX_W_MEM, 10, 0, SUB_S3, 0)),
        }
    }

    // Rounds 1..=9: 4 T-table lookups per column + round key XOR.
    // ShiftRows column permutation: encrypt uses `(c, c+1, c+2, c+3) mod 4`;
    // decrypt (InvShiftRows) uses `(c, c+3, c+2, c+1) mod 4`.
    let t_offs = [SUB_T0, SUB_T1, SUB_T2, SUB_T3];
    let te_offs = [OFF_TE0, OFF_TE1, OFF_TE2, OFF_TE3];
    let shifts = [24i32, 16, 8, 0];

    for round in 1..=9usize {
        for (col, &t_off) in t_offs.iter().enumerate() {
            prog.push(EbpfInsn::new(
                BPF_LDX_W_MEM,
                0,
                9,
                OFF_RK + ((round * 4 + col) * 4) as i16,
                0,
            ));
            for (row, (&sh, &te_off)) in shifts.iter().zip(te_offs.iter()).enumerate() {
                let src_col = if !is_decrypt {
                    (col + row) % 4
                } else {
                    (col + 4 - row) % 4
                };
                emit_load_state_col(prog, 1, src_col, SUB_S3);
                if sh > 0 {
                    prog.push(EbpfInsn::new(BPF_ALU64_RSH_K, 1, 0, 0, sh));
                }
                prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 1, 0, 0, 0xff));
                prog.push(EbpfInsn::new(BPF_ALU64_LSH_K, 1, 0, 0, 2));
                prog.push(EbpfInsn::new(BPF_ALU64_ADD_X, 1, 9, 0, 0));
                prog.push(EbpfInsn::new(BPF_LDX_W_MEM, 2, 1, te_off, 0));
                prog.push(EbpfInsn::new(BPF_ALU64_XOR_X, 0, 2, 0, 0));
            }
            prog.push(EbpfInsn::new(BPF_STX_W_MEM, 10, 0, t_off, 0));
        }
        prog.push(EbpfInsn::new(BPF_LDX_W_MEM, 6, 10, SUB_T0, 0));
        prog.push(EbpfInsn::new(BPF_LDX_W_MEM, 7, 10, SUB_T1, 0));
        prog.push(EbpfInsn::new(BPF_LDX_W_MEM, 8, 10, SUB_T2, 0));
        prog.push(EbpfInsn::new(BPF_LDX_W_MEM, 0, 10, SUB_T3, 0));
        prog.push(EbpfInsn::new(BPF_STX_W_MEM, 10, 0, SUB_S3, 0));
    }

    // Round 10: S-box / InvS-box + ShiftRows / InvShiftRows + final AddRoundKey, write out to blk.
    prog.push(EbpfInsn::new(BPF_LDX_DW_MEM, 5, 10, SUB_BLK_PTR, 0));
    for col in 0..4usize {
        prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, 0));
        for (row, &sh) in shifts.iter().enumerate() {
            let src_col = if !is_decrypt {
                (col + row) % 4
            } else {
                (col + 4 - row) % 4
            };
            emit_load_state_col(prog, 1, src_col, SUB_S3);
            if sh > 0 {
                prog.push(EbpfInsn::new(BPF_ALU64_RSH_K, 1, 0, 0, sh));
            }
            prog.push(EbpfInsn::new(BPF_ALU64_AND_K, 1, 0, 0, 0xff));
            prog.push(EbpfInsn::new(BPF_ALU64_ADD_X, 1, 9, 0, 0));
            prog.push(EbpfInsn::new(BPF_LDX_B_MEM, 2, 1, OFF_SBOX, 0));
            if sh > 0 {
                prog.push(EbpfInsn::new(BPF_ALU64_LSH_K, 2, 0, 0, sh));
            }
            prog.push(EbpfInsn::new(BPF_ALU64_OR_X, 0, 2, 0, 0));
        }
        prog.push(EbpfInsn::new(
            BPF_LDX_W_MEM,
            3,
            9,
            OFF_RK + ((40 + col) * 4) as i16,
            0,
        ));
        prog.push(EbpfInsn::new(BPF_ALU64_XOR_X, 0, 3, 0, 0));

        // Store big-endian bytes into `blk_ptr + col * 4 .. + 4`.
        let dst_base = (col * 4) as i16;
        for (b, &sh) in shifts.iter().enumerate() {
            prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, 1, 0, 0, 0));
            if sh > 0 {
                prog.push(EbpfInsn::new(BPF_ALU64_RSH_K, 1, 0, 0, sh));
            }
            prog.push(EbpfInsn::new(BPF_STX_B_MEM, 5, 1, dst_base + b as i16, 0));
        }
    }

    // Clear return value and exit subprogram.
    prog.push(EbpfInsn::new(BPF_ALU64_MOV_K, 0, 0, 0, 0));
    prog.push(EbpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0));
}

#[inline]
fn emit_load_state_col(prog: &mut Vec<EbpfInsn>, dst: u8, col: usize, s3_off: i16) {
    match col {
        0 => prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, dst, 6, 0, 0)),
        1 => prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, dst, 7, 0, 0)),
        2 => prog.push(EbpfInsn::new(BPF_ALU64_MOV_X, dst, 8, 0, 0)),
        _ => prog.push(EbpfInsn::new(BPF_LDX_W_MEM, dst, 10, s3_off, 0)),
    }
}
