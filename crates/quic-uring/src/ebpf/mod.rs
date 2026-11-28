//! Kernel `SO_REUSEPORT` QUIC-LB (`draft-ietf-quic-load-balancers`) BPF/eBPF packet steering.
//!
//! Provides:
//! 1. **Classic BPF (`SO_ATTACH_REUSEPORT_CBPF`)** programs that work **unprivileged** on Linux
//!    to steer incoming QUIC Short & Long Header datagrams directly to the owning core's
//!    `SO_REUSEPORT` socket (`0..num_cores`) based on the QUIC-LB Server ID embedded in the DCID.
//! 2. **Extended eBPF (`BPF_PROG_TYPE_SK_REUSEPORT`)** bytecode ([`build_sk_reuseport_ebpf_program`])
//!    with a static verifier ([`verify_ebpf_program`]), bounds-checked interpreter
//!    ([`eval_sk_reuseport_ebpf`]), and Linux `bpf(BPF_PROG_LOAD)` loader
//!    ([`try_load_sk_reuseport_ebpf`]).
//! 3. Pure-Rust evaluators ([`eval_cbpf`], [`eval_sk_reuseport_ebpf`]) for deterministic unit
//!    verification without kernel privileges.

mod aes128_bpf;
mod cbpf;
mod eval;
#[cfg(target_os = "linux")]
mod linux;
mod quic_lb_crypto;
mod sk_reuseport;

use std::io;
use std::net::UdpSocket;

pub use aes128_bpf::{AES128_TABLE_MAP_VALUE_SIZE, build_aes128_ebpf_map_value};
pub use cbpf::{build_quic_lb_reuseport_cbpf, build_verified_quic_lb_cbpf, eval_cbpf};
pub use eval::{
    eval_sk_reuseport_ebpf, eval_sk_reuseport_ebpf_raw, eval_sk_reuseport_ebpf_with_options,
    verify_ebpf_program,
};
#[cfg(target_os = "linux")]
pub use linux::{
    BpfArrayMap, QuicLbReuseportEbpf, ReuseportSockArray,
    attach_encrypted_quic_lb_reuseport_ebpf_group, attach_quic_lb_reuseport_ebpf,
    attach_quic_lb_reuseport_ebpf_group, try_load_sk_reuseport_ebpf,
};
pub use quic_lb_crypto::{QuicLbCryptoMode, build_encrypted_quic_lb_ebpf_program};
pub use sk_reuseport::{
    EbpfEvalResult, EbpfVerifyError, HELPER_MAP_LOOKUP_ELEM, HELPER_SK_SELECT_REUSEPORT,
    HELPER_SKB_LOAD_BYTES, SK_PASS, build_sk_reuseport_ebpf_program,
    build_sk_reuseport_ebpf_template,
};

/// Classic BPF instruction (`struct sock_filter` layout, stable Linux UAPI).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    /// BPF opcode (`BPF_LD`, `BPF_JMP`, `BPF_ALU`, `BPF_RET`, ...).
    pub code: u16,
    /// Relative jump offset when condition is true.
    pub jt: u8,
    /// Relative jump offset when condition is false.
    pub jf: u8,
    /// Generic multiuse constant / offset field.
    pub k: u32,
}

/// Extended eBPF instruction (`struct bpf_insn` layout, stable Linux UAPI).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EbpfInsn {
    /// eBPF opcode byte.
    pub code: u8,
    /// Packed `dst_reg:4 | src_reg:4`.
    pub regs: u8,
    /// Signed 16-bit jump / struct offset.
    pub off: i16,
    /// Signed 32-bit immediate constant.
    pub imm: i32,
}

impl EbpfInsn {
    /// Constructs a single 8-byte eBPF instruction.
    #[must_use]
    pub const fn new(code: u8, dst_reg: u8, src_reg: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (dst_reg & 0x0f) | ((src_reg & 0x0f) << 4),
            off,
            imm,
        }
    }
}

/// Attaches the verified QUIC-LB `SO_ATTACH_REUSEPORT_CBPF` packet steering program to a
/// Linux `SO_REUSEPORT` UDP socket group (works unprivileged!).
///
/// # Errors
///
/// Returns `io::Error` if the kernel rejects `setsockopt(SO_ATTACH_REUSEPORT_CBPF)` or on
/// non-Linux platforms (`Unsupported`).
pub fn attach_quic_lb_reuseport_bpf(
    socket: &UdpSocket,
    num_cores: u32,
    server_id_len: usize,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::attach_cbpf(socket, num_cores, server_id_len)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, num_cores, server_id_len);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_ATTACH_REUSEPORT_CBPF is only supported on Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use quic_lb::{CidGenerator, ConfigId, LbAlgorithm, LbConfig, LengthMode, ServerId};

    use super::*;

    #[test]
    fn cbpf_routes_quic_lb_short_and_long_headers_to_exact_core() {
        let prog = build_verified_quic_lb_cbpf(4, 2);

        for core_id in 0u16..4 {
            let sid = ServerId::try_from_slice(&core_id.to_be_bytes()).expect("sid");
            let cfg = LbConfig::try_new(
                ConfigId::try_new(1).expect("cfg"),
                2,
                6,
                LengthMode::SelfDescribing,
                LbAlgorithm::Plaintext,
            )
            .expect("lb cfg");
            let cid_gen = CidGenerator::try_new(cfg, sid).expect("cid gen");
            let nonce = [0x10, 0x20, 0x30, 0x40, 0x50, core_id as u8];
            let cid = cid_gen.generate(&nonce, 0).expect("cid");

            // Short header packet: 0x40 || DCID || payload
            let mut short_pkt = vec![0x40u8];
            short_pkt.extend_from_slice(cid.as_slice());
            short_pkt.extend_from_slice(&[0xaa; 16]);
            assert_eq!(
                eval_cbpf(&prog, &short_pkt),
                u32::from(core_id),
                "short header must route to core {core_id}"
            );

            // Long header packet: 0xc0 || version(4) || dcid_len(1) || DCID || scid_len(0)
            let mut long_pkt = vec![0xc0, 0x00, 0x00, 0x00, 0x01, cid.len() as u8];
            long_pkt.extend_from_slice(cid.as_slice());
            long_pkt.push(0);
            assert_eq!(
                eval_cbpf(&prog, &long_pkt),
                u32::from(core_id),
                "long header must route to core {core_id}"
            );
        }

        // Unroutable config_id = 7 (0xe0) must fall back to core 0.
        assert_eq!(eval_cbpf(&prog, &[0x40, 0xe0, 0x00, 0x03, 0xaa]), 0);
        // Truncated packet must safely fall back to core 0.
        assert_eq!(eval_cbpf(&prog, &[0x40]), 0);
        assert_eq!(eval_cbpf(&prog, &[]), 0);
    }

    #[test]
    fn sk_reuseport_ebpf_routes_short_long_and_unroutable_across_all_sid_lens() {
        for sid_len in [1usize, 2, 4] {
            let standalone = build_sk_reuseport_ebpf_program(4, sid_len, None);
            let with_map = build_sk_reuseport_ebpf_program(4, sid_len, Some(7));
            verify_ebpf_program(&standalone).expect("standalone verifies");
            verify_ebpf_program(&with_map).expect("map-select verifies");

            for core_id in 0u32..4 {
                let mut sid_bytes = vec![0u8; sid_len];
                sid_bytes[sid_len - 1] = core_id as u8;
                let sid = ServerId::try_from_slice(&sid_bytes).expect("sid");
                let cfg = LbConfig::try_new(
                    ConfigId::try_new(2).expect("cfg"),
                    sid_len,
                    4,
                    LengthMode::SelfDescribing,
                    LbAlgorithm::Plaintext,
                )
                .expect("lb cfg");
                let cid_gen = CidGenerator::try_new(cfg, sid).expect("cid gen");
                let cid = cid_gen.generate(&[1, 2, 3, core_id as u8], 0).expect("cid");

                let mut short_pkt = vec![0x40];
                short_pkt.extend_from_slice(cid.as_slice());
                short_pkt.extend_from_slice(&[0x55; 8]);

                let r1 = eval_sk_reuseport_ebpf(&standalone, &short_pkt).expect("short eval");
                assert_eq!(r1.return_value, u64::from(core_id));
                let r2 = eval_sk_reuseport_ebpf(&with_map, &short_pkt).expect("short map eval");
                assert_eq!(r2.return_value, u64::from(SK_PASS));
                assert_eq!(r2.selected_core, Some(core_id));

                let mut long_pkt = vec![0xc0, 0x00, 0x00, 0x00, 0x01, cid.len() as u8];
                long_pkt.extend_from_slice(cid.as_slice());
                long_pkt.push(0);

                let l1 = eval_sk_reuseport_ebpf(&standalone, &long_pkt).expect("long eval");
                assert_eq!(l1.return_value, u64::from(core_id));
                let l2 = eval_sk_reuseport_ebpf(&with_map, &long_pkt).expect("long map eval");
                assert_eq!(l2.return_value, u64::from(SK_PASS));
                assert_eq!(l2.selected_core, Some(core_id));
            }

            // Unroutable config_id = 7 and truncated packets must fall back to core 0 cleanly.
            let mut unroutable = vec![0x40, 0xe0];
            unroutable.extend(std::iter::repeat_n(0x03u8, sid_len));
            assert_eq!(
                eval_sk_reuseport_ebpf(&standalone, &unroutable)
                    .expect("unroutable")
                    .return_value,
                0
            );
            assert_eq!(
                eval_sk_reuseport_ebpf(&with_map, &unroutable)
                    .expect("unroutable map")
                    .selected_core,
                Some(0)
            );
            assert_eq!(
                eval_sk_reuseport_ebpf(&standalone, &[])
                    .expect("empty")
                    .return_value,
                0
            );
            assert_eq!(
                eval_sk_reuseport_ebpf(&standalone, &[0xc0, 0, 0, 0, 1, 1, 0])
                    .expect("short dcid")
                    .return_value,
                0
            );
            // Truncated raw buffers shorter than the 8-byte UDP header must fall back safely.
            for trunc_len in 0..=8usize {
                let raw_trunc = vec![0xffu8; trunc_len];
                assert_eq!(
                    eval_sk_reuseport_ebpf_raw(&standalone, &raw_trunc)
                        .expect("truncated udp header")
                        .return_value,
                    0
                );
            }
        }
    }

    #[test]
    fn ebpf_template_is_non_empty_and_terminated_with_exit() {
        let prog = build_sk_reuseport_ebpf_template(2);
        verify_ebpf_program(&prog).expect("template must pass static verification");
        assert_eq!(prog.last().expect("non-empty").code, 0x95);

        // Static verifier rejects empty programs, backward jumps, writes to r10, and jumps into
        // the middle of a 2-slot LD_IMM64 instruction.
        assert_eq!(verify_ebpf_program(&[]), Err(EbpfVerifyError::EmptyProgram));
        assert_eq!(
            verify_ebpf_program(&[
                EbpfInsn::new(0xb7, 10, 0, 0, 1),
                EbpfInsn::new(0x95, 0, 0, 0, 0)
            ]),
            Err(EbpfVerifyError::InvalidRegister { pc: 0 })
        );
        assert_eq!(
            verify_ebpf_program(&[
                EbpfInsn::new(0x05, 0, 0, -1, 0),
                EbpfInsn::new(0x95, 0, 0, 0, 0)
            ]),
            Err(EbpfVerifyError::InvalidJumpTarget { pc: 0, target: 0 })
        );
        assert_eq!(
            verify_ebpf_program(&[
                EbpfInsn::new(0x05, 0, 0, 1, 0), // pc 0: jump to pc 2 (2nd slot of LD_IMM64)
                EbpfInsn::new(0x18, 2, 1, 0, 7), // pc 1: LD_IMM64
                EbpfInsn::new(0x00, 0, 0, 0, 0), // pc 2: LD_IMM64 high slot
                EbpfInsn::new(0x95, 0, 0, 0, 0), // pc 3: EXIT
            ]),
            Err(EbpfVerifyError::InvalidJumpTarget { pc: 0, target: 2 })
        );
    }

    #[cfg(target_os = "linux")]
    fn process_has_cap_bpf() -> bool {
        const CAP_SYS_ADMIN: u64 = 1 << 21;
        const CAP_BPF: u64 = 1 << 39;
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status.lines().find_map(|line| {
                    let hex = line.strip_prefix("CapEff:")?.trim();
                    u64::from_str_radix(hex, 16).ok()
                })
            })
            .is_some_and(|caps| (caps & (CAP_BPF | CAP_SYS_ADMIN)) != 0)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sk_reuseport_ebpf_loader_handles_unprivileged_or_loads_cleanly() {
        let prog = build_sk_reuseport_ebpf_program(4, 2, None);
        let has_cap_bpf = process_has_cap_bpf();
        match try_load_sk_reuseport_ebpf(&prog) {
            Ok(_fd) => {}
            Err(err) => {
                assert!(
                    !has_cap_bpf,
                    "CAP_BPF/CAP_SYS_ADMIN is present, so BPF_PROG_LOAD must succeed (not fail with: {err})"
                );
                // Without CAP_BPF/CAP_SYS_ADMIN the kernel returns EPERM (or ENOSYS under strict
                // seccomp). Never swallow verifier rejection (`InvalidData` / `EACCES`).
                assert!(
                    matches!(err.raw_os_error(), Some(libc::EPERM | libc::ENOSYS)),
                    "expected unprivileged EPERM/ENOSYS, got: {err} (kind={:?}, raw={:?})",
                    err.kind(),
                    err.raw_os_error()
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sk_reuseport_ebpf_loader_accepts_large_valid_program_without_log_enospc() {
        // 600 valid instructions whose `log_level = 1` verifier trace exceeds 16 KiB: the initial
        // `log_level = 0` load must succeed cleanly without hitting `ENOSPC`.
        let mut large_prog = Vec::with_capacity(600);
        large_prog.push(EbpfInsn::new(0xb7, 0, 0, 0, SK_PASS as i32));
        for _ in 0..598 {
            large_prog.push(EbpfInsn::new(0x07, 0, 0, 0, 0));
        }
        large_prog.push(EbpfInsn::new(0x95, 0, 0, 0, 0));

        let has_cap_bpf = process_has_cap_bpf();
        match try_load_sk_reuseport_ebpf(&large_prog) {
            Ok(_fd) => {}
            Err(err) => {
                assert!(
                    !has_cap_bpf,
                    "CAP_BPF/CAP_SYS_ADMIN present; 600-insn valid program must load cleanly (not fail with: {err})"
                );
                assert!(
                    matches!(err.raw_os_error(), Some(libc::EPERM | libc::ENOSYS)),
                    "expected unprivileged EPERM/ENOSYS, got: {err}"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sk_reuseport_ebpf_verifier_rejects_unsafe_program_distinct_from_eperm() {
        // Construct a program that passes static structural checks (valid opcodes, registers, DAG,
        // EXIT) but violates Linux kernel verifier safety (reads uninitialized callee-saved r7
        // into r0). When CAP_BPF/CAP_SYS_ADMIN is present, the kernel verifier MUST reject it
        // with `InvalidData` and a verifier log — NEVER masquerading as unprivileged `EPERM`.
        if !process_has_cap_bpf() {
            return;
        }
        let unsafe_prog = [
            EbpfInsn::new(0xbf, 0, 7, 0, 0), // r0 = r7 (uninitialized!)
            EbpfInsn::new(0x95, 0, 0, 0, 0), // exit
        ];
        verify_ebpf_program(&unsafe_prog).expect("passes lightweight structural check");
        let err = try_load_sk_reuseport_ebpf(&unsafe_prog)
            .expect_err("kernel verifier must reject uninitialized register read");
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "verifier rejection must map to InvalidData (not PermissionDenied), got: {err}"
        );
        assert!(
            err.to_string().contains("R7 !read_ok"),
            "verifier error must include kernel verifier diagnostic log, got: {err}"
        );
    }

    #[test]
    fn sk_reuseport_ebpf_nonlinear_skb_slow_path_and_encrypted_quic_lb() {
        use quic_lb::{CidGenerator, ConfigId, LbAlgorithm, LbConfig, LengthMode, ServerId};

        let make_raw = |quic: &[u8]| -> Vec<u8> {
            let mut raw = vec![0x11, 0x22, 0x33, 0x44, 0x00, 0x40, 0xaa, 0xbb];
            raw.extend_from_slice(quic);
            raw
        };

        // 1. Plaintext eBPF with simulated non-linear skb (`linear_len = 8` -> only UDP hdr linear,
        //    forcing `bpf_skb_load_bytes` for both first byte and CID bytes!).
        let pt_prog = build_sk_reuseport_ebpf_program(4, 2, Some(77));
        let short_pt = make_raw(&[0x40, 0x20, 0x01, 0x03, 0xaa, 0xbb]); // sid = 0x0103 = 259 % 4 = 3
        let long_pt = make_raw(&[0xc0, 0, 0, 0, 1, 7, 0x20, 0x01, 0x02, 1, 2, 3, 4]); // sid = 258 % 4 = 2
        for linear_len in [8usize, 9, 11, short_pt.len()] {
            let res = eval_sk_reuseport_ebpf_with_options(&pt_prog, &short_pt, linear_len, &[])
                .expect("eval plaintext short non-linear");
            assert_eq!(res.return_value, u64::from(SK_PASS));
            assert_eq!(res.selected_core, Some(3), "linear_len={linear_len}");
        }
        for linear_len in [8usize, 9, 14, long_pt.len()] {
            let res = eval_sk_reuseport_ebpf_with_options(&pt_prog, &long_pt, linear_len, &[])
                .expect("eval plaintext long non-linear");
            assert_eq!(res.return_value, u64::from(SK_PASS));
            assert_eq!(res.selected_core, Some(2), "linear_len={linear_len}");
        }

        // 2. Encrypted 4-pass Feistel (`StreamCipher`) with both even (8B) and odd (7B) payloads,
        //    plus 16-byte `BlockCipher`, tested both linearly and through `bpf_skb_load_bytes`.
        let key = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2,
            0xe1, 0xf0,
        ];
        let cases: &[(&str, u8, usize, usize, QuicLbCryptoMode)] = &[
            (
                "feistel-even-8B-sid4",
                2,
                4,
                4,
                QuicLbCryptoMode::FourPassFeistel { cid_payload_len: 8 },
            ),
            (
                "feistel-odd-7B-sid2",
                3,
                2,
                5,
                QuicLbCryptoMode::FourPassFeistel { cid_payload_len: 7 },
            ),
            (
                "feistel-odd-5B-sid1",
                1,
                1,
                4,
                QuicLbCryptoMode::FourPassFeistel { cid_payload_len: 5 },
            ),
            (
                "feistel-min-2B-sid1",
                0,
                1,
                1,
                QuicLbCryptoMode::FourPassFeistel { cid_payload_len: 2 },
            ),
            (
                "feistel-max-19B-sid4",
                5,
                4,
                15,
                QuicLbCryptoMode::FourPassFeistel {
                    cid_payload_len: 19,
                },
            ),
            (
                "block-cipher-16B-sid4",
                4,
                4,
                12,
                QuicLbCryptoMode::BlockCipher,
            ),
        ];

        const AES_MAP_FD: i32 = 55;
        const SOCK_MAP_FD: i32 = 66;
        for &(name, cfg_id, sid_len, nonce_len, mode) in cases {
            let table = build_aes128_ebpf_map_value(&key, mode.uses_decrypt_table());
            let prog = build_encrypted_quic_lb_ebpf_program(
                4,
                cfg_id,
                sid_len,
                mode,
                AES_MAP_FD,
                Some(SOCK_MAP_FD),
            );
            verify_ebpf_program(&prog).expect("encrypted program passes static verification");

            let core_range = if cfg!(miri) { 2u32..3 } else { 0u32..4 };
            for core in core_range {
                let algo = match mode {
                    QuicLbCryptoMode::FourPassFeistel { .. } => LbAlgorithm::StreamCipher { key },
                    QuicLbCryptoMode::BlockCipher => LbAlgorithm::BlockCipher { key },
                };
                let lb_cfg = LbConfig::try_new(
                    ConfigId::try_new(cfg_id).expect("cfg_id"),
                    sid_len,
                    nonce_len,
                    LengthMode::SelfDescribing,
                    algo,
                )
                .expect("lb_cfg");
                let sid_val = 0x1000_0000u32 + core;
                let sid_be = sid_val.to_be_bytes();
                let sid = ServerId::try_from_slice(&sid_be[4 - sid_len..]).expect("sid");
                let cid_gen = CidGenerator::try_new(lb_cfg, sid).expect("cid gen");
                let mut nonce = [0u8; 16];
                for (i, b) in nonce.iter_mut().take(nonce_len).enumerate() {
                    *b = (0x30 + core as u8).wrapping_add(i as u8);
                }
                let cid = cid_gen
                    .generate(&nonce[..nonce_len], 0x15)
                    .expect("generate cid");

                let mut short_q = vec![0x43];
                short_q.extend_from_slice(cid.as_slice());
                short_q.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
                let raw_short = make_raw(&short_q);

                let mut long_q = vec![0xc0, 0x00, 0x00, 0x00, 0x01, cid.as_slice().len() as u8];
                long_q.extend_from_slice(cid.as_slice());
                long_q.extend_from_slice(&[0x00, 0xaa, 0xbb]);
                let raw_long = make_raw(&long_q);

                for (pkt_kind, raw, linear) in [
                    ("short-linear", &raw_short, raw_short.len()),
                    ("short-nonlinear", &raw_short, 8),
                    ("long-linear", &raw_long, raw_long.len()),
                    ("long-nonlinear", &raw_long, 8),
                ] {
                    let res = eval_sk_reuseport_ebpf_with_options(
                        &prog,
                        raw,
                        linear,
                        &[(AES_MAP_FD, table.as_slice())],
                    )
                    .expect("eval encrypted ebpf");
                    assert_eq!(res.return_value, u64::from(SK_PASS));
                    assert_eq!(
                        res.selected_core,
                        Some(core),
                        "case={name} {pkt_kind} expected core {core}"
                    );
                }
            }

            // Wrong config_id (unroutable 7) must fall back to core 0 cleanly.
            let mut unroutable = vec![0x40, 0xe0];
            unroutable.extend_from_slice(&[0x55; 19]);
            let res = eval_sk_reuseport_ebpf_with_options(
                &prog,
                &make_raw(&unroutable),
                8,
                &[(AES_MAP_FD, table.as_slice())],
            )
            .expect("eval unroutable");
            assert_eq!(
                res.selected_core,
                Some(0),
                "case={name} unroutable fallback"
            );

            // Long Header with mismatched `dcid_len != cid_len` (e.g. client random Initial DCID
            // colliding on top 3 bits of `config_id`) must fall back to core 0 cleanly.
            let wrong_len = ((1 + mode.cid_payload_len()) as u8).wrapping_add(1).min(20);
            if usize::from(wrong_len) != 1 + mode.cid_payload_len() {
                let mut mismatch_long = vec![0xc0, 0, 0, 0, 1, wrong_len, cfg_id << 5];
                mismatch_long.extend_from_slice(&[0x77; 20]);
                for linear in [8usize, mismatch_long.len() + 8] {
                    let res = eval_sk_reuseport_ebpf_with_options(
                        &prog,
                        &make_raw(&mismatch_long),
                        linear,
                        &[(AES_MAP_FD, table.as_slice())],
                    )
                    .expect("eval mismatched dcid_len");
                    assert_eq!(
                        res.selected_core,
                        Some(0),
                        "case={name} linear={linear} mismatched dcid_len must fall back to core 0"
                    );
                }
            }
        }
    }
}
