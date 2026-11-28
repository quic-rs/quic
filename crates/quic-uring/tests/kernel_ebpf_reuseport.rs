//! Live Linux kernel verification tests for `BPF_PROG_TYPE_SK_REUSEPORT` +
//! `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` + `SO_ATTACH_REUSEPORT_EBPF` multi-socket QUIC-LB packet
//! steering (IPv4 + IPv6, non-power-of-2 shard counts, high-bit multi-byte Server IDs, live slot
//! replacement, and handle-drop kernel refcount persistence).
//!
//! When executed without `CAP_BPF`/`CAP_SYS_ADMIN`, privileged paths verify clean `EPERM` handling
//! so normal non-root `cargo nextest run` stays green. Under `sudo -n`, every kernel assertion is
//! enforced strictly.

#![cfg(target_os = "linux")]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use quic_lb::{CidGenerator, ConfigId, LbAlgorithm, LbConfig, LengthMode, ServerId};
use quic_uring::ebpf::{ReuseportSockArray, attach_quic_lb_reuseport_ebpf_group};
use quic_uring::{CoreWorker, IoCompletion, ThreadPerCoreConfig};

const CAP_SYS_ADMIN: u64 = 1 << 21;
const CAP_BPF: u64 = 1 << 39;

fn has_cap_bpf() -> bool {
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

fn make_quic_lb_packets(sid_bytes: &[u8], nonce: &[u8], tag: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let sid = ServerId::try_from_slice(sid_bytes).expect("sid");
    let cfg = LbConfig::try_new(
        ConfigId::try_new(1).expect("cfg"),
        sid_bytes.len(),
        nonce.len(),
        LengthMode::SelfDescribing,
        LbAlgorithm::Plaintext,
    )
    .expect("lb cfg");
    let cid = CidGenerator::try_new(cfg, sid)
        .expect("cid gen")
        .generate(nonce, 0)
        .expect("cid");

    let mut short_pkt = vec![0x40u8];
    short_pkt.extend_from_slice(cid.as_slice());
    short_pkt.extend_from_slice(tag);

    let mut long_pkt = vec![0xc0, 0x00, 0x00, 0x00, 0x01, cid.len() as u8];
    long_pkt.extend_from_slice(cid.as_slice());
    long_pkt.push(0x00);
    long_pkt.extend_from_slice(tag);

    (short_pkt, long_pkt)
}

fn bind_worker_group<const SLOTS: usize, const SLOT_SIZE: usize>(
    base_addr: SocketAddr,
    num_cores: usize,
    sid_len: usize,
) -> (SocketAddr, Vec<CoreWorker<SLOTS, SLOT_SIZE>>) {
    let mut workers = Vec::with_capacity(num_cores);
    let w0 = CoreWorker::bind(
        0,
        ThreadPerCoreConfig {
            bind_addr: base_addr,
            num_cores: num_cores as u32,
            lb_server_id_len: sid_len,
            attach_reuseport_bpf: false,
        },
        None,
    )
    .expect("bind worker 0");
    let shared_addr = w0.local_addr();
    workers.push(w0);
    for core_id in 1..num_cores {
        let w = CoreWorker::bind(
            core_id as u32,
            ThreadPerCoreConfig {
                bind_addr: shared_addr,
                num_cores: num_cores as u32,
                lb_server_id_len: sid_len,
                attach_reuseport_bpf: false,
            },
            None,
        )
        .expect("bind worker");
        assert_eq!(w.local_addr(), shared_addr);
        workers.push(w);
    }
    (shared_addr, workers)
}

fn assert_unprivileged_bpf_err(err: &io::Error, privileged: bool, context: &str) {
    assert!(
        !privileged,
        "CAP_BPF/CAP_SYS_ADMIN present; {context} must succeed, got: {err}"
    );
    assert!(
        matches!(err.raw_os_error(), Some(libc::EPERM | libc::ENOSYS)),
        "expected unprivileged EPERM/ENOSYS (never verifier error) for {context}, got: {err} (kind={:?}, raw={:?})",
        err.kind(),
        err.raw_os_error()
    );
}

#[test]
fn ebpf_reuseport_group_validates_invalid_arguments() {
    assert_eq!(
        ReuseportSockArray::create(0)
            .expect_err("zero max_entries must fail")
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        attach_quic_lb_reuseport_ebpf_group(&[], 2)
            .expect_err("empty socket group must fail")
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let sock_a = UdpSocket::bind("127.0.0.1:0").expect("bind dummy udp a");
    let sock_b = UdpSocket::bind("127.0.0.1:0").expect("bind dummy udp b");
    assert_eq!(
        attach_quic_lb_reuseport_ebpf_group(&[&sock_a], 3)
            .expect_err("invalid server_id_len=3 must fail")
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_ne!(
        sock_a.local_addr().expect("addr a"),
        sock_b.local_addr().expect("addr b")
    );
    assert_eq!(
        attach_quic_lb_reuseport_ebpf_group(&[&sock_a, &sock_b], 2)
            .expect_err("sockets bound to different ports must fail before BPF map creation")
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn kernel_ebpf_sk_reuseport_steers_quic_lb_packets_across_all_sid_lens() {
    const NUM_CORES: usize = 4;
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let privileged = has_cap_bpf();

    for sid_len in [1usize, 2, 4] {
        let (shared_addr, mut workers) =
            bind_worker_group::<64, 1500>(loopback, NUM_CORES, sid_len);
        let sock_refs: Vec<&UdpSocket> = workers.iter().map(CoreWorker::socket).collect();
        let ebpf_handle = match attach_quic_lb_reuseport_ebpf_group(&sock_refs, sid_len) {
            Ok(handle) => handle,
            Err(err) => {
                assert_unprivileged_bpf_err(&err, privileged, &format!("sid_len={sid_len}"));
                return;
            }
        };

        assert_eq!(ebpf_handle.map().max_entries(), NUM_CORES as u32);
        assert_eq!(
            ebpf_handle
                .map()
                .update(NUM_CORES as u32, sock_refs[0])
                .expect_err("oob index")
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let sender = UdpSocket::bind(loopback).expect("sender udp");
        let mut expected_counts = [0usize; NUM_CORES];

        for (target_core, expected_count) in expected_counts.iter_mut().enumerate() {
            for sid_val in [target_core as u32, (target_core + NUM_CORES) as u32] {
                let mut sid_bytes = vec![0u8; sid_len];
                sid_bytes[sid_len - 1] = sid_val as u8;
                let nonce = [0x21, 0x32, sid_val as u8, target_core as u8];
                let (short_pkt, long_pkt) =
                    make_quic_lb_packets(&sid_bytes, &nonce, &[target_core as u8, sid_val as u8]);
                sender.send_to(&short_pkt, shared_addr).expect("send short");
                sender.send_to(&long_pkt, shared_addr).expect("send long");
                *expected_count += 2;
            }
        }

        // Unroutable config_id=7 (Short & Long) and truncated 1-byte packet -> core 0.
        let mut unroutable_short = vec![0x40, 0xe0];
        unroutable_short.extend(std::iter::repeat_n(0x03u8, sid_len));
        unroutable_short.extend_from_slice(&[0x00, 0xfe]);
        sender
            .send_to(&unroutable_short, shared_addr)
            .expect("send unroutable short");

        let mut unroutable_long = vec![0xc0, 0, 0, 0, 1, (1 + sid_len + 2) as u8, 0xe0];
        unroutable_long.extend(std::iter::repeat_n(0x02u8, sid_len));
        unroutable_long.extend_from_slice(&[0x00, 0xfd]);
        sender
            .send_to(&unroutable_long, shared_addr)
            .expect("send unroutable long");

        sender.send_to(&[0x40], shared_addr).expect("send trunc");
        expected_counts[0] += 3;

        let mut received_counts = [0usize; NUM_CORES];
        let mut cqes = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);

        while Instant::now() < deadline && received_counts != expected_counts {
            for (core_idx, worker) in workers.iter_mut().enumerate() {
                cqes.clear();
                let _ = worker.driver_mut().poll_completions(0, &mut cqes);
                for ev in cqes.drain(..) {
                    if let IoCompletion::Rx(pkt) = ev {
                        let expected_tag = {
                            let bytes = worker
                                .driver_mut()
                                .pool()
                                .view(pkt.datagram.buf)
                                .expect("view rx");
                            if bytes.len() == 1 {
                                0u8
                            } else {
                                bytes[bytes.len() - 2]
                            }
                        };
                        assert_eq!(
                            usize::from(expected_tag),
                            core_idx,
                            "sid_len={sid_len}: worker {core_idx} received packet meant for core {expected_tag}"
                        );
                        let _ = worker.driver_mut().pool().release(pkt.datagram.buf);
                        received_counts[core_idx] += 1;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }

        assert_eq!(received_counts, expected_counts);
        drop(ebpf_handle);
    }
}

#[test]
fn kernel_ebpf_sk_reuseport_handles_non_pow2_ipv6_and_live_slot_replacement() {
    const NUM_CORES: usize = 3;
    let privileged = has_cap_bpf();

    // 1. Non-power-of-2 shard count (3 cores) with high-bit 4-byte Server IDs (proving full
    //    big-endian assembly + unsigned 64-bit modulo), live worker close -> replacement via
    //    `ReuseportSockArray::update()`, and continued steering after dropping userspace BPF FDs.
    let loopback4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (addr4, raw_workers) = bind_worker_group::<32, 1500>(loopback4, NUM_CORES, 4);
    let mut workers: Vec<Option<CoreWorker<32, 1500>>> =
        raw_workers.into_iter().map(Some).collect();
    let refs4: Vec<&UdpSocket> = workers
        .iter()
        .map(|w| w.as_ref().expect("worker").socket())
        .collect();
    let handle4 = match attach_quic_lb_reuseport_ebpf_group(&refs4, 4) {
        Ok(h) => h,
        Err(err) => {
            assert_unprivileged_bpf_err(&err, privileged, "3-core IPv4 eBPF attach");
            return;
        }
    };

    let sender4 = UdpSocket::bind(loopback4).expect("sender4");
    for (sid_u32, expected_core) in [
        (0x8012_3454u32, 0usize),
        (0x8012_3455u32, 1usize),
        (0x8012_3456u32, 2usize),
    ] {
        assert_eq!((sid_u32 % NUM_CORES as u32) as usize, expected_core);
        let (short_pkt, long_pkt) = make_quic_lb_packets(
            &sid_u32.to_be_bytes(),
            &[1, 2, 3, expected_core as u8],
            &[expected_core as u8],
        );
        sender4.send_to(&short_pkt, addr4).expect("send short");
        sender4.send_to(&long_pkt, addr4).expect("send long");
    }

    let mut counts = [0usize; NUM_CORES];
    let mut cqes = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && counts != [2, 2, 2] {
        for (i, slot) in workers.iter_mut().enumerate() {
            let Some(w) = slot else { continue };
            cqes.clear();
            let _ = w.driver_mut().poll_completions(0, &mut cqes);
            for ev in cqes.drain(..) {
                if let IoCompletion::Rx(p) = ev {
                    let tag = *w
                        .driver_mut()
                        .pool()
                        .view(p.datagram.buf)
                        .expect("view")
                        .last()
                        .expect("non-empty");
                    let _ = w.driver_mut().pool().release(p.datagram.buf);
                    assert_eq!(usize::from(tag), i);
                    counts[i] += 1;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(counts, [2, 2, 2]);

    // Close worker 1 (kernel clears slot 1 in sockarray), verify fallback delivery (no drop),
    // bind replacement worker 1, update slot 1, drop `handle4` (kernel refcount keeps prog/map
    // alive), and prove steering to core 1 resumes cleanly on the replacement socket.
    workers[1] = None;
    let (core1_pkt, _) = make_quic_lb_packets(&0x8012_3455u32.to_be_bytes(), &[9, 8, 7, 6], &[1]);
    sender4
        .send_to(&core1_pkt, addr4)
        .expect("send closed-slot");
    let mut fallback_delivered = false;
    let dl = Instant::now() + Duration::from_secs(1);
    while Instant::now() < dl && !fallback_delivered {
        for slot in workers.iter_mut() {
            let Some(w) = slot else { continue };
            cqes.clear();
            let _ = w.driver_mut().poll_completions(0, &mut cqes);
            for ev in cqes.drain(..) {
                if let IoCompletion::Rx(p) = ev {
                    let _ = w.driver_mut().pool().release(p.datagram.buf);
                    fallback_delivered = true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        fallback_delivered,
        "closed slot with SK_PASS must fall back cleanly"
    );

    let replacement = CoreWorker::<32, 1500>::bind(
        1,
        ThreadPerCoreConfig {
            bind_addr: addr4,
            num_cores: NUM_CORES as u32,
            lb_server_id_len: 4,
            attach_reuseport_bpf: false,
        },
        None,
    )
    .expect("bind replacement worker 1");
    handle4
        .map()
        .update(1, replacement.socket())
        .expect("update slot 1");
    workers[1] = Some(replacement);
    drop(handle4);

    sender4.send_to(&core1_pkt, addr4).expect("send replaced");
    let mut replacement_got = false;
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && !replacement_got {
        for (i, slot) in workers.iter_mut().enumerate() {
            let Some(w) = slot else { continue };
            cqes.clear();
            let _ = w.driver_mut().poll_completions(0, &mut cqes);
            for ev in cqes.drain(..) {
                if let IoCompletion::Rx(p) = ev {
                    let _ = w.driver_mut().pool().release(p.datagram.buf);
                    assert_eq!(i, 1, "replacement worker 1 must receive core 1 packet");
                    replacement_got = true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(replacement_got);

    // 2. IPv6 `[::1]` 3-core eBPF steering with high-bit 2-byte Server IDs (Short & Long Headers).
    let loopback6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    let (addr6, mut workers6) = bind_worker_group::<32, 1500>(loopback6, NUM_CORES, 2);
    let refs6: Vec<&UdpSocket> = workers6.iter().map(CoreWorker::socket).collect();
    let _handle6 = attach_quic_lb_reuseport_ebpf_group(&refs6, 2).expect("IPv6 eBPF attach");
    let sender6 = UdpSocket::bind(loopback6).expect("sender6");

    for (sid_u16, expected_core) in [(0x8100u16, 0usize), (0x8101u16, 1), (0x8102u16, 2)] {
        assert_eq!((sid_u16 % NUM_CORES as u16) as usize, expected_core);
        let (short_pkt, long_pkt) = make_quic_lb_packets(
            &sid_u16.to_be_bytes(),
            &[5, 6, 7, expected_core as u8],
            &[expected_core as u8],
        );
        sender6.send_to(&short_pkt, addr6).expect("send v6 short");
        sender6.send_to(&long_pkt, addr6).expect("send v6 long");
    }

    let mut counts6 = [0usize; NUM_CORES];
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && counts6 != [2, 2, 2] {
        for (i, w) in workers6.iter_mut().enumerate() {
            cqes.clear();
            let _ = w.driver_mut().poll_completions(0, &mut cqes);
            for ev in cqes.drain(..) {
                if let IoCompletion::Rx(p) = ev {
                    let tag = *w
                        .driver_mut()
                        .pool()
                        .view(p.datagram.buf)
                        .expect("view v6")
                        .last()
                        .expect("non-empty v6");
                    let _ = w.driver_mut().pool().release(p.datagram.buf);
                    assert_eq!(usize::from(tag), i, "IPv6 worker {i} got packet for {tag}");
                    counts6[i] += 1;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(counts6, [2, 2, 2]);
}

#[test]
fn kernel_ebpf_encrypted_quic_lb_feistel_and_block_cipher_steering() {
    use quic_lb::{CidGenerator, ConfigId, LbAlgorithm, LbConfig, LengthMode, ServerId};
    use quic_uring::ebpf::{QuicLbCryptoMode, attach_encrypted_quic_lb_reuseport_ebpf_group};

    const NUM_CORES: usize = 4;
    let privileged = has_cap_bpf();

    let key1 = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe,
        0x0f,
    ];
    let key2 = [
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];

    let scenarios: &[(&str, u8, usize, usize, QuicLbCryptoMode)] = &[
        (
            "feistel-even-8B-sid4",
            1,
            4,
            4,
            QuicLbCryptoMode::FourPassFeistel { cid_payload_len: 8 },
        ),
        (
            "feistel-odd-7B-sid2",
            2,
            2,
            5,
            QuicLbCryptoMode::FourPassFeistel { cid_payload_len: 7 },
        ),
        (
            "block-cipher-16B-sid4",
            3,
            4,
            12,
            QuicLbCryptoMode::BlockCipher,
        ),
    ];

    for &(name, cfg_id, sid_len, nonce_len, mode) in scenarios {
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let (addr, mut workers) = bind_worker_group::<32, 1500>(loopback, NUM_CORES, sid_len);
        let refs: Vec<&UdpSocket> = workers.iter().map(CoreWorker::socket).collect();

        let handle = match attach_encrypted_quic_lb_reuseport_ebpf_group(
            &refs, cfg_id, sid_len, mode, &key1,
        ) {
            Ok(h) => h,
            Err(err) => {
                assert_unprivileged_bpf_err(&err, privileged, name);
                return;
            }
        };

        let sender = UdpSocket::bind(loopback).expect("sender");

        let mut send_and_verify = |active_key: &[u8; 16], phase: &str| {
            for core in 0..NUM_CORES {
                let algo = match mode {
                    QuicLbCryptoMode::FourPassFeistel { .. } => {
                        LbAlgorithm::StreamCipher { key: *active_key }
                    }
                    QuicLbCryptoMode::BlockCipher => LbAlgorithm::BlockCipher { key: *active_key },
                };
                let active_cfg = LbConfig::try_new(
                    ConfigId::try_new(cfg_id).expect("cfg_id"),
                    sid_len,
                    nonce_len,
                    LengthMode::SelfDescribing,
                    algo,
                )
                .expect("lb_cfg");
                let sid_val = 0x2000_0000u32 + core as u32;
                let sid_be = sid_val.to_be_bytes();
                let sid = ServerId::try_from_slice(&sid_be[4 - sid_len..]).expect("sid");
                let cid_gen = CidGenerator::try_new(active_cfg, sid).expect("cid gen");
                let nonce = [0x41u8.wrapping_add(core as u8); 16];
                let cid = cid_gen
                    .generate(&nonce[..nonce_len], 0x15)
                    .expect("generate cid");

                let mut short_pkt = vec![0x43];
                short_pkt.extend_from_slice(cid.as_slice());
                short_pkt.push(core as u8);

                let mut long_pkt = vec![0xc0, 0x00, 0x00, 0x00, 0x01, cid.as_slice().len() as u8];
                long_pkt.extend_from_slice(cid.as_slice());
                long_pkt.push(0x00); // zero SCID len
                long_pkt.push(core as u8);

                sender.send_to(&short_pkt, addr).expect("send short");
                sender.send_to(&long_pkt, addr).expect("send long");
            }

            let mut counts = [0usize; NUM_CORES];
            let mut cqes = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            while Instant::now() < dl && counts != [2; NUM_CORES] {
                for (i, w) in workers.iter_mut().enumerate() {
                    cqes.clear();
                    let _ = w.driver_mut().poll_completions(0, &mut cqes);
                    for ev in cqes.drain(..) {
                        if let IoCompletion::Rx(p) = ev {
                            let tag = *w
                                .driver_mut()
                                .pool()
                                .view(p.datagram.buf)
                                .expect("view")
                                .last()
                                .expect("tag");
                            let _ = w.driver_mut().pool().release(p.datagram.buf);
                            assert_eq!(
                                usize::from(tag),
                                i,
                                "{name} ({phase}): worker {i} got packet tagged for core {tag}"
                            );
                            counts[i] += 1;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(
                counts, [2; NUM_CORES],
                "{name} ({phase}): expected 2 packets per worker, got {counts:?}"
            );
        };

        send_and_verify(&key1, "key1");

        // Hitless live AES-128 key rotation inside the kernel BPF_MAP_TYPE_ARRAY without reload!
        handle
            .rotate_encrypted_key(&key2)
            .expect("live key rotation");
        send_and_verify(&key2, "key2-rotated");
    }
}
