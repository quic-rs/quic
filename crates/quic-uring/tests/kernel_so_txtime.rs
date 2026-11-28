//! Live Linux kernel verification test for `SO_TXTIME` (`SCM_TXTIME`) + `tc qdisc fq`
//! hardware/qdisc pacing in isolated disposable network namespaces (`CLONE_NEWNET` +
//! `veth0 <-> veth1`) across IPv4, `UDP_GSO`, and IPv6.
//!
//! Leaves host network interfaces completely untouched. Skips cleanly without `CAP_NET_ADMIN` +
//! `CAP_SYS_ADMIN` so normal non-root `cargo nextest run` stays green.

#![cfg(target_os = "linux")]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use quic_buf::{DurationNs, EcnCodepoint, PacingTime, TxDatagram};
use quic_uring::{IoBackendKind, IoCompletion, IoConfig, IoError, UringDriver, monotonic_now_ns};

const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_SYS_ADMIN: u64 = 1 << 21;

fn has_netns_caps() -> bool {
    let caps = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                let hex = line.strip_prefix("CapEff:")?.trim();
                u64::from_str_radix(hex, 16).ok()
            })
        })
        .unwrap_or(0);
    (caps & CAP_NET_ADMIN) != 0 && (caps & CAP_SYS_ADMIN) != 0
}

fn run_cmd(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to execute `{program} {}`: {e}", args.join(" ")));
    assert!(
        output.status.success(),
        "command `{program} {}` failed ({}): stdout={}, stderr={}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn current_tid() -> libc::pid_t {
    // SAFETY: `SYS_gettid` is a read-only syscall returning the calling thread's kernel TID.
    unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t }
}

fn unshare_new_netns() {
    // SAFETY: `unshare(CLONE_NEWNET)` isolates only the calling thread into a fresh anonymous
    // network namespace that the kernel automatically destroys when the thread exits.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(
        rc,
        0,
        "unshare(CLONE_NEWNET) failed: {}",
        io::Error::last_os_error()
    );
}

fn submit_and_flush_tx<const SLOTS: usize, const SLOT_SIZE: usize>(
    drv: &mut UringDriver<SLOTS, SLOT_SIZE>,
    peer: SocketAddr,
    payload: &[u8],
    tx_time: Option<PacingTime>,
    ecn: EcnCodepoint,
) {
    let buf = drv.pool().alloc().expect("alloc tx");
    {
        let mut v = drv.pool().view_mut(buf).expect("view_mut tx");
        v.append(payload).expect("append tx");
    }
    drv.submit_send(
        TxDatagram {
            buf,
            len: payload.len() as u16,
            path_id: 0,
            tx_time,
            ecn,
        },
        peer,
    )
    .expect("submit_send");
    let mut cqes = Vec::new();
    let _ = drv.poll_completions(1, &mut cqes).expect("flush tx");
    for ev in cqes {
        if let IoCompletion::TxComplete { result, .. } = ev {
            result.expect("TX completion must succeed under fq qdisc");
        }
    }
}

#[test]
fn kernel_so_txtime_fq_qdisc_enforces_edt_pacing_in_isolated_veth_netns() {
    if !has_netns_caps() {
        return;
    }

    let (rx_tid_tx, rx_tid_rx) = mpsc::channel::<libc::pid_t>();
    let (veth_ready_tx, veth_ready_rx) = mpsc::channel::<()>();
    let (rx_addr_tx, rx_addr_rx) = mpsc::channel::<(SocketAddr, SocketAddr)>();
    let (rx_events_tx, rx_events_rx) = mpsc::channel::<(bool, Vec<u8>, u64, EcnCodepoint)>();
    let (stop_tx, stop_rx) = mpsc::channel::<()>();

    // Receiver thread in its own isolated anonymous network namespace (`veth1`).
    let rx_thread = std::thread::spawn(move || {
        unshare_new_netns();
        rx_tid_tx.send(current_tid()).expect("send rx tid");
        veth_ready_rx.recv().expect("wait veth1");

        run_cmd("ip", &["link", "set", "lo", "up"]);
        run_cmd("ip", &["addr", "add", "10.200.77.2/24", "dev", "veth1"]);
        run_cmd(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                "fd00:77::2/64",
                "nodad",
                "dev",
                "veth1",
            ],
        );
        run_cmd("ip", &["link", "set", "veth1", "up"]);

        let mk_rx = |ip: IpAddr| -> UringDriver<32, 1500> {
            let cfg = IoConfig {
                bind_addr: SocketAddr::new(ip, 0),
                ring_entries: 64,
                rx_ring_depth: 16,
                reuseport: false,
                enable_txtime: false,
                enable_gro: false,
                enable_gso: false,
                enable_sendmsg_zc: true,
                prefer_io_uring: true,
            };
            match UringDriver::<32, 1500>::bind(cfg) {
                Ok(drv) => {
                    assert_eq!(
                        drv.capabilities().backend,
                        Some(IoBackendKind::LinuxIoUring)
                    );
                    drv
                }
                Err(IoError::Os(e)) => panic!("rx UringDriver bind failed: {e}"),
                Err(e) => panic!("rx UringDriver bind failed: {e}"),
            }
        };

        let mut rx4 = mk_rx(IpAddr::V4(Ipv4Addr::new(10, 200, 77, 2)));
        let mut rx6 = mk_rx(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x77, 0, 0, 0, 0, 0, 2)));
        rx_addr_tx
            .send((rx4.local_addr(), rx6.local_addr()))
            .expect("send rx addrs");

        let mut cqes = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if matches!(
                stop_rx.try_recv(),
                Ok(()) | Err(mpsc::TryRecvError::Disconnected)
            ) {
                break;
            }
            for (is_v4, drv) in [(true, &mut rx4), (false, &mut rx6)] {
                cqes.clear();
                let _ = drv.poll_completions(0, &mut cqes);
                for ev in cqes.drain(..) {
                    if let IoCompletion::Rx(pkt) = ev {
                        let payload = drv.pool().view(pkt.datagram.buf).expect("view rx").to_vec();
                        let rx_ns = pkt.datagram.rx_time.as_nanos();
                        let ecn = pkt.datagram.ecn;
                        let _ = drv.pool().release(pkt.datagram.buf);
                        let _ = rx_events_tx.send((is_v4, payload, rx_ns, ecn));
                    }
                }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    });

    // Transmitter thread in a second isolated anonymous network namespace (`veth0` + `root fq`).
    let tx_thread = std::thread::spawn(move || {
        unshare_new_netns();
        let rx_tid_str = rx_tid_rx.recv().expect("recv rx tid").to_string();

        run_cmd("ip", &["link", "set", "lo", "up"]);
        run_cmd(
            "ip",
            &[
                "link", "add", "veth0", "type", "veth", "peer", "name", "veth1",
            ],
        );
        run_cmd("ip", &["link", "set", "veth1", "netns", &rx_tid_str]);
        run_cmd("ip", &["addr", "add", "10.200.77.1/24", "dev", "veth0"]);
        run_cmd(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                "fd00:77::1/64",
                "nodad",
                "dev",
                "veth0",
            ],
        );
        run_cmd("ip", &["link", "set", "veth0", "up"]);
        run_cmd("tc", &["qdisc", "replace", "dev", "veth0", "root", "fq"]);

        let qdisc_cfg = run_cmd("tc", &["qdisc", "show", "dev", "veth0"]);
        assert!(
            qdisc_cfg.contains("qdisc fq"),
            "expected fq qdisc on veth0, got: {qdisc_cfg}"
        );

        veth_ready_tx.send(()).expect("signal veth1 ready");
        let (rx4_addr, rx6_addr) = rx_addr_rx.recv().expect("recv rx addrs");

        let tx4_cfg = IoConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 200, 77, 1)), 0),
            ring_entries: 64,
            rx_ring_depth: 4,
            reuseport: false,
            enable_txtime: true,
            enable_gro: false,
            enable_gso: true,
            enable_sendmsg_zc: true,
            prefer_io_uring: true,
        };
        let mut tx_drv = UringDriver::<32, 4096>::bind(tx4_cfg).expect("bind tx UringDriver");
        let caps = tx_drv.capabilities();
        assert_eq!(caps.backend, Some(IoBackendKind::LinuxIoUring));
        assert!(caps.so_txtime, "SO_TXTIME must be enabled on Linux");
        assert!(caps.udp_gso, "UDP_GSO must be enabled on Linux");

        // 1. Warmup ARP + unpaced baseline (< 20 ms).
        submit_and_flush_tx(&mut tx_drv, rx4_addr, b"warmup", None, EcnCodepoint::NotEct);
        let (_, w_data, _, _) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("warmup");
        assert_eq!(w_data, b"warmup");

        let t_base_send = monotonic_now_ns().as_nanos();
        submit_and_flush_tx(
            &mut tx_drv,
            rx4_addr,
            b"unpaced",
            None,
            EcnCodepoint::NotEct,
        );
        let (is_v4, base_data, t_base_rx, _) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("unpaced");
        assert!(is_v4);
        assert_eq!(base_data, b"unpaced");
        let unpaced_delay_ns = t_base_rx.saturating_sub(t_base_send);
        assert!(
            unpaced_delay_ns < 20_000_000,
            "unpaced veth baseline took too long: {unpaced_delay_ns} ns"
        );

        // 2. Single delayed `SO_TXTIME` (+45 ms EDT) with ECN ECT(0).
        let t_paced_send = monotonic_now_ns();
        let edt_45 = PacingTime::at(t_paced_send + DurationNs::from_millis(45));
        submit_and_flush_tx(
            &mut tx_drv,
            rx4_addr,
            b"paced-45ms",
            Some(edt_45),
            EcnCodepoint::Ect0,
        );
        let (is_v4, paced_data, t_paced_rx, paced_ecn) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("paced-45ms");
        assert!(is_v4);
        assert_eq!(paced_data, b"paced-45ms");
        assert_eq!(paced_ecn, EcnCodepoint::Ect0);
        let paced_delay_ns = t_paced_rx.saturating_sub(t_paced_send.as_nanos());
        assert!(
            (40_000_000..250_000_000).contains(&paced_delay_ns),
            "SO_TXTIME (+45ms) delay out of range: {paced_delay_ns} ns"
        );

        // 3. Single-socket monotonic burst (+15 ms then +70 ms back-to-back).
        let t_burst = monotonic_now_ns();
        let edt_b1 = PacingTime::at(t_burst + DurationNs::from_millis(15));
        let edt_b2 = PacingTime::at(t_burst + DurationNs::from_millis(70));
        for (payload, edt) in [(b"burst-15ms".as_slice(), edt_b1), (b"burst-70ms", edt_b2)] {
            let buf = tx_drv.pool().alloc().expect("alloc burst");
            tx_drv
                .pool()
                .view_mut(buf)
                .expect("view")
                .append(payload)
                .expect("append");
            tx_drv
                .submit_send(
                    TxDatagram {
                        buf,
                        len: payload.len() as u16,
                        path_id: 0,
                        tx_time: Some(edt),
                        ecn: EcnCodepoint::NotEct,
                    },
                    rx4_addr,
                )
                .expect("submit burst");
        }
        let mut cqes = Vec::new();
        let _ = tx_drv.poll_completions(2, &mut cqes).expect("flush burst");
        for ev in cqes.drain(..) {
            if let IoCompletion::TxComplete { result, .. } = ev {
                result.expect("burst TX completion");
            }
        }
        let (_, b1_data, t_b1_rx, _) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("b1");
        let (_, b2_data, t_b2_rx, _) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("b2");
        assert_eq!(b1_data, b"burst-15ms");
        assert_eq!(b2_data, b"burst-70ms");
        assert!(t_b2_rx.saturating_sub(t_b1_rx) >= 40_000_000);

        // 4. Cross-flow out-of-order EDT reordering (+70 ms first on tx_drv, +15 ms on tx_drv_2).
        let mut tx_drv_2 = UringDriver::<16, 1500>::bind(tx4_cfg).expect("bind tx_drv_2");
        let t_pair = monotonic_now_ns();
        submit_and_flush_tx(
            &mut tx_drv,
            rx4_addr,
            b"edt-70ms",
            Some(PacingTime::at(t_pair + DurationNs::from_millis(70))),
            EcnCodepoint::NotEct,
        );
        submit_and_flush_tx(
            &mut tx_drv_2,
            rx4_addr,
            b"edt-15ms",
            Some(PacingTime::at(t_pair + DurationNs::from_millis(15))),
            EcnCodepoint::NotEct,
        );
        let (_, first_data, t_first_rx, _) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first");
        let (_, second_data, t_second_rx, _) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second");
        assert_eq!(first_data, b"edt-15ms");
        assert_eq!(second_data, b"edt-70ms");
        assert!(t_second_rx.saturating_sub(t_first_rx) >= 40_000_000);

        // 5. Coalesced `UDP_GSO` (`submit_send_gso`, 3 x 1000 B) + `SO_TXTIME` (+45 ms) + ECT(1).
        let t_gso = monotonic_now_ns();
        let gso_buf = tx_drv.pool().alloc().expect("alloc gso");
        tx_drv
            .pool()
            .view_mut(gso_buf)
            .expect("view gso")
            .append(&[0xab; 3000])
            .expect("append gso");
        tx_drv
            .submit_send_gso(
                gso_buf,
                3000,
                1000,
                rx4_addr,
                Some(PacingTime::at(t_gso + DurationNs::from_millis(45))),
                EcnCodepoint::Ect1,
            )
            .expect("submit_send_gso");
        let _ = tx_drv.poll_completions(1, &mut cqes).expect("flush gso");
        for ev in cqes.drain(..) {
            if let IoCompletion::TxComplete { result, .. } = ev {
                assert_eq!(result.expect("GSO+TXTIME cqe"), 3000);
            }
        }
        let mut gso_first_delay_ns = 0u64;
        for seg_idx in 0..3 {
            let (is_v4, data, rx_ns, ecn) = rx_events_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("gso seg");
            assert!(is_v4);
            assert_eq!(data.len(), 1000);
            assert_eq!(ecn, EcnCodepoint::Ect1);
            if seg_idx == 0 {
                gso_first_delay_ns = rx_ns.saturating_sub(t_gso.as_nanos());
            }
        }
        assert!(
            gso_first_delay_ns >= 40_000_000,
            "GSO+SO_TXTIME (+45ms) arrived too early: {gso_first_delay_ns} ns"
        );

        // 6. IPv6 `SO_TXTIME` (+45 ms) + `IPV6_TCLASS` ECN ECT(1).
        let mut tx6 = UringDriver::<16, 1500>::bind(IoConfig {
            bind_addr: SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0x77, 0, 0, 0, 0, 0, 1)),
                0,
            ),
            ring_entries: 64,
            rx_ring_depth: 4,
            reuseport: false,
            enable_txtime: true,
            enable_gro: false,
            enable_gso: false,
            enable_sendmsg_zc: true,
            prefer_io_uring: true,
        })
        .expect("bind tx6");
        assert!(tx6.capabilities().so_txtime);
        submit_and_flush_tx(&mut tx6, rx6_addr, b"w6", None, EcnCodepoint::NotEct);
        let (is_v4, w6_data, _, _) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("w6");
        assert!(!is_v4);
        assert_eq!(w6_data, b"w6");

        let t_v6 = monotonic_now_ns();
        submit_and_flush_tx(
            &mut tx6,
            rx6_addr,
            b"v6-paced",
            Some(PacingTime::at(t_v6 + DurationNs::from_millis(45))),
            EcnCodepoint::Ect1,
        );
        let (is_v4, v6_data, t_v6_rx, v6_ecn) = rx_events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("v6-paced");
        assert!(!is_v4);
        assert_eq!(v6_data, b"v6-paced");
        assert_eq!(v6_ecn, EcnCodepoint::Ect1);
        assert!(t_v6_rx.saturating_sub(t_v6.as_nanos()) >= 40_000_000);

        // 7. Confirm kernel `tc -s qdisc show dev veth0` recorded >= 5 `throttled` events.
        let stats = run_cmd("tc", &["-s", "qdisc", "show", "dev", "veth0"]);
        let throttled_count = stats
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find_map(|w| {
                (w[0] == "throttled")
                    .then(|| w[1].parse::<u64>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        assert!(
            throttled_count >= 5,
            "expected kernel fq qdisc to report >= 5 throttled events, stats:\n{stats}"
        );

        let _ = stop_tx.send(());
    });

    tx_thread.join().expect("tx netns thread panicked");
    rx_thread.join().expect("rx netns thread panicked");
}
