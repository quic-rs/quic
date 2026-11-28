//! RFC 9002 loss-detection timers, PTO expiration, reliable retransmission, and automatic
//! multipath path failover.

use quon_buf::InstantNs;

use crate::cc::CongestionController;
use crate::connection::space::SentFrameTag;
use crate::connection::{Connection, ConnectionEvent};
use crate::multipath::{PathId, PathState};
use crate::recovery::{PacketNumberSpace, RttEstimator, SentPacket};
use crate::state::{ConnectionState, Role};
use crate::varint::VarInt;

#[derive(Clone, Copy)]
struct PathLossSummary {
    path_id: PathId,
    lost_packets: u32,
    lost_bytes: u64,
}

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize, C: CongestionController>
    Connection<MAX_PATHS, MAX_INFLIGHT, C>
{
    fn init_hs_timer_rtt_and_path(
        &self,
        space: PacketNumberSpace,
    ) -> Option<(PathId, RttEstimator, u32)> {
        let idx = space.index();
        let pid = self.sent_init_hs[idx]
            .latest_ack_eliciting_path()
            .unwrap_or_else(|| self.fallback_tx_path());
        if let Some(p) = self.paths.get(pid) {
            return Some((p.id, p.rtt, p.pto_count));
        }
        self.paths.iter().next().map(|p| (p.id, p.rtt, p.pto_count))
    }

    /// Returns the earliest timestamp when [`Connection::on_timeout`] should next be invoked.
    #[must_use]
    pub fn next_timeout(&self) -> Option<InstantNs> {
        match self.state {
            ConnectionState::Closing { drain_until, .. }
            | ConnectionState::Draining { drain_until } => return Some(drain_until),
            ConnectionState::Closed => return None,
            _ => {}
        }

        let mut earliest: Option<InstantNs> = None;

        for space in [PacketNumberSpace::Initial, PacketNumberSpace::Handshake] {
            let Some((_, rtt, pto_count)) = self.init_hs_timer_rtt_and_path(space) else {
                continue;
            };
            let tracker = &self.sent_init_hs[space.index()];
            if let Some(t) = tracker.next_timer(&rtt, pto_count, false) {
                earliest = Some(earliest.map_or(t, |e| e.min(t)));
            }
        }

        let include_max_ack_delay = self.state.is_established();
        for sp in self.app_spaces.iter().flatten() {
            let Some(p) = self.paths.get(sp.path_id) else {
                continue;
            };
            if p.state.is_abandoned() {
                continue;
            }
            if let Some(t) = sp
                .sent
                .next_timer(&p.rtt, p.pto_count, include_max_ack_delay)
            {
                earliest = Some(earliest.map_or(t, |e| e.min(t)));
            }
        }

        if let Some(ack_dl) = self.ack_freq.ack_deadline {
            earliest = Some(earliest.map_or(ack_dl, |e| e.min(ack_dl)));
        }

        earliest
    }

    /// Processes loss detection, PTO expiration, reliable retransmission, multipath path
    /// failover, and drain completion at `now`.
    pub fn on_timeout(&mut self, now: InstantNs) {
        if self.state.poll_drain(now) {
            self.pending_closed = Some(VarInt::ZERO);
            return;
        }
        if let Some(ack_dl) = self.ack_freq.ack_deadline
            && now >= ack_dl
        {
            self.ack_freq.immediate_ack_due = true;
            self.ack_freq.ack_deadline = None;
        }
        if self.state.is_closed() {
            return;
        }

        // 1. Initial and Handshake spaces.
        for space in [PacketNumberSpace::Initial, PacketNumberSpace::Handshake] {
            let idx = space.index();
            let Some((timer_path, rtt_snapshot, pto_count)) =
                self.init_hs_timer_rtt_and_path(space)
            else {
                continue;
            };

            if let Some(lt) = self.sent_init_hs[idx].loss_time()
                && now >= lt
            {
                let mut resolved: [SentFrameTag; 64] = [SentFrameTag::HandshakeDone; 64];
                let mut resolved_count = 0usize;
                let mut losses: [Option<PathLossSummary>; MAX_PATHS] = [None; MAX_PATHS];
                let mut loss_count = 0usize;

                let paths = &mut self.paths;
                let frame_log = &mut self.sent_frames_init_hs[idx];
                self.sent_init_hs[idx].detect_lost_packets_with(now, &rtt_snapshot, |pkt| {
                    if let Some(p) = paths.get_mut(pkt.path_id) {
                        p.bytes_in_flight =
                            p.bytes_in_flight.saturating_sub(u64::from(pkt.sent_bytes));
                        p.stats.lost_packets += 1;
                    }
                    if let Some(rec) = frame_log.take(pkt.packet_number) {
                        rec.for_each(|tag| {
                            if resolved_count < resolved.len() {
                                resolved[resolved_count] = tag;
                                resolved_count += 1;
                            }
                        });
                    }
                    record_loss_summary(&mut losses, &mut loss_count, pkt);
                });

                for &tag in &resolved[..resolved_count] {
                    self.on_sent_frame_resolved(tag, false);
                }
                self.apply_loss_summaries(&losses[..loss_count], now);
                continue;
            }

            if let Some(pto_t) = self.sent_init_hs[idx].next_timer(&rtt_snapshot, pto_count, false)
                && now >= pto_t
            {
                self.pto_probe_init_hs[idx] = true;
                self.crypto_streams.requeue_unacked_for_pto(idx);
                if let Some(p) = self.paths.get_mut(timer_path) {
                    p.pto_count = p.pto_count.saturating_add(1);
                }
            }
        }

        // 2. Per-path 1-RTT ApplicationData spaces (`draft-ietf-quic-multipath`).
        let include_max_ack_delay = self.state.is_established();
        let mut failover_paths: [Option<PathId>; MAX_PATHS] = [None; MAX_PATHS];
        let mut failover_count = 0usize;

        for sp_idx in 0..MAX_PATHS {
            let Some(pid) = self.app_spaces[sp_idx].as_ref().map(|sp| sp.path_id) else {
                continue;
            };
            let Some((rtt_snapshot, pto_count, is_abandoned)) = self
                .paths
                .get(pid)
                .map(|p| (p.rtt, p.pto_count, p.state.is_abandoned()))
            else {
                continue;
            };
            if is_abandoned {
                continue;
            }

            let loss_due = self.app_spaces[sp_idx]
                .as_ref()
                .and_then(|sp| sp.sent.loss_time())
                .is_some_and(|lt| now >= lt);

            if loss_due {
                let mut resolved: [SentFrameTag; 64] = [SentFrameTag::HandshakeDone; 64];
                let mut resolved_count = 0usize;
                let mut losses: [Option<PathLossSummary>; MAX_PATHS] = [None; MAX_PATHS];
                let mut loss_count = 0usize;

                let inflight_probe = self.pmtud.inflight_probe_pn();
                let mut probe_lost: Option<(u64, u16)> = None;
                let mut pmtud_lost: [(u64, u16); 64] = [(0, 0); 64];
                let mut pmtud_lost_count = 0usize;

                let paths = &mut self.paths;
                let streams = &mut self.streams;
                if let Some(sp) = self.app_spaces[sp_idx].as_mut() {
                    sp.sent.detect_lost_packets_with(now, &rtt_snapshot, |pkt| {
                        let is_probe = inflight_probe == Some(pkt.packet_number);
                        if is_probe {
                            probe_lost = Some((pkt.packet_number, pkt.sent_bytes as u16));
                        } else if pmtud_lost_count < pmtud_lost.len() {
                            pmtud_lost[pmtud_lost_count] =
                                (pkt.packet_number, pkt.sent_bytes as u16);
                            pmtud_lost_count += 1;
                        }
                        if let Some(p) = paths.get_mut(pkt.path_id) {
                            p.bytes_in_flight =
                                p.bytes_in_flight.saturating_sub(u64::from(pkt.sent_bytes));
                            if !is_probe {
                                p.stats.lost_packets += 1;
                            }
                        }
                        if let Some(rec) = sp.frames.take(pkt.packet_number) {
                            rec.for_each(|tag| match tag {
                                SentFrameTag::Stream {
                                    stream_id,
                                    offset,
                                    len,
                                    fin,
                                } => {
                                    streams
                                        .resolve_stream_frame(stream_id, offset, len, fin, false);
                                }
                                other => {
                                    if resolved_count < resolved.len() {
                                        resolved[resolved_count] = other;
                                        resolved_count += 1;
                                    }
                                }
                            });
                        }
                        if !is_probe {
                            record_loss_summary(&mut losses, &mut loss_count, pkt);
                        }
                    });
                }

                if let Some((pn, sent_bytes)) = probe_lost {
                    let _ = self.pmtud.on_packet_lost(pn, sent_bytes, now);
                }
                self.metrics.packets_lost = self
                    .metrics
                    .packets_lost
                    .saturating_add(pmtud_lost_count as u64);
                for &(pn, sent_bytes) in &pmtud_lost[..pmtud_lost_count] {
                    self.record_qlog(crate::qlog::QlogEvent::PacketLost {
                        time: now,
                        space: PacketNumberSpace::ApplicationData,
                        path_id: pid,
                        pn,
                    });
                    if let Some(new_mtu) = self.pmtud.on_packet_lost(pn, sent_bytes, now) {
                        self.metrics.current_mtu = new_mtu;
                        self.config.max_datagram_size = usize::from(new_mtu);
                        self.record_qlog(crate::qlog::QlogEvent::PmtudUpdated {
                            time: now,
                            mtu: new_mtu,
                        });
                    }
                }

                for &tag in &resolved[..resolved_count] {
                    self.on_sent_frame_resolved(tag, false);
                }
                self.apply_loss_summaries(&losses[..loss_count], now);
                continue;
            }

            let pto_due = self.app_spaces[sp_idx]
                .as_ref()
                .and_then(|sp| {
                    sp.sent
                        .next_timer(&rtt_snapshot, pto_count, include_max_ack_delay)
                })
                .is_some_and(|t| now >= t);

            if pto_due {
                if let Some(sp) = self.app_spaces[sp_idx].as_mut() {
                    sp.pto_probe = true;
                }
                // Requeue unacked HANDSHAKE_DONE and stream data on tail-loss PTO.
                if matches!(self.config.role, Role::Server)
                    && self.state == ConnectionState::Established
                    && !self.handshake_done_acked
                {
                    self.handshake_done_pending = true;
                }
                for st in self.streams.iter_mut().flatten() {
                    st.send.requeue_unacked_for_pto();
                }

                let mut trigger_failover = false;
                if let Some(p) = self.paths.get_mut(pid) {
                    p.pto_count = p.pto_count.saturating_add(1);
                    if matches!(p.state, PathState::Active)
                        && p.pto_count >= self.config.failover_pto_threshold
                    {
                        trigger_failover = true;
                    }
                }
                if trigger_failover && failover_count < MAX_PATHS {
                    failover_paths[failover_count] = Some(pid);
                    failover_count += 1;
                }
            }
        }

        // 3. Execute automatic multipath failover for failed paths when a backup path exists.
        for failed_pid in failover_paths[..failover_count].iter().flatten().copied() {
            let has_backup = self
                .paths
                .iter()
                .any(|p| p.id != failed_pid && p.state.is_validated());
            if has_backup {
                let err_code = VarInt::from(0x01u8);
                if let Some(failed) = self.paths.get_mut(failed_pid) {
                    failed.abandon(err_code);
                }
                // Requeue any unacked frames from the abandoned path's tracker so they move
                // immediately onto the promoted backup path. Resolve `STREAM` frames inline so
                // high-inflight coalesced packets never overflow the fixed control-tag buffer.
                let mut rescued: [SentFrameTag; 64] = [SentFrameTag::HandshakeDone; 64];
                let mut rescued_count = 0usize;
                if let Some(sp) = self
                    .app_spaces
                    .iter_mut()
                    .flatten()
                    .find(|sp| sp.path_id == failed_pid)
                {
                    let paths = &mut self.paths;
                    let streams = &mut self.streams;
                    sp.sent.discard_all_with(|pkt| {
                        if let Some(p) = paths.get_mut(pkt.path_id) {
                            p.bytes_in_flight =
                                p.bytes_in_flight.saturating_sub(u64::from(pkt.sent_bytes));
                        }
                        if let Some(rec) = sp.frames.take(pkt.packet_number) {
                            rec.for_each(|tag| match tag {
                                SentFrameTag::Stream {
                                    stream_id,
                                    offset,
                                    len,
                                    fin,
                                } => {
                                    streams
                                        .resolve_stream_frame(stream_id, offset, len, fin, false);
                                }
                                other => {
                                    if rescued_count < rescued.len() {
                                        rescued[rescued_count] = other;
                                        rescued_count += 1;
                                    }
                                }
                            });
                        }
                    });
                    sp.pto_probe = false;
                }
                for &tag in &rescued[..rescued_count] {
                    self.on_sent_frame_resolved(tag, false);
                }

                let _ = self.path_abandons.push((failed_pid, err_code));
                let _ = self.push_discrete_event(ConnectionEvent::PathAbandoned {
                    path_id: failed_pid,
                    error_code: err_code,
                });
                if !self
                    .paths
                    .iter()
                    .any(|p| matches!(p.state, PathState::Active))
                {
                    let best_standby = self
                        .paths
                        .iter()
                        .filter(|p| matches!(p.state, PathState::Standby))
                        .min_by_key(|p| p.rtt.smoothed_rtt())
                        .map(|p| p.id);
                    if let Some(spid) = best_standby
                        && let Some(sp) = self.paths.get_mut(spid)
                    {
                        let _ = sp.mark_active();
                    }
                }
            }
        }
    }

    fn apply_loss_summaries(&mut self, summaries: &[Option<PathLossSummary>], now: InstantNs) {
        for summary in summaries.iter().flatten() {
            if summary.lost_packets > 0
                && let Some(p) = self.paths.get_mut(summary.path_id)
            {
                let bif = p.bytes_in_flight;
                p.cc.on_loss(now, summary.lost_bytes, bif);
            }
        }
    }
}

fn record_loss_summary<const MAX_PATHS: usize>(
    losses: &mut [Option<PathLossSummary>; MAX_PATHS],
    loss_count: &mut usize,
    pkt: SentPacket,
) {
    if let Some(entry) = losses
        .iter_mut()
        .take(*loss_count)
        .flatten()
        .find(|s| s.path_id == pkt.path_id)
    {
        entry.lost_packets += 1;
        entry.lost_bytes = entry.lost_bytes.saturating_add(u64::from(pkt.sent_bytes));
    } else if *loss_count < MAX_PATHS {
        losses[*loss_count] = Some(PathLossSummary {
            path_id: pkt.path_id,
            lost_packets: 1,
            lost_bytes: u64::from(pkt.sent_bytes),
        });
        *loss_count += 1;
    }
}
