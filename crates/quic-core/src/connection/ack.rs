//! ACK processing, RTT estimation updates, ECN-CE accounting, and BBRv3 congestion feedback.

use quic_buf::{DurationNs, InstantNs};

use crate::cc::CongestionController;
use crate::connection::Connection;
use crate::connection::space::SentFrameTag;
use crate::frame::AckFrame;
use crate::multipath::PathId;
use crate::recovery::{AckOutcome, PacketNumberSpace, SentPacket};

#[derive(Clone, Copy)]
struct PathAckSummary {
    path_id: PathId,
    acked_bytes: u64,
    lost_packets: u32,
    lost_bytes: u64,
    largest_acked_pn: Option<u64>,
    delivered_at_send: u64,
    delivered_time_at_send: InstantNs,
}

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize> Connection<MAX_PATHS, MAX_INFLIGHT> {
    pub(super) fn on_ack_init_hs(
        &mut self,
        space: PacketNumberSpace,
        rx_path: PathId,
        now: InstantNs,
        ack: &AckFrame,
    ) {
        let idx = space.index();
        if idx >= 2 {
            return;
        }
        let rtt_snapshot = self
            .paths
            .get(rx_path)
            .or_else(|| self.paths.get(PathId::PRIMARY))
            .map(|p| p.rtt)
            .unwrap_or_default();

        let mut resolved_tags: [(SentFrameTag, bool); 64] =
            [(SentFrameTag::HandshakeDone, false); 64];
        let mut resolved_tag_count = 0usize;

        let mut summaries: [Option<PathAckSummary>; MAX_PATHS] = [None; MAX_PATHS];
        let mut summary_count = 0usize;

        let paths = &mut self.paths;
        let frame_log = &mut self.sent_frames_init_hs[idx];

        let outcome = self.sent_init_hs[idx].on_ack_received_with(
            ack,
            now,
            &rtt_snapshot,
            |pkt, is_acked| {
                if let Some(p) = paths.get_mut(pkt.path_id) {
                    p.bytes_in_flight = p.bytes_in_flight.saturating_sub(u64::from(pkt.sent_bytes));
                    if !is_acked {
                        p.stats.lost_packets += 1;
                    }
                }
                if let Some(rec) = frame_log.take(pkt.packet_number) {
                    rec.for_each(|tag| {
                        if resolved_tag_count < resolved_tags.len() {
                            resolved_tags[resolved_tag_count] = (tag, is_acked);
                            resolved_tag_count += 1;
                        }
                    });
                }
                record_path_summary(&mut summaries, &mut summary_count, pkt, is_acked);
            },
        );

        for &(tag, is_acked) in &resolved_tags[..resolved_tag_count] {
            self.on_sent_frame_resolved(tag, is_acked);
        }

        let ecn_ce_delta = if let Some(ecn) = ack.ecn {
            let delta = ecn.ce.saturating_sub(self.last_peer_ecn_ce_init_hs[idx]);
            self.last_peer_ecn_ce_init_hs[idx] = self.last_peer_ecn_ce_init_hs[idx].max(ecn.ce);
            delta
        } else {
            0
        };

        self.apply_ack_cc_and_rtt(
            space,
            rx_path,
            now,
            ack,
            &outcome,
            &summaries[..summary_count],
            ecn_ce_delta,
        );
    }

    pub(super) fn on_ack_app_path(&mut self, ack_path: PathId, now: InstantNs, ack: &AckFrame) {
        let rtt_snapshot = self
            .paths
            .get(ack_path)
            .or_else(|| self.paths.get(PathId::PRIMARY))
            .map(|p| p.rtt)
            .unwrap_or_default();

        let Some(sp_idx) = self
            .app_spaces
            .iter()
            .position(|s| s.as_ref().is_some_and(|sp| sp.path_id == ack_path))
        else {
            return;
        };

        let mut resolved_tags: [(SentFrameTag, bool); 64] =
            [(SentFrameTag::HandshakeDone, false); 64];
        let mut resolved_tag_count = 0usize;

        let mut summaries: [Option<PathAckSummary>; MAX_PATHS] = [None; MAX_PATHS];
        let mut summary_count = 0usize;

        let paths = &mut self.paths;
        let Some(sp) = self.app_spaces[sp_idx].as_mut() else {
            return;
        };

        let outcome = sp
            .sent
            .on_ack_received_with(ack, now, &rtt_snapshot, |pkt, is_acked| {
                if let Some(p) = paths.get_mut(pkt.path_id) {
                    p.bytes_in_flight = p.bytes_in_flight.saturating_sub(u64::from(pkt.sent_bytes));
                    if !is_acked {
                        p.stats.lost_packets += 1;
                    }
                }
                if let Some(rec) = sp.frames.take(pkt.packet_number) {
                    rec.for_each(|tag| {
                        if resolved_tag_count < resolved_tags.len() {
                            resolved_tags[resolved_tag_count] = (tag, is_acked);
                            resolved_tag_count += 1;
                        }
                    });
                }
                record_path_summary(&mut summaries, &mut summary_count, pkt, is_acked);
            });

        let ecn_ce_delta = if let Some(ecn) = ack.ecn {
            let delta = ecn.ce.saturating_sub(sp.last_peer_ecn_ce);
            sp.last_peer_ecn_ce = sp.last_peer_ecn_ce.max(ecn.ce);
            delta
        } else {
            0
        };

        for &(tag, is_acked) in &resolved_tags[..resolved_tag_count] {
            self.on_sent_frame_resolved(tag, is_acked);
        }

        self.apply_ack_cc_and_rtt(
            PacketNumberSpace::ApplicationData,
            ack_path,
            now,
            ack,
            &outcome,
            &summaries[..summary_count],
            ecn_ce_delta,
        );
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal per-path RTT and congestion accounting helper"
    )]
    fn apply_ack_cc_and_rtt(
        &mut self,
        space: PacketNumberSpace,
        fallback_path: PathId,
        now: InstantNs,
        ack: &AckFrame,
        outcome: &AckOutcome,
        summaries: &[Option<PathAckSummary>],
        ecn_ce_delta: u64,
    ) {
        if let Some(sent_time) = outcome.newly_acked_largest_sent_time {
            let rtt_path = outcome.newly_acked_largest_path.unwrap_or(fallback_path);
            let latest_rtt = now.saturating_duration_since(sent_time);
            let ack_delay = if matches!(space, PacketNumberSpace::ApplicationData) {
                DurationNs::from_micros(ack.ack_delay.saturating_mul(8))
            } else {
                DurationNs::ZERO
            };
            if let Some(p) = self.paths.get_mut(rtt_path) {
                p.rtt
                    .update(latest_rtt, ack_delay, self.state.is_established());
                p.pto_count = 0;
                p.address_validated = true;
            }
        }

        for summary in summaries.iter().flatten() {
            if let Some(p) = self.paths.get_mut(summary.path_id) {
                let rtt_sample = p.rtt.latest_rtt();
                let bif = p.bytes_in_flight;
                if summary.acked_bytes > 0 {
                    p.cc.on_ack(
                        now,
                        summary.acked_bytes,
                        bif,
                        rtt_sample,
                        summary.delivered_at_send,
                        summary.delivered_time_at_send,
                    );
                }
                if summary.lost_packets > 0 {
                    p.cc.on_loss(now, summary.lost_bytes, bif);
                }
                if ecn_ce_delta > 0 && summary.acked_bytes > 0 {
                    p.stats.ecn_ce_events = p.stats.ecn_ce_events.saturating_add(ecn_ce_delta);
                    p.cc.on_ecn_ce(now, ecn_ce_delta, bif);
                }
            }
        }
    }
}

fn record_path_summary<const MAX_PATHS: usize>(
    summaries: &mut [Option<PathAckSummary>; MAX_PATHS],
    summary_count: &mut usize,
    pkt: SentPacket,
    is_acked: bool,
) {
    let entry = if let Some(s) = summaries
        .iter_mut()
        .take(*summary_count)
        .flatten()
        .find(|s| s.path_id == pkt.path_id)
    {
        s
    } else if *summary_count < MAX_PATHS {
        let pos = *summary_count;
        summaries[pos] = Some(PathAckSummary {
            path_id: pkt.path_id,
            acked_bytes: 0,
            lost_packets: 0,
            lost_bytes: 0,
            largest_acked_pn: None,
            delivered_at_send: 0,
            delivered_time_at_send: InstantNs::ZERO,
        });
        *summary_count += 1;
        match summaries[pos].as_mut() {
            Some(s) => s,
            None => return,
        }
    } else {
        return;
    };

    if is_acked {
        entry.acked_bytes = entry.acked_bytes.saturating_add(u64::from(pkt.sent_bytes));
        if entry
            .largest_acked_pn
            .is_none_or(|prev| pkt.packet_number > prev)
        {
            entry.largest_acked_pn = Some(pkt.packet_number);
            entry.delivered_at_send = pkt.delivered_at_send;
            entry.delivered_time_at_send = pkt.delivered_time_at_send;
        }
    } else {
        entry.lost_packets += 1;
        entry.lost_bytes = entry.lost_bytes.saturating_add(u64::from(pkt.sent_bytes));
    }
}
