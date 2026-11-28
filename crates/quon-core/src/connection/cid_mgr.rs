//! RFC 9000 §5.1 / §19.15–19.16 Connection ID issuance, retirement, rotation, and stateless reset tracking.

use crate::cid::ConnectionId;
use crate::error::CoreError;
use crate::packet_special::detect_stateless_reset;

/// Maximum tracked peer/local CIDs in compact `#![no_std]` fixed arrays.
const MAX_TRACKED_CIDS: usize = 4;

/// Maximum number of simultaneously active peer stateless reset tokens tracked per [`Connection`](super::Connection)
/// (the initial transport-parameter token plus up to `MAX_TRACKED_CIDS` `NEW_CONNECTION_ID` tokens).
pub const MAX_PEER_RESET_TOKENS: usize = MAX_TRACKED_CIDS + 1;

#[derive(Debug, Clone, Copy)]
struct PeerCidEntry {
    sequence: u64,
    cid: ConnectionId,
    reset_token: [u8; 16],
    retired: bool,
}

#[derive(Debug, Clone, Copy)]
struct LocalCidEntry {
    sequence: u64,
    retire_prior_to: u64,
    cid: ConnectionId,
    reset_token: [u8; 16],
    pending_send: bool,
    retired: bool,
}

/// Compact `#![no_std]` Connection ID lifecycle manager.
#[derive(Debug, Clone, Copy)]
pub(super) struct CidManager {
    peer_cids: [Option<PeerCidEntry>; MAX_TRACKED_CIDS],
    local_cids: [Option<LocalCidEntry>; MAX_TRACKED_CIDS],
    pending_retire: [Option<u64>; MAX_TRACKED_CIDS],
    initial_peer_reset_token: Option<[u8; 16]>,
    seq0_retired: bool,
    active_peer_seq: u64,
    peer_retire_prior_to: u64,
    next_local_seq: u64,
}

impl CidManager {
    #[must_use]
    pub(super) const fn new(initial_local_cid: ConnectionId) -> Self {
        let mut local_cids = [None; MAX_TRACKED_CIDS];
        local_cids[0] = Some(LocalCidEntry {
            sequence: 0,
            retire_prior_to: 0,
            cid: initial_local_cid,
            reset_token: [0u8; 16],
            pending_send: false,
            retired: false,
        });
        Self {
            peer_cids: [None; MAX_TRACKED_CIDS],
            local_cids,
            pending_retire: [None; MAX_TRACKED_CIDS],
            initial_peer_reset_token: None,
            seq0_retired: false,
            active_peer_seq: 0,
            peer_retire_prior_to: 0,
            next_local_seq: 1,
        }
    }

    pub(super) fn set_initial_peer_reset_token(&mut self, token: Option<[u8; 16]>) {
        self.initial_peer_reset_token = token;
    }

    /// Processes an incoming RFC 9000 §19.15 `NEW_CONNECTION_ID` frame.
    ///
    /// Returns `Ok(Some(new_seq))` if the active `remote_cid` had to rotate due to `retire_prior_to`.
    pub(super) fn on_new_connection_id(
        &mut self,
        sequence: u64,
        retire_prior_to: u64,
        cid: ConnectionId,
        reset_token: [u8; 16],
        active_cid_limit: u64,
        active_remote_cid: &mut ConnectionId,
    ) -> Result<Option<u64>, CoreError> {
        if cid.is_empty() || retire_prior_to > sequence {
            return Err(CoreError::InvalidFrame);
        }

        // Duplicate sequence check: identical entry is idempotent, conflicting entry is a protocol error.
        for entry in self.peer_cids.iter().flatten() {
            if entry.sequence == sequence {
                if entry.cid == cid && entry.reset_token == reset_token {
                    return Ok(None);
                }
                return Err(CoreError::InvalidFrame);
            }
        }

        if retire_prior_to > self.peer_retire_prior_to {
            self.peer_retire_prior_to = retire_prior_to;
        }

        // If the newly received CID is already below retire_prior_to, retire it immediately.
        if sequence < self.peer_retire_prior_to {
            self.queue_retire(sequence);
            return Ok(None);
        }

        // Retire any tracked peer CIDs strictly below `peer_retire_prior_to`.
        let mut active_was_retired = self.active_peer_seq < self.peer_retire_prior_to;
        if self.peer_retire_prior_to > 0 && !self.seq0_retired {
            self.seq0_retired = true;
            self.queue_retire(0);
        }
        let mut to_retire = [None; MAX_TRACKED_CIDS];
        let mut to_retire_count = 0usize;
        for slot in &mut self.peer_cids {
            if let Some(entry) = slot
                && !entry.retired
                && entry.sequence < self.peer_retire_prior_to
            {
                entry.retired = true;
                if to_retire_count < to_retire.len() {
                    to_retire[to_retire_count] = Some(entry.sequence);
                    to_retire_count += 1;
                }
                if entry.sequence == self.active_peer_seq {
                    active_was_retired = true;
                }
            }
        }
        for seq in to_retire[..to_retire_count].iter().flatten().copied() {
            self.queue_retire(seq);
        }

        // Count active peer CIDs (including seq 0 if not yet retired).
        let seq0_active = u64::from(!self.seq0_retired && !active_remote_cid.is_empty());
        let active_tracked = self
            .peer_cids
            .iter()
            .flatten()
            .filter(|e| !e.retired)
            .count() as u64;
        if seq0_active + active_tracked + 1 > active_cid_limit.max(2) {
            return Err(CoreError::CapacityExceeded);
        }

        // Insert into an empty or retired slot.
        let target_idx = self
            .peer_cids
            .iter()
            .position(Option::is_none)
            .or_else(|| {
                self.peer_cids
                    .iter()
                    .position(|s| s.is_some_and(|e| e.retired))
            })
            .ok_or(CoreError::CapacityExceeded)?;
        self.peer_cids[target_idx] = Some(PeerCidEntry {
            sequence,
            cid,
            reset_token,
            retired: false,
        });

        if active_was_retired {
            *active_remote_cid = cid;
            self.active_peer_seq = sequence;
            return Ok(Some(sequence));
        }

        Ok(None)
    }

    /// Processes an incoming RFC 9000 §19.16 `RETIRE_CONNECTION_ID` frame.
    pub(super) fn on_retire_connection_id(
        &mut self,
        sequence: u64,
    ) -> Result<Option<ConnectionId>, CoreError> {
        if sequence >= self.next_local_seq {
            return Err(CoreError::InvalidFrame);
        }
        for slot in &mut self.local_cids {
            if let Some(entry) = slot
                && entry.sequence == sequence
            {
                if entry.retired {
                    return Ok(None);
                }
                entry.retired = true;
                entry.pending_send = false;
                return Ok(Some(entry.cid));
            }
        }
        Ok(None)
    }

    /// Issues a new local CID and queues `NEW_CONNECTION_ID` transmission.
    pub(super) fn issue_local_cid(
        &mut self,
        cid: ConnectionId,
        reset_token: [u8; 16],
        retire_prior_to: u64,
    ) -> Result<u64, CoreError> {
        if cid.is_empty() {
            return Err(CoreError::InvalidCidLength);
        }
        let seq = self.next_local_seq;
        if retire_prior_to > seq {
            return Err(CoreError::InvalidFrame);
        }
        let idx = self
            .local_cids
            .iter()
            .position(Option::is_none)
            .or_else(|| {
                self.local_cids
                    .iter()
                    .position(|s| s.is_some_and(|e| e.retired))
            })
            .ok_or(CoreError::CapacityExceeded)?;
        self.local_cids[idx] = Some(LocalCidEntry {
            sequence: seq,
            retire_prior_to,
            cid,
            reset_token,
            pending_send: true,
            retired: false,
        });
        self.next_local_seq = seq.saturating_add(1);
        Ok(seq)
    }

    /// Rotates the active remote Destination Connection ID to the next unused peer-issued CID
    /// and queues `RETIRE_CONNECTION_ID` for the previous CID.
    pub(super) fn rotate_peer_cid(
        &mut self,
        active_remote_cid: &mut ConnectionId,
    ) -> Result<(u64, ConnectionId), CoreError> {
        let mut candidate: Option<(u64, ConnectionId)> = None;
        for entry in self.peer_cids.iter().flatten() {
            if !entry.retired && entry.sequence != self.active_peer_seq {
                match candidate {
                    None => candidate = Some((entry.sequence, entry.cid)),
                    Some((best_seq, _)) if entry.sequence < best_seq => {
                        candidate = Some((entry.sequence, entry.cid));
                    }
                    _ => {}
                }
            }
        }
        let (new_seq, new_cid) = candidate.ok_or(CoreError::CapacityExceeded)?;
        let prev_seq = self.active_peer_seq;
        if prev_seq == 0 {
            self.seq0_retired = true;
        }
        for entry in self.peer_cids.iter_mut().flatten() {
            if entry.sequence == prev_seq {
                entry.retired = true;
            }
        }
        self.queue_retire(prev_seq);
        self.active_peer_seq = new_seq;
        *active_remote_cid = new_cid;
        Ok((new_seq, new_cid))
    }

    /// Pops the next queued local `NEW_CONNECTION_ID` to transmit.
    pub(super) fn take_pending_new_cid(&mut self) -> Option<(u64, u64, ConnectionId, [u8; 16])> {
        for entry in self.local_cids.iter_mut().flatten() {
            if entry.pending_send && !entry.retired {
                entry.pending_send = false;
                return Some((
                    entry.sequence,
                    entry.retire_prior_to,
                    entry.cid,
                    entry.reset_token,
                ));
            }
        }
        None
    }

    /// Re-queues a lost `NEW_CONNECTION_ID` frame for retransmission.
    pub(super) fn requeue_new_cid(&mut self, sequence: u64) {
        for entry in self.local_cids.iter_mut().flatten() {
            if entry.sequence == sequence && !entry.retired {
                entry.pending_send = true;
                break;
            }
        }
    }

    /// Pops the next queued `RETIRE_CONNECTION_ID` sequence number to transmit.
    pub(super) fn take_pending_retire_cid(&mut self) -> Option<u64> {
        for slot in &mut self.pending_retire {
            if let Some(seq) = slot.take() {
                return Some(seq);
            }
        }
        None
    }

    /// Re-queues a lost `RETIRE_CONNECTION_ID` frame for retransmission.
    pub(super) fn requeue_retire_cid(&mut self, sequence: u64) {
        self.queue_retire(sequence);
    }

    /// Copies all active (non-retired) peer stateless reset tokens into `out`, returning the count.
    #[must_use]
    pub(super) fn active_peer_reset_tokens(&self, out: &mut [[u8; 16]]) -> usize {
        let mut count = 0usize;
        if !self.seq0_retired
            && let Some(t) = self.initial_peer_reset_token
            && count < out.len()
        {
            out[count] = t;
            count += 1;
        }
        for entry in self.peer_cids.iter().flatten() {
            if !entry.retired && count < out.len() {
                out[count] = entry.reset_token;
                count += 1;
            }
        }
        count
    }

    /// Constant-time RFC 9000 §10.3 Stateless Reset check against all known peer reset tokens.
    #[must_use]
    pub(super) fn matches_stateless_reset(&self, datagram: &[u8]) -> bool {
        let mut tokens = [[0u8; 16]; MAX_PEER_RESET_TOKENS];
        let count = self.active_peer_reset_tokens(&mut tokens);
        if count == 0 {
            return false;
        }
        detect_stateless_reset(datagram, &tokens[..count])
    }

    fn queue_retire(&mut self, sequence: u64) {
        if self.pending_retire.contains(&Some(sequence)) {
            return;
        }
        for slot in &mut self.pending_retire {
            if slot.is_none() {
                *slot = Some(sequence);
                return;
            }
        }
    }
}
