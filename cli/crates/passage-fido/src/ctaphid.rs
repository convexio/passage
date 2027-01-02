//! CTAPHID transport framing and channel state machine (FIDO CTAP §11.2.9).

use std::collections::HashSet;

pub const HID_PACKET_SIZE: usize = 64;
pub const CID_BROADCAST: u32 = 0xFFFF_FFFF;
pub const MAX_PAYLOAD_LEN: usize = 7609;

// CTAPHID commands (without bit 7 TYPE_INIT).
pub const CMD_PING: u8 = 0x01;
pub const CMD_INIT: u8 = 0x06;
pub const CMD_CBOR: u8 = 0x10;
pub const CMD_CANCEL: u8 = 0x11;
pub const CMD_ERROR: u8 = 0x3F;
pub const CMD_KEEPALIVE: u8 = 0x3B;

const TYPE_INIT: u8 = 0x80;

// CTAPHID capabilities.
pub const CAP_CBOR: u8 = 0x04;
pub const CAP_NMSG: u8 = 0x08;

// CTAPHID error codes.
pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_PAR: u8 = 0x02;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_MSG_TIMEOUT: u8 = 0x05;
pub const ERR_CHANNEL_BUSY: u8 = 0x06;
pub const ERR_INVALID_CHANNEL: u8 = 0x0B;

// Keepalive status bytes.
pub const KEEPALIVE_PROCESSING: u8 = 0x01;
pub const KEEPALIVE_UPNEEDED: u8 = 0x02;

/// Complete reassembled CTAPHID request message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtapHidMessage {
    pub cid: u32,
    pub cmd: u8,
    pub payload: Vec<u8>,
}

/// Action produced by feeding one 64-byte HID OUT packet into [`CtapHidState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HidAction {
    /// Need more continuation packets before the message is complete.
    NeedMore,
    /// Immediate response packets to send back (e.g. `INIT`, `PING`, `ERROR`).
    Reply(Vec<[u8; HID_PACKET_SIZE]>),
    /// A complete `CTAPHID_CBOR` request is ready for CTAP2 dispatch.
    CborRequest { cid: u32, payload: Vec<u8> },
    /// Host cancelled an in-flight transaction on `cid`.
    Cancel { cid: u32 },
}

#[derive(Debug)]
struct PendingRx {
    cid: u32,
    cmd: u8,
    expected_len: usize,
    next_seq: u8,
    buf: Vec<u8>,
}

/// Pure CTAPHID state machine: manages channel allocation and multi-packet reassembly.
#[derive(Debug)]
pub struct CtapHidState {
    next_cid: u32,
    allocated_cids: HashSet<u32>,
    pending: Option<PendingRx>,
}

impl Default for CtapHidState {
    fn default() -> Self {
        Self::new()
    }
}

impl CtapHidState {
    pub fn new() -> Self {
        Self { next_cid: 1, allocated_cids: HashSet::new(), pending: None }
    }

    /// Feeds one 64-byte CTAPHID OUT packet into the state machine.
    pub fn feed_packet(&mut self, packet: &[u8; HID_PACKET_SIZE]) -> HidAction {
        let cid = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        let is_init_pkt = (packet[4] & TYPE_INIT) != 0;

        if cid == 0 {
            return HidAction::Reply(encode_error(cid, ERR_INVALID_CHANNEL));
        }

        if is_init_pkt {
            let cmd = packet[4] & !TYPE_INIT;
            let bcnt = u16::from_be_bytes([packet[5], packet[6]]) as usize;

            // CTAPHID_INIT is always allowed (on broadcast or an existing CID to resync).
            if cmd == CMD_INIT {
                if bcnt != 8 {
                    return HidAction::Reply(encode_error(cid, ERR_INVALID_LEN));
                }
                if self.pending.as_ref().is_some_and(|p| p.cid == cid) {
                    self.pending = None;
                }
                let nonce = &packet[7..15];
                let assigned_cid = if cid == CID_BROADCAST { self.allocate_cid() } else { cid };
                self.allocated_cids.insert(assigned_cid);
                let mut payload = Vec::with_capacity(17);
                payload.extend_from_slice(nonce);
                payload.extend_from_slice(&assigned_cid.to_be_bytes());
                payload.push(2); // CTAPHID protocol version 2
                payload.push(0); // Major device version
                payload.push(3); // Minor device version
                payload.push(1); // Build device version
                payload.push(CAP_CBOR | CAP_NMSG);
                return HidAction::Reply(encode_message(cid, CMD_INIT, &payload));
            }

            if cid == CID_BROADCAST || !self.allocated_cids.contains(&cid) {
                return HidAction::Reply(encode_error(cid, ERR_INVALID_CHANNEL));
            }

            if cmd == CMD_CANCEL {
                if self.pending.as_ref().is_some_and(|p| p.cid == cid) {
                    self.pending = None;
                }
                return HidAction::Cancel { cid };
            }

            if let Some(ref p) = self.pending {
                if p.cid != cid {
                    return HidAction::Reply(encode_error(cid, ERR_CHANNEL_BUSY));
                }
                // New init packet on the same channel resets incomplete transaction.
                self.pending = None;
            }

            if bcnt > MAX_PAYLOAD_LEN {
                return HidAction::Reply(encode_error(cid, ERR_INVALID_LEN));
            }

            let take = bcnt.min(HID_PACKET_SIZE - 7);
            let mut buf = Vec::with_capacity(bcnt);
            buf.extend_from_slice(&packet[7..7 + take]);

            if buf.len() == bcnt {
                return self.finish_message(cid, cmd, buf);
            }

            self.pending = Some(PendingRx { cid, cmd, expected_len: bcnt, next_seq: 0, buf });
            HidAction::NeedMore
        } else {
            let seq = packet[4];
            let Some(ref mut pending) = self.pending else {
                // Stray continuation packet: ignore per CTAPHID spec.
                return HidAction::NeedMore;
            };
            if pending.cid != cid {
                return HidAction::Reply(encode_error(cid, ERR_CHANNEL_BUSY));
            }
            if seq != pending.next_seq {
                self.pending = None;
                return HidAction::Reply(encode_error(cid, ERR_INVALID_SEQ));
            }
            let remaining = pending.expected_len - pending.buf.len();
            let take = remaining.min(HID_PACKET_SIZE - 5);
            pending.buf.extend_from_slice(&packet[5..5 + take]);
            pending.next_seq = pending.next_seq.wrapping_add(1);

            if pending.buf.len() >= pending.expected_len {
                let done = self.pending.take().unwrap();
                return self.finish_message(done.cid, done.cmd, done.buf);
            }
            HidAction::NeedMore
        }
    }

    fn finish_message(&mut self, cid: u32, cmd: u8, payload: Vec<u8>) -> HidAction {
        match cmd {
            CMD_PING => HidAction::Reply(encode_message(cid, CMD_PING, &payload)),
            CMD_CBOR => HidAction::CborRequest { cid, payload },
            _ => HidAction::Reply(encode_error(cid, ERR_INVALID_CMD)),
        }
    }

    fn allocate_cid(&mut self) -> u32 {
        loop {
            let cid = self.next_cid;
            self.next_cid = self.next_cid.wrapping_add(1);
            if cid != 0 && cid != CID_BROADCAST && !self.allocated_cids.contains(&cid) {
                return cid;
            }
        }
    }
}

/// Encodes a CTAPHID message into one or more zero-padded 64-byte HID IN packets.
pub fn encode_message(cid: u32, cmd: u8, payload: &[u8]) -> Vec<[u8; HID_PACKET_SIZE]> {
    let mut packets = Vec::new();
    let total_len = payload.len().min(u16::MAX as usize);
    let mut init = [0u8; HID_PACKET_SIZE];
    init[0..4].copy_from_slice(&cid.to_be_bytes());
    init[4] = TYPE_INIT | (cmd & !TYPE_INIT);
    init[5..7].copy_from_slice(&(total_len as u16).to_be_bytes());
    let first_take = total_len.min(HID_PACKET_SIZE - 7);
    init[7..7 + first_take].copy_from_slice(&payload[..first_take]);
    packets.push(init);

    let mut offset = first_take;
    let mut seq: u8 = 0;
    while offset < total_len {
        let mut cont = [0u8; HID_PACKET_SIZE];
        cont[0..4].copy_from_slice(&cid.to_be_bytes());
        cont[4] = seq & 0x7F;
        let take = (total_len - offset).min(HID_PACKET_SIZE - 5);
        cont[5..5 + take].copy_from_slice(&payload[offset..offset + take]);
        packets.push(cont);
        offset += take;
        seq = seq.wrapping_add(1);
    }
    packets
}

/// Encodes a single `CTAPHID_ERROR` packet.
pub fn encode_error(cid: u32, err: u8) -> Vec<[u8; HID_PACKET_SIZE]> {
    encode_message(cid, CMD_ERROR, &[err])
}

/// Encodes a single `CTAPHID_KEEPALIVE` packet (`KEEPALIVE_PROCESSING` or `KEEPALIVE_UPNEEDED`).
pub fn encode_keepalive(cid: u32, status: u8) -> [u8; HID_PACKET_SIZE] {
    encode_message(cid, CMD_KEEPALIVE, &[status])[0]
}
