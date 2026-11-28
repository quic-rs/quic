use super::*;
use crate::error::CoreError;
use crate::state::{Role, StreamDirection};
use crate::varint::{BufReader, BufWriter};

#[test]
fn frame_roundtrip_all_core_and_multipath_types() {
    let sid = StreamId::new(Role::Client, StreamDirection::Bidirectional, 3).expect("sid");
    let cid = ConnectionId::try_from_slice(&[0xde, 0xad, 0xbe, 0xef]).expect("cid");

    let mut ack = AckFrame::single_range(
        10,
        15,
        25,
        Some(EcnCounts {
            ect0: 5,
            ect1: 1,
            ce: 2,
        }),
    );
    ack.ranges[1] = AckRange { start: 2, end: 7 };
    ack.range_count = 2;

    let frames = [
        Frame::Ping,
        Frame::Ack(ack),
        Frame::Crypto {
            offset: 0,
            data: b"tls-client-hello",
        },
        Frame::NewToken(b"addr-val-token"),
        Frame::Stream {
            stream_id: sid,
            offset: 64,
            fin: true,
            data: b"stream-data",
        },
        Frame::DataBlocked(VarInt::from(65_536u32)),
        Frame::StreamDataBlocked {
            stream_id: sid,
            max_stream_data: VarInt::from(16_384u32),
        },
        Frame::StreamsBlocked {
            bidirectional: true,
            max_streams: VarInt::from(4u8),
        },
        Frame::StreamsBlocked {
            bidirectional: false,
            max_streams: VarInt::from(2u8),
        },
        Frame::PathChallenge([1, 2, 3, 4, 5, 6, 7, 8]),
        Frame::PathResponse([8, 7, 6, 5, 4, 3, 2, 1]),
        Frame::Datagram { data: b"hft-tick" },
        Frame::NewConnectionId {
            sequence: VarInt::from(2u8),
            retire_prior_to: VarInt::from(1u8),
            cid,
            reset_token: [0xaa; 16],
        },
        Frame::PathAbandon {
            path_id: VarInt::from(1u8),
            error_code: VarInt::from(0u8),
        },
        Frame::PathStatusBackup {
            path_id: VarInt::from(2u8),
            sequence: VarInt::from(1u8),
        },
        Frame::PathStatusAvailable {
            path_id: VarInt::from(2u8),
            sequence: VarInt::from(2u8),
        },
        Frame::HandshakeDone,
        Frame::ConnectionClose {
            error_code: VarInt::from(0u8),
            frame_type: Some(VarInt::from(0x06u8)),
            reason: b"bye",
        },
    ];

    let mut buf = [0u8; 512];
    let mut w = BufWriter::new(&mut buf);
    for f in &frames {
        f.encode(&mut w).expect("encode frame");
    }
    let written = w.written();

    let mut r = BufReader::new(&buf[..written]);
    for expected in &frames {
        let decoded = Frame::decode(&mut r).expect("decode frame");
        assert_eq!(&decoded, expected);
    }
    assert!(r.is_empty());
}

#[test]
fn blocked_and_new_token_validation_rules() {
    // Empty NEW_TOKEN is forbidden on both encode and decode (RFC 9000 §19.7).
    let mut buf = [0u8; 32];
    let mut w = BufWriter::new(&mut buf);
    assert_eq!(
        Frame::NewToken(&[]).encode(&mut w),
        Err(CoreError::InvalidFrame)
    );
    let mut r = BufReader::new(&[0x07, 0x00]);
    assert_eq!(Frame::decode(&mut r), Err(CoreError::InvalidFrame));

    // STREAMS_BLOCKED & MAX_STREAMS > 2^60 are forbidden on both encode and decode (RFC 9000 §19.11/§19.14).
    let over_limit = VarInt::try_from_u64((1u64 << 60) + 1).expect("varint");
    for bidi in [true, false] {
        let mut w_enc = BufWriter::new(&mut buf);
        assert_eq!(
            Frame::MaxStreams {
                bidirectional: bidi,
                max_streams: over_limit,
            }
            .encode(&mut w_enc),
            Err(CoreError::InvalidFrame)
        );
        assert_eq!(
            Frame::StreamsBlocked {
                bidirectional: bidi,
                max_streams: over_limit,
            }
            .encode(&mut w_enc),
            Err(CoreError::InvalidFrame)
        );
    }
    for ty in [FRAME_STREAMS_BLOCKED_BIDI, FRAME_STREAMS_BLOCKED_UNI] {
        let mut w2 = BufWriter::new(&mut buf);
        w2.write_u8(ty as u8).expect("ty");
        w2.write_varint(over_limit).expect("over");
        let n = w2.written();
        let mut r2 = BufReader::new(&buf[..n]);
        assert_eq!(Frame::decode(&mut r2), Err(CoreError::InvalidFrame));
    }

    // All blocked frames and NEW_TOKEN are ACK-eliciting per RFC 9002 §2.
    assert!(Frame::NewToken(b"tok").is_ack_eliciting());
    assert!(Frame::DataBlocked(VarInt::ZERO).is_ack_eliciting());
    assert!(
        Frame::StreamDataBlocked {
            stream_id: StreamId::from_varint(VarInt::ZERO),
            max_stream_data: VarInt::ZERO,
        }
        .is_ack_eliciting()
    );
    assert!(
        Frame::StreamsBlocked {
            bidirectional: true,
            max_streams: VarInt::ZERO,
        }
        .is_ack_eliciting()
    );
}
