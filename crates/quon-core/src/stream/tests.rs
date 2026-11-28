use super::*;
use crate::error::CoreError;

#[test]
fn send_buf_sack_and_selective_loss_retransmission() {
    let mut sb: SendStreamBuf<64, 8> = SendStreamBuf::new();
    let data: [u8; 40] = core::array::from_fn(|i| i as u8);
    assert_eq!(sb.write(&data, true).expect("write"), 40);

    let mut chunk = [0u8; 10];
    assert_eq!(sb.next_chunk(10, 100, &mut chunk), Some((0, 10, false)));
    assert_eq!(&chunk, &data[0..10]);
    assert_eq!(sb.next_chunk(10, 100, &mut chunk), Some((10, 10, false)));
    assert_eq!(sb.next_chunk(10, 100, &mut chunk), Some((20, 10, false)));
    assert_eq!(sb.next_chunk(10, 100, &mut chunk), Some((30, 10, true)));
    assert_eq!(sb.next_chunk(10, 100, &mut chunk), None);

    // ACK [0..10) and [20..30), lose [10..20) and [30..40)+FIN.
    sb.on_ack(0, 10, false);
    sb.on_ack(20, 10, false);
    assert_eq!(sb.acked_offset(), 10);

    sb.on_loss(10, 10, false);
    sb.on_loss(30, 10, true);

    assert_eq!(sb.next_chunk(10, 100, &mut chunk), Some((10, 10, false)));
    assert_eq!(&chunk, &data[10..20]);
    assert_eq!(sb.next_chunk(10, 100, &mut chunk), Some((30, 10, true)));
    assert_eq!(&chunk, &data[30..40]);

    sb.on_ack(10, 10, false);
    assert_eq!(sb.acked_offset(), 30);
    sb.on_ack(30, 10, true);
    assert_eq!(sb.acked_offset(), 40);
    assert!(sb.is_all_acked());
}

#[test]
fn recv_buf_out_of_order_overlap_and_wraparound() {
    let mut rb: RecvStreamBuf<32, 8> = RecvStreamBuf::new();
    // Deliver out-of-order: [10..20), then [20..25)+FIN, then [0..12) overlapping.
    assert_eq!(rb.on_frame(10, b"0123456789", false, 32).expect("f1"), 20);
    assert_eq!(rb.contiguous_readable_len(), 0);
    assert_eq!(rb.on_frame(20, b"ABCDE", true, 32).expect("f2"), 5);
    assert_eq!(rb.on_frame(0, b"abcdefghij01", false, 32).expect("f3"), 0);
    assert_eq!(rb.contiguous_readable_len(), 25);

    let mut out = [0u8; 32];
    let (n, fin) = rb.read(&mut out);
    assert_eq!(n, 25);
    assert!(fin);
    assert_eq!(&out[..n], b"abcdefghij0123456789ABCDE");
}

#[test]
fn recv_buf_enforces_flow_control_and_final_size() {
    let mut rb: RecvStreamBuf<32, 8> = RecvStreamBuf::new();
    assert_eq!(
        rb.on_frame(20, b"12345", false, 24),
        Err(CoreError::FlowControlError)
    );
    assert_eq!(rb.on_frame(0, b"hello", true, 32), Ok(5));
    assert_eq!(
        rb.on_frame(0, b"hello!", false, 32),
        Err(CoreError::FinalSizeError)
    );
    assert_eq!(
        rb.on_frame(0, b"hell", true, 32),
        Err(CoreError::FinalSizeError)
    );
}

#[test]
fn sliding_window_transfers_multiples_of_buffer_capacity() {
    let mut sb: SendStreamBuf<32, 8> = SendStreamBuf::new();
    let mut rb: RecvStreamBuf<32, 8> = RecvStreamBuf::new();
    let mut max_data = 32u64;
    let payload: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));

    let mut written = 0usize;
    let mut received = [0u8; 128];
    let mut recvd_len = 0usize;
    let mut wire = [0u8; 16];

    while recvd_len < payload.len() {
        if written < payload.len() {
            let n = sb.write(&payload[written..], true).expect("sliding write");
            written += n;
        }
        if let Some((off, len, fin)) = sb.next_chunk(13, max_data, &mut wire) {
            let _ = rb
                .on_frame(off, &wire[..len], fin, max_data)
                .expect("rx frame");
            sb.on_ack(off, len, fin);
        }
        let (r, _fin) = rb.read(&mut received[recvd_len..]);
        recvd_len += r;
        max_data = rb.read_offset() + 32;
    }
    assert_eq!(received, payload);
    assert!(sb.is_all_acked());
    assert!(rb.is_read_complete());
}
