//! Sans-I/O HTTP/3 (RFC 9114), QPACK (RFC 9204), HTTP Datagrams (RFC 9297), and
//! HTTP Capsules built directly on top of [`quon-core`](quon_core).
//!
//! Strictly `#![no_std]` (requiring `alloc`) with zero `unsafe` code and zero external
//! transport-glue shims.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod conn;
pub mod error;
pub mod frame;
#[cfg(feature = "http")]
pub mod http_conv;
pub mod priority;
pub mod qpack;

pub use conn::{H3Connection, H3Event, Header};
pub use error::{H3Error, H3ErrorCode};
pub use frame::{
    Capsule, H3Frame, H3Settings, STREAM_TYPE_CONTROL, STREAM_TYPE_PUSH, STREAM_TYPE_QPACK_DECODER,
    STREAM_TYPE_QPACK_ENCODER, STREAM_TYPE_WEBTRANSPORT_UNI, WT_BIDI_SIGNAL, decode_h3_datagram,
    encode_h3_datagram,
};
#[cfg(feature = "http")]
pub use http_conv::{
    header_map_from_headers, headers_from_header_map, headers_from_http_request,
    headers_from_http_response, http_request_from_headers, http_response_from_headers,
};
pub use priority::{DEFAULT_URGENCY, MAX_URGENCY, Priority};
pub use qpack::{QpackDecodeOutcome, QpackDecoder, QpackDynamicTable, QpackEncoder};
