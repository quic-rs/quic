//! Optional conversions between [`Header`] slices and the standard [`http`] crate types.

use alloc::string::String;
use alloc::vec::Vec;

use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};

use crate::conn::Header;
use crate::error::{H3Error, H3ErrorCode};

/// Converts an [`http::Request`] into an HTTP/3 [`Header`] list with RFC 9114 pseudo-headers.
///
/// # Errors
///
/// Returns [`H3Error::Protocol`] if the request URI lacks required components.
pub fn headers_from_http_request<B>(req: &Request<B>) -> Result<Vec<Header>, H3Error> {
    let mut out = Vec::with_capacity(req.headers().len() + 4);
    out.push(Header::new(b":method", req.method().as_str().as_bytes()));
    let scheme = req.uri().scheme_str().unwrap_or("https");
    out.push(Header::new(b":scheme", scheme.as_bytes()));
    if let Some(auth) = req.uri().authority() {
        out.push(Header::new(b":authority", auth.as_str().as_bytes()));
    } else if let Some(host) = req.headers().get(http::header::HOST) {
        out.push(Header::new(b":authority", host.as_bytes()));
    }
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    out.push(Header::new(b":path", path.as_bytes()));

    for (name, value) in req.headers() {
        if name == http::header::HOST {
            continue;
        }
        out.push(Header::new(name.as_str().as_bytes(), value.as_bytes()));
    }
    Ok(out)
}

/// Converts a decoded HTTP/3 [`Header`] slice into an [`http::Request<()>`].
///
/// # Errors
///
/// Returns [`H3Error::Protocol`] if required pseudo-headers are missing or malformed.
pub fn http_request_from_headers(headers: &[Header]) -> Result<Request<()>, H3Error> {
    let mut method: Option<Method> = None;
    let mut scheme: Option<&str> = None;
    let mut authority: Option<&str> = None;
    let mut path: Option<&str> = None;
    let mut regular = HeaderMap::new();

    for h in headers {
        if h.name.starts_with(b":") {
            let val = core::str::from_utf8(&h.value)
                .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?;
            match h.name.as_slice() {
                b":method" => {
                    method = Some(
                        Method::from_bytes(&h.value)
                            .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?,
                    );
                }
                b":scheme" => scheme = Some(val),
                b":authority" => authority = Some(val),
                b":path" => path = Some(val),
                _ => {}
            }
        } else {
            let name = HeaderName::from_bytes(&h.name)
                .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?;
            let val = HeaderValue::from_bytes(&h.value)
                .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?;
            regular.append(name, val);
        }
    }

    let method = method.ok_or(H3Error::Protocol(H3ErrorCode::MessageError))?;
    let uri_str = match (scheme, authority, path) {
        (Some(s), Some(a), Some(p)) => alloc::format!("{s}://{a}{p}"),
        (_, _, Some(p)) => String::from(p),
        _ => return Err(H3Error::Protocol(H3ErrorCode::MessageError)),
    };
    let uri: Uri = uri_str
        .parse()
        .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?;

    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(map) = builder.headers_mut() {
        *map = regular;
    }
    builder
        .body(())
        .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))
}

/// Converts an [`http::Response`] into an HTTP/3 [`Header`] list with `:status`.
#[must_use]
pub fn headers_from_http_response<B>(resp: &Response<B>) -> Vec<Header> {
    let mut out = Vec::with_capacity(resp.headers().len() + 1);
    out.push(Header::new(b":status", resp.status().as_str().as_bytes()));
    for (name, value) in resp.headers() {
        out.push(Header::new(name.as_str().as_bytes(), value.as_bytes()));
    }
    out
}

/// Converts a decoded HTTP/3 [`Header`] slice into an [`http::Response<()>`].
///
/// # Errors
///
/// Returns [`H3Error::Protocol`] if `:status` is missing or any header is invalid.
pub fn http_response_from_headers(headers: &[Header]) -> Result<Response<()>, H3Error> {
    let mut status: Option<StatusCode> = None;
    let mut regular = HeaderMap::new();

    for h in headers {
        if h.name.as_slice() == b":status" {
            status = Some(
                StatusCode::from_bytes(&h.value)
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?,
            );
        } else if !h.name.starts_with(b":") {
            let name = HeaderName::from_bytes(&h.name)
                .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?;
            let val = HeaderValue::from_bytes(&h.value)
                .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?;
            regular.append(name, val);
        }
    }

    let status = status.ok_or(H3Error::Protocol(H3ErrorCode::MessageError))?;
    let mut builder = Response::builder().status(status);
    if let Some(map) = builder.headers_mut() {
        *map = regular;
    }
    builder
        .body(())
        .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))
}

/// Converts an HTTP/3 [`Header`] slice (e.g. trailers) into an [`http::HeaderMap`].
///
/// # Errors
///
/// Returns [`H3Error::Protocol`] if any header name or value is invalid.
pub fn header_map_from_headers(headers: &[Header]) -> Result<HeaderMap, H3Error> {
    let mut map = HeaderMap::with_capacity(headers.len());
    for h in headers {
        if h.name.starts_with(b":") {
            continue;
        }
        let name = HeaderName::from_bytes(&h.name)
            .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?;
        let val = HeaderValue::from_bytes(&h.value)
            .map_err(|_| H3Error::Protocol(H3ErrorCode::MessageError))?;
        map.append(name, val);
    }
    Ok(map)
}

/// Converts an [`http::HeaderMap`] (e.g. trailers) into a `Vec<Header>`.
#[must_use]
pub fn headers_from_header_map(map: &HeaderMap) -> Vec<Header> {
    map.iter()
        .map(|(k, v)| Header::new(k.as_str().as_bytes(), v.as_bytes()))
        .collect()
}
