//! Incremental framing for the UPnP control port. The buffer holds at most
//! one request plus any subsequent bytes returned by the same TCP read.

use super::{MAX_REQUEST_BYTES, find_subslice};

#[derive(Debug)]
pub(super) struct HttpRequest {
    pub method: String,
    pub target: String,
    pub soap_action: String,
    pub body: Vec<u8>,
    pub keep_alive: bool,
    /// Number of bytes consumed on the wire, including any chunk framing.
    pub consumed: usize,
}

impl HttpRequest {
    /// `extra` holds additional header lines, each ending in CRLF. HEAD
    /// announces the length of the corresponding GET and omits the body.
    pub fn response(&self, code: u16, reason: &str, extra: &str, body: &str) -> Vec<u8> {
        let content_type = if body.is_empty() {
            ""
        } else {
            "Content-Type: text/xml; charset=\"utf-8\"\r\n"
        };
        let connection = if self.keep_alive {
            "keep-alive"
        } else {
            "close"
        };
        let mut out = format!(
            "HTTP/1.1 {code} {reason}\r\n\
             {content_type}{extra}Content-Length: {}\r\n\
             Connection: {connection}\r\n\
             Server: pktkit/1.0 UPnP/1.1\r\n\r\n",
            body.len(),
        )
        .into_bytes();
        if self.method != "HEAD" {
            out.extend_from_slice(body.as_bytes());
        }
        out
    }
}

/// Remember scan positions across segments. Header and chunk lines are
/// parsed once even when the peer sends just one byte per segment.
#[derive(Debug, Default)]
pub(super) struct Framing {
    scanned: usize,
    head: Option<(HttpRequest, Body)>,
}

#[derive(Debug)]
enum Body {
    Fixed(std::ops::Range<usize>),
    Chunked(Chunks),
}

impl Framing {
    /// Pass the same growing buffer until a request completes. Then discard
    /// exactly `consumed` bytes and call again for the next pipelined request.
    pub fn poll(&mut self, buf: &[u8]) -> Result<Option<HttpRequest>, ()> {
        let buf = &buf[..buf.len().min(MAX_REQUEST_BYTES)];
        if self.head.is_none() {
            let start = self.scanned.saturating_sub(3);
            let Some(at) = find_subslice(&buf[start..], b"\r\n\r\n") else {
                self.scanned = buf.len();
                return incomplete(buf);
            };
            self.head = Some(parse_head(&buf[..start + at])?);
        }
        let (req, body) = self.head.as_mut().unwrap();
        req.consumed = match body {
            Body::Fixed(range) => {
                let Some(bytes) = buf.get(range.clone()) else {
                    return incomplete(buf);
                };
                req.body.extend_from_slice(bytes);
                range.end
            }
            Body::Chunked(chunks) => {
                let Some(end) = chunks.poll(buf, &mut req.body)? else {
                    return incomplete(buf);
                };
                end
            }
        };
        self.scanned = 0;
        Ok(self.head.take().map(|(req, _)| req))
    }
}

fn incomplete(buf: &[u8]) -> Result<Option<HttpRequest>, ()> {
    if buf.len() == MAX_REQUEST_BYTES {
        Err(())
    } else {
        Ok(None)
    }
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn field(line: &str) -> Result<(&str, &str), ()> {
    let (name, value) = line.split_once(':').ok_or(())?;
    if !token(name) || value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
        return Err(());
    }
    Ok((name, value.trim_matches([' ', '\t'])))
}

fn parse_head(head: &[u8]) -> Result<(HttpRequest, Body), ()> {
    let mut lines = std::str::from_utf8(head).map_err(|_| ())?.split("\r\n");
    let mut line = lines.next().ok_or(())?.split(' ');
    let method = line.next().ok_or(())?;
    let target = line.next().ok_or(())?;
    let http11 = match line.next() {
        Some("HTTP/1.1") => true,
        Some("HTTP/1.0") => false,
        _ => return Err(()),
    };
    if !token(method)
        || target.is_empty()
        || target.bytes().any(|b| b.is_ascii_control())
        || line.next().is_some()
    {
        return Err(());
    }
    let mut length = None;
    let mut chunked = false;
    let mut close = false;
    let mut persist = http11;
    let mut soap_action = String::new();
    for line in lines {
        let (name, value) = field(line)?;
        if name.eq_ignore_ascii_case("content-length") {
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let len = value.parse::<usize>().map_err(|_| ())?;
            if length.is_some_and(|previous| previous != len) {
                return Err(());
            }
            length = Some(len);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // No other transfer codings are implemented. Never accept two
            // competing ways to delimit the same message (RFC 9112 §6.3).
            if !http11 || chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(());
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("connection") {
            for option in value.split(',').map(str::trim) {
                close |= option.eq_ignore_ascii_case("close");
                persist |= option.eq_ignore_ascii_case("keep-alive");
            }
        } else if name.eq_ignore_ascii_case("soapaction") {
            soap_action = value.to_string();
        }
    }
    let start = head.len() + 4;
    let body = if chunked {
        if length.is_some() {
            return Err(());
        }
        Body::Chunked(Chunks {
            cursor: start,
            scanned: start,
            state: ChunkState::Size,
        })
    } else {
        let end = start.checked_add(length.unwrap_or(0)).ok_or(())?;
        if end > MAX_REQUEST_BYTES {
            return Err(());
        }
        Body::Fixed(start..end)
    };
    Ok((
        HttpRequest {
            method: method.to_string(),
            target: target.to_string(),
            soap_action,
            body: Vec::new(),
            keep_alive: persist && !close,
            consumed: 0,
        },
        body,
    ))
}

#[derive(Debug)]
struct Chunks {
    cursor: usize,
    scanned: usize,
    state: ChunkState,
}

#[derive(Debug)]
enum ChunkState {
    Size,
    Data(usize),
    Trailers,
}

impl Chunks {
    /// The cursor and end offsets include the request headers so the
    /// 64 KiB cap also covers chunk metadata, extensions and trailers.
    fn poll(&mut self, buf: &[u8], body: &mut Vec<u8>) -> Result<Option<usize>, ()> {
        loop {
            if let ChunkState::Data(end) = self.state {
                let Some(crlf) = buf.get(end..end + 2) else {
                    return Ok(None);
                };
                if crlf != b"\r\n" {
                    return Err(());
                }
                body.extend_from_slice(&buf[self.cursor..end]);
                self.cursor = end + 2;
                self.state = ChunkState::Size;
            }
            let from = self.cursor.max(self.scanned.saturating_sub(1));
            let Some(at) = find_subslice(&buf[from..], b"\r\n") else {
                self.scanned = buf.len();
                return Ok(None);
            };
            let line = std::str::from_utf8(&buf[self.cursor..from + at]).map_err(|_| ())?;
            self.cursor = from + at + 2;
            if matches!(self.state, ChunkState::Trailers) {
                if line.is_empty() {
                    return Ok(Some(self.cursor));
                }
                // Ignore trailers. Never let them change message framing,
                // persistence, or the SOAP action selected by the headers.
                let (name, _) = field(line)?;
                if [
                    "content-length",
                    "transfer-encoding",
                    "connection",
                    "soapaction",
                ]
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key))
                {
                    return Err(());
                }
                continue;
            }
            // Extensions have no meaning to this endpoint.
            if line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
                return Err(());
            }
            let size = line
                .split_once(';')
                .map_or(line, |(n, _)| n.trim_end_matches([' ', '\t']));
            if !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(());
            }
            let n = usize::from_str_radix(size, 16).map_err(|_| ())?;
            self.state = if n == 0 {
                ChunkState::Trailers
            } else {
                let end = self
                    .cursor
                    .checked_add(n)
                    .filter(|&end| end <= MAX_REQUEST_BYTES - 2)
                    .ok_or(())?;
                ChunkState::Data(end)
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_request_can_split_at_every_byte_and_preserves_the_next_request() {
        let first = b"POST /ctl HTTP/1.1\r\nTransfer-Encoding: Chunked\r\nSOAPAction: test\r\n\r\n\
            3;tag=42\r\nabc\r\nA\r\n0123456789\r\n0\r\nX-End: yes\r\n\r\n";
        let next = b"GET /path HTTP/1.1\r\nConnection: close\r\n\r\n";
        let mut parser = Framing::default();
        for n in 0..first.len() {
            assert!(parser.poll(&first[..n]).unwrap().is_none(), "{n}");
        }
        let bytes = [&first[..], &next[..]].concat();
        let req = parser.poll(&bytes).unwrap().unwrap();
        assert_eq!(req.body, b"abc0123456789");
        assert_eq!(req.soap_action, "test");
        assert!(req.keep_alive);
        assert_eq!(req.consumed, first.len());
        let req = parser.poll(&bytes[req.consumed..]).unwrap().unwrap();
        assert_eq!(req.target, "/path");
        assert!(!req.keep_alive);
    }

    #[test]
    fn persistence_respects_protocol_version_and_close_wins() {
        for (version, connection, keep_alive) in [
            ("1.0", "", false),
            ("1.0", "keep-alive", true),
            ("1.1", "", true),
            ("1.1", "Keep-Alive, CLOSE", false),
        ] {
            let wire = format!("GET / HTTP/{version}\r\nConnection: {connection}\r\n\r\n");
            let req = Framing::default().poll(wire.as_bytes()).unwrap().unwrap();
            assert_eq!(req.keep_alive, keep_alive);
        }
    }

    #[test]
    fn malformed_or_ambiguous_framing_is_rejected() {
        for suffix in [
            "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            "Transfer-Encoding: gzip, chunked\r\n\r\n",
            "Content-Length: +1\r\n\r\na",
            "Content-Length : 4\r\n\r\ntest",
            "Transfer-Encoding: chunked\r\n\r\n+2\r\nab\r\n0\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n5\r\nhelloXX",
            "Transfer-Encoding: chunked\r\n\r\nZZ\r\n",
            "Transfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n",
            "Transfer-Encoding: chunked\r\n\r\n10000\r\n",
            "Transfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 5\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n0\r\nSOAPAction: test\r\n\r\n",
        ] {
            let wire = format!("POST / HTTP/1.1\r\n{suffix}");
            assert!(
                Framing::default().poll(wire.as_bytes()).is_err(),
                "{suffix:?}"
            );
        }
    }

    #[test]
    fn size_limit_applies_to_one_complete_request_including_framing() {
        let mut valid = b"GET / HTTP/1.1\r\nX-Test: ".to_vec();
        valid.resize(MAX_REQUEST_BYTES - 4, b'a');
        valid.extend_from_slice(b"\r\n\r\nGET / HTTP/1.1\r\n\r\n");
        let req = Framing::default().poll(&valid).unwrap().unwrap();
        assert_eq!(req.consumed, MAX_REQUEST_BYTES);
        let mut oversized =
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: ".to_vec();
        oversized.resize(MAX_REQUEST_BYTES - 3, b'a');
        oversized.extend_from_slice(b"\r\n\r\n");
        assert!(Framing::default().poll(&oversized).is_err());
    }
}
