//! Plain HTTP/1.1 over a unix socket, one request per connection, and Go's ServeMux routing rules (Go 1.22 patterns:
//! "METHOD /path/{wildcard}", GET also answering HEAD, 405 with Allow for a path that exists under another method, 404
//! "404 page not found" otherwise, a path that is not clean redirected). Requests are small JSON documents; anything
//! larger than the header limit or slower than the header timeout is refused, as Go's server does.

use std::cell::Cell;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub const MAX_HEADER_BYTES: usize = 1 << 20;
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the body of a request may take to come, and the answer to be taken; a file has the time of a slow disk besides.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(60);
const SLOWEST: u64 = 256 << 10;

/// The two of them.
#[derive(Clone, Copy)]
pub struct Times {
    pub head: Duration,
    pub body: Duration,
}

impl Times {
    pub const USUAL: Times = Times { head: HEADER_TIMEOUT, body: BODY_TIMEOUT };
}

/// A connection that ends at a time, however slowly the other side goes on: a byte now and then does not keep it (LIM-61).
pub struct Until<'a> {
    s: &'a UnixStream,
    by: Cell<Instant>,
}

impl<'a> Until<'a> {
    pub fn new(s: &'a UnixStream, within: Duration) -> Until<'a> {
        Until { s, by: Cell::new(Instant::now() + within) }
    }
    /// The next part has this long from now on.
    pub fn next(&self, within: Duration) {
        self.by.set(Instant::now() + within);
    }
    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.by.get().saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(Some(left))
        }
    }
}

impl Read for &Until<'_> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.s.set_read_timeout(self.left()?)?;
        (&*self.s).read(b)
    }
}

impl Write for &Until<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        // (in pieces: the kernel counts the time anew for each buffer that one write fills)
        self.s.set_write_timeout(self.left()?)?;
        (&*self.s).write(&b[..b.len().min(8 << 10)])
    }
    fn flush(&mut self) -> io::Result<()> {
        (&*self.s).flush()
    }
}
/// The cap on a request body the handlers read (Go: http.MaxBytesReader(64 KiB) in wrap); one byte more is kept to see
/// that it was larger.
pub const MAX_BODY: usize = 64 << 10;
/// The one larger body: a run with a bundle on the agent socket (`POST /v1/runs`), whose profile may take up to
/// runs::MAX_BUNDLE_CEILING (1 MiB), sent as base64 (4/3 of it) with the rest of the request (LIM-29).
pub const RUN_BODY: usize = 1536 << 10;

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    /// the path as sent (escaped)
    pub raw_path: String,
    pub body: Vec<u8>,
    /// the body was longer than its cap (only the first cap + 1 bytes are kept)
    pub body_too_large: bool,
    /// the body cap it was read with (0: MAX_BODY; RUN_BODY for a run on the agent socket)
    pub cap: usize,
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Body,
    /// The connection stays open after the body, and this lives as long as whoever asked is there.
    pub stays: Option<Stays>,
}

/// Asked again and again while a connection stays open: what is new to send (nothing: empty), or None to end it. And once with `true` when it
/// ends, whoever ended it: the last to be sent.
pub type Stays = Box<dyn FnMut(bool) -> Option<String> + Send>;

impl Response {
    /// How long whoever asked may take to read it, when a short one has the time `short`.
    pub fn time(&self, short: Duration) -> Duration {
        match self.body {
            Body::Bytes(_) => short,
            Body::File(_, n, _) => short + Duration::from_secs(n / SLOWEST),
        }
    }
}

pub enum Body {
    Bytes(Vec<u8>),
    /// a file streamed after the headers (exchange take), with its length and what is let go of once it is sent
    File(std::fs::File, u64, Box<dyn std::any::Any + Send>),
}

impl Response {
    pub fn json(status: u16, body: String) -> Response {
        Response {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Body::Bytes(format!("{body}\n").into_bytes()),
            stays: None,
        }
    }
    pub fn text(status: u16, body: &str) -> Response {
        Response {
            status,
            headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into()), ("X-Content-Type-Options".into(), "nosniff".into())],
            body: Body::Bytes(body.as_bytes().to_vec()),
            stays: None,
        }
    }
    pub fn header(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(h, _)| h.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
    }
    pub fn bytes(&self) -> &[u8] {
        match &self.body {
            Body::Bytes(b) => b,
            Body::File(..) => &[],
        }
    }
}

pub fn status_text(s: u16) -> &'static str {
    match s {
        200 => "OK",
        202 => "Accepted",
        301 => "Moved Permanently",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Request Entity Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// Why a request could not be read: the status to answer (or none: the connection just ends).
pub enum ReadErr {
    Status(u16, &'static str),
    Closed,
}

/// Reads one request from a stream (headers within MAX_HEADER_BYTES; a Content-Length or chunked body).
pub fn read_request<R: Read>(r: R) -> Result<Request, ReadErr> {
    read_request_capped(r, &|_, _| MAX_BODY)
}

/// As `read_request`, with the body cap for each request (`cap`: from its method and path as sent).
pub fn read_request_capped<R: Read>(r: R, cap: &dyn Fn(&str, &str) -> usize) -> Result<Request, ReadErr> {
    let mut br = BufReader::with_capacity(8192, r);
    let mut head_bytes = 0usize;
    let mut line = Vec::new();
    let mut read_line = |br: &mut BufReader<R>, line: &mut Vec<u8>| -> Result<(), ReadErr> {
        line.clear();
        let n = br
            .by_ref()
            .take((MAX_HEADER_BYTES - head_bytes.min(MAX_HEADER_BYTES)) as u64 + 1)
            .read_until(b'\n', line)
            .map_err(|_| ReadErr::Closed)?;
        head_bytes += n;
        if n == 0 {
            return Err(ReadErr::Closed);
        }
        if head_bytes > MAX_HEADER_BYTES || !line.ends_with(b"\n") {
            return Err(ReadErr::Status(431, "431 Request Header Fields Too Large"));
        }
        while line.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
            line.pop();
        }
        Ok(())
    };
    // Go skips empty lines before the request line? No: it refuses them; a client never sends one
    read_line(&mut br, &mut line)?;
    let first = String::from_utf8_lossy(&line).into_owned();
    let mut parts = first.splitn(3, ' ');
    let (method, target, proto) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if method.is_empty() || target.is_empty() || !proto.starts_with("HTTP/1.") {
        return Err(ReadErr::Status(400, "400 Bad Request"));
    }
    let raw_path = target.split('?').next().unwrap_or("").to_string();
    if !raw_path.starts_with('/') {
        return Err(ReadErr::Status(400, "400 Bad Request"));
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        read_line(&mut br, &mut line)?;
        if line.is_empty() {
            break;
        }
        let l = String::from_utf8_lossy(&line);
        let Some((k, v)) = l.split_once(':') else { return Err(ReadErr::Status(400, "400 Bad Request")) };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            match v.parse::<usize>() {
                Ok(n) if content_length.is_none_or(|c| c == n) => content_length = Some(n),
                _ => return Err(ReadErr::Status(400, "400 Bad Request")),
            }
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            if v.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err(ReadErr::Status(501, "501 Not Implemented"));
            }
        }
    }
    let limit = cap(method, &raw_path);
    let mut req = Request { method: method.to_string(), raw_path, body: Vec::new(), body_too_large: false, cap: limit };
    let keep = limit + 1;
    if chunked {
        loop {
            read_line(&mut br, &mut line).map_err(|_| ReadErr::Closed)?;
            let sz = String::from_utf8_lossy(&line);
            let sz = sz.split(';').next().unwrap_or("").trim().to_string();
            let n = usize::from_str_radix(&sz, 16).map_err(|_| ReadErr::Status(400, "400 Bad Request"))?;
            if n == 0 {
                // trailers end with an empty line
                loop {
                    read_line(&mut br, &mut line).map_err(|_| ReadErr::Closed)?;
                    if line.is_empty() {
                        break;
                    }
                }
                break;
            }
            let mut chunk = vec![0u8; n.min(keep)];
            br.read_exact(&mut chunk).map_err(|_| ReadErr::Closed)?;
            if n > chunk.len() {
                io::copy(&mut br.by_ref().take((n - chunk.len()) as u64), &mut io::sink()).map_err(|_| ReadErr::Closed)?;
            }
            let room = keep.saturating_sub(req.body.len());
            req.body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if req.body.len() >= keep || n > room {
                req.body_too_large = true;
            }
            let mut crlf = [0u8; 2];
            br.read_exact(&mut crlf).map_err(|_| ReadErr::Closed)?;
        }
    } else if let Some(n) = content_length {
        let take = n.min(keep);
        req.body = vec![0u8; take];
        br.read_exact(&mut req.body).map_err(|_| ReadErr::Closed)?;
        req.body_too_large = n > limit;
    }
    req.body_too_large = req.body_too_large || req.body.len() > limit;
    Ok(req)
}

/// Writes a response (Connection: close; the date as Go writes it).
pub fn write_response<W: Write>(mut w: W, req_method: &str, resp: Response) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, status_text(resp.status));
    for (k, v) in &resp.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    let len = match &resp.body {
        Body::Bytes(b) => b.len() as u64,
        Body::File(_, n, _) => *n,
    };
    if resp.stays.is_none() && resp.header("Content-Length").is_none() {
        head.push_str(&format!("Content-Length: {len}\r\n"));
    }
    head.push_str(&format!("Date: {}\r\nConnection: close\r\n\r\n", http_date()));
    w.write_all(head.as_bytes())?;
    if req_method == "HEAD" {
        return w.flush();
    }
    match resp.body {
        Body::Bytes(b) => w.write_all(&b)?,
        Body::File(mut f, n, _until_sent) => {
            io::copy(&mut (&mut f).take(n), &mut w)?;
        }
    }
    w.flush()
}

fn http_date() -> String {
    let t = crate::gotime::Time::now().utc();
    let (y, mo, d, h, mi, s) = t.civil();
    let days = t.unix().div_euclid(86_400);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(mo as usize).saturating_sub(1).min(11)];
    format!("{wd}, {d:02} {mon} {y} {h:02}:{mi:02}:{s:02} GMT")
}

// ---- routing ----

/// One route: method, pattern ("/v1/quarantine/{id}/raise") and what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route<R: Copy> {
    pub method: &'static str,
    pub pattern: &'static str,
    pub id: R,
}

/// Go's cleanPath: path.Clean, keeping a trailing slash.
pub fn clean_path(p: &str) -> String {
    if p.is_empty() {
        return "/".into();
    }
    let p2 = if p.starts_with('/') { p.to_string() } else { format!("/{p}") };
    let mut np = crate::sys::clean(&p2);
    if p.ends_with('/') && np != "/" {
        np.push('/');
    }
    np
}

/// Go's url.PathUnescape for one segment ("%2F" becomes "/"); a bad escape makes the segment unmatchable (None).
pub fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(crate::gotext::lossy_owned(out))
}

fn match_pattern(pattern: &str, segs: &[&str]) -> Option<Vec<(String, String)>> {
    let ps: Vec<&str> = pattern.trim_start_matches('/').split('/').collect();
    if ps.len() != segs.len() {
        return None;
    }
    let mut vals = vec![];
    for (p, s) in ps.iter().zip(segs) {
        if let Some(name) = p.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
            if s.is_empty() {
                return None;
            }
            vals.push((name.to_string(), unescape(s)?));
        } else if unescape(s).as_deref() != Some(*p) {
            return None;
        }
    }
    Some(vals)
}

pub enum Matched<R: Copy> {
    Route(R, Vec<(String, String)>),
    /// the path exists under other methods: 405 with this Allow list
    MethodNotAllowed(String),
    NotFound,
    Redirect(String),
}

/// Go's ServeMux choice for `method` and the escaped `raw_path` among `routes`.
pub fn route<R: Copy>(routes: &[Route<R>], method: &str, raw_path: &str) -> Matched<R> {
    let clean = clean_path(raw_path);
    if clean != raw_path {
        return Matched::Redirect(clean);
    }
    let segs: Vec<&str> = raw_path.trim_start_matches('/').split('/').collect();
    // the most specific match: a literal segment beats a wildcard (no two Limbo patterns overlap otherwise)
    let mut best: Option<(usize, R, Vec<(String, String)>)> = None;
    let mut allow: Vec<&str> = vec![];
    for r in routes {
        let Some(vals) = match_pattern(r.pattern, &segs) else { continue };
        let ok = r.method == method || (r.method == "GET" && method == "HEAD");
        if !ok {
            allow.push(r.method);
            if r.method == "GET" {
                allow.push("HEAD");
            }
            continue;
        }
        let literal = r.pattern.split('/').filter(|p| !p.starts_with('{')).count();
        if best.as_ref().is_none_or(|b| literal > b.0) {
            best = Some((literal, r.id, vals));
        }
    }
    match best {
        Some((_, id, vals)) => Matched::Route(id, vals),
        None if !allow.is_empty() => {
            allow.sort();
            allow.dedup();
            Matched::MethodNotAllowed(allow.join(", "))
        }
        None => Matched::NotFound,
    }
}

/// A redirect as Go's http.Redirect writes it.
pub fn redirect(method: &str, to: &str) -> Response {
    let mut r = Response { status: 307, headers: vec![("Location".into(), to.to_string())], body: Body::Bytes(Vec::new()), stays: None };
    if method == "GET" || method == "HEAD" {
        r.headers.insert(0, ("Content-Type".into(), "text/html; charset=utf-8".into()));
        r.body = Body::Bytes(format!("<a href=\"{}\">Temporary Redirect</a>.\n\n", html_escape(to)).into_bytes());
    }
    r
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&#34;").replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_has_the_time_of_a_slow_disk() {
        let short = Duration::from_secs(60);
        let of = |n: u64| {
            Response {
                status: 200,
                headers: vec![],
                body: Body::File(std::fs::File::open("/dev/null").unwrap(), n, Box::new(())),
                stays: None,
            }
            .time(short)
        };
        assert_eq!([of(0), of(SLOWEST - 1), of(100 * SLOWEST)].map(|d| d.as_secs()), [60, 60, 160]);
        assert_eq!(Response::json(200, String::new()).time(short), short);
        // a time that is over is told as one
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!((&mut &Until::new(&a, Duration::ZERO)).read(&mut [0]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// LIM-61: a time for the whole of it: whoever sends a byte now and then, or takes the answer so, does not keep the connection.
    #[test]
    fn a_connection_ends_at_its_time_however_slowly_it_goes_on() {
        let took = |t: Instant| assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        let (a, b) = UnixStream::pair().unwrap();
        // (a byte each 20 ms until nobody takes it any more)
        let slow = std::thread::spawn(move || {
            let mut b = &b;
            b.write_all(b"GET / HTTP/1.1\r\nX: ").unwrap();
            while b.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let t = Instant::now();
        assert!(read_request(&Until::new(&a, Duration::from_millis(400))).is_err());
        assert!(t.elapsed() >= Duration::from_millis(400));
        took(t);
        drop(a);
        slow.join().unwrap();

        // the body has a time of its own, which begins when the head is read
        let (a, b) = UnixStream::pair().unwrap();
        (&b).write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nab").unwrap();
        let until = Until::new(&a, Duration::from_secs(2));
        let later = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            (&b).write_all(b"cd").unwrap();
            b
        });
        let cap = |_: &str, _: &str| {
            until.next(Duration::from_secs(20));
            MAX_BODY
        };
        assert_eq!(read_request_capped(&until, &cap).ok().unwrap().body, b"abcd");
        let _b = later.join().unwrap();

        // and so does the answer, which nobody reads here
        until.next(Duration::from_millis(300));
        let t = Instant::now();
        let much = Response::text(200, &"x".repeat(8 << 20));
        assert!(write_response(&until, "GET", much).is_err());
        took(t);

        // nor does one who takes a little of it now and then
        let (a, b) = UnixStream::pair().unwrap();
        let slow = std::thread::spawn(move || {
            let mut some = vec![0; 60 << 10];
            while (&b).read(&mut some).is_ok_and(|n| n > 0) {
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let until = Until::new(&a, Duration::from_millis(500));
        let t = Instant::now();
        assert!(write_response(&until, "GET", Response::text(200, &"x".repeat(8 << 20))).is_err());
        took(t);
        drop(a);
        slow.join().unwrap();
    }

    fn post(path: &str, body: &[u8], chunked: bool) -> Vec<u8> {
        let mut r = if chunked {
            format!("POST {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", body.len()).into_bytes()
        } else {
            format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes()
        };
        r.extend_from_slice(body);
        if chunked {
            r.extend_from_slice(b"\r\n0\r\n\r\n");
        }
        r
    }

    /// LIM-29: the run route on the agent socket reads a body up to RUN_BODY (a bundle's base64); every other request keeps
    /// the 64 KiB cap, and a body past its cap is marked too large either way it is sent.
    #[test]
    fn the_body_cap_follows_the_route() {
        let runs = |m: &str, p: &str| if m == "POST" && p == "/v1/runs" { RUN_BODY } else { MAX_BODY };
        let big = vec![b'a'; 100 << 10];
        for chunked in [false, true] {
            let r = read_request_capped(&post("/v1/runs", &big, chunked)[..], &runs).ok().expect("read");
            assert_eq!((r.body.len(), r.body_too_large), (big.len(), false), "chunked {chunked}");
            let r = read_request_capped(&post("/v1/hold", &big, chunked)[..], &runs).ok().expect("read");
            assert_eq!((r.body.len(), r.body_too_large), (MAX_BODY + 1, true), "chunked {chunked}");
            let r = read_request(&post("/v1/runs", &big, chunked)[..]).ok().expect("read");
            assert!(r.body_too_large, "the plain reader keeps 64 KiB everywhere");
        }
        let over = vec![b'a'; RUN_BODY + 10];
        let r = read_request_capped(&post("/v1/runs", &over, false)[..], &runs).ok().expect("read");
        assert!(r.body_too_large && r.body.len() == RUN_BODY + 1);
    }
}
