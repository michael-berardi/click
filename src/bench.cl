// Built-in native Clack HTTP latency & throughput benchmarker (`click bench`).
// Measures exact Keep-Alive p50 / p95 / p99 microseconds, RPS, and transfer bytes.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn parse_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://")
        .ok_or("click bench supports http:// URLs (e.g. http://127.0.0.1:4321/)".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "invalid port".to_string())?),
        None => (host_port.to_string(), 80),
    };
    Ok((host, port, path.to_string()))
}

// No pipelining: the buffer can only contain the current response. Retain
// bytes read past each delimiter, including an initially full receive buffer.
struct ResponseReader<'a> {
    stream: &'a mut TcpStream,
    buf: &'a mut [u8],
    pos: usize,
    end: usize,
    consumed: usize,
}

impl<'a> ResponseReader<'a> {
    fn refill(&mut self) -> Result<(), String> {
        if self.pos != 0 {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
        }
        if self.end == self.buf.len() { return Err("response line too large".to_string()); }
        let n = self.stream.read(&mut self.buf[self.end..]).map_err(|e| format!("read: {}", e))?;
        if n == 0 { return Err("premature end of response".to_string()); }
        self.end += n;
        Ok(())
    }

    fn line(&mut self) -> Result<&[u8], String> {
        let mut scanned = 0;
        loop {
            let mut i = self.pos + scanned;
            while i + 1 < self.end {
                if self.buf[i] == b'\r' && self.buf[i + 1] == b'\n' {
                    let start = self.pos;
                    self.pos = i + 2;
                    self.consumed += self.pos - start;
                    return Ok(&self.buf[start..i]);
                }
                i += 1;
            }
            scanned = i - self.pos;
            self.refill()?;
        }
    }

    fn skip(&mut self, mut remaining: usize) -> Result<(), String> {
        while remaining != 0 {
            if self.end == self.pos { self.refill()?; }
            let n = remaining.min(self.end - self.pos);
            self.pos += n;
            self.consumed += n;
            remaining -= n;
        }
        Ok(())
    }

    fn chunks(&mut self) -> Result<(), String> {
        loop {
            let line = std::str::from_utf8(self.line()?).map_err(|_| "bad chunk header".to_string())?;
            let hex = line.split(';').next().unwrap_or("").trim();
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("bad chunk size".to_string()); }
            let size = usize::from_str_radix(hex, 16).map_err(|_| "chunk too large".to_string())?;
            if size == 0 {
                let start = self.consumed;
                loop {
                    let trailer = self.line()?;
                    if trailer.is_empty() { return Ok(()); }
                    if !trailer.contains(&b':') || self.consumed - start > self.buf.len() {
                        return Err("invalid or excessive trailers".to_string());
                    }
                }
            }
            self.skip(size)?;
            if !self.line()?.is_empty() { return Err("missing chunk terminator".to_string()); }
        }
    }
}

fn read_http_response(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(usize, bool), String> {
    let limit = buf.len();
    let mut reader = ResponseReader { stream, buf, pos: 0, end: 0, consumed: 0 };
    loop {
        let status = std::str::from_utf8(reader.line()?).map_err(|_| "bad HTTP status".to_string())?;
        let mut parts = status.split_whitespace();
        let mut close = parts.next() == Some("HTTP/1.0");
        let code = parts.next().unwrap_or("").parse::<u16>().map_err(|_| "bad HTTP status".to_string())?;
        let mut length = None;
        let mut chunked = false;
        let mut transfer = false;
        loop {
            let bytes = reader.line()?;
            if bytes.is_empty() { break; }
            let line = String::from_utf8_lossy(bytes);
            let Some((name, val)) = line.split_once(':') else { return Err("malformed response header".to_string()); };
            if name.eq_ignore_ascii_case("content-length") {
                let n = val.trim().parse::<usize>().map_err(|_| "bad response length".to_string())?;
                if length.is_some() && length != Some(n) { return Err("conflicting response lengths".to_string()); }
                length = Some(n);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                transfer = true;
                chunked = val.rsplit(',').next().unwrap_or("").trim().eq_ignore_ascii_case("chunked");
            } else if name.eq_ignore_ascii_case("connection") {
                if val.split(',').any(|item| item.trim().eq_ignore_ascii_case("close")) { close = true; }
            }
            if reader.consumed > limit { return Err("response header too large".to_string()); }
        }
        if reader.consumed > limit { return Err("response header too large".to_string()); }
        if (100..200).contains(&code) { continue; }
        if code != 204 && code != 304 {
            if chunked { reader.chunks()?; }
            else if !transfer && length.is_some() { reader.skip(length.unwrap())?; }
            else {
                // Close-delimited response. Only here is EOF the successful delimiter.
                reader.consumed += reader.end - reader.pos;
                loop {
                    let n = reader.stream.read(reader.buf).map_err(|e| format!("read body: {}", e))?;
                    if n == 0 { break; }
                    reader.consumed += n;
                }
                close = true;
            }
        }
        return Ok((reader.consumed, close));
    }
}

pub fn run_bench(url: &str, total_requests: usize, concurrency: usize, accept_encoding: &str) -> Result<(), String> {
    if concurrency == 0 { return Err("concurrency must be positive".to_string()); }
    let (host, port, path) = parse_url(url)?;
    let addr = format!("{}:{}", host, port);
    let req_bytes = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nAccept-Encoding: {}\r\nConnection: keep-alive\r\nUser-Agent: click-bench\r\n\r\n",
        path, host, port, accept_encoding
    ).into_bytes();

    let base = total_requests / concurrency;
    let rem = total_requests % concurrency;
    let latencies_us: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::with_capacity(total_requests)));
    let total_bytes: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let errors: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

    let wall_start = Instant::now();
    let mut handles = Vec::new();

    for i in 0..concurrency.min(total_requests) {
        let per_worker = base + if i < rem { 1 } else { 0 };
        let a = addr.clone();
        let rb = req_bytes.clone();
        let lats = Arc::clone(&latencies_us);
        let bytes_acc = Arc::clone(&total_bytes);
        let errs = Arc::clone(&errors);

        let h = thread::spawn(move || {
            let mut local_lats: Vec<u64> = Vec::with_capacity(per_worker);
            let mut local_bytes: usize = 0;
            let mut local_errs: usize = 0;
            let mut buf = vec![0u8; 65536];

            let mut conn: Option<TcpStream> = None;
            for _ in 0..per_worker {
                if conn.is_none() {
                    if let Ok(s) = TcpStream::connect(a.as_str()) {
                        let _ = s.set_nodelay(true);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                        conn = Some(s);
                    } else {
                        local_errs += 1;
                        continue;
                    }
                }
                let t0 = Instant::now();
                let mut ok = false;
                let mut close = false;
                if let Some(ref mut s) = conn {
                    if s.write_all(&rb).is_ok() {
                        if let Ok((n, should_close)) = read_http_response(s, &mut buf) {
                            close = should_close;
                            local_lats.push(t0.elapsed().as_micros() as u64);
                            local_bytes += n;
                            ok = true;
                        }
                    }
                }
                if close || !ok { conn = None; }
                if !ok { local_errs += 1; }
            }

            lats.lock().unwrap().extend_from_slice(&local_lats);
            *bytes_acc.lock().unwrap() += local_bytes;
            *errs.lock().unwrap() += local_errs;
        });
        handles.push(h);
    }

    for h in handles {
        h.join().map_err(|_| "benchmark worker failed".to_string())?;
    }

    let wall_s = wall_start.elapsed().as_secs_f64();
    let mut all_lats = latencies_us.lock().unwrap();
    all_lats.sort();
    let ok_count = all_lats.len();
    let err_count = *errors.lock().unwrap();
    let bytes_total = *total_bytes.lock().unwrap();

    if ok_count == 0 {
        return Err(format!("all {} requests failed to {}", err_count, url));
    }

    let p50 = all_lats[ok_count / 2];
    let p95 = all_lats[(ok_count * 95) / 100];
    let p99 = all_lats[(ok_count * 99) / 100];
    let min = all_lats[0];
    let max = all_lats[ok_count - 1];
    let rps = (ok_count as f64) / wall_s;
    let avg_bytes = bytes_total / ok_count;

    println!("click bench: {}", url);
    println!("  requests:    {} ok, {} errors ({} concurrency, {:.3}s wall)", ok_count, err_count, concurrency, wall_s);
    println!("  throughput:  {:.0} req/sec", rps);
    println!("  latency:     min={}us  p50={}us  p95={}us  p99={}us  max={}us", min, p50, p95, p99, max);
    println!("  wire size:   {} B/response (Accept-Encoding: {})", avg_bytes, accept_encoding);
    Ok(())
}
