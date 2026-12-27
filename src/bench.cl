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

fn read_http_response(stream: &mut TcpStream, buf: &mut [u8]) -> Result<usize, String> {
    let mut total: usize = 0;
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    while header_end.is_none() {
        let n = stream.read(&mut buf[total..]).map_err(|e| format!("read: {}", e))?;
        if n == 0 {
            return Err("eof".to_string());
        }
        total += n;
        let mut i: usize = 0;
        while i + 3 < total {
            if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
                header_end = Some(i + 4);
                break;
            }
            i += 1;
        }
        if total >= buf.len() {
            return Err("response header too large".to_string());
        }
    }

    let hend = header_end.unwrap();
    let head = std::str::from_utf8(&buf[..hend]).unwrap_or("");
    let mut chunked = false;
    for line in head.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
    }

    if chunked {
        // Read until trailing 0\r\n\r\n
        let mut body_bytes = total - hend;
        let mut tail: Vec<u8> = buf[hend..total].to_vec();
        let mut tmp = [0u8; 8192];
        while !ends_with_zero_chunk(&tail) {
            let n = stream.read(&mut tmp).map_err(|e| format!("read chunk: {}", e))?;
            if n == 0 {
                break;
            }
            body_bytes += n;
            tail.extend_from_slice(&tmp[..n]);
            if tail.len() > 16 {
                let keep = tail.len() - 16;
                tail = tail[keep..].to_vec();
            }
        }
        return Ok(hend + body_bytes);
    }

    let mut have_body = total - hend;
    let mut tmp = [0u8; 16384];
    while have_body < content_len {
        let need = content_len - have_body;
        let take = if need < tmp.len() { need } else { tmp.len() };
        let n = stream.read(&mut tmp[..take]).map_err(|e| format!("read body: {}", e))?;
        if n == 0 {
            break;
        }
        have_body += n;
    }
    Ok(hend + have_body)
}

fn ends_with_zero_chunk(b: &[u8]) -> bool {
    if b.len() < 5 {
        return false;
    }
    let tail = &b[b.len() - 5..];
    tail == b"0\r\n\r\n"
}

pub fn run_bench(url: &str, total_requests: usize, concurrency: usize, accept_encoding: &str) -> Result<(), String> {
    let (host, port, path) = parse_url(url)?;
    let addr = format!("{}:{}", host, port);
    let req_bytes = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nAccept-Encoding: {}\r\nConnection: keep-alive\r\nUser-Agent: click-bench\r\n\r\n",
        path, host, port, accept_encoding
    ).into_bytes();

    let per_worker = (total_requests + concurrency - 1) / concurrency;
    let latencies_us: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::with_capacity(total_requests)));
    let total_bytes: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let errors: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

    let wall_start = Instant::now();
    let mut handles = Vec::new();

    for _ in 0..concurrency {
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
                if let Some(ref mut s) = conn {
                    if s.write_all(&rb).is_ok() {
                        if let Ok(n) = read_http_response(s, &mut buf) {
                            local_lats.push(t0.elapsed().as_micros() as u64);
                            local_bytes += n;
                            ok = true;
                        }
                    }
                }
                if !ok {
                    conn = None;
                    local_errs += 1;
                }
            }

            lats.lock().unwrap().extend_from_slice(&local_lats);
            *bytes_acc.lock().unwrap() += local_bytes;
            *errs.lock().unwrap() += local_errs;
        });
        handles.push(h);
    }

    for h in handles {
        let _ = h.join();
    }

    let wall_s = wall_start.elapsed().as_secs_f64();
    let mut all_lats = latencies_us.lock().unwrap().clone();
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
