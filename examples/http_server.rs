use std::collections::HashMap;
use std::env;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use liveux_file_manager::{FileManager, FileManagerConfig, HttpRequest, VolumeConfig};

fn main() {
    let addr = env::var("LIVEUX_FM_ADDR").unwrap_or_else(|_| "127.0.0.1:8098".into());
    let root = env::var("LIVEUX_FM_STORAGE_ROOT").unwrap_or_else(|_| "./storage/uploads".into());
    let csrf = env::var("LIVEUX_FM_TEST_CSRF").ok().filter(|s| !s.is_empty());

    let fm = Arc::new(FileManager::new(FileManagerConfig {
        volumes: vec![VolumeConfig {
            name: "uploads".into(),
            label: "Rust Storage".into(),
            root: PathBuf::from(root),
            read_only: false,
        }],
        base_url: "/_liveux-file-manager".into(),
        csrf_token: csrf,
        trash_enabled: true,
        upload_max_size_bytes: 10 * 1024 * 1024,
    }));

    let listener = TcpListener::bind(&addr).expect("bind failed");
    println!("LiveUX FileManager Rust server listening on http://{}", addr);

    for stream in listener.incoming().flatten() {
        let fm_ref = Arc::clone(&fm);
        thread::spawn(move || handle_connection(stream, &fm_ref));
    }
}

fn handle_connection(mut stream: std::net::TcpStream, fm: &FileManager) {
    let mut buf = Vec::new();
    let mut temp = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut temp) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&temp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            }
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let raw_target = parts.next().unwrap_or("/");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let to_read = (content_len - body.len()).min(8192);
        let mut chunk = vec![0u8; to_read];
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }

    let (path, query) = parse_target(raw_target);
    let req = HttpRequest { method, path, query, headers, body };
    let resp = fm.handle(&req);

    let reason = match resp.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        _ => "Internal Server Error",
    };

    let mut head = format!("HTTP/1.1 {} {}\r\nConnection: close\r\n", resp.status, reason);
    let mut has_len = false;
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_len = true;
        }
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    if !has_len {
        head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    }
    head.push_str("\r\n");

    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

fn parse_target(raw: &str) -> (String, HashMap<String, String>) {
    let (p, q) = match raw.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw, ""),
    };
    let mut query = HashMap::new();
    for pair in q.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(url_decode(k), url_decode(v));
    }
    (url_decode(p), query)
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}
