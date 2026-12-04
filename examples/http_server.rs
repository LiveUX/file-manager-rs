use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use liveux_file_manager::{json_str, FileManager, FileManagerConfig, HttpRequest, VolumeConfig};

fn render_demo_html(asset_base: &str, base_url: &str, csrf_token: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>LiveUX FileManager — Rust Standalone Demo</title>
  <link rel="stylesheet" href="{asset_base}/styles/liveux-file-manager.css">
  <style>
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; }}
    .wrap {{ max-width: 1320px; margin: 0 auto; padding: 24px 20px 60px; }}
    .hdr {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }}
    .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; background: #ffedd5; color: #c2410c; }}
    .card {{ margin-top: 24px; padding: 20px; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; }}
    .field {{ padding: 14px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; }}
    .field label {{ display: block; margin: 0 0 8px; font-size: 0.78rem; font-weight: 700; text-transform: uppercase; color: #475569; }}
    .btn {{ padding: 8px 16px; border-radius: 8px; border: 1px solid #cbd5e1; background: #fff; font-weight: 600; cursor: pointer; }}
    .btn-primary {{ background: #ea580c; border-color: #ea580c; color: #fff; }}
    pre {{ margin: 14px 0 0; padding: 12px; background: #0f172a; color: #e2e8f0; border-radius: 8px; overflow-x: auto; font-size: 0.8rem; }}
  </style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1 style="margin:0 0 4px;font-size:1.35rem;">LiveUX FileManager — Rust Backend Demo <span class="badge">Zero-Dep std Rust</span></h1>
      <p style="margin:0;color:#64748b;font-size:0.9rem;">All API calls (<code>list</code>, <code>upload</code>, <code>rename</code>, <code>clone</code>, <code>move</code>, <code>trash</code>, <code>HMAC share</code>, <code>ZIP</code>, <code>image-edit</code>, <code>SEO metadata</code>) run live against this Rust binary.</p>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <select id="fm-theme" class="btn">
        <option value="shadcn" selected>shadcn</option>
        <option value="tailwind">Tailwind</option>
        <option value="bootstrap">Bootstrap</option>
        <option value="material">Material</option>
        <option value="macos">macOS</option>
        <option value="windows11">Windows 11</option>
        <option value="vscode">VS Code</option>
      </select>
      <select id="fm-icons" class="btn">
        <option value="classic" selected>Classic Icons</option>
        <option value="vscode">VS Code Icons</option>
        <option value="minimal">Minimal Icons</option>
        <option value="windows11">Windows 11 Icons</option>
      </select>
    </div>
  </div>

  <div id="fm-root"></div>

  <section class="card">
    <h2 style="margin:0 0 6px;font-size:1.05rem;">Form Picker Integration (Connected to Rust Storage)</h2>
    <p style="margin:0 0 14px;color:#64748b;font-size:0.85rem;">Select files from your Rust backend and inspect the serialized <code>FormData</code>.</p>
    <form id="rs-picker-form">
      <div class="grid">
        <div class="field"><label>Cover Image (Compact)</label><div id="picker-cover"></div></div>
        <div class="field"><label>Gallery (Multi-File)</label><div id="picker-gallery"></div></div>
      </div>
      <div style="margin-top:14px;display:flex;gap:8px;">
        <button type="submit" class="btn btn-primary">Inspect FormData</button>
      </div>
    </form>
    <pre id="form-out" style="display:none;"></pre>
  </section>
</div>

<script src="{asset_base}/js/liveux-file-manager.global.js"></script>
<script>
  const cfg = {{
    endpoint: {endpoint_js},
    csrfToken: {csrf_js},
    volumes: [{{ name: 'uploads', label: 'Rust Storage', driver: 'LocalFileSystem', network: false }}],
    defaultVolume: 'uploads',
    theme: 'shadcn',
    locale: 'en',
    iconSet: 'classic',
    height: '600px'
  }};
  const fm = LiveUXFileManager.mount(document.getElementById('fm-root'), cfg);
  document.getElementById('fm-theme').addEventListener('change', (e) => fm.setTheme(e.target.value));
  document.getElementById('fm-icons').addEventListener('change', (e) => fm.setIconSet(e.target.value));

  LiveUXFileManager.mountPicker(document.getElementById('picker-cover'), {{ ...cfg, name: 'cover', variant: 'compact' }});
  LiveUXFileManager.mountPicker(document.getElementById('picker-gallery'), {{ ...cfg, name: 'gallery', variant: 'compact', multiple: true, maxFiles: 6 }});

  document.getElementById('rs-picker-form').addEventListener('submit', (e) => {{
    e.preventDefault();
    const out = {{}};
    for (const [k, v] of new FormData(e.currentTarget).entries()) out[k] = v;
    const pre = document.getElementById('form-out');
    pre.style.display = 'block';
    pre.textContent = JSON.stringify(out, null, 2);
  }});
</script>
</body>
</html>
"#,
        asset_base = asset_base.trim_end_matches('/'),
        endpoint_js = json_str(base_url),
        csrf_js = json_str(csrf_token),
    )
}

fn main() {
    let addr = env::var("LIVEUX_FM_ADDR").unwrap_or_else(|_| "127.0.0.1:8098".into());
    let root = PathBuf::from(env::var("LIVEUX_FM_STORAGE_ROOT").unwrap_or_else(|_| "./storage/uploads".into()));
    let test_csrf = env::var("LIVEUX_FM_TEST_CSRF").ok().filter(|s| !s.is_empty());
    let csrf_value = match test_csrf {
        Some(tok) => tok,
        None => {
            if !root.exists() {
                if fs::create_dir_all(&root).is_ok() {
                    let _ = fs::write(
                        root.join("welcome.md"),
                        "# LiveUX FileManager — Rust Backend\n\nZero-dependency Rust server running all 20 protocol actions.\n",
                    );
                }
            }
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            format!("rs{:x}", nanos)
        }
    };

    let base_url = "/_liveux-file-manager";
    let asset_base = env::var("LIVEUX_FM_ASSET_BASE")
        .unwrap_or_else(|_| "https://liveux.github.io/file-manager-playground/assets".into());
    let demo_html = Arc::new(render_demo_html(&asset_base, base_url, &csrf_value));

    let fm = Arc::new(FileManager::new(FileManagerConfig {
        volumes: vec![VolumeConfig {
            name: "uploads".into(),
            label: "Rust Storage".into(),
            root,
            read_only: false,
            max_storage_bytes: Some(100 * 1024 * 1024),
            url_prefix: None,
        }],
        base_url: base_url.into(),
        csrf_token: Some(csrf_value),
        share_secret: None,
        trash_enabled: true,
        upload_max_size_bytes: 10 * 1024 * 1024,
    }));

    let listener = TcpListener::bind(&addr).expect("bind failed");
    println!("LiveUX FileManager Rust server listening on http://{}", addr);

    for stream in listener.incoming().flatten() {
        let fm_ref = Arc::clone(&fm);
        let html_ref = Arc::clone(&demo_html);
        thread::spawn(move || handle_connection(stream, &fm_ref, &html_ref));
    }
}

fn handle_connection(mut stream: std::net::TcpStream, fm: &FileManager, demo_html: &str) {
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
    if method == "GET" && path == "/" {
        let bytes = demo_html.as_bytes();
        let head = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
            bytes.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(bytes);
        let _ = stream.flush();
        return;
    }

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
