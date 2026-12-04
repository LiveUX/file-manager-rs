pub mod i18n;
pub mod security;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use security::{
    assert_safe_filename, category_for_ext, constant_time_eq, format_bytes, get_extension,
    guess_mime, normalize_relative_path, normalize_segment, resolve_confined, sanitize_svg,
    SecurityError, IMAGE_EXTENSIONS, SAFE_TEXT_EXTENSIONS,
};

const MAX_TEXT_PREVIEW_BYTES: usize = 65536;

#[derive(Debug, Clone)]
pub struct VolumeConfig {
    pub name: String,
    pub label: String,
    pub root: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct FileManagerConfig {
    pub volumes: Vec<VolumeConfig>,
    pub base_url: String,
    pub csrf_token: Option<String>,
    pub trash_enabled: bool,
    pub upload_max_size_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(status: u16, raw_json: String) -> Self {
        Self {
            status,
            headers: vec![
                ("Content-Type".into(), "application/json; charset=utf-8".into()),
                ("Cache-Control".into(), "private, no-store".into()),
                ("X-Content-Type-Options".into(), "nosniff".into()),
            ],
            body: raw_json.into_bytes(),
        }
    }

    pub fn error(err: &SecurityError) -> Self {
        Self::json(
            err.status,
            format!(
                "{{\"ok\":false,\"error\":{},\"code\":{}}}",
                json_str(&err.message),
                json_str(err.code)
            ),
        )
    }
}

pub struct FileManager {
    config: FileManagerConfig,
}

impl FileManager {
    pub fn new(config: FileManagerConfig) -> Self {
        Self { config }
    }

    pub fn handle(&self, req: &HttpRequest) -> HttpResponse {
        let started = Instant::now();
        match self.dispatch(req, started) {
            Ok(resp) => resp,
            Err(err) => HttpResponse::error(&err),
        }
    }

    fn dispatch(&self, req: &HttpRequest, started: Instant) -> Result<HttpResponse, SecurityError> {
        let base = self.config.base_url.trim_end_matches('/');
        let mut sub = req.path.as_str();
        if !base.is_empty() && sub.starts_with(base) {
            sub = &sub[base.len()..];
        }
        let sub = sub.trim_end_matches('/');
        let sub = if sub.is_empty() { "/" } else { sub };

        match (req.method.as_str(), sub) {
            ("GET", "/api/i18n") => self.handle_i18n(req),
            ("GET", "/api/list") => self.handle_list(req, started),
            ("GET", "/api/tree") => self.handle_tree(req),
            ("GET", "/api/trash") => self.handle_trash(req),
            ("GET", "/api/preview-text") => self.handle_preview_text(req),
            ("GET", "/download") => self.handle_download(req, false),
            ("GET", "/thumb") => self.handle_download(req, true),
            ("POST", "/upload") => self.handle_upload(req),
            ("POST", "/api/action") => self.handle_action(req),
            _ => Err(SecurityError::new(404, "errors.not_found", "Not Found")),
        }
    }

    fn resolve_volume(&self, name: Option<&str>) -> Result<&VolumeConfig, SecurityError> {
        if let Some(n) = name.filter(|s| !s.is_empty()) {
            self.config
                .volumes
                .iter()
                .find(|v| v.name == n)
                .ok_or_else(|| SecurityError::new(400, "errors.invalid_volume", format!("Unknown volume \"{}\".", n)))
        } else {
            self.config
                .volumes
                .first()
                .ok_or_else(|| SecurityError::new(500, "errors.no_volumes", "No volumes configured."))
        }
    }

    fn root_canon(&self, vol: &VolumeConfig) -> Result<PathBuf, SecurityError> {
        fs::create_dir_all(&vol.root)
            .map_err(|e| SecurityError::new(500, "errors.io", format!("Cannot create root: {}", e)))?;
        fs::canonicalize(&vol.root)
            .map_err(|e| SecurityError::new(500, "errors.io", format!("Cannot canonicalize root: {}", e)))
    }

    fn assert_csrf(&self, req: &HttpRequest, form_token: Option<&str>) -> Result<(), SecurityError> {
        if let Some(expected) = &self.config.csrf_token {
            if !expected.is_empty() {
                let submitted = req
                    .headers
                    .get("x-liveux-fm-csrf")
                    .map(String::as_str)
                    .or(form_token)
                    .unwrap_or("");
                if !constant_time_eq(submitted.as_bytes(), expected.as_bytes()) {
                    return Err(SecurityError::new(403, "errors.csrf_invalid", "Invalid or missing CSRF token."));
                }
            }
        }
        Ok(())
    }

    fn handle_i18n(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let raw_loc = req.query.get("locale").map(String::as_str).unwrap_or("en");
        let (code, messages_json) = i18n::catalog_json(raw_loc);
        Ok(HttpResponse::json(
            200,
            format!("{{\"ok\":true,\"locale\":{},\"messages\":{}}}", json_str(code), messages_json),
        ))
    }

    fn handle_list(&self, req: &HttpRequest, started: Instant) -> Result<HttpResponse, SecurityError> {
        let profile = req.query.get("profile").map(String::as_str).unwrap_or("default");
        let vol = self.resolve_volume(req.query.get("volume").map(String::as_str))?;
        let clean_path = normalize_relative_path(req.query.get("path").map(String::as_str).unwrap_or(""))?;
        let root = self.root_canon(vol)?;
        let abs_dir = resolve_confined(&root, &clean_path)?;

        let mut items_json = Vec::new();
        if abs_dir.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(&abs_dir)
                .map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?
                .filter_map(Result::ok)
                .collect();
            entries.sort_by_key(|e| e.file_name());

            for entry in entries {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(entry.path()) else { continue };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let rel = if clean_path.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{}", clean_path, name)
                };
                let mtime = unix_secs(meta.modified().ok());
                if meta.is_dir() {
                    items_json.push(format!(
                        "{{\"kind\":\"folder\",\"name\":{},\"path\":{},\"lastModified\":{}}}",
                        json_str(&name),
                        json_str(&rel),
                        mtime
                    ));
                } else if meta.is_file() {
                    let size = meta.len();
                    let ext = get_extension(&name);
                    let is_img = IMAGE_EXTENSIONS.contains(&ext.as_str());
                    let base = self.config.base_url.trim_end_matches('/');
                    let qs = format!(
                        "profile={}&volume={}&path={}",
                        url_encode(profile),
                        url_encode(&vol.name),
                        url_encode(&rel)
                    );
                    let dl = format!("{}/download?{}", base, qs);
                    let inline_url = format!("{}&inline=1", dl);
                    items_json.push(format!(
                        "{{\"kind\":\"file\",\"name\":{},\"path\":{},\"size\":{},\"sizeFormatted\":{},\"extension\":{},\"ext\":{},\"mime\":{},\"category\":{},\"lastModified\":{},\"createdAt\":{},\"isImage\":{},\"url\":{},\"downloadUrl\":{}}}",
                        json_str(&name),
                        json_str(&rel),
                        size,
                        json_str(&format_bytes(size)),
                        json_str(&ext),
                        json_str(&ext),
                        json_str(guess_mime(&name)),
                        json_str(category_for_ext(&ext)),
                        mtime,
                        mtime,
                        is_img,
                        json_str(&inline_url),
                        json_str(&dl)
                    ));
                }
            }
        }

        let total = items_json.len();
        let per_page: usize = req.query.get("perPage").and_then(|s| s.parse().ok()).unwrap_or(24).clamp(1, 500);
        let page: usize = req.query.get("page").and_then(|s| s.parse().ok()).unwrap_or(1).max(1);
        let total_pages = total.div_ceil(per_page).max(1);
        let breadcrumbs = build_breadcrumbs_json(&clean_path);
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        Ok(HttpResponse::json(
            200,
            format!(
                "{{\"ok\":true,\"volume\":{},\"volumeLabel\":{},\"path\":{},\"fallbackApplied\":false,\"recursive\":false,\"serverPaginated\":false,\"filterApplied\":false,\"breadcrumbs\":{},\"items\":[{}],\"total\":{},\"page\":{},\"perPage\":{},\"totalPages\":{},\"fromCache\":false,\"durationMs\":{:.1},\"quota\":null}}",
                json_str(&vol.name),
                json_str(&vol.label),
                json_str(&clean_path),
                breadcrumbs,
                items_json.join(","),
                total,
                page,
                per_page,
                total_pages,
                ms
            ),
        ))
    }

    fn handle_tree(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let vol = self.resolve_volume(req.query.get("volume").map(String::as_str))?;
        let clean_path = normalize_relative_path(req.query.get("path").map(String::as_str).unwrap_or(""))?;
        let root = self.root_canon(vol)?;
        let abs_dir = resolve_confined(&root, &clean_path)?;
        let full = req.query.get("full").map(String::as_str) == Some("1");

        let mut folders = Vec::new();
        collect_tree(&abs_dir, &clean_path, full, 0, &mut folders);

        Ok(HttpResponse::json(
            200,
            format!("{{\"ok\":true,\"volume\":{},\"folders\":[{}]}}", json_str(&vol.name), folders.join(",")),
        ))
    }

    fn handle_trash(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let vol = self.resolve_volume(req.query.get("volume").map(String::as_str))?;
        let root = self.root_canon(vol)?;
        let trash_dir = root.join(".trash");
        let mut entries_json = Vec::new();
        if trash_dir.is_dir() {
            if let Ok(rd) = fs::read_dir(&trash_dir) {
                for entry in rd.filter_map(Result::ok) {
                    let stored = entry.file_name().to_string_lossy().to_string();
                    if let Some((id, name)) = stored.split_once("__") {
                        let Ok(meta) = fs::symlink_metadata(entry.path()) else { continue };
                        let ts = unix_secs(meta.modified().ok());
                        entries_json.push(format!(
                            "{{\"id\":{},\"name\":{},\"originalPath\":{},\"isFolder\":{},\"size\":{},\"deletedAt\":{},\"deletedAtTs\":{}}}",
                            json_str(id),
                            json_str(name),
                            json_str(name),
                            meta.is_dir(),
                            meta.len(),
                            json_str(&ts.to_string()),
                            ts
                        ));
                    }
                }
            }
        }
        Ok(HttpResponse::json(
            200,
            format!("{{\"ok\":true,\"entries\":[{}]}}", entries_json.join(",")),
        ))
    }

    fn handle_preview_text(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let vol = self.resolve_volume(req.query.get("volume").map(String::as_str))?;
        let clean_path = normalize_relative_path(req.query.get("path").map(String::as_str).unwrap_or(""))?;
        if clean_path.is_empty() {
            return Err(SecurityError::new(400, "errors.invalid_path", "Path is required."));
        }
        let ext = get_extension(&clean_path);
        if !SAFE_TEXT_EXTENSIONS.contains(&ext.as_str()) {
            return Err(SecurityError::new(422, "errors.preview_unsupported", "Unsupported text preview."));
        }
        let root = self.root_canon(vol)?;
        let abs = resolve_confined(&root, &clean_path)?;
        let bytes = fs::read(&abs).map_err(|_| SecurityError::new(404, "errors.not_found", "File not found."))?;
        let truncated = bytes.len() > MAX_TEXT_PREVIEW_BYTES;
        let slice = if truncated { &bytes[..MAX_TEXT_PREVIEW_BYTES] } else { &bytes[..] };
        let content = String::from_utf8_lossy(slice);

        Ok(HttpResponse::json(
            200,
            format!(
                "{{\"ok\":true,\"content\":{},\"truncated\":{},\"size\":{},\"ext\":{}}}",
                json_str(&content),
                truncated,
                bytes.len(),
                json_str(&ext)
            ),
        ))
    }

    fn handle_download(&self, req: &HttpRequest, is_thumb: bool) -> Result<HttpResponse, SecurityError> {
        let vol = self.resolve_volume(req.query.get("volume").map(String::as_str))?;
        let clean_path = normalize_relative_path(req.query.get("path").map(String::as_str).unwrap_or(""))?;
        if clean_path.is_empty() {
            return Err(SecurityError::new(400, "errors.invalid_path", "Path is required."));
        }
        let root = self.root_canon(vol)?;
        let abs = resolve_confined(&root, &clean_path)?;
        let bytes = fs::read(&abs).map_err(|_| SecurityError::new(404, "errors.not_found", "File not found."))?;
        let name = clean_path.rsplit('/').next().unwrap_or(&clean_path);
        let inline = is_thumb || req.query.get("inline").map(String::as_str) == Some("1");
        let safe_name: String = name.chars().map(|c| if matches!(c, '"' | '\\' | '\r' | '\n') { '_' } else { c }).collect();

        let mut headers = vec![
            ("Content-Type".into(), guess_mime(name).into()),
            ("Content-Length".into(), bytes.len().to_string()),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            ("Content-Disposition".into(), format!("{}; filename=\"{}\"", if inline { "inline" } else { "attachment" }, safe_name)),
            ("Cache-Control".into(), "private, no-store".into()),
        ];
        if inline {
            headers.push(("Content-Security-Policy".into(), "sandbox".into()));
        }

        Ok(HttpResponse { status: 200, headers, body: bytes })
    }

    fn handle_upload(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let ct = req.headers.get("content-type").map(String::as_str).unwrap_or("");
        let boundary = extract_multipart_boundary(ct)
            .ok_or_else(|| SecurityError::new(400, "errors.upload_failed", "Missing multipart boundary."))?;
        let parts = parse_multipart(&req.body, &boundary);

        let form_token = parts.fields.get("_token").map(String::as_str);
        self.assert_csrf(req, form_token)?;

        let vol = self.resolve_volume(parts.fields.get("volume").map(String::as_str))?;
        if vol.read_only {
            return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
        }
        let dir_path = normalize_relative_path(parts.fields.get("path").map(String::as_str).unwrap_or(""))?;
        let (raw_name, mut file_bytes) = parts
            .file
            .ok_or_else(|| SecurityError::new(422, "errors.upload_failed", "No uploaded file found."))?;
        let name = assert_safe_filename(parts.fields.get("originalName").map(String::as_str).unwrap_or(&raw_name))?;
        if file_bytes.len() > self.config.upload_max_size_bytes {
            return Err(SecurityError::new(422, "errors.file_too_large", "File exceeds maximum upload size."));
        }
        if get_extension(&name) == "svg" {
            let clean_svg = sanitize_svg(&String::from_utf8_lossy(&file_bytes));
            file_bytes = clean_svg.into_bytes();
        }

        let rel_dest = if dir_path.is_empty() { name.clone() } else { format!("{}/{}", dir_path, name) };
        let root = self.root_canon(vol)?;
        let abs_dest = resolve_confined(&root, &rel_dest)?;
        if let Some(parent) = abs_dest.parent() {
            fs::create_dir_all(parent).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
        }
        fs::write(&abs_dest, &file_bytes).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;

        Ok(HttpResponse::json(
            200,
            format!(
                "{{\"ok\":true,\"completed\":true,\"file\":{{\"kind\":\"file\",\"name\":{},\"path\":{},\"size\":{}}}}}",
                json_str(&name),
                json_str(&rel_dest),
                file_bytes.len()
            ),
        ))
    }

    fn handle_action(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        self.assert_csrf(req, None)?;
        let body_str = std::str::from_utf8(&req.body)
            .map_err(|_| SecurityError::new(400, "errors.invalid_json", "Invalid UTF-8 body."))?;
        let action = json_get_string(body_str, "action").unwrap_or_default();
        let vol_name = json_get_string(body_str, "volume");
        let vol = self.resolve_volume(vol_name.as_deref())?;
        let root = self.root_canon(vol)?;

        match action.as_str() {
            "createFolder" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let parent = normalize_relative_path(&json_get_string(body_str, "parentPath").unwrap_or_default())?;
                let name = normalize_segment(&json_get_string(body_str, "name").unwrap_or_default())?;
                let rel = if parent.is_empty() { name.clone() } else { format!("{}/{}", parent, name) };
                let abs = resolve_confined(&root, &rel)?;
                fs::create_dir_all(&abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                Ok(HttpResponse::json(
                    200,
                    format!("{{\"ok\":true,\"path\":{},\"message\":{}}}", json_str(&rel), json_str(&format!("Folder created: {}", name))),
                ))
            }
            "rename" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let old_rel = normalize_relative_path(&json_get_string(body_str, "path").unwrap_or_default())?;
                let new_name = normalize_segment(&json_get_string(body_str, "newName").unwrap_or_default())?;
                let parent = old_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                let new_rel = if parent.is_empty() { new_name.clone() } else { format!("{}/{}", parent, new_name) };
                let old_abs = resolve_confined(&root, &old_rel)?;
                let new_abs = resolve_confined(&root, &new_rel)?;
                if old_abs.is_file() {
                    assert_safe_filename(&new_name)?;
                }
                fs::rename(&old_abs, &new_abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                Ok(HttpResponse::json(
                    200,
                    format!("{{\"ok\":true,\"path\":{},\"message\":{}}}", json_str(&new_rel), json_str(&format!("Renamed to {}", new_name))),
                ))
            }
            "delete" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let mut paths = json_get_string_array(body_str, "paths");
                if paths.is_empty() {
                    if let Some(p) = json_get_string(body_str, "path") {
                        paths.push(p);
                    }
                }
                for raw in paths {
                    let clean = normalize_relative_path(&raw)?;
                    let abs = resolve_confined(&root, &clean)?;
                    if !abs.exists() {
                        continue;
                    }
                    if self.config.trash_enabled {
                        let trash_dir = root.join(".trash");
                        fs::create_dir_all(&trash_dir).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                        let id = format!("{:x}", unix_nanos());
                        let base_name = clean.rsplit('/').next().unwrap_or(&clean);
                        let stored = trash_dir.join(format!("{}__{}", id, base_name));
                        fs::rename(&abs, &stored).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    } else if abs.is_dir() {
                        fs::remove_dir_all(&abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    } else {
                        fs::remove_file(&abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    }
                }
                Ok(HttpResponse::json(200, "{\"ok\":true,\"message\":\"Deleted.\"}".into()))
            }
            "purgeTrash" => {
                let id = json_get_string(body_str, "id").unwrap_or_default();
                let trash_dir = root.join(".trash");
                if trash_dir.is_dir() {
                    if let Ok(rd) = fs::read_dir(&trash_dir) {
                        for entry in rd.filter_map(Result::ok) {
                            let fname = entry.file_name().to_string_lossy().to_string();
                            if fname.starts_with(&format!("{}__", id)) {
                                let p = entry.path();
                                if p.is_dir() {
                                    let _ = fs::remove_dir_all(p);
                                } else {
                                    let _ = fs::remove_file(p);
                                }
                            }
                        }
                    }
                }
                Ok(HttpResponse::json(200, "{\"ok\":true,\"message\":\"Purged.\"}".into()))
            }
            "emptyTrash" => {
                let _ = fs::remove_dir_all(root.join(".trash"));
                Ok(HttpResponse::json(200, "{\"ok\":true,\"message\":\"Trash emptied.\"}".into()))
            }
            "clearCache" | "checkUsage" | "abortUpload" => {
                Ok(HttpResponse::json(200, "{\"ok\":true,\"usage\":[],\"message\":\"OK\"}".into()))
            }
            _ => Err(SecurityError::new(422, "errors.unknown_action", format!("Unknown action \"{}\".", action))),
        }
    }
}

fn collect_tree(abs_dir: &Path, rel_dir: &str, recursive: bool, depth: usize, out: &mut Vec<String>) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(abs_dir) else { return };
    for entry in rd.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else { continue };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let rel = if rel_dir.is_empty() { name.clone() } else { format!("{}/{}", rel_dir, name) };
        out.push(format!(
            "{{\"name\":{},\"path\":{},\"parent\":{}}}",
            json_str(&name),
            json_str(&rel),
            json_str(rel_dir)
        ));
        if recursive {
            collect_tree(&entry.path(), &rel, true, depth + 1, out);
        }
    }
}

fn build_breadcrumbs_json(clean_path: &str) -> String {
    if clean_path.is_empty() {
        return "[]".into();
    }
    let mut parts = Vec::new();
    let mut acc = String::new();
    for seg in clean_path.split('/') {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        parts.push(format!("{{\"label\":{},\"path\":{}}}", json_str(seg), json_str(&acc)));
    }
    format!("[{}]", parts.join(","))
}

fn unix_secs(t: Option<SystemTime>) -> u64 {
    t.and_then(|s| s.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

fn unix_nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn json_get_string(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let mut chars = rest[1..].chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(esc) = chars.next() {
                out.push(match esc {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    other => other,
                });
            }
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

fn json_get_string_array(raw: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{}\"", key);
    let Some(idx) = raw.find(&needle) else { return Vec::new() };
    let rest = raw[idx + needle.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':') else { return Vec::new() };
    let rest = rest.trim_start();
    if !rest.starts_with('[') {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut chars = rest[1..].chars();
    while let Some(c) = chars.next() {
        if c == ']' {
            break;
        }
        if c == '"' {
            let mut item = String::new();
            while let Some(ic) = chars.next() {
                if ic == '\\' {
                    if let Some(esc) = chars.next() {
                        item.push(esc);
                    }
                } else if ic == '"' {
                    break;
                } else {
                    item.push(ic);
                }
            }
            out.push(item);
        }
    }
    out
}

struct ParsedMultipart {
    fields: HashMap<String, String>,
    file: Option<(String, Vec<u8>)>,
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    for part in content_type.split(';') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix("boundary=") {
            return Some(rest.trim_matches('"').to_string());
        }
    }
    None
}

fn parse_multipart(body: &[u8], boundary: &str) -> ParsedMultipart {
    let mut fields = HashMap::new();
    let mut file = None;
    let delim = format!("--{}", boundary).into_bytes();
    let mut pos = 0;

    while let Some(start) = find_bytes(&body[pos..], &delim) {
        let part_start = pos + start + delim.len();
        if body[part_start..].starts_with(b"--") {
            break;
        }
        let part_start = if body[part_start..].starts_with(b"\r\n") { part_start + 2 } else { part_start };
        let next = match find_bytes(&body[part_start..], &delim) {
            Some(rel) => part_start + rel,
            None => body.len(),
        };
        let mut part = &body[part_start..next];
        if part.ends_with(b"\r\n") {
            part = &part[..part.len() - 2];
        }
        if let Some(hdr_end) = find_bytes(part, b"\r\n\r\n") {
            let hdr_str = String::from_utf8_lossy(&part[..hdr_end]);
            let val_bytes = &part[hdr_end + 4..];
            let name = extract_disposition_param(&hdr_str, "name").unwrap_or_default();
            if let Some(filename) = extract_disposition_param(&hdr_str, "filename") {
                file = Some((filename, val_bytes.to_vec()));
            } else if !name.is_empty() {
                fields.insert(name, String::from_utf8_lossy(val_bytes).to_string());
            }
        }
        pos = next;
    }

    ParsedMultipart { fields, file }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_disposition_param(headers: &str, param: &str) -> Option<String> {
    let needle = format!("{}=\"", param);
    let start = headers.find(&needle)? + needle.len();
    let end = headers[start..].find('"')?;
    Some(headers[start..start + end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_normalizer_rejects_traversal_and_reserved() {
        assert_eq!(normalize_relative_path("/a\\b/").unwrap(), "a/b");
        for bad in ["../secret", ".env", "CON.txt", "a\0b", "dir/.."] {
            assert!(normalize_relative_path(bad).is_err(), "Should reject {}", bad);
        }
    }

    #[test]
    fn embedded_12_languages_load() {
        for &loc in i18n::SUPPORTED_LOCALES {
            let (code, json) = i18n::catalog_json(loc);
            assert_eq!(code, loc);
            assert!(json.len() > 2000, "Catalog {} unexpectedly small", loc);
        }
    }

    #[test]
    fn svg_sanitizer_strips_script() {
        let out = sanitize_svg("<svg onload=\"alert(1)\"><script>bad()</script><rect/></svg>");
        assert!(!out.contains("<script"));
        assert!(!out.contains("onload="));
        assert!(out.contains("<rect/>"));
    }
}
