pub mod crypto;
pub mod i18n;
pub mod json;
pub mod security;
pub mod zip;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crypto::{base64url_decode, base64url_encode, hmac_sha256, sha256};
use json::{escape_json_str, parse_json, JsonValue};
use security::{
    assert_safe_filename, category_for_ext, constant_time_eq, format_bytes, get_extension,
    guess_mime, normalize_relative_path, normalize_segment, resolve_confined, sanitize_svg,
    SecurityError, IMAGE_EXTENSIONS, SAFE_TEXT_EXTENSIONS,
};
use zip::{build_zip, parse_store_zip, ZipEntry};

const MAX_TEXT_PREVIEW_BYTES: usize = 65536;
const META_FILENAME: &str = ".liveux-fm-meta.json";
const TRASH_DIRNAME: &str = ".trash";
const TRASH_INDEX_FILENAME: &str = "index.json";
const CHUNK_DIRNAME: &str = ".liveux-fm-chunks";

#[derive(Debug, Clone)]
pub struct VolumeConfig {
    pub name: String,
    pub label: String,
    pub root: PathBuf,
    pub read_only: bool,
    pub max_storage_bytes: Option<u64>,
    pub url_prefix: Option<String>,
}

impl Default for VolumeConfig {
    fn default() -> Self {
        Self {
            name: "uploads".into(),
            label: "Storage".into(),
            root: PathBuf::from("./storage/uploads"),
            read_only: false,
            max_storage_bytes: None,
            url_prefix: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileManagerConfig {
    pub volumes: Vec<VolumeConfig>,
    pub base_url: String,
    pub csrf_token: Option<String>,
    pub share_secret: Option<String>,
    pub trash_enabled: bool,
    pub upload_max_size_bytes: usize,
}

impl Default for FileManagerConfig {
    fn default() -> Self {
        Self {
            volumes: vec![VolumeConfig::default()],
            base_url: "/_liveux-file-manager".into(),
            csrf_token: None,
            share_secret: None,
            trash_enabled: true,
            upload_max_size_bytes: 10 * 1024 * 1024,
        }
    }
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
    share_secret: Vec<u8>,
}

impl FileManager {
    pub fn new(config: FileManagerConfig) -> Self {
        let secret = match &config.share_secret {
            Some(s) if !s.is_empty() => s.as_bytes().to_vec(),
            _ => {
                let seed = format!("liveux-fm-rs-{}-{:p}", unix_nanos(), &config);
                sha256(seed.as_bytes()).to_vec()
            }
        };
        Self {
            config,
            share_secret: secret,
        }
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
            ("GET", "/share") => self.handle_share(req),
            ("POST", "/upload") => self.handle_upload(req),
            ("POST", "/upload/presign")
            | ("POST", "/upload/presign/complete")
            | ("POST", "/upload/presign/abort") => self.handle_presign(req),
            ("POST", "/image-edit") => self.handle_image_edit(req),
            ("POST", "/zip") => self.handle_zip(req),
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

    fn serialize_file_value(
        &self,
        vol: &VolumeConfig,
        profile: &str,
        rel: &str,
        name: &str,
        size: u64,
        mtime: u64,
        meta: &JsonValue,
    ) -> JsonValue {
        let ext = get_extension(name);
        let is_img = IMAGE_EXTENSIONS.contains(&ext.as_str());
        let base = self.config.base_url.trim_end_matches('/');
        let qs = format!(
            "profile={}&volume={}&path={}",
            url_encode(profile),
            url_encode(&vol.name),
            url_encode(rel)
        );
        let dl = format!("{}/download?{}", base, qs);
        let inline_url = match &vol.url_prefix {
            Some(prefix) if !prefix.is_empty() => format!("{}/{}", prefix.trim_end_matches('/'), rel),
            _ => format!("{}&inline=1", dl),
        };
        let thumb_url = if is_img {
            JsonValue::String(format!("{}/thumb?{}&v={}", base, qs, mtime))
        } else {
            JsonValue::Null
        };
        let file_meta = meta
            .get("files")
            .and_then(|f| f.get(rel))
            .cloned()
            .unwrap_or(JsonValue::Null);

        let mut map = BTreeMap::new();
        map.insert("kind".into(), JsonValue::String("file".into()));
        map.insert("name".into(), JsonValue::String(name.into()));
        map.insert("path".into(), JsonValue::String(rel.into()));
        map.insert("size".into(), JsonValue::Number(size as f64));
        map.insert("sizeFormatted".into(), JsonValue::String(format_bytes(size)));
        map.insert("extension".into(), JsonValue::String(ext.clone()));
        map.insert("ext".into(), JsonValue::String(ext.clone()));
        map.insert("mime".into(), JsonValue::String(guess_mime(name).into()));
        map.insert("category".into(), JsonValue::String(category_for_ext(&ext).into()));
        map.insert("lastModified".into(), JsonValue::Number(mtime as f64));
        map.insert("createdAt".into(), JsonValue::Number(mtime as f64));
        map.insert("isImage".into(), JsonValue::Bool(is_img));
        map.insert("url".into(), JsonValue::String(inline_url));
        map.insert("downloadUrl".into(), JsonValue::String(dl));
        map.insert("thumbUrl".into(), thumb_url);
        map.insert("meta".into(), file_meta);
        JsonValue::Object(map)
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
        let meta = read_meta(&root);

        let search = req
            .query
            .get("search")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let recursive = req.query.get("recursive").map(String::as_str) == Some("1") && !search.is_empty();
        let type_filter = req.query.get("type").map(String::as_str).unwrap_or("all");
        let sort_by = req.query.get("sortBy").map(String::as_str).unwrap_or("name");
        let sort_desc = req.query.get("sortDir").map(String::as_str) == Some("desc");

        let mut items: Vec<JsonValue> = Vec::new();
        self.collect_list_items(
            vol,
            profile,
            &abs_dir,
            &clean_path,
            &meta,
            &search,
            recursive,
            0,
            &mut items,
        );

        items.retain(|it| {
            let kind = it.get("kind").and_then(JsonValue::as_str).unwrap_or("");
            let name = it.get("name").and_then(JsonValue::as_str).unwrap_or("");
            if !recursive && !search.is_empty() && !name.to_ascii_lowercase().contains(&search) {
                return false;
            }
            match type_filter {
                "all" => true,
                "folder" => kind == "folder",
                other => kind == "file" && it.get("category").and_then(JsonValue::as_str) == Some(other),
            }
        });

        items.sort_by(|a, b| {
            let ka = a.get("kind").and_then(JsonValue::as_str).unwrap_or("");
            let kb = b.get("kind").and_then(JsonValue::as_str).unwrap_or("");
            if ka != kb {
                return if ka == "folder" {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                };
            }
            let ord = match sort_by {
                "size" => a
                    .get("size")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    .cmp(&b.get("size").and_then(JsonValue::as_u64).unwrap_or(0)),
                "date" => a
                    .get("lastModified")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    .cmp(&b.get("lastModified").and_then(JsonValue::as_u64).unwrap_or(0)),
                "type" => a
                    .get("extension")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .cmp(b.get("extension").and_then(JsonValue::as_str).unwrap_or("")),
                _ => a
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .cmp(&b.get("name").and_then(JsonValue::as_str).unwrap_or("").to_ascii_lowercase()),
            };
            if sort_desc { ord.reverse() } else { ord }
        });

        let total = items.len();
        let per_page: usize = req.query.get("perPage").and_then(|s| s.parse().ok()).unwrap_or(24).clamp(1, 500);
        let page: usize = req.query.get("page").and_then(|s| s.parse().ok()).unwrap_or(1).max(1);
        let total_pages = total.div_ceil(per_page).max(1);
        let ms = (started.elapsed().as_secs_f64() * 10000.0).round() / 10.0;

        let mut resp = BTreeMap::new();
        resp.insert("ok".into(), JsonValue::Bool(true));
        resp.insert("volume".into(), JsonValue::String(vol.name.clone()));
        resp.insert("volumeLabel".into(), JsonValue::String(vol.label.clone()));
        resp.insert("path".into(), JsonValue::String(clean_path.clone()));
        resp.insert("fallbackApplied".into(), JsonValue::Bool(false));
        resp.insert("recursive".into(), JsonValue::Bool(recursive));
        resp.insert("serverPaginated".into(), JsonValue::Bool(false));
        resp.insert("filterApplied".into(), JsonValue::Bool(false));
        resp.insert("breadcrumbs".into(), build_breadcrumbs_value(&clean_path));
        resp.insert("items".into(), JsonValue::Array(items));
        resp.insert("total".into(), JsonValue::Number(total as f64));
        resp.insert("page".into(), JsonValue::Number(page as f64));
        resp.insert("perPage".into(), JsonValue::Number(per_page as f64));
        resp.insert("totalPages".into(), JsonValue::Number(total_pages as f64));
        resp.insert("fromCache".into(), JsonValue::Bool(false));
        resp.insert("durationMs".into(), JsonValue::Number(ms));
        resp.insert("quota".into(), build_quota_value(vol, &root));
        if req.query.get("includeTree").map(String::as_str) == Some("1") {
            let mut folders = Vec::new();
            collect_tree(&root, "", true, 0, &meta, &mut folders);
            resp.insert("tree".into(), JsonValue::Array(folders));
        }

        Ok(HttpResponse::json(200, JsonValue::Object(resp).to_json_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_list_items(
        &self,
        vol: &VolumeConfig,
        profile: &str,
        abs_dir: &Path,
        rel_dir: &str,
        meta: &JsonValue,
        search: &str,
        recursive: bool,
        depth: usize,
        out: &mut Vec<JsonValue>,
    ) {
        let Ok(rd) = fs::read_dir(abs_dir) else { return };
        for entry in rd.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(md) = fs::symlink_metadata(entry.path()) else { continue };
            if md.file_type().is_symlink() {
                continue;
            }
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", rel_dir, name)
            };
            let mtime = unix_secs(md.modified().ok());
            if md.is_dir() {
                if !recursive || name.to_ascii_lowercase().contains(search) {
                    let fm = meta.get("folders").and_then(|f| f.get(&rel));
                    let mut map = BTreeMap::new();
                    map.insert("kind".into(), JsonValue::String("folder".into()));
                    map.insert("name".into(), JsonValue::String(name.clone()));
                    map.insert("path".into(), JsonValue::String(rel.clone()));
                    map.insert(
                        "color".into(),
                        fm.and_then(|v| v.get("color")).cloned().unwrap_or(JsonValue::Null),
                    );
                    map.insert(
                        "icon".into(),
                        fm.and_then(|v| v.get("icon")).cloned().unwrap_or(JsonValue::Null),
                    );
                    map.insert(
                        "pinned".into(),
                        JsonValue::Bool(fm.and_then(|v| v.get("pinned")).and_then(JsonValue::as_bool).unwrap_or(false)),
                    );
                    map.insert("itemCount".into(), JsonValue::Number(count_visible_children(&entry.path()) as f64));
                    map.insert("lastModified".into(), JsonValue::Number(mtime as f64));
                    out.push(JsonValue::Object(map));
                }
                if recursive && depth < 6 {
                    self.collect_list_items(vol, profile, &entry.path(), &rel, meta, search, true, depth + 1, out);
                }
            } else if md.is_file() && (search.is_empty() || name.to_ascii_lowercase().contains(search)) {
                out.push(self.serialize_file_value(vol, profile, &rel, &name, md.len(), mtime, meta));
            }
        }
    }

    fn handle_tree(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let vol = self.resolve_volume(req.query.get("volume").map(String::as_str))?;
        let clean_path = normalize_relative_path(req.query.get("path").map(String::as_str).unwrap_or(""))?;
        let root = self.root_canon(vol)?;
        let abs_dir = resolve_confined(&root, &clean_path)?;
        let full = req.query.get("full").map(String::as_str) == Some("1");
        let meta = read_meta(&root);

        let mut folders = Vec::new();
        if full {
            collect_tree(&root, "", true, 0, &meta, &mut folders);
        } else {
            collect_tree(&abs_dir, &clean_path, false, 0, &meta, &mut folders);
        }

        let mut resp = BTreeMap::new();
        resp.insert("ok".into(), JsonValue::Bool(true));
        resp.insert("volume".into(), JsonValue::String(vol.name.clone()));
        resp.insert("folders".into(), JsonValue::Array(folders));
        Ok(HttpResponse::json(200, JsonValue::Object(resp).to_json_string()))
    }

    fn handle_trash(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let vol = self.resolve_volume(req.query.get("volume").map(String::as_str))?;
        let root = self.root_canon(vol)?;
        let indexed = read_trash_index(&root);
        let mut entries = Vec::new();
        let mut seen = Vec::new();
        for rec in &indexed {
            if let Some(sn) = rec.get("storedName").and_then(JsonValue::as_str) {
                seen.push(sn.to_string());
            }
            let ts = rec.get("deletedAt").and_then(JsonValue::as_u64).unwrap_or(0);
            let mut row = BTreeMap::new();
            row.insert("id".into(), rec.get("id").cloned().unwrap_or(JsonValue::String(String::new())));
            row.insert("name".into(), rec.get("name").cloned().unwrap_or(JsonValue::String(String::new())));
            row.insert(
                "originalPath".into(),
                rec.get("originalPath").cloned().unwrap_or(JsonValue::String(String::new())),
            );
            row.insert("isFolder".into(), rec.get("isFolder").cloned().unwrap_or(JsonValue::Bool(false)));
            row.insert("size".into(), rec.get("size").cloned().unwrap_or(JsonValue::Number(0.0)));
            row.insert("deletedAt".into(), JsonValue::String(ts.to_string()));
            row.insert("deletedAtTs".into(), JsonValue::Number(ts as f64));
            entries.push(JsonValue::Object(row));
        }

        let trash_dir = root.join(TRASH_DIRNAME);
        if trash_dir.is_dir() {
            if let Ok(rd) = fs::read_dir(&trash_dir) {
                for entry in rd.filter_map(Result::ok) {
                    let stored = entry.file_name().to_string_lossy().to_string();
                    if stored == TRASH_INDEX_FILENAME || seen.contains(&stored) {
                        continue;
                    }
                    if let Some((id, name)) = stored.split_once("__") {
                        let Ok(md) = fs::symlink_metadata(entry.path()) else { continue };
                        let ts = unix_secs(md.modified().ok());
                        let mut row = BTreeMap::new();
                        row.insert("id".into(), JsonValue::String(id.into()));
                        row.insert("name".into(), JsonValue::String(name.into()));
                        row.insert("originalPath".into(), JsonValue::String(name.into()));
                        row.insert("isFolder".into(), JsonValue::Bool(md.is_dir()));
                        row.insert("size".into(), JsonValue::Number(md.len() as f64));
                        row.insert("deletedAt".into(), JsonValue::String(ts.to_string()));
                        row.insert("deletedAtTs".into(), JsonValue::Number(ts as f64));
                        entries.push(JsonValue::Object(row));
                    }
                }
            }
        }

        let mut resp = BTreeMap::new();
        resp.insert("ok".into(), JsonValue::Bool(true));
        resp.insert("entries".into(), JsonValue::Array(entries));
        resp.insert("quota".into(), build_quota_value(vol, &root));
        Ok(HttpResponse::json(200, JsonValue::Object(resp).to_json_string()))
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
        let safe_name: String = name
            .chars()
            .map(|c| if matches!(c, '"' | '\\' | '\r' | '\n') { '_' } else { c })
            .collect();

        let mut headers = vec![
            ("Content-Type".into(), guess_mime(name).into()),
            ("Content-Length".into(), bytes.len().to_string()),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            (
                "Content-Disposition".into(),
                format!("{}; filename=\"{}\"", if inline { "inline" } else { "attachment" }, safe_name),
            ),
            (
                "Cache-Control".into(),
                if is_thumb {
                    "private, max-age=86400".into()
                } else {
                    "private, no-store".into()
                },
            ),
        ];
        if inline {
            headers.push(("Content-Security-Policy".into(), "sandbox".into()));
        }

        Ok(HttpResponse { status: 200, headers, body: bytes })
    }

    fn handle_share(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let token = req.query.get("token").map(String::as_str).unwrap_or("");
        let (payload_b64, sig) = token
            .split_once('.')
            .ok_or_else(|| SecurityError::new(403, "errors.access_denied", "Invalid share token."))?;
        let expected = base64url_encode(&hmac_sha256(&self.share_secret, payload_b64.as_bytes()));
        if !constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
            return Err(SecurityError::new(403, "errors.access_denied", "Invalid share signature."));
        }
        let raw_bytes = base64url_decode(payload_b64)
            .ok_or_else(|| SecurityError::new(403, "errors.access_denied", "Malformed share token."))?;
        let raw_str = std::str::from_utf8(&raw_bytes)
            .map_err(|_| SecurityError::new(403, "errors.access_denied", "Malformed share token."))?;
        let claims = parse_json(raw_str)
            .ok_or_else(|| SecurityError::new(403, "errors.access_denied", "Malformed share claims."))?;
        let exp = claims.get("exp").and_then(JsonValue::as_u64).unwrap_or(0);
        if unix_secs(Some(SystemTime::now())) > exp {
            return Err(SecurityError::new(403, "errors.access_denied", "Share link expired."));
        }
        let vol_name = claims.get("v").and_then(JsonValue::as_str);
        let rel_path = claims.get("p").and_then(JsonValue::as_str).unwrap_or("");
        let inline = claims.get("i").and_then(JsonValue::as_bool).unwrap_or(false);
        let vol = self.resolve_volume(vol_name)?;
        let root = self.root_canon(vol)?;
        let abs = resolve_confined(&root, rel_path)?;
        let bytes = fs::read(&abs).map_err(|_| SecurityError::new(404, "errors.not_found", "File not found."))?;
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
        let safe_name: String = name
            .chars()
            .map(|c| if matches!(c, '"' | '\\' | '\r' | '\n') { '_' } else { c })
            .collect();

        Ok(HttpResponse {
            status: 200,
            headers: vec![
                ("Content-Type".into(), guess_mime(name).into()),
                ("Content-Length".into(), bytes.len().to_string()),
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Content-Security-Policy".into(), "sandbox".into()),
                (
                    "Content-Disposition".into(),
                    format!("{}; filename=\"{}\"", if inline { "inline" } else { "attachment" }, safe_name),
                ),
            ],
            body: bytes,
        })
    }

    fn handle_presign(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        self.assert_csrf(req, None)?;
        Err(SecurityError::new(
            422,
            "errors.presign_not_configured",
            "Direct-to-cloud presigned uploads require configuring a cloud storage adapter (e.g., OpenDAL or AWS SDK).",
        ))
    }

    fn handle_upload(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let ct = req.headers.get("content-type").map(String::as_str).unwrap_or("");
        let boundary = extract_multipart_boundary(ct)
            .ok_or_else(|| SecurityError::new(400, "errors.upload_failed", "Missing multipart boundary."))?;
        let parts = parse_multipart(&req.body, &boundary);

        let form_token = parts.fields.get("_token").map(String::as_str);
        self.assert_csrf(req, form_token)?;

        let profile = parts.fields.get("profile").map(String::as_str).unwrap_or("default");
        let vol = self.resolve_volume(parts.fields.get("volume").map(String::as_str))?;
        if vol.read_only {
            return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
        }
        let dir_path = normalize_relative_path(parts.fields.get("path").map(String::as_str).unwrap_or(""))?;
        let (raw_name, mut file_bytes) = parts
            .file
            .ok_or_else(|| SecurityError::new(422, "errors.upload_failed", "No uploaded file found."))?;
        let name = assert_safe_filename(parts.fields.get("originalName").map(String::as_str).unwrap_or(&raw_name))?;
        let root = self.root_canon(vol)?;

        if let (Some(raw_uid), Some(ci_str), Some(tc_str)) = (
            parts.fields.get("uploadId"),
            parts.fields.get("chunkIndex"),
            parts.fields.get("totalChunks"),
        ) {
            let uid: String = raw_uid
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .collect();
            if !uid.is_empty() {
                let ci: usize = ci_str
                    .parse()
                    .map_err(|_| SecurityError::new(400, "errors.upload_failed", "Invalid chunkIndex."))?;
                let tc: usize = tc_str
                    .parse()
                    .map_err(|_| SecurityError::new(400, "errors.upload_failed", "Invalid totalChunks."))?;
                if tc == 0 || ci >= tc {
                    return Err(SecurityError::new(400, "errors.upload_failed", "Invalid chunk range."));
                }
                let chunk_dir = root.join(CHUNK_DIRNAME).join(&uid);
                fs::create_dir_all(&chunk_dir).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                fs::write(chunk_dir.join(format!("{}.part", ci)), &file_bytes)
                    .map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                if ci + 1 < tc {
                    return Ok(HttpResponse::json(
                        200,
                        format!("{{\"ok\":true,\"completed\":false,\"chunkIndex\":{},\"totalChunks\":{}}}", ci, tc),
                    ));
                }
                let mut combined = Vec::new();
                for i in 0..tc {
                    let p = fs::read(chunk_dir.join(format!("{}.part", i))).map_err(|_| {
                        let _ = fs::remove_dir_all(&chunk_dir);
                        SecurityError::new(422, "errors.upload_failed", "Missing upload chunk.")
                    })?;
                    if combined.len() + p.len() > self.config.upload_max_size_bytes {
                        let _ = fs::remove_dir_all(&chunk_dir);
                        return Err(SecurityError::new(422, "errors.file_too_large", "File exceeds maximum upload size."));
                    }
                    combined.extend_from_slice(&p);
                }
                let _ = fs::remove_dir_all(&chunk_dir);
                file_bytes = combined;
            }
        } else if file_bytes.len() > self.config.upload_max_size_bytes {
            return Err(SecurityError::new(422, "errors.file_too_large", "File exceeds maximum upload size."));
        }

        if get_extension(&name) == "svg" {
            let clean_svg = sanitize_svg(&String::from_utf8_lossy(&file_bytes));
            file_bytes = clean_svg.into_bytes();
        }

        let rel_dest = if dir_path.is_empty() {
            name.clone()
        } else {
            format!("{}/{}", dir_path, name)
        };
        let abs_dest = resolve_confined(&root, &rel_dest)?;
        if let Some(parent) = abs_dest.parent() {
            fs::create_dir_all(parent).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
        }
        fs::write(&abs_dest, &file_bytes).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;

        let now = unix_secs(Some(SystemTime::now()));
        let meta = read_meta(&root);
        let mut resp = BTreeMap::new();
        resp.insert("ok".into(), JsonValue::Bool(true));
        resp.insert("completed".into(), JsonValue::Bool(true));
        resp.insert(
            "file".into(),
            self.serialize_file_value(vol, profile, &rel_dest, &name, file_bytes.len() as u64, now, &meta),
        );
        resp.insert("quota".into(), build_quota_value(vol, &root));
        Ok(HttpResponse::json(200, JsonValue::Object(resp).to_json_string()))
    }

    fn handle_image_edit(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        let ct = req.headers.get("content-type").map(String::as_str).unwrap_or("");
        let boundary = extract_multipart_boundary(ct)
            .ok_or_else(|| SecurityError::new(400, "errors.upload_failed", "Missing multipart boundary."))?;
        let parts = parse_multipart(&req.body, &boundary);
        self.assert_csrf(req, parts.fields.get("_token").map(String::as_str))?;

        let vol = self.resolve_volume(parts.fields.get("volume").map(String::as_str))?;
        if vol.read_only {
            return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
        }
        let src_rel = normalize_relative_path(parts.fields.get("path").map(String::as_str).unwrap_or(""))?;
        if src_rel.is_empty() {
            return Err(SecurityError::new(400, "errors.invalid_path", "Image path is required."));
        }
        let (_, bytes) = parts
            .file
            .ok_or_else(|| SecurityError::new(422, "errors.upload_failed", "Missing edited image file."))?;
        if bytes.len() > self.config.upload_max_size_bytes {
            return Err(SecurityError::new(422, "errors.file_too_large", "Edited image exceeds upload limit."));
        }

        let mode = parts.fields.get("mode").map(String::as_str).unwrap_or("copy");
        let (parent, src_base) = match src_rel.rsplit_once('/') {
            Some((p, b)) => (p, b),
            None => ("", src_rel.as_str()),
        };
        let target_name = if mode == "overwrite" {
            assert_safe_filename(src_base)?
        } else {
            let fallback = format!("edited_{}", src_base);
            let raw_out = parts.fields.get("outputName").map(String::as_str).filter(|s| !s.is_empty()).unwrap_or(&fallback);
            assert_safe_filename(raw_out)?
        };
        let dest_rel = if parent.is_empty() {
            target_name
        } else {
            format!("{}/{}", parent, target_name)
        };
        let root = self.root_canon(vol)?;
        let abs_dest = resolve_confined(&root, &dest_rel)?;
        if let Some(p) = abs_dest.parent() {
            fs::create_dir_all(p).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
        }
        fs::write(&abs_dest, &bytes).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;

        Ok(HttpResponse::json(
            200,
            format!("{{\"ok\":true,\"path\":{},\"message\":\"Image saved.\"}}", json_str(&dest_rel)),
        ))
    }

    fn handle_zip(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        self.assert_csrf(req, None)?;
        let body_str = std::str::from_utf8(&req.body)
            .map_err(|_| SecurityError::new(400, "errors.invalid_json", "Invalid UTF-8 body."))?;
        let payload = parse_json(body_str)
            .ok_or_else(|| SecurityError::new(400, "errors.invalid_json", "Invalid JSON payload."))?;
        let vol = self.resolve_volume(payload.get("volume").and_then(JsonValue::as_str))?;
        let raw_paths = extract_str_array(&payload, "paths");
        if raw_paths.is_empty() {
            return Err(SecurityError::new(422, "errors.invalid_json", "Paths are required."));
        }
        let root = self.root_canon(vol)?;
        let mut entries = Vec::new();
        for raw in raw_paths {
            collect_zip_entries(&root, &raw, &mut entries)?;
        }
        let zip_bytes = build_zip(&entries);
        Ok(HttpResponse {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/zip".into()),
                ("Content-Length".into(), zip_bytes.len().to_string()),
                ("Content-Disposition".into(), "attachment; filename=\"archive.zip\"".into()),
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Cache-Control".into(), "private, no-store".into()),
            ],
            body: zip_bytes,
        })
    }

    fn handle_action(&self, req: &HttpRequest) -> Result<HttpResponse, SecurityError> {
        self.assert_csrf(req, None)?;
        let body_str = std::str::from_utf8(&req.body)
            .map_err(|_| SecurityError::new(400, "errors.invalid_json", "Invalid UTF-8 body."))?;
        let payload = parse_json(body_str)
            .ok_or_else(|| SecurityError::new(400, "errors.invalid_json", "Invalid JSON payload."))?;
        let action = payload.get("action").and_then(JsonValue::as_str).unwrap_or("");
        let vol = self.resolve_volume(payload.get("volume").and_then(JsonValue::as_str))?;
        let root = self.root_canon(vol)?;

        match action {
            "createFolder" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let parent = normalize_relative_path(payload.get("parentPath").and_then(JsonValue::as_str).unwrap_or(""))?;
                let name = normalize_segment(payload.get("name").and_then(JsonValue::as_str).unwrap_or(""))?;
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
                let old_rel = normalize_relative_path(payload.get("path").and_then(JsonValue::as_str).unwrap_or(""))?;
                if old_rel.is_empty() {
                    return Err(SecurityError::new(400, "errors.invalid_path", "Path is required."));
                }
                let new_name = normalize_segment(payload.get("newName").and_then(JsonValue::as_str).unwrap_or(""))?;
                let parent = old_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                let new_rel = if parent.is_empty() { new_name.clone() } else { format!("{}/{}", parent, new_name) };
                let old_abs = resolve_confined(&root, &old_rel)?;
                let new_abs = resolve_confined(&root, &new_rel)?;
                if old_abs.is_file() {
                    assert_safe_filename(&new_name)?;
                }
                fs::rename(&old_abs, &new_abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                remap_meta_path(&root, &old_rel, &new_rel);
                Ok(HttpResponse::json(
                    200,
                    format!("{{\"ok\":true,\"path\":{},\"message\":{}}}", json_str(&new_rel), json_str(&format!("Renamed to {}", new_name))),
                ))
            }
            "clone" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let src_rel = normalize_relative_path(payload.get("path").and_then(JsonValue::as_str).unwrap_or(""))?;
                if src_rel.is_empty() {
                    return Err(SecurityError::new(400, "errors.invalid_path", "Path is required."));
                }
                let (parent, base) = match src_rel.rsplit_once('/') {
                    Some((p, b)) => (p, b),
                    None => ("", src_rel.as_str()),
                };
                let fallback = format!("copy_{}", base);
                let raw_new = payload.get("newName").and_then(JsonValue::as_str).filter(|s| !s.is_empty()).unwrap_or(&fallback);
                let new_name = normalize_segment(raw_new)?;
                let dest_rel = if parent.is_empty() { new_name.clone() } else { format!("{}/{}", parent, new_name) };
                let src_abs = resolve_confined(&root, &src_rel)?;
                let dest_abs = resolve_confined(&root, &dest_rel)?;
                if !src_abs.exists() {
                    return Err(SecurityError::new(404, "errors.not_found", "Source item not found."));
                }
                if src_abs.is_file() {
                    assert_safe_filename(&new_name)?;
                }
                if dest_abs.exists() {
                    return Err(SecurityError::new(422, "errors.already_exists", "Destination already exists."));
                }
                copy_recursive(&src_abs, &dest_abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                Ok(HttpResponse::json(
                    200,
                    format!("{{\"ok\":true,\"path\":{},\"message\":{}}}", json_str(&dest_rel), json_str(&format!("Cloned to {}", new_name))),
                ))
            }
            "move" | "bulkMove" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let copy_mode = payload.get("mode").and_then(JsonValue::as_str) == Some("copy")
                    || payload.get("copy").and_then(JsonValue::as_bool).unwrap_or(false);
                let raw_target = payload
                    .get("targetDir")
                    .and_then(JsonValue::as_str)
                    .or_else(|| payload.get("targetPath").and_then(JsonValue::as_str))
                    .unwrap_or("");
                let target_dir = normalize_relative_path(raw_target)?;
                let mut src_list = extract_str_array(&payload, "paths");
                if action != "bulkMove" && src_list.is_empty() {
                    if let Some(p) = payload.get("path").and_then(JsonValue::as_str) {
                        src_list.push(p.to_string());
                    }
                }
                for raw_src in src_list {
                    let src_rel = normalize_relative_path(&raw_src)?;
                    if src_rel.is_empty() {
                        return Err(SecurityError::new(400, "errors.invalid_path", "Invalid source path."));
                    }
                    let base = src_rel.rsplit('/').next().unwrap_or(&src_rel);
                    let dest_rel = if target_dir.is_empty() {
                        base.to_string()
                    } else {
                        format!("{}/{}", target_dir, base)
                    };
                    if dest_rel == src_rel || dest_rel.starts_with(&format!("{}/", src_rel)) {
                        return Err(SecurityError::new(422, "errors.invalid_move", "Cannot move a folder into itself."));
                    }
                    let src_abs = resolve_confined(&root, &src_rel)?;
                    let dest_abs = resolve_confined(&root, &dest_rel)?;
                    if let Some(p) = dest_abs.parent() {
                        fs::create_dir_all(p).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    }
                    if copy_mode {
                        copy_recursive(&src_abs, &dest_abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    } else {
                        fs::rename(&src_abs, &dest_abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                        remap_meta_path(&root, &src_rel, &dest_rel);
                    }
                }
                Ok(HttpResponse::json(
                    200,
                    format!("{{\"ok\":true,\"message\":{}}}", json_str(if copy_mode { "Items copied." } else { "Items moved." })),
                ))
            }
            "delete" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let mut paths = extract_str_array(&payload, "paths");
                if paths.is_empty() {
                    if let Some(p) = payload.get("path").and_then(JsonValue::as_str) {
                        paths.push(p.to_string());
                    }
                }
                let mut trash_list = read_trash_index(&root);
                for raw in paths {
                    let clean = normalize_relative_path(&raw)?;
                    if clean.is_empty() {
                        continue;
                    }
                    let abs = resolve_confined(&root, &clean)?;
                    let Ok(md) = fs::symlink_metadata(&abs) else { continue };
                    if self.config.trash_enabled {
                        let trash_dir = root.join(TRASH_DIRNAME);
                        fs::create_dir_all(&trash_dir).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                        let id = format!("{:x}", unix_nanos());
                        let base_name = clean.rsplit('/').next().unwrap_or(&clean);
                        let stored_name = format!("{}__{}", id, base_name);
                        let size = if md.is_dir() { compute_dir_stats(&abs, "").bytes } else { md.len() };
                        fs::rename(&abs, trash_dir.join(&stored_name))
                            .map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                        let mut rec = BTreeMap::new();
                        rec.insert("id".into(), JsonValue::String(id));
                        rec.insert("name".into(), JsonValue::String(base_name.into()));
                        rec.insert("originalPath".into(), JsonValue::String(clean));
                        rec.insert("isFolder".into(), JsonValue::Bool(md.is_dir()));
                        rec.insert("size".into(), JsonValue::Number(size as f64));
                        rec.insert("deletedAt".into(), JsonValue::Number(unix_secs(Some(SystemTime::now())) as f64));
                        rec.insert("storedName".into(), JsonValue::String(stored_name));
                        trash_list.push(JsonValue::Object(rec));
                    } else if md.is_dir() {
                        fs::remove_dir_all(&abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    } else {
                        fs::remove_file(&abs).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    }
                }
                if self.config.trash_enabled {
                    write_trash_index(&root, &trash_list);
                }
                let mut resp = BTreeMap::new();
                resp.insert("ok".into(), JsonValue::Bool(true));
                resp.insert("message".into(), JsonValue::String("Deleted.".into()));
                resp.insert("quota".into(), build_quota_value(vol, &root));
                Ok(HttpResponse::json(200, JsonValue::Object(resp).to_json_string()))
            }
            "restoreTrash" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let id = payload.get("id").and_then(JsonValue::as_str).unwrap_or("");
                let mut trash_list = read_trash_index(&root);
                let idx = trash_list
                    .iter()
                    .position(|rec| rec.get("id").and_then(JsonValue::as_str) == Some(id))
                    .ok_or_else(|| SecurityError::new(404, "errors.not_found", "Trash entry not found."))?;
                let rec = trash_list.remove(idx);
                let orig = rec.get("originalPath").and_then(JsonValue::as_str).unwrap_or("");
                let stored = rec.get("storedName").and_then(JsonValue::as_str).unwrap_or("");
                let dest_abs = resolve_confined(&root, orig)?;
                if let Some(p) = dest_abs.parent() {
                    fs::create_dir_all(p).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                }
                fs::rename(root.join(TRASH_DIRNAME).join(stored), &dest_abs)
                    .map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                write_trash_index(&root, &trash_list);
                Ok(HttpResponse::json(200, "{\"ok\":true,\"message\":\"Restored.\"}".into()))
            }
            "purgeTrash" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let id = payload.get("id").and_then(JsonValue::as_str).unwrap_or("");
                let trash_dir = root.join(TRASH_DIRNAME);
                let mut trash_list = read_trash_index(&root);
                trash_list.retain(|rec| {
                    if rec.get("id").and_then(JsonValue::as_str) == Some(id) {
                        if let Some(stored) = rec.get("storedName").and_then(JsonValue::as_str) {
                            let p = trash_dir.join(stored);
                            if p.is_dir() {
                                let _ = fs::remove_dir_all(p);
                            } else {
                                let _ = fs::remove_file(p);
                            }
                        }
                        return false;
                    }
                    true
                });
                write_trash_index(&root, &trash_list);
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
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let _ = fs::remove_dir_all(root.join(TRASH_DIRNAME));
                Ok(HttpResponse::json(200, "{\"ok\":true,\"message\":\"Trash emptied.\"}".into()))
            }
            "saveMetadata" | "togglePin" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let rel = normalize_relative_path(payload.get("path").and_then(JsonValue::as_str).unwrap_or(""))?;
                if rel.is_empty() {
                    return Err(SecurityError::new(400, "errors.invalid_path", "Folder path is required."));
                }
                let mut meta = read_meta(&root);
                let folders = ensure_meta_bucket(&mut meta, "folders");
                let entry = folders
                    .entry(rel)
                    .or_insert_with(|| JsonValue::Object(BTreeMap::new()));
                let mut pinned = false;
                if let Some(obj) = entry.as_object_mut() {
                    if action == "togglePin" {
                        pinned = !obj.get("pinned").and_then(JsonValue::as_bool).unwrap_or(false);
                        obj.insert("pinned".into(), JsonValue::Bool(pinned));
                    } else {
                        let color = payload
                            .get("color")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .map(|s| JsonValue::String(s.into()))
                            .unwrap_or(JsonValue::Null);
                        let icon = payload
                            .get("icon")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .map(|s| JsonValue::String(s.into()))
                            .unwrap_or(JsonValue::Null);
                        obj.insert("color".into(), color);
                        obj.insert("icon".into(), icon);
                        pinned = obj.get("pinned").and_then(JsonValue::as_bool).unwrap_or(false);
                    }
                }
                write_meta(&root, &meta);
                Ok(HttpResponse::json(200, format!("{{\"ok\":true,\"pinned\":{},\"message\":\"Saved.\"}}", pinned)))
            }
            "saveFileMetadata" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let rel = normalize_relative_path(payload.get("path").and_then(JsonValue::as_str).unwrap_or(""))?;
                if rel.is_empty() {
                    return Err(SecurityError::new(400, "errors.invalid_path", "File path is required."));
                }
                let mut meta = read_meta(&root);
                let files = ensure_meta_bucket(&mut meta, "files");
                let mut fm = BTreeMap::new();
                if let Some(alt) = payload.get("alt").and_then(JsonValue::as_str) {
                    fm.insert("alt".into(), JsonValue::String(alt.into()));
                }
                if let Some(title) = payload.get("title").and_then(JsonValue::as_str) {
                    fm.insert("title".into(), JsonValue::String(title.into()));
                }
                if let Some(caption) = payload.get("caption").and_then(JsonValue::as_str) {
                    fm.insert("caption".into(), JsonValue::String(caption.into()));
                }
                let tags: Vec<JsonValue> = extract_str_array(&payload, "tags")
                    .into_iter()
                    .map(JsonValue::String)
                    .collect();
                fm.insert("tags".into(), JsonValue::Array(tags));
                let fp = match payload.get("focalPoint").and_then(JsonValue::as_object) {
                    Some(obj) => match (
                        obj.get("x").and_then(JsonValue::as_f64),
                        obj.get("y").and_then(JsonValue::as_f64),
                    ) {
                        (Some(x), Some(y)) => {
                            let mut fp_map = BTreeMap::new();
                            fp_map.insert("x".into(), JsonValue::Number(x.clamp(0.0, 1.0)));
                            fp_map.insert("y".into(), JsonValue::Number(y.clamp(0.0, 1.0)));
                            JsonValue::Object(fp_map)
                        }
                        _ => JsonValue::Null,
                    },
                    None => JsonValue::Null,
                };
                fm.insert("focalPoint".into(), fp);
                let fm_val = JsonValue::Object(fm);
                files.insert(rel, fm_val.clone());
                write_meta(&root, &meta);
                Ok(HttpResponse::json(
                    200,
                    format!("{{\"ok\":true,\"meta\":{},\"message\":\"Saved.\"}}", fm_val.to_json_string()),
                ))
            }
            "createShareLink" => {
                let rel = normalize_relative_path(payload.get("path").and_then(JsonValue::as_str).unwrap_or(""))?;
                if rel.is_empty() {
                    return Err(SecurityError::new(400, "errors.invalid_path", "Path is required."));
                }
                let ttl = payload
                    .get("ttl")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(86400)
                    .clamp(60, 30 * 86400);
                let exp = unix_secs(Some(SystemTime::now())) + ttl;
                let inline = payload.get("inline").and_then(JsonValue::as_bool).unwrap_or(false);
                let mut claims = BTreeMap::new();
                claims.insert("v".into(), JsonValue::String(vol.name.clone()));
                claims.insert("p".into(), JsonValue::String(rel));
                claims.insert("exp".into(), JsonValue::Number(exp as f64));
                claims.insert("i".into(), JsonValue::Bool(inline));
                let payload_b64 = base64url_encode(JsonValue::Object(claims).to_json_string().as_bytes());
                let sig = base64url_encode(&hmac_sha256(&self.share_secret, payload_b64.as_bytes()));
                let base = self.config.base_url.trim_end_matches('/');
                let share_url = format!("{}/share?token={}.{}", base, payload_b64, sig);
                Ok(HttpResponse::json(
                    200,
                    format!("{{\"ok\":true,\"url\":{},\"expiresAt\":{}}}", json_str(&share_url), exp),
                ))
            }
            "extractZip" => {
                if vol.read_only {
                    return Err(SecurityError::new(403, "errors.access_denied", "Volume is read-only."));
                }
                let rel = normalize_relative_path(payload.get("path").and_then(JsonValue::as_str).unwrap_or(""))?;
                if rel.is_empty() {
                    return Err(SecurityError::new(400, "errors.invalid_path", "Archive path is required."));
                }
                let abs_zip = resolve_confined(&root, &rel)?;
                let raw_zip = fs::read(&abs_zip).map_err(|_| SecurityError::new(404, "errors.not_found", "Archive not found."))?;
                let max_total = (self.config.upload_max_size_bytes * 5).max(50 * 1024 * 1024);
                let entries = parse_store_zip(&raw_zip, max_total)
                    .map_err(|msg| SecurityError::new(422, "errors.invalid_archive", msg))?;
                let parent = rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                let mut count = 0usize;
                for entry in entries {
                    let clean_member = match normalize_relative_path(&entry.name) {
                        Ok(c) if !c.is_empty() => c,
                        _ => continue,
                    };
                    let base = clean_member.rsplit('/').next().unwrap_or(&clean_member);
                    if assert_safe_filename(base).is_err() {
                        continue;
                    }
                    let dest_rel = if parent.is_empty() {
                        clean_member
                    } else {
                        format!("{}/{}", parent, clean_member)
                    };
                    let Ok(dest_abs) = resolve_confined(&root, &dest_rel) else { continue };
                    if let Some(p) = dest_abs.parent() {
                        fs::create_dir_all(p).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    }
                    fs::write(&dest_abs, &entry.data).map_err(|e| SecurityError::new(500, "errors.io", e.to_string()))?;
                    count += 1;
                }
                Ok(HttpResponse::json(
                    200,
                    format!("{{\"ok\":true,\"extractedFiles\":{},\"message\":\"Extracted {} files.\"}}", count, count),
                ))
            }
            "quotaDetails" => {
                let stats = compute_dir_stats(&root, "");
                let by_type: Vec<JsonValue> = stats
                    .by_category
                    .into_iter()
                    .map(|(cat, bytes)| {
                        let mut m = BTreeMap::new();
                        m.insert("category".into(), JsonValue::String(cat));
                        m.insert("bytes".into(), JsonValue::Number(bytes as f64));
                        m.insert("sizeFormatted".into(), JsonValue::String(format_bytes(bytes)));
                        JsonValue::Object(m)
                    })
                    .collect();
                let trash_bytes: u64 = read_trash_index(&root)
                    .iter()
                    .filter_map(|r| r.get("size").and_then(JsonValue::as_u64))
                    .sum();
                let mut resp = BTreeMap::new();
                resp.insert("ok".into(), JsonValue::Bool(true));
                resp.insert("quota".into(), build_quota_value(vol, &root));
                resp.insert("fileCount".into(), JsonValue::Number(stats.files as f64));
                resp.insert("folderCount".into(), JsonValue::Number(stats.folders as f64));
                resp.insert("byType".into(), JsonValue::Array(by_type));
                resp.insert("topFolders".into(), JsonValue::Array(Vec::new()));
                resp.insert("largestFiles".into(), JsonValue::Array(stats.largest_files));
                resp.insert("trashBytes".into(), JsonValue::Number(trash_bytes as f64));
                resp.insert("trashFormatted".into(), JsonValue::String(format_bytes(trash_bytes)));
                Ok(HttpResponse::json(200, JsonValue::Object(resp).to_json_string()))
            }
            "suggestFileMetadata" => {
                let rel = normalize_relative_path(payload.get("path").and_then(JsonValue::as_str).unwrap_or(""))?;
                if rel.is_empty() {
                    return Err(SecurityError::new(400, "errors.invalid_path", "Path is required."));
                }
                let base = rel.rsplit('/').next().unwrap_or(&rel);
                let stem = match base.rfind('.') {
                    Some(i) if i > 0 => &base[..i],
                    _ => base,
                };
                let mut title_words = Vec::new();
                let mut tags = Vec::new();
                for word in stem.split(['-', '_', '.', ' ']).filter(|w| !w.is_empty()) {
                    let low = word.to_lowercase();
                    if low.chars().count() >= 2 {
                        tags.push(JsonValue::String(low));
                    }
                    let mut chars = word.chars();
                    if let Some(first) = chars.next() {
                        let cap = format!("{}{}", first.to_uppercase(), chars.as_str().to_lowercase());
                        title_words.push(cap);
                    }
                }
                let title = title_words.join(" ");
                let mut resp = BTreeMap::new();
                resp.insert("ok".into(), JsonValue::Bool(true));
                resp.insert("alt".into(), JsonValue::String(title.clone()));
                resp.insert("title".into(), JsonValue::String(title));
                resp.insert("tags".into(), JsonValue::Array(tags));
                Ok(HttpResponse::json(200, JsonValue::Object(resp).to_json_string()))
            }
            "importUrl" => Err(SecurityError::new(
                422,
                "errors.import_url_disabled",
                "Remote URL import is disabled by default for SSRF protection.",
            )),
            "clearCache" | "checkUsage" | "abortUpload" => {
                Ok(HttpResponse::json(200, "{\"ok\":true,\"usage\":[],\"message\":\"OK\"}".into()))
            }
            _ => Err(SecurityError::new(422, "errors.unknown_action", format!("Unknown action \"{}\".", action))),
        }
    }
}

struct DirStats {
    bytes: u64,
    files: usize,
    folders: usize,
    by_category: BTreeMap<String, u64>,
    largest_files: Vec<JsonValue>,
}

fn compute_dir_stats(abs_dir: &Path, rel_prefix: &str) -> DirStats {
    let mut stats = DirStats {
        bytes: 0,
        files: 0,
        folders: 0,
        by_category: BTreeMap::new(),
        largest_files: Vec::new(),
    };
    let mut file_rows: Vec<(u64, String, String)> = Vec::new();
    walk_stats(abs_dir, rel_prefix, &mut stats, &mut file_rows);
    file_rows.sort_by(|a, b| b.0.cmp(&a.0));
    file_rows.truncate(10);
    stats.largest_files = file_rows
        .into_iter()
        .map(|(size, name, path)| {
            let mut m = BTreeMap::new();
            m.insert("name".into(), JsonValue::String(name));
            m.insert("path".into(), JsonValue::String(path));
            m.insert("size".into(), JsonValue::Number(size as f64));
            m.insert("sizeFormatted".into(), JsonValue::String(format_bytes(size)));
            JsonValue::Object(m)
        })
        .collect();
    stats
}

fn walk_stats(dir: &Path, rel: &str, stats: &mut DirStats, files: &mut Vec<(u64, String, String)>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let Ok(md) = fs::symlink_metadata(entry.path()) else { continue };
        if md.file_type().is_symlink() {
            continue;
        }
        let item_rel = if rel.is_empty() { name.clone() } else { format!("{}/{}", rel, name) };
        if md.is_dir() {
            stats.folders += 1;
            walk_stats(&entry.path(), &item_rel, stats, files);
        } else if md.is_file() {
            let sz = md.len();
            stats.files += 1;
            stats.bytes += sz;
            let cat = category_for_ext(&get_extension(&name)).to_string();
            *stats.by_category.entry(cat).or_insert(0) += sz;
            files.push((sz, name, item_rel));
        }
    }
}

fn build_quota_value(vol: &VolumeConfig, root: &Path) -> JsonValue {
    let Some(max_bytes) = vol.max_storage_bytes.filter(|&m| m > 0) else {
        return JsonValue::Null;
    };
    let stats = compute_dir_stats(root, "");
    let remaining = max_bytes.saturating_sub(stats.bytes);
    let pct = (((stats.bytes as f64 / max_bytes as f64) * 1000.0).round() / 10.0).min(100.0);
    let mut m = BTreeMap::new();
    m.insert("enabled".into(), JsonValue::Bool(true));
    m.insert("usedBytes".into(), JsonValue::Number(stats.bytes as f64));
    m.insert("maxBytes".into(), JsonValue::Number(max_bytes as f64));
    m.insert("remainingBytes".into(), JsonValue::Number(remaining as f64));
    m.insert("percent".into(), JsonValue::Number(pct));
    m.insert("usedFormatted".into(), JsonValue::String(format_bytes(stats.bytes)));
    m.insert("maxFormatted".into(), JsonValue::String(format_bytes(max_bytes)));
    m.insert("remainingFormatted".into(), JsonValue::String(format_bytes(remaining)));
    JsonValue::Object(m)
}

fn read_meta(root: &Path) -> JsonValue {
    if let Ok(raw) = fs::read_to_string(root.join(META_FILENAME)) {
        if let Some(val @ JsonValue::Object(_)) = parse_json(&raw) {
            return val;
        }
    }
    let mut m = BTreeMap::new();
    m.insert("folders".into(), JsonValue::Object(BTreeMap::new()));
    m.insert("files".into(), JsonValue::Object(BTreeMap::new()));
    JsonValue::Object(m)
}

fn write_meta(root: &Path, meta: &JsonValue) {
    let _ = fs::write(root.join(META_FILENAME), meta.to_json_string());
}

fn ensure_meta_bucket<'a>(meta: &'a mut JsonValue, key: &str) -> &'a mut BTreeMap<String, JsonValue> {
    if !matches!(meta, JsonValue::Object(_)) {
        *meta = JsonValue::Object(BTreeMap::new());
    }
    let root_obj = meta.as_object_mut().expect("object");
    let bucket = root_obj
        .entry(key.to_string())
        .or_insert_with(|| JsonValue::Object(BTreeMap::new()));
    if !matches!(bucket, JsonValue::Object(_)) {
        *bucket = JsonValue::Object(BTreeMap::new());
    }
    bucket.as_object_mut().expect("bucket object")
}

fn remap_meta_path(root: &Path, old_rel: &str, new_rel: &str) {
    let mut meta = read_meta(root);
    let prefix = format!("{}/", old_rel);
    let mut changed = false;
    for bucket_name in ["folders", "files"] {
        let bucket = ensure_meta_bucket(&mut meta, bucket_name);
        let keys: Vec<String> = bucket.keys().cloned().collect();
        for k in keys {
            if k == old_rel {
                if let Some(v) = bucket.remove(&k) {
                    bucket.insert(new_rel.to_string(), v);
                    changed = true;
                }
            } else if let Some(rest) = k.strip_prefix(&prefix) {
                if let Some(v) = bucket.remove(&k) {
                    bucket.insert(format!("{}/{}", new_rel, rest), v);
                    changed = true;
                }
            }
        }
    }
    if changed {
        write_meta(root, &meta);
    }
}

fn read_trash_index(root: &Path) -> Vec<JsonValue> {
    if let Ok(raw) = fs::read_to_string(root.join(TRASH_DIRNAME).join(TRASH_INDEX_FILENAME)) {
        if let Some(JsonValue::Array(arr)) = parse_json(&raw) {
            return arr;
        }
    }
    Vec::new()
}

fn write_trash_index(root: &Path, list: &[JsonValue]) {
    let dir = root.join(TRASH_DIRNAME);
    if fs::create_dir_all(&dir).is_ok() {
        let _ = fs::write(dir.join(TRASH_INDEX_FILENAME), JsonValue::Array(list.to_vec()).to_json_string());
    }
}

fn copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    let md = fs::symlink_metadata(src)?;
    if md.file_type().is_symlink() {
        return Ok(());
    }
    if md.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)?.filter_map(Result::ok) {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            copy_recursive(&entry.path(), &dst.join(name))?;
        }
        return Ok(());
    }
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p)?;
    }
    fs::copy(src, dst)?;
    Ok(())
}

fn collect_zip_entries(root: &Path, raw: &str, out: &mut Vec<ZipEntry>) -> Result<(), SecurityError> {
    let clean = normalize_relative_path(raw)?;
    if clean.is_empty() {
        return Ok(());
    }
    let abs = resolve_confined(root, &clean)?;
    let Ok(md) = fs::symlink_metadata(&abs) else { return Ok(()) };
    if md.file_type().is_symlink() {
        return Ok(());
    }
    if md.is_dir() {
        if let Ok(rd) = fs::read_dir(&abs) {
            for entry in rd.filter_map(Result::ok) {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.starts_with('.') {
                    collect_zip_entries(root, &format!("{}/{}", clean, name), out)?;
                }
            }
        }
    } else if md.is_file() {
        if let Ok(data) = fs::read(&abs) {
            out.push(ZipEntry { name: clean, data });
        }
    }
    Ok(())
}

fn collect_tree(abs_dir: &Path, rel_dir: &str, recursive: bool, depth: usize, meta: &JsonValue, out: &mut Vec<JsonValue>) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(abs_dir) else { return };
    for entry in rd.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let Ok(md) = fs::symlink_metadata(entry.path()) else { continue };
        if !md.is_dir() || md.file_type().is_symlink() {
            continue;
        }
        let rel = if rel_dir.is_empty() {
            name.clone()
        } else {
            format!("{}/{}", rel_dir, name)
        };
        let fm = meta.get("folders").and_then(|f| f.get(&rel));
        let mut node = BTreeMap::new();
        node.insert("name".into(), JsonValue::String(name));
        node.insert("path".into(), JsonValue::String(rel.clone()));
        node.insert("parent".into(), JsonValue::String(rel_dir.into()));
        node.insert("hasChildren".into(), JsonValue::Bool(has_visible_subdir(&entry.path())));
        node.insert("color".into(), fm.and_then(|v| v.get("color")).cloned().unwrap_or(JsonValue::Null));
        node.insert("icon".into(), fm.and_then(|v| v.get("icon")).cloned().unwrap_or(JsonValue::Null));
        node.insert(
            "pinned".into(),
            JsonValue::Bool(fm.and_then(|v| v.get("pinned")).and_then(JsonValue::as_bool).unwrap_or(false)),
        );
        node.insert("itemCount".into(), JsonValue::Number(count_visible_children(&entry.path()) as f64));
        out.push(JsonValue::Object(node));
        if recursive {
            collect_tree(&entry.path(), &rel, true, depth + 1, meta, out);
        }
    }
}

fn count_visible_children(abs_dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(abs_dir) else { return 0 };
    rd.filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            !n.starts_with('.') && fs::symlink_metadata(e.path()).map(|m| !m.file_type().is_symlink()).unwrap_or(false)
        })
        .count()
}

fn has_visible_subdir(abs_dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(abs_dir) else { return false };
    rd.filter_map(Result::ok).any(|e| {
        let n = e.file_name().to_string_lossy().to_string();
        !n.starts_with('.')
            && fs::symlink_metadata(e.path())
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
    })
}

fn build_breadcrumbs_value(clean_path: &str) -> JsonValue {
    if clean_path.is_empty() {
        return JsonValue::Array(Vec::new());
    }
    let mut parts = Vec::new();
    let mut acc = String::new();
    for seg in clean_path.split('/') {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        let mut m = BTreeMap::new();
        m.insert("label".into(), JsonValue::String(seg.into()));
        m.insert("path".into(), JsonValue::String(acc.clone()));
        parts.push(JsonValue::Object(m));
    }
    JsonValue::Array(parts)
}

fn extract_str_array(val: &JsonValue, key: &str) -> Vec<String> {
    val.get(key)
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn unix_secs(t: Option<SystemTime>) -> u64 {
    t.and_then(|s| s.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

fn unix_nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

pub fn json_str(s: &str) -> String {
    escape_json_str(s)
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

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("liveux_fm_rs_{}_{}", label, unix_nanos()));
        let _ = fs::create_dir_all(&p);
        p
    }

    fn post_action(fm: &FileManager, csrf: Option<&str>, json_body: &str) -> HttpResponse {
        let mut headers = HashMap::new();
        if let Some(tok) = csrf {
            headers.insert("x-liveux-fm-csrf".into(), tok.into());
        }
        fm.handle(&HttpRequest {
            method: "POST".into(),
            path: "/_liveux-file-manager/api/action".into(),
            query: HashMap::new(),
            headers,
            body: json_body.as_bytes().to_vec(),
        })
    }

    fn upload_file(fm: &FileManager, csrf: &str, dir: &str, name: &str, data: &[u8]) -> HttpResponse {
        let boundary = "----LiveUXTestBoundary";
        let mut body = Vec::new();
        for (k, v) in [("volume", "uploads"), ("path", dir), ("originalName", name)] {
            body.extend_from_slice(
                format!("--{}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{}\r\n", boundary, k, v).as_bytes(),
            );
        }
        body.extend_from_slice(
            format!("--{}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n", boundary, name).as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

        let mut headers = HashMap::new();
        headers.insert("x-liveux-fm-csrf".into(), csrf.into());
        headers.insert("content-type".into(), format!("multipart/form-data; boundary={}", boundary));

        fm.handle(&HttpRequest {
            method: "POST".into(),
            path: "/_liveux-file-manager/upload".into(),
            query: HashMap::new(),
            headers,
            body,
        })
    }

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

    #[test]
    fn full_protocol_lifecycle() {
        let root = temp_dir("lifecycle");
        let csrf = "rust-secret-csrf";
        let fm = FileManager::new(FileManagerConfig {
            volumes: vec![VolumeConfig {
                name: "uploads".into(),
                label: "Uploads".into(),
                root: root.clone(),
                read_only: false,
                max_storage_bytes: Some(10 * 1024 * 1024),
                url_prefix: None,
            }],
            base_url: "/_liveux-file-manager".into(),
            csrf_token: Some(csrf.into()),
            share_secret: Some("unit-test-share-secret".into()),
            trash_enabled: true,
            upload_max_size_bytes: 5 * 1024 * 1024,
        });

        // 1. CSRF rejection
        let no_csrf = post_action(&fm, None, r#"{"action":"createFolder","volume":"uploads","parentPath":"","name":"docs"}"#);
        assert_eq!(no_csrf.status, 403);

        // 2. Create folders & upload
        assert_eq!(post_action(&fm, Some(csrf), r#"{"action":"createFolder","volume":"uploads","parentPath":"","name":"docs"}"#).status, 200);
        assert_eq!(post_action(&fm, Some(csrf), r#"{"action":"createFolder","volume":"uploads","parentPath":"","name":"archive"}"#).status, 200);
        assert_eq!(upload_file(&fm, csrf, "docs", "hello.txt", b"Hello Rust World").status, 200);

        // 3. Metadata, togglePin, SEO & focalPoint, suggestFileMetadata
        assert_eq!(post_action(&fm, Some(csrf), r##"{"action":"saveMetadata","volume":"uploads","path":"docs","color":"#2563eb","icon":"star"}"##).status, 200);
        let pin = post_action(&fm, Some(csrf), r#"{"action":"togglePin","volume":"uploads","path":"docs"}"#);
        assert_eq!(pin.status, 200);
        assert!(String::from_utf8_lossy(&pin.body).contains("\"pinned\":true"));

        let seo = post_action(
            &fm,
            Some(csrf),
            r#"{"action":"saveFileMetadata","volume":"uploads","path":"docs/hello.txt","alt":"Greeting","title":"Hello","tags":["rust","dam"],"focalPoint":{"x":0.3,"y":0.7}}"#,
        );
        assert_eq!(seo.status, 200);
        let sug = post_action(&fm, Some(csrf), r#"{"action":"suggestFileMetadata","volume":"uploads","path":"docs/hero-banner_2026.webp"}"#);
        assert_eq!(sug.status, 200);
        assert!(String::from_utf8_lossy(&sug.body).contains("Hero Banner 2026"));

        // 4. Clone & BulkMove
        assert_eq!(post_action(&fm, Some(csrf), r#"{"action":"clone","volume":"uploads","path":"docs/hello.txt","newName":"copy.txt"}"#).status, 200);
        assert_eq!(post_action(&fm, Some(csrf), r#"{"action":"bulkMove","volume":"uploads","paths":["docs/copy.txt"],"targetDir":"archive"}"#).status, 200);

        // 5. HMAC Share Link + GET /share
        let share_resp = post_action(&fm, Some(csrf), r#"{"action":"createShareLink","volume":"uploads","path":"docs/hello.txt","ttl":300}"#);
        assert_eq!(share_resp.status, 200);
        let share_json = parse_json(&String::from_utf8_lossy(&share_resp.body)).unwrap();
        let share_url = share_json.get("url").and_then(JsonValue::as_str).unwrap();
        let token = share_url.split("token=").nth(1).unwrap().to_string();
        let mut sq = HashMap::new();
        sq.insert("token".into(), token);
        let shared = fm.handle(&HttpRequest {
            method: "GET".into(),
            path: "/_liveux-file-manager/share".into(),
            query: sq,
            headers: HashMap::new(),
            body: Vec::new(),
        });
        assert_eq!(shared.status, 200);
        assert_eq!(shared.body, b"Hello Rust World");

        // 6. POST /zip + extractZip
        let mut zh = HashMap::new();
        zh.insert("x-liveux-fm-csrf".into(), csrf.into());
        let zip_resp = fm.handle(&HttpRequest {
            method: "POST".into(),
            path: "/_liveux-file-manager/zip".into(),
            query: HashMap::new(),
            headers: zh,
            body: br#"{"volume":"uploads","paths":["docs/hello.txt"]}"#.to_vec(),
        });
        assert_eq!(zip_resp.status, 200);
        assert!(zip_resp.body.starts_with(b"PK\x03\x04"));
        assert_eq!(upload_file(&fm, csrf, "archive", "bundle.zip", &zip_resp.body).status, 200);
        let ext_resp = post_action(&fm, Some(csrf), r#"{"action":"extractZip","volume":"uploads","path":"archive/bundle.zip"}"#);
        assert_eq!(ext_resp.status, 200);
        assert!(String::from_utf8_lossy(&ext_resp.body).contains("\"extractedFiles\":1"));

        // 7. QuotaDetails
        let q_resp = post_action(&fm, Some(csrf), r#"{"action":"quotaDetails","volume":"uploads"}"#);
        assert_eq!(q_resp.status, 200);
        assert!(String::from_utf8_lossy(&q_resp.body).contains("\"usedBytes\""));

        // 8. Delete -> Trash -> RestoreTrash
        assert_eq!(post_action(&fm, Some(csrf), r#"{"action":"delete","volume":"uploads","paths":["docs/hello.txt"]}"#).status, 200);
        let mut tq = HashMap::new();
        tq.insert("volume".into(), "uploads".into());
        let trash_resp = fm.handle(&HttpRequest {
            method: "GET".into(),
            path: "/_liveux-file-manager/api/trash".into(),
            query: tq,
            headers: HashMap::new(),
            body: Vec::new(),
        });
        assert_eq!(trash_resp.status, 200);
        let trash_json = parse_json(&String::from_utf8_lossy(&trash_resp.body)).unwrap();
        let entry_id = trash_json
            .get("entries")
            .and_then(JsonValue::as_array)
            .unwrap()[0]
            .get("id")
            .and_then(JsonValue::as_str)
            .unwrap();
        let restore_body = format!(r#"{{"action":"restoreTrash","volume":"uploads","id":"{}"}}"#, entry_id);
        assert_eq!(post_action(&fm, Some(csrf), &restore_body).status, 200);

        let _ = fs::remove_dir_all(root);
    }
}
