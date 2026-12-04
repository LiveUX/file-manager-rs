use std::fs;
use std::path::{Path, PathBuf};

pub const DANGEROUS_EXTENSIONS: &[&str] = &[
    "php", "phtml", "phar", "php3", "php4", "php5", "php7", "php8",
    "exe", "bat", "cmd", "com", "msi", "dll", "sh", "bash", "zsh", "ps1",
    "jsp", "jspx", "asp", "aspx", "cgi", "pl", "py", "rb", "htaccess", "htpasswd",
];

pub const SAFE_TEXT_EXTENSIONS: &[&str] = &[
    "txt", "md", "markdown", "json", "yaml", "yml", "csv", "css", "scss", "ts", "sql", "log", "toml",
];

pub const IMAGE_EXTENSIONS: &[&str] = &["jpg", "jpeg", "png", "gif", "webp", "avif", "svg", "bmp", "ico"];
pub const VIDEO_EXTENSIONS: &[&str] = &["mp4", "webm", "ogv", "mov", "avi", "mkv", "m4v"];
pub const DOC_EXTENSIONS: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "md", "csv"];

#[derive(Debug, Clone)]
pub struct SecurityError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl SecurityError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_windows_reserved(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or("");
    matches!(
        stem,
        "con" | "prn" | "aux" | "nul"
            | "com1" | "com2" | "com3" | "com4" | "com5" | "com6" | "com7" | "com8" | "com9"
            | "lpt1" | "lpt2" | "lpt3" | "lpt4" | "lpt5" | "lpt6" | "lpt7" | "lpt8" | "lpt9"
            | "conin$" | "conout$"
    )
}

pub fn normalize_relative_path(raw: &str) -> Result<String, SecurityError> {
    if raw.chars().any(|c| c.is_control() || matches!(c, '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{FEFF}' | '\u{061C}')) {
        return Err(SecurityError::new(400, "errors.invalid_path", "Path contains forbidden control characters."));
    }
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() >= 2 && trimmed.as_bytes()[0].is_ascii_alphabetic() && trimmed.as_bytes()[1] == b':' {
        return Err(SecurityError::new(400, "errors.invalid_path", "Absolute drive paths are forbidden."));
    }

    let mut clean_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg != seg.trim() {
            return Err(SecurityError::new(400, "errors.invalid_path", "Invalid path segment."));
        }
        let folded = seg.replace(['\u{FF0E}', '\u{3002}', '\u{FF61}', '\u{FE52}', '\u{2024}'], ".");
        if folded == "."
            || folded == ".."
            || folded.starts_with('.')
            || folded.ends_with('.')
            || folded.eq_ignore_ascii_case(".trash")
            || is_windows_reserved(&folded)
        {
            return Err(SecurityError::new(400, "errors.invalid_path", format!("Forbidden path segment \"{}\".", seg)));
        }
        clean_segments.push(seg);
    }

    Ok(clean_segments.join("/"))
}

pub fn normalize_segment(raw: &str) -> Result<String, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(SecurityError::new(422, "errors.invalid_name", "Invalid file or folder name."));
    }
    normalize_relative_path(trimmed)
}

pub fn get_extension(filename: &str) -> String {
    match filename.rfind('.') {
        Some(idx) if idx > 0 && idx + 1 < filename.len() => filename[idx + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

pub fn assert_safe_filename(name: &str) -> Result<String, SecurityError> {
    let clean = normalize_segment(name)?;
    let ext = get_extension(&clean);
    if !ext.is_empty() && DANGEROUS_EXTENSIONS.contains(&ext.as_str()) {
        return Err(SecurityError::new(422, "errors.file_type_denied", format!("File extension \".{}\" is forbidden.", ext)));
    }
    Ok(clean)
}

pub fn resolve_confined(root_canon: &Path, rel_path: &str) -> Result<PathBuf, SecurityError> {
    let clean = normalize_relative_path(rel_path)?;
    let target = if clean.is_empty() {
        root_canon.to_path_buf()
    } else {
        let mut p = root_canon.to_path_buf();
        for seg in clean.split('/') {
            p.push(seg);
        }
        p
    };

    let mut probe = target.clone();
    loop {
        if probe.exists() || probe.symlink_metadata().is_ok() {
            let real = fs::canonicalize(&probe)
                .map_err(|_| SecurityError::new(403, "errors.invalid_path", "Unable to canonicalize path."))?;
            if !real.starts_with(root_canon) {
                return Err(SecurityError::new(403, "errors.invalid_path", "Path escapes configured storage root."));
            }
            break;
        }
        if !probe.pop() {
            break;
        }
    }

    Ok(target)
}

pub fn guess_mime(filename: &str) -> &'static str {
    match get_extension(filename).as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "txt" | "log" | "sql" | "toml" => "text/plain; charset=utf-8",
        "md" | "markdown" => "text/markdown; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "yaml" | "yml" => "text/yaml; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

pub fn category_for_ext(ext: &str) -> &'static str {
    if IMAGE_EXTENSIONS.contains(&ext) {
        "image"
    } else if VIDEO_EXTENSIONS.contains(&ext) {
        "video"
    } else if DOC_EXTENSIONS.contains(&ext) {
        "doc"
    } else {
        "other"
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1_048_576 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1_073_741_824 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else {
        format!("{:.2} GB", bytes as f64 / 1_073_741_824.0)
    }
}

pub fn sanitize_svg(input: &str) -> String {
    let mut out = input.to_string();
    for tag in ["script", "foreignObject"] {
        let open = format!("<{}", tag);
        let close = format!("</{}>", tag);
        while let Some(start) = out.to_ascii_lowercase().find(&open.to_ascii_lowercase()) {
            let lower = out.to_ascii_lowercase();
            if let Some(end_rel) = lower[start..].find(&close.to_ascii_lowercase()) {
                out.replace_range(start..start + end_rel + close.len(), "");
            } else {
                out.truncate(start);
                break;
            }
        }
    }
    out.replace("javascript:", "").replace("onload=", "data-stripped=")
}
