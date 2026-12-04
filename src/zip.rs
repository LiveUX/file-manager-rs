//! Zero-dependency pure Rust ZIP (STORE method, CRC-32) builder & extractor.

pub struct ZipEntry {
    pub name: String,
    pub data: Vec<u8>,
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c: u32 = 0xffff_ffff;
    for &b in bytes {
        c ^= b as u32;
        for _ in 0..8 {
            if (c & 1) != 0 {
                c = 0xedb8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
        }
    }
    !c
}

/// Builds a valid uncompressed (STORE) ZIP archive with UTF-8 filenames and CRC-32 checksums.
pub fn build_zip(entries: &[ZipEntry]) -> Vec<u8> {
    let mut local_section = Vec::new();
    let mut central_section = Vec::new();
    let mut offset: u32 = 0;

    for entry in entries {
        let safe_name = entry.name.trim_start_matches('/').replace('\\', "/");
        let name_bytes = safe_name.as_bytes();
        let data = &entry.data;
        let checksum = crc32(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;

        // Local file header (30 bytes + name + data)
        local_section.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        local_section.extend_from_slice(&20u16.to_le_bytes()); // version needed
        local_section.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        local_section.extend_from_slice(&0u16.to_le_bytes()); // STORE
        local_section.extend_from_slice(&0u16.to_le_bytes()); // time
        local_section.extend_from_slice(&0x0021u16.to_le_bytes()); // date (1980-01-01)
        local_section.extend_from_slice(&checksum.to_le_bytes());
        local_section.extend_from_slice(&size.to_le_bytes());
        local_section.extend_from_slice(&size.to_le_bytes());
        local_section.extend_from_slice(&name_len.to_le_bytes());
        local_section.extend_from_slice(&0u16.to_le_bytes()); // extra len
        local_section.extend_from_slice(name_bytes);
        local_section.extend_from_slice(data);

        // Central directory header (46 bytes + name)
        central_section.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_section.extend_from_slice(&20u16.to_le_bytes());
        central_section.extend_from_slice(&20u16.to_le_bytes());
        central_section.extend_from_slice(&0x0800u16.to_le_bytes());
        central_section.extend_from_slice(&0u16.to_le_bytes());
        central_section.extend_from_slice(&0u16.to_le_bytes());
        central_section.extend_from_slice(&0x0021u16.to_le_bytes());
        central_section.extend_from_slice(&checksum.to_le_bytes());
        central_section.extend_from_slice(&size.to_le_bytes());
        central_section.extend_from_slice(&size.to_le_bytes());
        central_section.extend_from_slice(&name_len.to_le_bytes());
        central_section.extend_from_slice(&0u16.to_le_bytes()); // extra
        central_section.extend_from_slice(&0u16.to_le_bytes()); // comment
        central_section.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_section.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        central_section.extend_from_slice(&0u32.to_le_bytes()); // external attr
        central_section.extend_from_slice(&offset.to_le_bytes());
        central_section.extend_from_slice(name_bytes);

        offset = offset.saturating_add(30 + name_bytes.len() as u32 + size);
    }

    let central_size = central_section.len() as u32;
    let count = entries.len() as u16;

    let mut out = Vec::with_capacity(local_section.len() + central_section.len() + 22);
    out.extend_from_slice(&local_section);
    out.extend_from_slice(&central_section);
    // End of central directory record (22 bytes)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Reads STORE-compressed (method 0) entries from a ZIP archive using local headers.
pub fn parse_store_zip(bytes: &[u8], max_total_bytes: usize) -> Result<Vec<ZipEntry>, &'static str> {
    let mut pos = 0usize;
    let mut total = 0usize;
    let mut entries = Vec::new();

    while pos + 30 <= bytes.len() {
        let sig = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        if sig != 0x0403_4b50 {
            break;
        }
        let method = u16::from_le_bytes([bytes[pos + 8], bytes[pos + 9]]);
        let comp_size = u32::from_le_bytes([bytes[pos + 18], bytes[pos + 19], bytes[pos + 20], bytes[pos + 21]]) as usize;
        let name_len = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;

        let name_start = pos + 30;
        let data_start = name_start + name_len + extra_len;
        let data_end = data_start.saturating_add(comp_size);
        if data_end > bytes.len() {
            return Err("Truncated ZIP archive.");
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_start + name_len]).to_string();
        if method != 0 {
            return Err("Only STORE (uncompressed) ZIP entries are supported in zero-dependency mode.");
        }
        total = total.saturating_add(comp_size);
        if total > max_total_bytes {
            return Err("Extracted archive exceeds safety limit.");
        }
        entries.push(ZipEntry {
            name,
            data: bytes[data_start..data_end].to_vec(),
        });
        pos = data_end;
    }

    if entries.is_empty() {
        return Err("No readable ZIP entries found.");
    }
    Ok(entries)
}
