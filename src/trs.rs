//! Нативное чтение, сопоставление и онлайн-синхронизация бинарных списков правил `.trs` (TSRS v2)
//! из `https://raw.githubusercontent.com/Dushnilin/tachyon-lists/main/release/tachyon/`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

pub const TSRS_MAGIC: &[u8; 4] = b"TSRS";
pub const TSRS_VERSION: u32 = 2;
pub const HEADER_SIZE: usize = 96;

pub const DOM_FLAG_EXACT: u8 = 0x01;
pub const DOM_FLAG_SUFFIX: u8 = 0x02;
pub const HEADER_FLAG_DOM_DICT: u32 = 0x02;
pub const HEADER_FLAG_V6_64BIT: u32 = 0x04;

pub const TACHYON_LISTS_BASE_URL: &str =
    "https://raw.githubusercontent.com/Dushnilin/tachyon-lists/main/release/tachyon";

#[derive(Clone, Copy, Debug)]
struct DomToken {
    bytes: [u8; 15],
    len: u8,
}

impl DomToken {
    fn identity_table() -> [Self; 128] {
        let mut table = [Self {
            bytes: [0u8; 15],
            len: 1,
        }; 128];
        for (i, tok) in table.iter_mut().enumerate() {
            tok.bytes[0] = i as u8;
            tok.len = 1;
        }
        table
    }
}

#[derive(Clone, Copy, Debug)]
struct DomainBlockIndex {
    first_prefix_be: u32,
    block_offset: u32,
}

#[derive(Clone, Debug)]
pub struct TrsSummary {
    pub total_rules: u32,
    pub domain_blocks: usize,
    pub keywords: usize,
    pub ipv4_intervals: usize,
    pub ipv6_intervals: usize,
    pub port_ranges: usize,
}

/// Распарсенный и провалидированный образ `.trs` (TSRS v2) на чистом safe Rust.
#[derive(Clone, Debug)]
pub struct TrsRuleSet {
    total_rules: u32,
    kw_bloom: u64,
    dom_dict: [DomToken; 128],
    dom_blocks: Vec<DomainBlockIndex>,
    dom_data: Vec<u8>,
    keywords: Vec<String>,
    v4_dir: Vec<u32>,
    dest_v4: Vec<(u32, u32)>,
    v6_dir: Vec<u32>,
    dest_v6_32: Vec<([u8; 16], [u8; 16])>,
    dest_v6_64: Vec<(u64, u64)>,
    dest_ports: Vec<(u16, u16)>,
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn le_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn slice_bytes(bytes: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    if len == 0 {
        return Some(&[]);
    }
    let end = offset.checked_add(len)?;
    bytes.get(offset..end)
}

#[inline]
const fn trigram_bit(b0: u8, b1: u8, b2: u8) -> u64 {
    let h = (b0 as u32)
        .wrapping_mul(31)
        .wrapping_add(b1 as u32)
        .wrapping_mul(31)
        .wrapping_add(b2 as u32);
    1u64 << (h & 63)
}

#[inline]
fn prefix_be_u32(rev_key: &[u8]) -> u32 {
    let mut buf = [0u8; 4];
    let n = rev_key.len().min(4);
    buf[..n].copy_from_slice(&rev_key[..n]);
    u32::from_be_bytes(buf)
}

fn decode_dom_dict(flags: u32, dom_data: &[u8]) -> [DomToken; 128] {
    let mut dict = DomToken::identity_table();
    if (flags & HEADER_FLAG_DOM_DICT) == 0 || dom_data.is_empty() {
        return dict;
    }
    let num = dom_data[0] as usize;
    let mut pos = 1usize;
    for _ in 0..num {
        if pos + 2 > dom_data.len() {
            break;
        }
        let code = dom_data[pos] as usize;
        let tlen = dom_data[pos + 1] as usize;
        pos += 2;
        if code >= 128 || tlen == 0 || tlen > 15 || pos + tlen > dom_data.len() {
            break;
        }
        dict[code].bytes[..tlen].copy_from_slice(&dom_data[pos..pos + tlen]);
        dict[code].len = tlen as u8;
        pos += tlen;
    }
    dict
}

impl TrsRuleSet {
    /// Разобрать и проверить `.trs` v2 буфер.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < HEADER_SIZE {
            return Err("Файл .trs меньше заголовка (96 байт)".to_string());
        }
        if &bytes[0..4] != TSRS_MAGIC {
            return Err("Некорректная сигнатура файла (ожидалось TSRS)".to_string());
        }
        let version = le_u32(bytes, 4).ok_or("header")?;
        if version != TSRS_VERSION {
            return Err(format!("Неподдерживаемая версия TSRS: {version}"));
        }

        let flags = le_u32(bytes, 8).ok_or("flags")?;
        let total_rules = le_u32(bytes, 12).ok_or("total_rules")?;
        let kw_bloom = le_u64(bytes, 16).ok_or("kw_bloom")?;

        let dom_blocks_offset = le_u32(bytes, 24).ok_or("dom_blocks_offset")? as usize;
        let dom_blocks_count = le_u32(bytes, 28).ok_or("dom_blocks_count")? as usize;
        let dom_data_offset = le_u32(bytes, 32).ok_or("dom_data_offset")? as usize;
        let dom_data_len = le_u32(bytes, 36).ok_or("dom_data_len")? as usize;

        let keywords_offset = le_u32(bytes, 40).ok_or("keywords_offset")? as usize;
        let keywords_count = le_u32(bytes, 44).ok_or("keywords_count")? as usize;

        let v4_dir_offset = le_u32(bytes, 48).ok_or("v4_dir_offset")? as usize;
        let v4_intervals_offset = le_u32(bytes, 52).ok_or("v4_intervals_offset")? as usize;
        let v4_count = le_u32(bytes, 56).ok_or("v4_count")? as usize;

        let v6_dir_offset = le_u32(bytes, 60).ok_or("v6_dir_offset")? as usize;
        let v6_intervals_offset = le_u32(bytes, 64).ok_or("v6_intervals_offset")? as usize;
        let v6_count = le_u32(bytes, 68).ok_or("v6_count")? as usize;

        let dest_ports_offset = le_u32(bytes, 72).ok_or("dest_ports_offset")? as usize;
        let dest_ports_count = le_u32(bytes, 76).ok_or("dest_ports_count")? as usize;

        let string_table_offset = le_u32(bytes, 80).ok_or("string_table_offset")? as usize;
        let string_table_len = le_u32(bytes, 84).ok_or("string_table_len")? as usize;

        let dom_blocks_raw =
            slice_bytes(bytes, dom_blocks_offset, dom_blocks_count.saturating_mul(8))
                .ok_or("Секция dom_blocks выходит за границы .trs")?;
        let mut dom_blocks = Vec::with_capacity(dom_blocks_count);
        for chunk in dom_blocks_raw.as_chunks::<8>().0 {
            dom_blocks.push(DomainBlockIndex {
                first_prefix_be: u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                block_offset: u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            });
        }

        let dom_data = slice_bytes(bytes, dom_data_offset, dom_data_len)
            .ok_or("Секция dom_data выходит за границы .trs")?
            .to_vec();
        let dom_dict = decode_dom_dict(flags, &dom_data);

        let string_table = slice_bytes(bytes, string_table_offset, string_table_len)
            .ok_or("Секция string_table выходит за границы .trs")?;

        let kw_raw = slice_bytes(bytes, keywords_offset, keywords_count.saturating_mul(8))
            .ok_or("Секция keywords выходит за границы .trs")?;
        let mut keywords = Vec::with_capacity(keywords_count);
        for chunk in kw_raw.as_chunks::<8>().0 {
            let off = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as usize;
            let len = u16::from_le_bytes([chunk[4], chunk[5]]) as usize;
            if let Some(s_bytes) = slice_bytes(string_table, off, len)
                && let Ok(s) = std::str::from_utf8(s_bytes)
            {
                keywords.push(s.to_ascii_lowercase());
            }
        }

        let v4_dir = if v4_count > 0 && v4_dir_offset > 0 {
            let raw = slice_bytes(bytes, v4_dir_offset, 257 * 4)
                .ok_or("Секция v4_dir выходит за границы .trs")?;
            raw.as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect()
        } else {
            Vec::new()
        };
        let v4_raw = slice_bytes(bytes, v4_intervals_offset, v4_count.saturating_mul(8))
            .ok_or("Секция v4_intervals выходит за границы .trs")?;
        let dest_v4 = v4_raw
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| {
                (
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                    u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
                )
            })
            .collect();

        let v6_dir = if v6_count > 0 && v6_dir_offset > 0 {
            let raw = slice_bytes(bytes, v6_dir_offset, 257 * 4)
                .ok_or("Секция v6_dir выходит за границы .trs")?;
            raw.as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect()
        } else {
            Vec::new()
        };

        let is_v6_64 = (flags & HEADER_FLAG_V6_64BIT) != 0;
        let (dest_v6_32, dest_v6_64) = if is_v6_64 {
            let raw = slice_bytes(bytes, v6_intervals_offset, v6_count.saturating_mul(16))
                .ok_or("Секция v6_intervals (64) выходит за границы .trs")?;
            let list = raw
                .as_chunks::<16>()
                .0
                .iter()
                .map(|c| {
                    (
                        u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]),
                        u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]),
                    )
                })
                .collect();
            (Vec::new(), list)
        } else {
            let raw = slice_bytes(bytes, v6_intervals_offset, v6_count.saturating_mul(32))
                .ok_or("Секция v6_intervals (128) выходит за границы .trs")?;
            let list = raw
                .as_chunks::<32>()
                .0
                .iter()
                .map(|c| {
                    let mut start = [0u8; 16];
                    let mut end = [0u8; 16];
                    start.copy_from_slice(&c[0..16]);
                    end.copy_from_slice(&c[16..32]);
                    (start, end)
                })
                .collect();
            (list, Vec::new())
        };

        let ports_raw = slice_bytes(bytes, dest_ports_offset, dest_ports_count.saturating_mul(4))
            .ok_or("Секция dest_ports выходит за границы .trs")?;
        let dest_ports = ports_raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| {
                (
                    u16::from_le_bytes([c[0], c[1]]),
                    u16::from_le_bytes([c[2], c[3]]),
                )
            })
            .collect();

        Ok(Self {
            total_rules,
            kw_bloom,
            dom_dict,
            dom_blocks,
            dom_data,
            keywords,
            v4_dir,
            dest_v4,
            v6_dir,
            dest_v6_32,
            dest_v6_64,
            dest_ports,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let data = std::fs::read(path)
            .map_err(|e| format!("Не удалось прочитать {}: {e}", path.display()))?;
        Self::from_bytes(&data)
    }

    pub fn summary_counts(&self) -> TrsSummary {
        TrsSummary {
            total_rules: self.total_rules,
            domain_blocks: self.dom_blocks.len(),
            keywords: self.keywords.len(),
            ipv4_intervals: self.dest_v4.len(),
            ipv6_intervals: self.dest_v6_64.len().max(self.dest_v6_32.len()),
            port_ranges: self.dest_ports.len(),
        }
    }

    fn slice_block_first_key_le(&self, blk_idx: usize, rev_key: &[u8]) -> bool {
        let start = self.dom_blocks[blk_idx].block_offset as usize;
        let end = if blk_idx + 1 < self.dom_blocks.len() {
            self.dom_blocks[blk_idx + 1].block_offset as usize
        } else {
            self.dom_data.len()
        };
        let Some(block) = self.dom_data.get(start..end) else {
            return false;
        };
        if block.is_empty() {
            return false;
        }
        let hdr = block[0];
        let mut pos = if (hdr & 0x3F) == 63 { 2usize } else { 1usize };
        let mut key_pos = 0usize;
        while pos < block.len() {
            let tb = block[pos];
            pos += 1;
            let is_last = (tb & 0x80) != 0;
            let tok = &self.dom_dict[(tb & 0x7F) as usize];
            let tlen = tok.len as usize;
            let tbytes = &tok.bytes[..tlen];
            let rem = rev_key.get(key_pos..).unwrap_or(&[]);
            let cmp_len = tlen.min(rem.len());
            for k in 0..cmp_len {
                if tbytes[k] != rem[k] {
                    return tbytes[k] < rem[k];
                }
            }
            if rem.len() < tlen {
                return false;
            }
            key_pos += tlen;
            if is_last {
                return true;
            }
        }
        false
    }

    fn matches_reversed_domain(&self, rev_key: &[u8]) -> bool {
        if self.dom_blocks.is_empty() {
            return false;
        }
        let len = rev_key.len();
        let query_prefix_be = prefix_be_u32(rev_key);

        let mut lo = 0usize;
        let mut hi = self.dom_blocks.len();
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let blk_prefix = self.dom_blocks[mid].first_prefix_be;
            if blk_prefix < query_prefix_be {
                lo = mid + 1;
            } else if blk_prefix > query_prefix_be {
                hi = mid;
            } else if self.slice_block_first_key_le(mid, rev_key) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let blk_idx = lo;
        if blk_idx == 0 {
            return false;
        }

        let start = self.dom_blocks[blk_idx - 1].block_offset as usize;
        let end = if blk_idx < self.dom_blocks.len() {
            self.dom_blocks[blk_idx].block_offset as usize
        } else {
            self.dom_data.len()
        };
        let Some(block) = self.dom_data.get(start..end) else {
            return false;
        };

        let mut pos = 0usize;
        let mut lcp = 0usize;
        while pos < block.len() {
            let hdr = block[pos];
            pos += 1;
            let flags = hdr >> 6;
            let mut shared = (hdr & 0x3F) as usize;
            if shared == 63 {
                if pos >= block.len() {
                    break;
                }
                shared += block[pos] as usize;
                pos += 1;
            }

            if shared > lcp {
                while pos < block.len() {
                    let b = block[pos];
                    pos += 1;
                    if (b & 0x80) != 0 {
                        break;
                    }
                }
                continue;
            }

            if shared < lcp {
                break;
            }

            let mut cur_key_len = shared;
            let mut diverged = false;
            let mut greater = false;
            while pos < block.len() {
                let tb = block[pos];
                pos += 1;
                let is_last = (tb & 0x80) != 0;
                let tok = &self.dom_dict[(tb & 0x7F) as usize];
                let tlen = tok.len as usize;

                if !diverged {
                    let tbytes = &tok.bytes[..tlen];
                    let rem = rev_key.get(lcp..).unwrap_or(&[]);
                    let max_cmp = tlen.min(rem.len());
                    let mut k = 0usize;
                    while k < max_cmp && tbytes[k] == rem[k] {
                        k += 1;
                    }
                    lcp += k;
                    if k < tlen {
                        diverged = true;
                        if k == rem.len() || tbytes[k] > rem[k] {
                            greater = true;
                        }
                    }
                }
                cur_key_len += tlen;

                if is_last {
                    break;
                }
                if diverged {
                    while pos < block.len() {
                        let b = block[pos];
                        pos += 1;
                        if (b & 0x80) != 0 {
                            break;
                        }
                    }
                    break;
                }
            }

            if !diverged {
                if cur_key_len == len && (flags & (DOM_FLAG_EXACT | DOM_FLAG_SUFFIX)) != 0 {
                    return true;
                }
                if cur_key_len < len && rev_key[cur_key_len] == 1 && (flags & DOM_FLAG_SUFFIX) != 0
                {
                    return true;
                }
            } else if greater {
                break;
            }
        }
        false
    }

    /// Проверить домен (exact, suffix и keywords).
    pub fn matches_domain(&self, host: &str) -> bool {
        if self.dom_blocks.is_empty() && self.keywords.is_empty() {
            return false;
        }
        let domain = host.trim().trim_matches('.');
        let len = domain.len();
        if len == 0 || len > 255 {
            return false;
        }
        if !self.dom_blocks.is_empty() {
            let mut rev = Vec::with_capacity(len);
            for b in domain.bytes().rev() {
                let low = b.to_ascii_lowercase();
                rev.push(if low == b'.' { 1 } else { low });
            }
            if self.matches_reversed_domain(&rev) {
                return true;
            }
        }
        if !self.keywords.is_empty() {
            let lower = domain.to_ascii_lowercase();
            let lb = lower.as_bytes();
            let mut dom_bloom = u64::MAX;
            if self.kw_bloom != u64::MAX {
                if lb.len() < 3 {
                    return false;
                }
                dom_bloom = 0;
                for w in lb.windows(3) {
                    dom_bloom |= trigram_bit(w[0], w[1], w[2]);
                }
                if (dom_bloom & self.kw_bloom) == 0 {
                    return false;
                }
            }
            for kw in &self.keywords {
                let kb = kw.as_bytes();
                if kb.len() >= 3 && (dom_bloom & trigram_bit(kb[0], kb[1], kb[2])) == 0 {
                    continue;
                }
                if lower.contains(kw.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    /// Проверить IPv4/IPv6 (с учётом IPv4-mapped IPv6).
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        let canonical = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        match canonical {
            IpAddr::V4(v4) => {
                if self.dest_v4.is_empty() {
                    return false;
                }
                let target = u32::from(v4);
                let slice = if self.v4_dir.len() == 257 {
                    let octet = (target >> 24) as usize;
                    let lo = self.v4_dir[octet].saturating_sub(1) as usize;
                    let hi = (self.v4_dir[octet + 1] as usize).min(self.dest_v4.len());
                    if lo < hi {
                        &self.dest_v4[lo..hi]
                    } else {
                        return false;
                    }
                } else {
                    &self.dest_v4
                };
                let idx = slice.partition_point(|&(start, _)| start <= target);
                idx > 0 && target <= slice[idx - 1].1
            }
            IpAddr::V6(v6) => {
                if !self.dest_v6_64.is_empty() {
                    let octets = v6.octets();
                    let target_hi = u64::from_be_bytes([
                        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5],
                        octets[6], octets[7],
                    ]);
                    let slice = if self.v6_dir.len() == 257 {
                        let byte0 = octets[0] as usize;
                        let lo = self.v6_dir[byte0].saturating_sub(1) as usize;
                        let hi = (self.v6_dir[byte0 + 1] as usize).min(self.dest_v6_64.len());
                        if lo < hi {
                            &self.dest_v6_64[lo..hi]
                        } else {
                            return false;
                        }
                    } else {
                        &self.dest_v6_64
                    };
                    let idx = slice.partition_point(|&(start_hi, _)| start_hi <= target_hi);
                    idx > 0 && target_hi <= slice[idx - 1].1
                } else if !self.dest_v6_32.is_empty() {
                    let target = v6.octets();
                    let slice = if self.v6_dir.len() == 257 {
                        let byte0 = target[0] as usize;
                        let lo = self.v6_dir[byte0].saturating_sub(1) as usize;
                        let hi = (self.v6_dir[byte0 + 1] as usize).min(self.dest_v6_32.len());
                        if lo < hi {
                            &self.dest_v6_32[lo..hi]
                        } else {
                            return false;
                        }
                    } else {
                        &self.dest_v6_32
                    };
                    let idx = slice.partition_point(|&(start, _)| start <= target);
                    idx > 0 && target <= slice[idx - 1].1
                } else {
                    false
                }
            }
        }
    }

    pub fn matches_port(&self, port: u16) -> bool {
        if self.dest_ports.is_empty() {
            return false;
        }
        let idx = self.dest_ports.partition_point(|&(start, _)| start <= port);
        idx > 0 && port <= self.dest_ports[idx - 1].1
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrsCatalogEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default, alias = "title")]
    pub name: String,
    #[serde(default)]
    pub file: String,
    #[serde(default, alias = "sha256_trs")]
    pub sha256: String,
    #[serde(default, alias = "size_trs")]
    pub size: u64,
}

pub fn default_trs_lists_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("lists")
}

fn parse_trs_catalog_json(raw: &[u8]) -> Result<Vec<TrsCatalogEntry>, String> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("Некорректный JSON catalog.json: {e}"))?;
    let mut entries = Vec::new();
    let arr_opt = val
        .as_array()
        .or_else(|| val.get("lists").and_then(|x| x.as_array()))
        .or_else(|| val.get("items").and_then(|x| x.as_array()));
    if let Some(arr) = arr_opt {
        for item in arr {
            if let Ok(mut entry) = serde_json::from_value::<TrsCatalogEntry>(item.clone())
                && (!entry.id.is_empty() || !entry.name.is_empty())
            {
                if entry.file.is_empty()
                    && let Some(trs_file) = item
                        .get("files")
                        .and_then(|f| f.get("trs"))
                        .and_then(|v| v.as_str())
                {
                    entry.file = trs_file.to_string();
                }
                entries.push(entry);
            }
        }
    } else if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            let mut entry =
                serde_json::from_value::<TrsCatalogEntry>(v.clone()).unwrap_or_default();
            if entry.id.is_empty() {
                entry.id = k.clone();
            }
            if entry.name.is_empty() {
                entry.name = k.clone();
            }
            if entry.file.is_empty()
                && let Some(trs_file) = v
                    .get("files")
                    .and_then(|f| f.get("trs"))
                    .and_then(|v| v.as_str())
            {
                entry.file = trs_file.to_string();
            }
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Загрузить каталог `.trs` списков из `tachyon-lists`.
pub fn fetch_trs_catalog(proxy_port: Option<u16>) -> Result<Vec<TrsCatalogEntry>, String> {
    let url = format!("{TACHYON_LISTS_BASE_URL}/catalog.json");
    let raw = crate::updater::fetch_url_bytes(&url, proxy_port, 15)?;
    parse_trs_catalog_json(&raw)
}

/// Скачать и атомарно сохранить `<name>.trs` (с проверкой TSRS v2 и опционально SHA-256).
pub fn sync_trs_list(
    name: &str,
    dest_dir: &Path,
    proxy_port: Option<u16>,
    expected_sha256: Option<&str>,
) -> Result<(PathBuf, TrsSummary), String> {
    let clean = name
        .trim()
        .trim_end_matches(".trs")
        .trim_matches(['/', '\\', '.']);
    if clean.is_empty()
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("Некорректное имя списка .trs: {name}"));
    }

    let url = format!("{TACHYON_LISTS_BASE_URL}/{clean}.trs");
    let bytes = crate::updater::fetch_url_bytes(&url, proxy_port, 25)?;
    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        let actual = crate::updater::sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(format!(
                "SHA-256 не совпал для {clean}.trs: получено {actual}, ожидалось {expected}"
            ));
        }
    }
    let parsed = TrsRuleSet::from_bytes(&bytes)?;
    let summary = parsed.summary_counts();

    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Не удалось создать {}: {e}", dest_dir.display()))?;
    let target = dest_dir.join(format!("{clean}.trs"));
    let tmp = dest_dir.join(format!("{clean}.trs.tmp"));
    std::fs::write(&tmp, &bytes)
        .map_err(|e| format!("Не удалось записать {}: {e}", tmp.display()))?;
    if target.exists() {
        let _ = std::fs::remove_file(&target);
    }
    std::fs::rename(&tmp, &target)
        .map_err(|e| format!("Не удалось переместить {}: {e}", target.display()))?;
    clear_trs_cache_for(&target);
    Ok((target, summary))
}

static TRS_CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<TrsRuleSet>>>> = OnceLock::new();

pub fn clear_trs_cache_for(path: &Path) {
    if let Some(m) = TRS_CACHE.get()
        && let Ok(mut guard) = m.lock()
    {
        guard.remove(path);
    }
}

/// Загрузить `.trs` с кэшированием распарсенного индекса в памяти.
pub fn load_trs_cached(path: &Path) -> Option<Arc<TrsRuleSet>> {
    let cache = TRS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(path)
    {
        return Some(Arc::clone(hit));
    }
    let parsed = Arc::new(TrsRuleSet::from_file(path).ok()?);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(path.to_path_buf(), Arc::clone(&parsed));
    }
    Some(parsed)
}

/// Маппинг ID встроенных профилей `tachyon-desync` -> имена списков `.trs` в `tachyon-lists`.
pub fn builtin_trs_names_for_profile(profile_id: &str) -> &'static [&'static str] {
    match profile_id {
        "youtube" => &["youtube"],
        "discord" => &["discord"],
        "telegram" => &["telegram"],
        "ai_all" => &["ai_all"],
        "social_media" => &["x", "meta", "tiktok", "reddit", "patreon", "medium"],
        "streaming" => &["twitch", "spotify", "netflix", "soundcloud"],
        "gaming" => &["roblox", "steam", "epicgames", "games_all"],
        "dev_cloud" => &["github", "cloudflare"],
        "ru_direct" => &["ru_domains"],
        _ => &[],
    }
}

/// Синхронизировать все основные `.trs` списки из `tachyon-lists` в `dest_dir`.
pub fn sync_builtin_trs_lists(
    dest_dir: &Path,
    proxy_port: Option<u16>,
) -> Result<(usize, usize), String> {
    let sha_map: HashMap<String, String> = fetch_trs_catalog(proxy_port)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| !e.sha256.is_empty())
        .map(|e| {
            let k = if !e.id.is_empty() { e.id } else { e.name };
            (k, e.sha256)
        })
        .collect();

    const NAMES: &[&str] = &[
        "youtube",
        "discord",
        "telegram",
        "ai_all",
        "x",
        "meta",
        "tiktok",
        "reddit",
        "twitch",
        "spotify",
        "netflix",
        "roblox",
        "steam",
        "epicgames",
        "github",
        "cloudflare",
        "ru_domains",
    ];
    let mut updated = 0usize;
    let mut rules_total = 0usize;
    let mut last_err = None;
    for name in NAMES {
        let expected = sha_map.get(*name).map(String::as_str);
        match sync_trs_list(name, dest_dir, proxy_port, expected) {
            Ok((_p, sum)) => {
                updated += 1;
                rules_total += sum.total_rules as usize;
            }
            Err(e) => last_err = Some(e),
        }
    }
    if updated == 0
        && let Some(err) = last_err
    {
        return Err(err);
    }
    Ok((updated, rules_total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn build_test_trs_buffer() -> Vec<u8> {
        // Соберём валидный TSRS v2 буфер в памяти:
        // - 1 доменный блок (отсортировано по reversed key: exact "exact.example.org" ('g'...) затем suffix "youtube.com" ('m'...))
        // - 1 ключевое слово "googlevideo"
        // - 1 IPv4 интервал 149.154.160.0..=149.154.175.255
        // - 1 IPv6 /64 интервал 2001:0db8:85a3::/48 (hi 0x20010db885a30000..=0x20010db885a3ffff)
        // - 1 диапазон портов 443..=443
        let mut dom_data = Vec::new();
        // запись 0: "gro\x01elpmaxe\x01tcaxe" (точное совпадение)
        let k1 = b"gro\x01elpmaxe\x01tcaxe";
        let first_prefix = prefix_be_u32(k1);
        dom_data.push(DOM_FLAG_EXACT << 6); // shared=0
        for (i, &b) in k1.iter().enumerate() {
            dom_data.push(if i + 1 == k1.len() { b | 0x80 } else { b });
        }
        // запись 1: "moc\x01ebutuoy" (суффикс)
        let k2 = b"moc\x01ebutuoy";
        dom_data.push(DOM_FLAG_SUFFIX << 6); // shared=0
        for (i, &b) in k2.iter().enumerate() {
            dom_data.push(if i + 1 == k2.len() { b | 0x80 } else { b });
        }

        let kw = b"googlevideo";
        let mut kw_bloom = 0u64;
        for w in kw.windows(3) {
            kw_bloom |= trigram_bit(w[0], w[1], w[2]);
        }

        let mut buf = vec![0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(TSRS_MAGIC);
        buf[4..8].copy_from_slice(&TSRS_VERSION.to_le_bytes());
        buf[8..12].copy_from_slice(&HEADER_FLAG_V6_64BIT.to_le_bytes());
        buf[12..16].copy_from_slice(&5u32.to_le_bytes());
        buf[16..24].copy_from_slice(&kw_bloom.to_le_bytes());

        // dom_blocks
        let dom_blocks_off = buf.len() as u32;
        buf.extend_from_slice(&first_prefix.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf[24..28].copy_from_slice(&dom_blocks_off.to_le_bytes());
        buf[28..32].copy_from_slice(&1u32.to_le_bytes());

        // dom_data
        let dom_data_off = buf.len() as u32;
        let dom_data_len = dom_data.len() as u32;
        buf.extend_from_slice(&dom_data);
        buf[32..36].copy_from_slice(&dom_data_off.to_le_bytes());
        buf[36..40].copy_from_slice(&dom_data_len.to_le_bytes());

        // keywords
        let kw_off = buf.len() as u32;
        buf.extend_from_slice(&0u32.to_le_bytes()); // offset in string_table
        buf.extend_from_slice(&(kw.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf[40..44].copy_from_slice(&kw_off.to_le_bytes());
        buf[44..48].copy_from_slice(&1u32.to_le_bytes());

        // v4_intervals (без каталога, чтобы покрыть и резервный путь)
        let v4_off = buf.len() as u32;
        let v4_start = u32::from(Ipv4Addr::new(149, 154, 160, 0));
        let v4_end = u32::from(Ipv4Addr::new(149, 154, 175, 255));
        buf.extend_from_slice(&v4_start.to_le_bytes());
        buf.extend_from_slice(&v4_end.to_le_bytes());
        buf[48..52].copy_from_slice(&0u32.to_le_bytes());
        buf[52..56].copy_from_slice(&v4_off.to_le_bytes());
        buf[56..60].copy_from_slice(&1u32.to_le_bytes());

        // v6_intervals (64-битный /64)
        let v6_off = buf.len() as u32;
        let v6_start_hi = 0x2001_0db8_85a3_0000u64;
        let v6_end_hi = 0x2001_0db8_85a3_ffffu64;
        buf.extend_from_slice(&v6_start_hi.to_le_bytes());
        buf.extend_from_slice(&v6_end_hi.to_le_bytes());
        buf[60..64].copy_from_slice(&0u32.to_le_bytes());
        buf[64..68].copy_from_slice(&v6_off.to_le_bytes());
        buf[68..72].copy_from_slice(&1u32.to_le_bytes());

        // dest_ports
        let ports_off = buf.len() as u32;
        buf.extend_from_slice(&443u16.to_le_bytes());
        buf.extend_from_slice(&443u16.to_le_bytes());
        buf[72..76].copy_from_slice(&ports_off.to_le_bytes());
        buf[76..80].copy_from_slice(&1u32.to_le_bytes());

        // таблица строк (string_table)
        let st_off = buf.len() as u32;
        buf.extend_from_slice(kw);
        buf[80..84].copy_from_slice(&st_off.to_le_bytes());
        buf[84..88].copy_from_slice(&(kw.len() as u32).to_le_bytes());

        buf
    }

    #[test]
    fn trs_v2_parses_and_matches_domains_keywords_ips_and_ports() {
        let bytes = build_test_trs_buffer();
        let trs = TrsRuleSet::from_bytes(&bytes).expect("parse TSRS v2");

        // Совпадение по суффиксу
        assert!(trs.matches_domain("youtube.com"));
        assert!(trs.matches_domain("WWW.YOUTUBE.COM."));
        // Проверка границы метки: "fakeyoutube.com" не должен совпадать
        assert!(!trs.matches_domain("fakeyoutube.com"));

        // Точное совпадение: "exact.example.org" совпадает, поддомен нет
        assert!(trs.matches_domain("exact.example.org"));
        assert!(!trs.matches_domain("sub.exact.example.org"));

        // Совпадение по ключевому слову
        assert!(trs.matches_domain("rr1---sn.googlevideo.com"));
        assert!(!trs.matches_domain("example.net"));

        // IPv4 и IPv4-mapped IPv6
        assert!(trs.matches_ip(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 5))));
        assert!(trs.matches_ip(IpAddr::V6(Ipv4Addr::new(149, 154, 167, 5).to_ipv6_mapped())));
        assert!(!trs.matches_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        // IPv6
        let v6_in: Ipv6Addr = "2001:db8:85a3::1".parse().unwrap();
        let v6_out: Ipv6Addr = "2001:db8:9999::1".parse().unwrap();
        assert!(trs.matches_ip(IpAddr::V6(v6_in)));
        assert!(!trs.matches_ip(IpAddr::V6(v6_out)));

        // Ports
        assert!(trs.matches_port(443));
        assert!(!trs.matches_port(80));
    }

    #[test]
    fn trs_rejects_bad_magic_and_version() {
        assert!(TrsRuleSet::from_bytes(b"short").is_err());
        let mut bad = build_test_trs_buffer();
        bad[0..4].copy_from_slice(b"NOPE");
        assert!(TrsRuleSet::from_bytes(&bad).is_err());

        let mut bad_ver = build_test_trs_buffer();
        bad_ver[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(TrsRuleSet::from_bytes(&bad_ver).is_err());
    }

    #[test]
    fn trs_catalog_parses_real_catalog_json_entry() {
        let raw = r#"{
            "version": 1,
            "lists": [
                {
                    "id": "russia_inside",
                    "title": "Россия (внутри)",
                    "files": {
                        "trs": "release/tachyon/russia_inside.trs",
                        "srs": "release/sing-box/russia_inside.srs"
                    },
                    "sha256_trs": "3fc09b1c7fc557275ac860c2171f27bd5f3abeb923af5e7f0d8695f2949fe499",
                    "size_trs": 449113
                }
            ]
        }"#
        .as_bytes();
        let entries = parse_trs_catalog_json(raw).expect("parse catalog.json");
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.id, "russia_inside");
        assert_eq!(e.name, "Россия (внутри)");
        assert_eq!(e.file, "release/tachyon/russia_inside.trs");
        assert_eq!(
            e.sha256,
            "3fc09b1c7fc557275ac860c2171f27bd5f3abeb923af5e7f0d8695f2949fe499"
        );
        assert_eq!(e.size, 449113);
    }
}
