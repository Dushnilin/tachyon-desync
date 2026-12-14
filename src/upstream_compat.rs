//! Слой совместимости для прямой компиляции апстримного движка `outbound/desync` и `outbound/tlsspoof`
//! из `tachyon-core` без единого изменения исходников апстрима и без включения прокси-крейтов.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

/// Индекс физического сетевого интерфейса по умолчанию (Windows) для исключения петли через Wintun.
pub static WIN_OUTBOUND_IF_INDEX: AtomicU32 = AtomicU32::new(0);

/// Индекс физического сетевого интерфейса по умолчанию (macOS) для исключения петли через utun.
pub static MACOS_OUTBOUND_IF_INDEX: AtomicU32 = AtomicU32::new(0);

/// Признак активного режима `auto_route` на Linux `tun` (`1` = активен, `0` = выключен).
pub static LINUX_TUN_AUTO_ROUTE_ACTIVE: AtomicU32 = AtomicU32::new(0);

/// Режим чистого DNS-резолвера (защита от подмены DNS-ответов):
/// 0 = system, 1 = auto (1253/5353 + 1.1.1.1 + 8.8.8.8), 2 = cloudflare, 3 = google, 4 = port1253.
pub static CLEAN_DNS_MODE: AtomicU32 = AtomicU32::new(1);

pub fn set_clean_dns_mode_from_str(mode: &str) {
    let val = match mode.trim().to_ascii_lowercase().as_str() {
        "system" | "off" => 0,
        "cloudflare" | "cf" => 2,
        "google" => 3,
        "port1253" | "altport" => 4,
        _ => 1,
    };
    CLEAN_DNS_MODE.store(val, Ordering::Relaxed);
}

/// Метка `SO_MARK` для исходящих сокетов на Linux.
pub const LINUX_BYPASS_SO_MARK: u32 = 0x2022;

/// Привязать исходящий сокет к физическому интерфейсу / метке маршрутизации для обхода TUN-петли.
pub fn bind_outbound_socket<'s, S: Into<socket2::SockRef<'s>>>(sock: S, is_ipv6: bool) {
    let sock = sock.into();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        let if_idx = WIN_OUTBOUND_IF_INDEX.load(Ordering::Relaxed);
        if if_idx != 0 {
            let raw = sock.as_raw_socket() as usize;
            unsafe {
                if !is_ipv6 {
                    const IPPROTO_IP: i32 = 0;
                    const IP_UNICAST_IF: i32 = 31;
                    let idx_be = if_idx.to_be();
                    let _ = windows_sys::Win32::Networking::WinSock::setsockopt(
                        raw,
                        IPPROTO_IP,
                        IP_UNICAST_IF,
                        &idx_be as *const _ as *const u8,
                        std::mem::size_of::<u32>() as i32,
                    );
                } else {
                    const IPPROTO_IPV6: i32 = 41;
                    const IPV6_UNICAST_IF: i32 = 31;
                    let _ = windows_sys::Win32::Networking::WinSock::setsockopt(
                        raw,
                        IPPROTO_IPV6,
                        IPV6_UNICAST_IF,
                        &if_idx as *const _ as *const u8,
                        std::mem::size_of::<u32>() as i32,
                    );
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = is_ipv6;
        let _ = sock.set_mark(LINUX_BYPASS_SO_MARK);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let if_idx = MACOS_OUTBOUND_IF_INDEX.load(Ordering::Relaxed);
        if if_idx != 0 {
            let fd = sock.as_raw_fd();
            unsafe {
                if !is_ipv6 {
                    const IP_BOUND_IF: libc::c_int = 25;
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IP,
                        IP_BOUND_IF,
                        &if_idx as *const _ as *const libc::c_void,
                        std::mem::size_of::<u32>() as libc::socklen_t,
                    );
                } else {
                    const IPV6_BOUND_IF: libc::c_int = 125;
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IPV6,
                        IPV6_BOUND_IF,
                        &if_idx as *const _ as *const libc::c_void,
                        std::mem::size_of::<u32>() as libc::socklen_t,
                    );
                }
            }
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (sock, is_ipv6);
    }
}

/// Модуль логирования, ожидаемый апстримным `engine.rs` (`crate::logging::debug`).
pub mod logging {
    #[inline]
    pub fn debug(_args: std::fmt::Arguments<'_>) {}
    #[inline]
    pub fn info(_args: std::fmt::Arguments<'_>) {}
    #[inline]
    pub fn warn(_args: std::fmt::Arguments<'_>) {}
}

/// Вспомогательные монотонные часы, ожидаемые апстримным `tlsspoof.rs` и `engine.rs` (`crate::util::mono_now_ms` / `mono_now_sec`).
pub mod util {
    use std::sync::OnceLock;
    use std::time::Instant;

    static EPOCH: OnceLock<Instant> = OnceLock::new();

    #[inline]
    pub fn mono_now_ms() -> u64 {
        EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    #[inline]
    pub fn mono_now_sec() -> u64 {
        EPOCH
            .get_or_init(Instant::now)
            .elapsed()
            .as_secs()
            .saturating_add(1)
    }

    #[inline]
    pub fn spawn_boxed_on(
        rt: &tokio::runtime::Handle,
        fut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    ) -> tokio::task::JoinHandle<()> {
        rt.spawn(fut)
    }

    #[inline]
    pub async fn timeout_boxed<T>(
        dur: std::time::Duration,
        fut: std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + '_>>,
    ) -> Result<T, tokio::time::error::Elapsed> {
        tokio::time::timeout(dur, fut).await
    }

    #[inline]
    pub async fn timeout_pinned<T>(
        dur: std::time::Duration,
        fut: std::pin::Pin<&mut (dyn std::future::Future<Output = T> + Send)>,
    ) -> Result<T, tokio::time::error::Elapsed> {
        tokio::time::timeout(dur, fut).await
    }
}

pub mod tls_client {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug, Clone)]
    pub struct ProbeTlsOptions {
        pub host: String,
        pub ip: Option<String>,
        pub port: u16,
        pub sni: Option<String>,
        pub fingerprint: Option<String>,
        pub alpn: Vec<String>,
        pub min_version: Option<String>,
        pub max_version: Option<String>,
        pub timeout_ms: u64,
        pub http_path: Option<String>,
        pub routing_mark: Option<u32>,
        pub bind_interface: Option<String>,
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    pub struct ProbeTlsReport {
        pub ok: bool,
        pub target: String,
        pub connect_host: String,
        pub port: u16,
        pub sni: String,
        pub fingerprint: String,
        pub tcp_ms: u64,
        pub tls_ms: u64,
        pub total_ms: u64,
        pub tls_version: Option<String>,
        pub alpn: Option<String>,
        pub http_status: Option<u16>,
        pub bytes_read: usize,
        pub error: Option<String>,
    }

    pub async fn probe_tls_endpoint(opts: &ProbeTlsOptions) -> ProbeTlsReport {
        let connect_host = opts
            .ip
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&opts.host)
            .to_string();
        let sni = opts
            .sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&opts.host)
            .to_string();
        let fp = opts.fingerprint.as_deref().unwrap_or("chrome").to_string();
        let timeout = Duration::from_millis(opts.timeout_ms.clamp(250, 15_000));
        let started = Instant::now();

        let mut report = ProbeTlsReport {
            ok: false,
            target: format!("{}:{}", opts.host, opts.port),
            connect_host: connect_host.clone(),
            port: opts.port,
            sni: sni.clone(),
            fingerprint: fp,
            tcp_ms: 0,
            tls_ms: 0,
            total_ms: 0,
            tls_version: None,
            alpn: None,
            http_status: None,
            bytes_read: 0,
            error: None,
        };

        let target_addr = if let Ok(ip) = connect_host.parse::<std::net::IpAddr>() {
            Ok(SocketAddr::new(ip, opts.port))
        } else {
            tokio::time::timeout(
                timeout,
                tokio::net::lookup_host((connect_host.as_str(), opts.port)),
            )
            .await
            .map_err(|_| "dns timeout".to_string())
            .and_then(|res| res.map_err(|e| format!("dns: {e}")))
            .and_then(|mut it| it.next().ok_or_else(|| "no ip".to_string()))
        };

        let addr = match target_addr {
            Ok(a) => a,
            Err(e) => {
                report.error = Some(format!("tcp connect {e}"));
                report.total_ms = started.elapsed().as_millis() as u64;
                return report;
            }
        };

        let tcp_started = Instant::now();
        let mut stream =
            match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    report.error = Some(format!("tcp connect {e}"));
                    report.total_ms = started.elapsed().as_millis() as u64;
                    return report;
                }
                Err(_) => {
                    report.error = Some("tcp connect timeout".to_string());
                    report.total_ms = started.elapsed().as_millis() as u64;
                    return report;
                }
            };
        report.tcp_ms = tcp_started.elapsed().as_millis() as u64;

        let tls_started = Instant::now();
        let (ch, _, _) = crate::outbound::desync::build_tls13_client_hello_with_alpn(&sni, b"h2");
        if let Err(e) = tokio::time::timeout(timeout, stream.write_all(&ch)).await {
            report.error = Some(format!("tls write timeout: {e}"));
            report.total_ms = started.elapsed().as_millis() as u64;
            return report;
        }
        let mut buf = [0u8; 512];
        match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 => {
                report.bytes_read = n;
                report.tls_ms = tls_started.elapsed().as_millis() as u64;
                report.ok = true;
            }
            Ok(Ok(n)) => {
                report.bytes_read = n;
                report.tls_ms = tls_started.elapsed().as_millis() as u64;
                report.error = Some(if n == 0 {
                    "tls eof".to_string()
                } else {
                    "tls invalid record".to_string()
                });
            }
            Ok(Err(e)) => {
                report.tls_ms = tls_started.elapsed().as_millis() as u64;
                report.error = Some(format!("tls read: {e}"));
            }
            Err(_) => {
                report.tls_ms = tls_started.elapsed().as_millis() as u64;
                report.error = Some("tls timeout".to_string());
            }
        }
        report.total_ms = started.elapsed().as_millis() as u64;
        report
    }
}

/// Минимальный совместимый модуль `core_config`, ожидаемый апстримным `desync/config.rs`.
pub mod core_config {
    pub mod desync {
        use serde_json::Value;

        /// Максимальная декодированная длина `udp_fake_payload` в байтах (1500 - 20 - 8).
        pub const MAX_UDP_FAKE_PAYLOAD_BYTES: usize = 1472;

        /// Максимальный индекс датаграммы (включительно) для `udp_out_range`.
        pub const MAX_UDP_OUT_RANGE: u32 = 256;

        /// Включённый 1-based диапазон исходящих UDP-датаграмм, перед которыми отправляются фейки.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct UdpOutRange {
            pub start: u32,
            pub end: u32,
        }

        impl UdpOutRange {
            #[inline]
            pub const fn contains(self, pkt_no: u64) -> bool {
                pkt_no >= self.start as u64 && pkt_no <= self.end as u64
            }

            pub fn from_json_value(v: &Value) -> Result<Self, String> {
                match v {
                    Value::Number(n) => {
                        let Some(end) = n.as_u64() else {
                            return Err(
                                "expected integer (1..=256) or range string (e.g. \"1-2\"), got number"
                                    .to_string(),
                            );
                        };
                        if !(1..=u64::from(MAX_UDP_OUT_RANGE)).contains(&end) {
                            return Err(format!(
                                "udp_out_range {end} must be between 1 and {MAX_UDP_OUT_RANGE}"
                            ));
                        }
                        Ok(Self {
                            start: 1,
                            end: end as u32,
                        })
                    }
                    Value::String(raw) => {
                        let s = raw.trim();
                        if s.is_empty() {
                            return Err("udp_out_range cannot be empty".to_string());
                        }
                        let sep_count = s.bytes().filter(|&b| b == b'-' || b == b':').count();
                        if sep_count > 1 {
                            return Err(format!("invalid udp_out_range string {raw:?}"));
                        }
                        if sep_count == 1 {
                            let (a, b) = s
                                .split_once('-')
                                .or_else(|| s.split_once(':'))
                                .expect("sep_count == 1");
                            if a.is_empty()
                                || b.is_empty()
                                || !a.bytes().all(|c| c.is_ascii_digit())
                                || !b.bytes().all(|c| c.is_ascii_digit())
                            {
                                return Err(format!("invalid udp_out_range string {raw:?}"));
                            }
                            let start: u32 = a
                                .parse()
                                .map_err(|_| format!("invalid udp_out_range string {raw:?}"))?;
                            let end: u32 = b
                                .parse()
                                .map_err(|_| format!("invalid udp_out_range string {raw:?}"))?;
                            if start < 1 || end > MAX_UDP_OUT_RANGE || start > end {
                                return Err(format!(
                                    "udp_out_range {start}..={end} must satisfy 1 <= start <= end <= {MAX_UDP_OUT_RANGE}"
                                ));
                            }
                            Ok(Self { start, end })
                        } else {
                            if !s.bytes().all(|c| c.is_ascii_digit()) {
                                return Err(format!("invalid udp_out_range string {raw:?}"));
                            }
                            let end: u32 = s
                                .parse()
                                .map_err(|_| format!("invalid udp_out_range string {raw:?}"))?;
                            if !(1..=MAX_UDP_OUT_RANGE).contains(&end) {
                                return Err(format!(
                                    "udp_out_range {end} must be between 1 and {MAX_UDP_OUT_RANGE}"
                                ));
                            }
                            Ok(Self { start: 1, end })
                        }
                    }
                    other => Err(format!(
                        "expected integer (1..=256) or range string (e.g. \"1-2\"), got {}",
                        json_value_kind(other)
                    )),
                }
            }
        }

        pub fn parse_udp_fake_payload_hex(v: &Value) -> Result<Vec<u8>, String> {
            let Some(s) = v.as_str() else {
                return Err(format!(
                    "expected hex string (e.g. \"0x0001...\"), got {}",
                    json_value_kind(v)
                ));
            };
            let hex_s = s
                .strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .unwrap_or(s);
            if s.is_empty() || hex_s.is_empty() {
                return Err("udp_fake_payload cannot be empty".to_string());
            }
            if !hex_s.len().is_multiple_of(2) {
                return Err("udp_fake_payload hex string must have even length".to_string());
            }
            if !hex_s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("udp_fake_payload contains invalid hex digits".to_string());
            }
            let decoded_len = hex_s.len() / 2;
            if decoded_len > MAX_UDP_FAKE_PAYLOAD_BYTES {
                return Err(format!(
                    "udp_fake_payload decoded length {decoded_len} exceeds maximum {MAX_UDP_FAKE_PAYLOAD_BYTES} bytes"
                ));
            }
            let mut out = Vec::with_capacity(decoded_len);
            for i in (0..hex_s.len()).step_by(2) {
                let byte = u8::from_str_radix(&hex_s[i..i + 2], 16)
                    .map_err(|_| "udp_fake_payload contains invalid hex digits".to_string())?;
                out.push(byte);
            }
            Ok(out)
        }

        pub fn json_value_kind(v: &Value) -> &'static str {
            match v {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            }
        }
    }
}

/// Чистая реализация Standard Base64 (RFC 4648) для чекпоинтов адаптивки без внешних крейтов.
pub mod base64 {
    pub trait Engine {
        fn encode<T: AsRef<[u8]>>(&self, input: T) -> String;
        fn decode<T: AsRef<[u8]>>(&self, input: T) -> Result<Vec<u8>, String>;
    }

    pub mod engine {
        pub mod general_purpose {
            use super::super::Engine;

            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

            #[derive(Debug, Clone, Copy)]
            pub struct Standard;

            pub const STANDARD: Standard = Standard;

            #[inline]
            fn decode_val(b: u8) -> Option<u8> {
                match b {
                    b'A'..=b'Z' => Some(b - b'A'),
                    b'a'..=b'z' => Some(b - b'a' + 26),
                    b'0'..=b'9' => Some(b - b'0' + 52),
                    b'+' => Some(62),
                    b'/' => Some(63),
                    _ => None,
                }
            }

            impl Engine for Standard {
                fn encode<T: AsRef<[u8]>>(&self, input: T) -> String {
                    let bytes = input.as_ref();
                    if bytes.is_empty() {
                        return String::new();
                    }
                    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
                    for chunk in bytes.chunks(3) {
                        let b0 = u32::from(chunk[0]);
                        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
                        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
                        let triple = (b0 << 16) | (b1 << 8) | b2;
                        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize]);
                        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize]);
                        if chunk.len() > 1 {
                            out.push(ALPHABET[((triple >> 6) & 0x3f) as usize]);
                        } else {
                            out.push(b'=');
                        }
                        if chunk.len() > 2 {
                            out.push(ALPHABET[(triple & 0x3f) as usize]);
                        } else {
                            out.push(b'=');
                        }
                    }
                    String::from_utf8(out).unwrap_or_default()
                }

                fn decode<T: AsRef<[u8]>>(&self, input: T) -> Result<Vec<u8>, String> {
                    let raw = input.as_ref();
                    if raw.is_empty() {
                        return Ok(Vec::new());
                    }
                    if !raw.len().is_multiple_of(4) {
                        return Err("invalid base64 length".to_string());
                    }
                    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
                    let (chunks, _) = raw.as_chunks::<4>();
                    let total_chunks = chunks.len();
                    for (idx, chunk) in chunks.iter().enumerate() {
                        let is_last = idx + 1 == total_chunks;
                        let a = decode_val(chunk[0])
                            .ok_or_else(|| "invalid base64 character".to_string())?;
                        let b = decode_val(chunk[1])
                            .ok_or_else(|| "invalid base64 character".to_string())?;
                        let c_pad = chunk[2] == b'=';
                        let d_pad = chunk[3] == b'=';
                        if (c_pad || d_pad) && !is_last {
                            return Err("invalid base64 padding position".to_string());
                        }
                        if c_pad && !d_pad {
                            return Err("invalid base64 padding".to_string());
                        }
                        let c = if c_pad {
                            0
                        } else {
                            decode_val(chunk[2])
                                .ok_or_else(|| "invalid base64 character".to_string())?
                        };
                        let d = if d_pad {
                            0
                        } else {
                            decode_val(chunk[3])
                                .ok_or_else(|| "invalid base64 character".to_string())?
                        };
                        out.push((a << 2) | (b >> 4));
                        if !c_pad {
                            out.push((b << 4) | (c >> 2));
                        }
                        if !d_pad {
                            out.push((c << 6) | d);
                        }
                    }
                    Ok(out)
                }
            }
        }
    }
}

/// Состояние сетевого контекста для изоляции Route DNA при смене сети/интерфейса.
pub mod network_state {
    use std::sync::atomic::{AtomicU64, Ordering};

    static IDENTITY_FINGERPRINT: AtomicU64 = AtomicU64::new(1);

    #[inline]
    pub fn current_identity_fingerprint() -> u64 {
        IDENTITY_FINGERPRINT.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bump_identity_fingerprint() -> u64 {
        IDENTITY_FINGERPRINT
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }
}

/// Синхронизация апстримных тестов `engine.rs`, использующих `crate::clash_state::test_guard()`.
pub mod clash_state {
    use std::sync::OnceLock;

    pub fn test_guard() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }
}

/// Режим алгоритма контроля перегрузки TCP (`smoltcp` в TUN и Linux `TCP_CONGESTION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TcpCongestionMode {
    /// Целочисленный BBR без плавающей точки (`vendor/smoltcp`, по умолчанию в ядре 0.5.7+).
    #[default]
    Bbr,
    Cubic,
    Reno,
    None,
}

impl TcpCongestionMode {
    pub const ALL: [Self; 4] = [Self::Bbr, Self::Cubic, Self::Reno, Self::None];

    pub fn from_code(code: &str) -> Self {
        match code.trim().to_ascii_lowercase().as_str() {
            "cubic" => Self::Cubic,
            "reno" | "new_reno" | "newreno" => Self::Reno,
            "none" | "off" => Self::None,
            _ => Self::Bbr,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
            Self::Cubic => "cubic",
            Self::Reno => "reno",
            Self::None => "none",
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Bbr => "BBR (целочисленный)",
            Self::Cubic => "CUBIC",
            Self::Reno => "NewReno",
            Self::None => "Без ограничения",
        }
    }

    pub fn label_en(self) -> &'static str {
        match self {
            Self::Bbr => "BBR (Integer)",
            Self::Cubic => "CUBIC",
            Self::Reno => "NewReno",
            Self::None => "No Control",
        }
    }
}

/// Профиль размера TCP-буферов `smoltcp` (`set_auto_tune_max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunBufferMode {
    /// Адаптивный подбор по ОЗУ и числу активных потоков (`64 KiB` -> `1..2 MiB`).
    #[default]
    Auto,
    /// Экономный профиль для систем с малым объёмом памяти (`32 KiB` -> `256 KiB`).
    Eco32k,
    /// Сбалансированный профиль (`64 KiB` -> `512 KiB`).
    Balanced64k,
    /// Скоростной профиль для 4K/8K потоков и высокоскоростных каналов (`128 KiB` -> `2 MiB`).
    Turbo2m,
}

impl TunBufferMode {
    pub const ALL: [Self; 4] = [Self::Auto, Self::Eco32k, Self::Balanced64k, Self::Turbo2m];

    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Auto => "Авто (по RAM)",
            Self::Eco32k => "Экономный (32 KiB)",
            Self::Balanced64k => "Сбалансированный (64..512 KiB)",
            Self::Turbo2m => "Турбо 4K/8K (до 2 MiB)",
        }
    }

    pub fn label_en(self) -> &'static str {
        match self {
            Self::Auto => "Auto (by RAM)",
            Self::Eco32k => "Eco (32 KiB)",
            Self::Balanced64k => "Balanced (64..512 KiB)",
            Self::Turbo2m => "Turbo 4K/8K (up to 2 MiB)",
        }
    }
}

/// Гибкие настройки сетевого стека и производительности ядра `tachyon-core 0.5.7+`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct NetworkTuningConfig {
    pub tcp_congestion: TcpCongestionMode,
    pub tun_buffer_mode: TunBufferMode,
    pub tun_mss_clamp: bool,
    pub tun_mtu: u16,
    pub tun_ipv6: bool,
    pub happy_eyeballs: bool,
    pub quic_fast_failover: bool,
    pub stream_verify_192k: bool,
}

impl Default for NetworkTuningConfig {
    fn default() -> Self {
        Self {
            tcp_congestion: TcpCongestionMode::Bbr,
            tun_buffer_mode: TunBufferMode::Auto,
            tun_mss_clamp: true,
            tun_mtu: 1420,
            tun_ipv6: false,
            happy_eyeballs: true,
            quic_fast_failover: true,
            stream_verify_192k: false,
        }
    }
}

pub static ACTIVE_TCP_CONGESTION: AtomicU8 = AtomicU8::new(0);
pub static ACTIVE_TUN_BUFFER_MODE: AtomicU8 = AtomicU8::new(0);
pub static ACTIVE_TUN_MSS_CLAMP: AtomicBool = AtomicBool::new(true);
pub static ACTIVE_TUN_MTU: AtomicU16 = AtomicU16::new(1420);
pub static ACTIVE_TUN_IPV6: AtomicBool = AtomicBool::new(false);
pub static ACTIVE_HAPPY_EYEBALLS: AtomicBool = AtomicBool::new(true);
pub static ACTIVE_QUIC_FAST_FAILOVER: AtomicBool = AtomicBool::new(true);

pub fn sanitize_network_tuning(cfg: &mut NetworkTuningConfig) -> bool {
    let mut changed = false;
    let clamped_mtu = cfg.tun_mtu.clamp(1280, 9000);
    if clamped_mtu != cfg.tun_mtu {
        cfg.tun_mtu = clamped_mtu;
        changed = true;
    }
    changed
}

pub fn apply_network_tuning(cfg: &NetworkTuningConfig) {
    let cc = match cfg.tcp_congestion {
        TcpCongestionMode::Bbr => 0,
        TcpCongestionMode::Cubic => 1,
        TcpCongestionMode::Reno => 2,
        TcpCongestionMode::None => 3,
    };
    ACTIVE_TCP_CONGESTION.store(cc, Ordering::Release);
    let bm = match cfg.tun_buffer_mode {
        TunBufferMode::Auto => 0,
        TunBufferMode::Eco32k => 1,
        TunBufferMode::Balanced64k => 2,
        TunBufferMode::Turbo2m => 3,
    };
    ACTIVE_TUN_BUFFER_MODE.store(bm, Ordering::Release);
    ACTIVE_TUN_MSS_CLAMP.store(cfg.tun_mss_clamp, Ordering::Release);
    ACTIVE_TUN_MTU.store(cfg.tun_mtu.clamp(1280, 9000), Ordering::Release);
    ACTIVE_TUN_IPV6.store(cfg.tun_ipv6, Ordering::Release);
    ACTIVE_HAPPY_EYEBALLS.store(cfg.happy_eyeballs, Ordering::Release);
    ACTIVE_QUIC_FAST_FAILOVER.store(cfg.quic_fast_failover, Ordering::Release);
}

#[inline]
pub fn active_tcp_congestion_mode() -> TcpCongestionMode {
    match ACTIVE_TCP_CONGESTION.load(Ordering::Acquire) {
        1 => TcpCongestionMode::Cubic,
        2 => TcpCongestionMode::Reno,
        3 => TcpCongestionMode::None,
        _ => TcpCongestionMode::Bbr,
    }
}

#[inline]
pub fn active_tun_buffer_mode() -> TunBufferMode {
    match ACTIVE_TUN_BUFFER_MODE.load(Ordering::Acquire) {
        1 => TunBufferMode::Eco32k,
        2 => TunBufferMode::Balanced64k,
        3 => TunBufferMode::Turbo2m,
        _ => TunBufferMode::Auto,
    }
}

/// Профиль аппаратных ресурсов (`tachyon-core` parity): детекция ОЗУ, ядер CPU и авто-подбор буферов.
pub mod hardware {
    use super::*;
    use std::sync::OnceLock;

    #[derive(Debug, Clone, Copy)]
    pub struct HardwareProfile {
        pub total_ram_mb: u64,
        pub cpu_count: usize,
        pub tun_max_tcp_sessions: usize,
        pub bdp_bytes: usize,
        pub h2_conn_window: u32,
        pub udp_socket_buffer: usize,
    }

    #[inline]
    pub fn is_memory_pressured() -> bool {
        false
    }

    static LAST_CONNECT_RTT_US: AtomicU64 = AtomicU64::new(0);

    #[inline]
    pub fn record_connect_rtt_us(us: u64) {
        if us > 0 {
            LAST_CONNECT_RTT_US.store(us, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn last_connect_rtt_us() -> u64 {
        LAST_CONNECT_RTT_US.load(Ordering::Relaxed)
    }

    fn detect_total_ram_mb() -> u64 {
        #[cfg(target_os = "windows")]
        {
            #[repr(C)]
            struct MemoryStatusEx {
                dw_length: u32,
                dw_memory_load: u32,
                ull_total_phys: u64,
                ull_avail_phys: u64,
                ull_total_page_file: u64,
                ull_avail_page_file: u64,
                ull_total_virtual: u64,
                ull_avail_virtual: u64,
                ull_avail_extended_virtual: u64,
            }
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
            }
            let mut st: MemoryStatusEx = unsafe { std::mem::zeroed() };
            st.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
            if unsafe { GlobalMemoryStatusEx(&mut st) } != 0 && st.ull_total_phys > 0 {
                return (st.ull_total_phys / (1024 * 1024)).max(64);
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
                for line in meminfo.lines() {
                    if let Some(rest) = line.strip_prefix("MemTotal:") {
                        if let Some(kb_str) = rest.split_whitespace().next()
                            && let Ok(kb) = kb_str.parse::<u64>()
                        {
                            return (kb / 1024).max(64);
                        }
                    }
                }
            }
        }
        2048
    }

    impl HardwareProfile {
        #[inline]
        pub fn detect() -> &'static Self {
            static PROFILE: OnceLock<HardwareProfile> = OnceLock::new();
            PROFILE.get_or_init(|| {
                let total_ram_mb = detect_total_ram_mb();
                let cpu_count = std::thread::available_parallelism()
                    .map(std::num::NonZeroUsize::get)
                    .unwrap_or(2);
                let tun_max_tcp_sessions = if total_ram_mb < 96 {
                    256
                } else if total_ram_mb <= 256 {
                    944
                } else if total_ram_mb < 1500 {
                    2048
                } else {
                    4096
                };
                let rtt_us = last_connect_rtt_us();
                let eff_rtt_us = if rtt_us > 0 { rtt_us } else { 40_000 };
                let raw_bdp = (100u64.saturating_mul(eff_rtt_us) / 8_000).saturating_mul(1024);
                let bdp_bytes = (raw_bdp as usize).clamp(256 * 1024, 6 * 1024 * 1024);
                let h2_conn_window = ((total_ram_mb as u32).saturating_mul(4096))
                    .clamp(1024 * 1024, 16 * 1024 * 1024);
                let udp_socket_buffer = if total_ram_mb >= 2048 {
                    2 * 1024 * 1024
                } else if total_ram_mb >= 512 {
                    1024 * 1024
                } else {
                    512 * 1024
                };
                Self {
                    total_ram_mb,
                    cpu_count,
                    tun_max_tcp_sessions,
                    bdp_bytes,
                    h2_conn_window,
                    udp_socket_buffer,
                }
            })
        }

        #[inline]
        pub fn current_tun_max_tcp_sessions(&self) -> usize {
            self.tun_max_tcp_sessions
        }
    }

    pub fn smol_tcp_init_buf() -> usize {
        match super::active_tun_buffer_mode() {
            super::TunBufferMode::Eco32k => 32 * 1024,
            super::TunBufferMode::Balanced64k | super::TunBufferMode::Auto => {
                if HardwareProfile::detect().total_ram_mb < 128 {
                    32 * 1024
                } else {
                    64 * 1024
                }
            }
            super::TunBufferMode::Turbo2m => 128 * 1024,
        }
    }

    pub fn smol_tcp_max_buf() -> usize {
        match super::active_tun_buffer_mode() {
            super::TunBufferMode::Eco32k => 256 * 1024,
            super::TunBufferMode::Balanced64k => 512 * 1024,
            super::TunBufferMode::Turbo2m => 2 * 1024 * 1024,
            super::TunBufferMode::Auto => {
                let ram = HardwareProfile::detect().total_ram_mb as usize;
                if ram < 128 {
                    512 * 1024
                } else if ram <= 512 {
                    1024 * 1024
                } else {
                    ((ram.saturating_mul(4096)).next_power_of_two())
                        .clamp(1024 * 1024, 2 * 1024 * 1024)
                }
            }
        }
    }

    pub fn smol_tcp_fair_max_buf(active_streams: usize) -> usize {
        let base_max = smol_tcp_max_buf();
        if active_streams <= 1 {
            return base_max;
        }
        let ram = HardwareProfile::detect().total_ram_mb;
        let stack_cap = if ram < 128 {
            1024 * 1024
        } else if ram <= 512 {
            2 * 1024 * 1024
        } else {
            8 * 1024 * 1024
        };
        let budget = base_max.saturating_mul(2).min(stack_cap);
        let per_sock = (budget / active_streams).next_power_of_two();
        per_sock.clamp(smol_tcp_init_buf(), base_max)
    }

    /// Потолок буфера для объявления Window Scale при рукопожатии SYN-ACK в `smoltcp`.
    #[inline]
    pub fn smol_tcp_window_scale_cap() -> usize {
        smol_tcp_max_buf()
    }
}

/// Модуль постоянного хранилища `cache.db`, ожидаемый апстримным `engine.rs` (`crate::cache_file`).
pub mod cache_file {
    use super::*;
    use serde::{Deserialize, Serialize};

    pub const BUCKET_DESYNC: &str = "desync";
    pub type SharedCacheFile = Arc<Mutex<CacheFile>>;

    #[derive(Debug, Clone, Default)]
    pub struct CacheFileOptions {
        pub enabled: bool,
        pub path: String,
        pub flush_interval: std::time::Duration,
        pub buffer_size: usize,
    }

    #[derive(Default, Serialize, Deserialize)]
    struct DiskBuckets {
        buckets: HashMap<String, std::collections::BTreeMap<String, Vec<u8>>>,
    }

    pub struct CacheFile {
        path: Option<PathBuf>,
        data: DiskBuckets,
        last_flush: std::time::Instant,
    }

    impl CacheFile {
        pub fn open(opts: CacheFileOptions) -> std::io::Result<Option<Self>> {
            if !opts.enabled || opts.path.is_empty() {
                return Ok(None);
            }
            let path = PathBuf::from(&opts.path);
            let data: DiskBuckets = std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            Ok(Some(Self {
                path: Some(path),
                data,
                last_flush: std::time::Instant::now(),
            }))
        }

        pub fn open_shared(path: PathBuf) -> SharedCacheFile {
            let data: DiskBuckets = std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            Arc::new(Mutex::new(Self {
                path: Some(path),
                data,
                last_flush: std::time::Instant::now(),
            }))
        }

        pub fn flush(&mut self) -> std::io::Result<()> {
            self.flush_to_disk();
            self.last_flush = std::time::Instant::now();
            Ok(())
        }

        pub fn release_lock(&self) {
            self.flush_to_disk();
        }

        pub fn flush_to_disk(&self) {
            if let Some(ref p) = self.path {
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Ok(json) = serde_json::to_string(&self.data) {
                    let tmp = p.with_extension("json.tmp");
                    if std::fs::write(&tmp, &json).is_ok() {
                        if std::fs::rename(&tmp, p).is_err() {
                            let _ = std::fs::write(p, &json);
                            let _ = std::fs::remove_file(&tmp);
                        }
                    } else {
                        let _ = std::fs::write(p, &json);
                    }
                }
            }
        }

        fn maybe_flush_throttled(&mut self) {
            if self.last_flush.elapsed() >= Duration::from_secs(10) {
                self.flush_to_disk();
                self.last_flush = std::time::Instant::now();
            }
        }

        pub fn get(&self, bucket: &str, key: &[u8]) -> Option<Vec<u8>> {
            let k_str = String::from_utf8_lossy(key);
            self.data.buckets.get(bucket)?.get(k_str.as_ref()).cloned()
        }

        pub fn contains_key(&self, bucket: &str, key: &[u8]) -> bool {
            let k_str = String::from_utf8_lossy(key);
            self.data
                .buckets
                .get(bucket)
                .is_some_and(|b| b.contains_key(k_str.as_ref()))
        }

        pub fn bucket_len(&self, bucket: &str) -> usize {
            self.data
                .buckets
                .get(bucket)
                .map_or(0, std::collections::BTreeMap::len)
        }

        pub fn put(&mut self, bucket: &str, key: &[u8], val: Vec<u8>) {
            let k_str = String::from_utf8_lossy(key).into_owned();
            self.data
                .buckets
                .entry(bucket.to_string())
                .or_default()
                .insert(k_str, val);
            self.maybe_flush_throttled();
        }

        pub fn delete(&mut self, bucket: &str, key: &[u8]) {
            let k_str = String::from_utf8_lossy(key);
            if let Some(b) = self.data.buckets.get_mut(bucket) {
                b.remove(k_str.as_ref());
                self.maybe_flush_throttled();
            }
        }

        pub fn keys(&self, bucket: &str) -> Vec<String> {
            self.data
                .buckets
                .get(bucket)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default()
        }

        pub fn raw_keys(&self, bucket: &str) -> Vec<Vec<u8>> {
            self.data
                .buckets
                .get(bucket)
                .map(|m| m.keys().map(|k| k.as_bytes().to_vec()).collect())
                .unwrap_or_default()
        }
    }
}

/// Модуль `crate::inbound`, ожидаемый апстримными `outbound/desync/mod.rs` и `outbound/tlsspoof.rs`.
pub mod inbound {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::{Arc, Weak};
    use tokio::net::TcpStream;

    #[derive(Debug, Clone)]
    pub enum Target {
        Ip(SocketAddr),
        Domain(String, u16),
    }

    impl Target {
        #[inline]
        pub fn port(&self) -> u16 {
            match self {
                Self::Ip(sa) => sa.port(),
                Self::Domain(_, p) => *p,
            }
        }
    }

    #[derive(Clone)]
    pub struct DesyncEscalationCtx {
        pub router: Weak<crate::route::Router>,
        pub fallback_idx: usize,
        pub target: Target,
        pub triggers: crate::outbound::desync::FallbackTriggerMask,
    }

    pub enum Conn {
        Desync(
            Box<TcpStream>,
            Arc<crate::outbound::desync::DesyncConfig>,
            Option<Box<DesyncEscalationCtx>>,
        ),
    }

    impl Conn {
        pub fn into_plain(self) -> io::Result<TcpStream> {
            match self {
                Self::Desync(s, _, _) => Ok(*s),
            }
        }
    }

    pub mod tun {
        use std::sync::atomic::Ordering;

        #[inline]
        pub fn active_auto_route_mark() -> Option<u32> {
            if crate::upstream_compat::LINUX_TUN_AUTO_ROUTE_ACTIVE.load(Ordering::Acquire) > 0 {
                Some(crate::upstream_compat::LINUX_BYPASS_SO_MARK)
            } else {
                None
            }
        }
    }
}

/// Минимальный маршрутизатор `crate::route` для совместимости с `outbound/desync/mod.rs`.
pub mod route {
    use std::collections::{HashMap, HashSet};
    use std::io;
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    #[allow(clippy::large_enum_variant)]
    #[derive(Clone)]
    pub enum Outbound {
        Desync(crate::outbound::desync::Desync),
        Block,
    }

    pub struct RouterInner {
        pub outbounds: Vec<Outbound>,
        pub tags: HashMap<String, usize>,
    }

    pub struct Router {
        inner: RouterInner,
    }

    impl Router {
        pub fn new(root_cfg: &serde_json::Value) -> anyhow::Result<Self> {
            let mut outbounds = Vec::new();
            let mut tags = HashMap::new();
            let mut desync_tags = HashSet::new();
            if let Some(arr) = root_cfg.get("outbounds").and_then(|v| v.as_array()) {
                for (i, item) in arr.iter().enumerate() {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let tag = obj
                        .get("tag")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let kind = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    let ob = match kind {
                        "desync" => {
                            if !tag.is_empty() {
                                desync_tags.insert(tag.clone());
                            }
                            Outbound::Desync(crate::outbound::desync::Desync::build(
                                obj,
                                &format!("outbounds[{i}]"),
                            )?)
                        }
                        _ => Outbound::Block,
                    };
                    if !tag.is_empty() {
                        tags.insert(tag, outbounds.len());
                    }
                    outbounds.push(ob);
                }
            }
            for ob in &mut outbounds {
                if let Outbound::Desync(d) = ob {
                    d.resolve(&tags, &desync_tags)?;
                }
            }
            Ok(Self {
                inner: RouterInner { outbounds, tags },
            })
        }

        #[inline]
        pub fn inner(&self) -> &RouterInner {
            &self.inner
        }

        #[inline]
        pub fn index_of(&self, tag: &str) -> Option<usize> {
            self.inner.tags.get(tag).copied()
        }

        #[inline]
        pub fn arc(&self) -> Option<Arc<Self>> {
            None
        }

        pub async fn connect_index(
            &self,
            idx: usize,
            target: &crate::inbound::Target,
        ) -> io::Result<crate::inbound::Conn> {
            match self.inner.outbounds.get(idx) {
                Some(Outbound::Desync(d)) => {
                    Box::pin(d.connect_with_router(target, Some(self))).await
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "blocked by fallback outbound",
                )),
            }
        }

        pub async fn connect_udp_index(
            &self,
            idx: usize,
            target: &crate::inbound::Target,
        ) -> io::Result<UdpSocket> {
            match self.inner.outbounds.get(idx) {
                Some(Outbound::Desync(d)) => {
                    Box::pin(d.connect_udp_with_router(target, Some(self))).await
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "blocked by fallback outbound",
                )),
            }
        }
    }
}

/// Минимальный модуль `crate::dns`, ожидаемый апстримным `outbound/desync/mod.rs`.
pub mod dns {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub enum Strategy {
        PreferIPv4,
        PreferIPv6,
        IPv4Only,
        IPv6Only,
    }

    pub struct DnsServiceStub(pub Strategy);

    impl DnsServiceStub {
        #[inline]
        pub fn strategy(&self) -> Strategy {
            self.0
        }
    }

    #[inline]
    pub fn current() -> Option<DnsServiceStub> {
        crate::dns_resolver::active_upstream_dns_strategy().map(DnsServiceStub)
    }
}

/// Минимальная чистая реализация `core_tls` для генерации шаблонов TLS 1.3 ClientHello в `tlsspoof.rs` и `payload.rs`
/// без подключения внешних TLS-крейтов.
pub mod core_tls {
    pub mod fingerprints {
        #[derive(Debug, Clone)]
        pub struct Template {
            pub include_mlkem: bool,
        }

        impl Template {
            pub fn without_mlkem_share(mut self) -> Result<Self, &'static str> {
                self.include_mlkem = false;
                Ok(self)
            }
        }

        pub fn chrome() -> Template {
            Template {
                include_mlkem: true,
            }
        }
    }

    pub mod hello {
        pub use super::fingerprints::Template;
        use std::io;

        /// Нормализовать имя хоста для TLS SNI: убрать внешние `[...]` и `%zone_id` для IPv6.
        pub fn normalize_server_name(raw: &str) -> &str {
            let trimmed = raw.trim();
            let unbracketed = trimmed
                .strip_prefix('[')
                .and_then(|inner| inner.strip_suffix(']'))
                .unwrap_or(trimmed);
            if let Some((addr, _zone)) = unbracketed.split_once('%')
                && addr.parse::<std::net::IpAddr>().is_ok()
            {
                addr
            } else {
                unbracketed
            }
        }

        #[derive(Debug, Clone)]
        pub struct ParsedHello {
            pub sni: String,
        }

        pub fn build(
            template: &Template,
            random: &[u8; 32],
            session_id: &[u8],
            sni: &str,
            alpn: &[&[u8]],
            _extra: Option<&[u8]>,
        ) -> io::Result<Vec<u8>> {
            let host_bytes = sni.trim().as_bytes();
            let host_len = host_bytes.len().min(253);
            let host_bytes = &host_bytes[..host_len];

            let mut x25519_pub = [0u8; 32];
            let _ = getrandom::fill(&mut x25519_pub);

            let mut exts = Vec::with_capacity(if template.include_mlkem { 1550 } else { 280 });
            // GREASE (0x1a1a)
            exts.extend_from_slice(&[0x1a, 0x1a, 0x00, 0x00]);

            // 1. server_name (0x0000): опускается при пустом SNI (`sni_del` / ECH-only)
            if !host_bytes.is_empty() {
                let sni_list_len = (host_len + 3) as u16;
                let sni_ext_len = sni_list_len + 2;
                exts.extend_from_slice(&[0x00, 0x00]);
                exts.extend_from_slice(&sni_ext_len.to_be_bytes());
                exts.extend_from_slice(&sni_list_len.to_be_bytes());
                exts.push(0x00);
                exts.extend_from_slice(&(host_len as u16).to_be_bytes());
                exts.extend_from_slice(host_bytes);
            }

            // 2. extended_master_secret (0x0017) & renegotiation_info (0xff01)
            exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
            exts.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

            // 3. supported_groups (0x000a)
            exts.extend_from_slice(&[
                0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x2a, 0x2a, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
            ]);

            // 4. ec_point_formats (0x000b) & session_ticket (0x0023)
            exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
            exts.extend_from_slice(&[0x00, 0x23, 0x00, 0x00]);

            // 5. ALPN (0x0010)
            if !alpn.is_empty() {
                let mut alpn_list = Vec::new();
                for proto in alpn {
                    if !proto.is_empty() && proto.len() < 255 {
                        alpn_list.push(proto.len() as u8);
                        alpn_list.extend_from_slice(proto);
                    }
                }
                let list_len = alpn_list.len() as u16;
                let ext_len = list_len + 2;
                exts.extend_from_slice(&[0x00, 0x10]);
                exts.extend_from_slice(&ext_len.to_be_bytes());
                exts.extend_from_slice(&list_len.to_be_bytes());
                exts.extend_from_slice(&alpn_list);
            }

            // 6. status_request (0x0005) & signature_algorithms (0x000d)
            exts.extend_from_slice(&[0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]);
            exts.extend_from_slice(&[
                0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
                0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01,
            ]);

            // 7. key_share (0x0033)
            if template.include_mlkem {
                // Гибридный X25519MLKEM768 (0x11ec, 1216 байт) + X25519 (0x001d, 32 байта)
                let mlkem_len: u16 = 1216;
                let x25519_len: u16 = 32;
                let shares_len: u16 = 4 + mlkem_len + 4 + x25519_len;
                let ext_len: u16 = 2 + shares_len;
                exts.extend_from_slice(&[0x00, 0x33]);
                exts.extend_from_slice(&ext_len.to_be_bytes());
                exts.extend_from_slice(&shares_len.to_be_bytes());
                // Ключ 1: X25519MLKEM768 (0x11ec)
                exts.extend_from_slice(&[0x11, 0xec]);
                exts.extend_from_slice(&mlkem_len.to_be_bytes());
                let mut pq_bytes = vec![0x5au8; mlkem_len as usize];
                let _ = getrandom::fill(&mut pq_bytes[..64]);
                exts.extend_from_slice(&pq_bytes);
                // Ключ 2: X25519 (0x001d)
                exts.extend_from_slice(&[0x00, 0x1d]);
                exts.extend_from_slice(&x25519_len.to_be_bytes());
                exts.extend_from_slice(&x25519_pub);
            } else {
                // Компактный односегментный X25519 (32 байта)
                exts.extend_from_slice(&[
                    0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,
                ]);
                exts.extend_from_slice(&x25519_pub);
            }

            // 8. psk_key_exchange_modes (0x002d) & supported_versions (0x002b)
            exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
            exts.extend_from_slice(&[
                0x00, 0x2b, 0x00, 0x07, 0x06, 0x3a, 0x3a, 0x03, 0x04, 0x03, 0x03,
            ]);

            // 9. encrypted_client_hello GREASE (0xfe0d, RFC 9849) для идентичности с Chrome uTLS
            let mut ech_rand = [0u8; 65];
            let _ = getrandom::fill(&mut ech_rand);
            exts.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x4a, 0x00, 0x00, 0x01, 0x00, 0x01]);
            exts.push(ech_rand[0]);
            exts.extend_from_slice(&[0x00, 0x20]);
            exts.extend_from_slice(&ech_rand[1..33]);
            exts.extend_from_slice(&[0x00, 0x20]);
            exts.extend_from_slice(&ech_rand[33..65]);

            let cipher_suites: &[u8] = &[
                0x4a, 0x4a, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c,
                0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8,
            ];

            let sid_len = session_id.len().min(32);
            let mut ch_body = Vec::with_capacity(64 + cipher_suites.len() + exts.len());
            ch_body.extend_from_slice(&[0x03, 0x03]);
            ch_body.extend_from_slice(random);
            ch_body.push(sid_len as u8);
            ch_body.extend_from_slice(&session_id[..sid_len]);
            ch_body.extend_from_slice(&(cipher_suites.len() as u16).to_be_bytes());
            ch_body.extend_from_slice(cipher_suites);
            ch_body.extend_from_slice(&[0x01, 0x00]);
            ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            ch_body.extend_from_slice(&exts);

            let hs_len = ch_body.len();
            let rec_len = hs_len + 4;
            let mut out = Vec::with_capacity(5 + rec_len);
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(rec_len as u16).to_be_bytes());
            out.push(0x01);
            out.push(((hs_len >> 16) & 0xFF) as u8);
            out.push(((hs_len >> 8) & 0xFF) as u8);
            out.push((hs_len & 0xFF) as u8);
            out.extend_from_slice(&ch_body);
            Ok(out)
        }

        pub fn parse_record(buf: &[u8]) -> io::Result<ParsedHello> {
            if buf.len() < 43 || buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a TLS ClientHello record",
                ));
            }
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if 5 + rec_len != buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "record length mismatch",
                ));
            }
            let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
            if 4 + hs_len != rec_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "handshake length mismatch",
                ));
            }
            let Some(m) = crate::outbound::desync::packet::find_sni(buf) else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "SNI not found"));
            };
            Ok(ParsedHello {
                sni: m.host.to_string(),
            })
        }
    }
}

/// Модуль `crate::outbound`, включающий `dial`, апстримный `tlsspoof` и апстримный `desync`.
pub mod outbound {
    use super::*;

    pub mod dial {
        use super::*;
        use serde::{Deserialize, Serialize};
        use std::future::Future;

        const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
        const DEFAULT_FALLBACK_DELAY: Duration = Duration::from_millis(300);

        fn parse_duration_val(v: &serde_json::Value) -> Option<Duration> {
            if let Some(secs) = v.as_u64() {
                return Some(Duration::from_secs(secs));
            }
            let s = v.as_str()?.trim();
            if let Some(ms) = s.strip_suffix("ms") {
                return ms.trim().parse::<u64>().ok().map(Duration::from_millis);
            }
            if let Some(sec) = s.strip_suffix('s') {
                return sec.trim().parse::<u64>().ok().map(Duration::from_secs);
            }
            s.parse::<u64>().ok().map(Duration::from_secs)
        }

        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub struct DialOptions {
            pub connect_timeout_ms: Option<u64>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub connect_timeout: Option<Duration>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub domain_strategy: Option<crate::dns::Strategy>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub fallback_delay: Option<Duration>,
            #[serde(default)]
            pub parallel: bool,
            #[serde(default)]
            pub disable_tcp_keep_alive: bool,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub tcp_keep_alive: Option<Duration>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub tcp_keep_alive_interval: Option<Duration>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub routing_mark: Option<u32>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub bind_interface: Option<String>,
            #[serde(default)]
            pub auto_bind_interface: bool,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub inet4_bind_address: Option<IpAddr>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub inet6_bind_address: Option<IpAddr>,
            #[serde(default)]
            pub inet6_bind_scope_id: u32,
            #[serde(default)]
            pub bind_address_no_port: bool,
            #[serde(default)]
            pub reuse_addr: bool,
            #[serde(default)]
            pub udp_fragment: bool,
            #[serde(default)]
            pub tcp_fast_open: bool,
            #[serde(default)]
            pub tcp_multi_path: bool,
        }

        impl DialOptions {
            pub fn parse(obj: &serde_json::Map<String, serde_json::Value>) -> Result<Self, String> {
                let mut opts = Self::default();
                if let Some(v) = obj.get("connect_timeout").filter(|v| !v.is_null()) {
                    opts.connect_timeout = parse_duration_val(v);
                }
                if let Some(v) = obj.get("fallback_delay").filter(|v| !v.is_null()) {
                    opts.fallback_delay = parse_duration_val(v);
                }
                if let Some(v) = obj.get("routing_mark").and_then(|v| v.as_u64()) {
                    opts.routing_mark = u32::try_from(v).ok();
                }
                if let Some(v) = obj.get("bind_interface").and_then(|v| v.as_str())
                    && !v.trim().is_empty()
                {
                    opts.bind_interface = Some(v.trim().to_string());
                }
                Ok(opts)
            }

            #[inline]
            pub fn connect_timeout(&self) -> Duration {
                self.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT)
            }

            #[inline]
            pub fn fallback_delay(&self) -> Duration {
                self.fallback_delay
                    .filter(|delay| !delay.is_zero())
                    .unwrap_or(DEFAULT_FALLBACK_DELAY)
            }
        }

        /// Разобрать IP-литерал (включая `[ipv6%zone]` / `ipv6%zone`) в `(IpAddr, scope_id)`.
        pub fn parse_ip_literal_or_scoped(host: &str) -> Option<(IpAddr, u32)> {
            let trimmed = host.trim();
            let inner = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(trimmed);
            if let Ok(ip) = inner.parse::<IpAddr>() {
                return Some((ip, 0));
            }
            let (ip_part, zone) = inner.split_once('%')?;
            let v6 = ip_part.parse::<Ipv6Addr>().ok()?;
            #[cfg(unix)]
            let scope_id = zone.parse::<u32>().unwrap_or_else(|_| {
                std::ffi::CString::new(zone)
                    .map_or(0, |cz| unsafe { libc::if_nametoindex(cz.as_ptr()) })
            });
            #[cfg(not(unix))]
            let scope_id = zone.parse::<u32>().unwrap_or_default();
            Some((IpAddr::V6(v6), scope_id))
        }

        #[inline]
        pub fn scoped_socket_addr(ip: IpAddr, scope_id: u32, port: u16) -> SocketAddr {
            match ip {
                IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), port),
                IpAddr::V6(v6) => {
                    let eff = if v6.is_unicast_link_local()
                        || (v6.is_multicast() && (v6.segments()[0] & 0x000f) != 0x000e)
                    {
                        scope_id
                    } else {
                        0
                    };
                    SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, eff))
                }
            }
        }

        #[cfg(target_os = "linux")]
        fn apply_tcp_congestion_sock(sock: &tokio::net::TcpSocket) {
            use std::os::fd::AsRawFd;
            let env_override = std::env::var("TACHYON_TCP_CONGESTION")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let algo_name: &str = if let Some(ref ov) = env_override {
                ov.as_str()
            } else {
                match crate::upstream_compat::active_tcp_congestion_mode() {
                    crate::upstream_compat::TcpCongestionMode::Bbr => "bbr",
                    crate::upstream_compat::TcpCongestionMode::Cubic => "cubic",
                    crate::upstream_compat::TcpCongestionMode::Reno => "reno",
                    crate::upstream_compat::TcpCongestionMode::None => return,
                }
            };
            let Ok(cstr) = std::ffi::CString::new(algo_name) else {
                return;
            };
            let len = cstr.to_bytes().len() as libc::socklen_t;
            let _ = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    cstr.as_ptr().cast(),
                    len,
                )
            };
        }

        #[inline]
        fn apply_wan_tcp_keepalive(stream: &TcpStream, dst: SocketAddr, dial: &DialOptions) {
            if dial.disable_tcp_keep_alive || dst.ip().to_canonical().is_loopback() {
                return;
            }
            let idle = dial
                .tcp_keep_alive
                .filter(|&d| !d.is_zero())
                .unwrap_or_else(|| Duration::from_secs(30));
            let interval = dial
                .tcp_keep_alive_interval
                .filter(|&d| !d.is_zero())
                .unwrap_or_else(|| Duration::from_secs(15));
            let ka = socket2::TcpKeepalive::new()
                .with_time(idle)
                .with_interval(interval);
            #[cfg(target_os = "linux")]
            let ka = ka.with_retries(3);
            let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
        }

        /// Проверить наличие рабочего глобального маршрута IPv6 (с кэшем 5 сек).
        pub fn has_usable_ipv6() -> bool {
            static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            static LAST_CHECK_MS: AtomicU64 = AtomicU64::new(0);
            static CACHED_USABLE: AtomicBool = AtomicBool::new(false);

            let now_ms = EPOCH
                .get_or_init(std::time::Instant::now)
                .elapsed()
                .as_millis() as u64;
            let prev = LAST_CHECK_MS.load(Ordering::Relaxed);
            if prev != 0 && now_ms.saturating_sub(prev) < 5_000 {
                return CACHED_USABLE.load(Ordering::Relaxed);
            }
            let usable = probe_usable_ipv6();
            CACHED_USABLE.store(usable, Ordering::Relaxed);
            LAST_CHECK_MS.store(now_ms.max(1), Ordering::Release);
            usable
        }

        fn probe_usable_ipv6() -> bool {
            #[cfg(target_os = "linux")]
            {
                if let Ok(if_inet6) = std::fs::read_to_string("/proc/net/if_inet6") {
                    for line in if_inet6.lines() {
                        if let Some(hex) = line.split_whitespace().next()
                            && hex.len() == 32
                            && let Ok(val) = u128::from_str_radix(hex, 16)
                        {
                            let v6 = Ipv6Addr::from(val);
                            if !v6.is_loopback()
                                && !v6.is_unspecified()
                                && !v6.is_unicast_link_local()
                                && (v6.segments()[0] & 0xfe00) != 0xfc00
                            {
                                return true;
                            }
                        }
                    }
                }
                return false;
            }
            #[cfg(not(target_os = "linux"))]
            {
                if let Ok(sock) = std::net::UdpSocket::bind("[::]:0")
                    && sock.connect("[2001:4860:4860::8888]:443").is_ok()
                    && let Ok(local) = sock.local_addr()
                    && let IpAddr::V6(v6) = local.ip()
                {
                    return !v6.is_loopback()
                        && !v6.is_unspecified()
                        && !v6.is_unicast_link_local();
                }
                false
            }
        }

        /// Чередовать адреса IPv6 и IPv4 по RFC 8305 (`Happy Eyeballs v2`).
        pub fn interleave_addrs(addrs: &[SocketAddr], prefer_ipv6: bool) -> Vec<SocketAddr> {
            let mut pref = Vec::new();
            let mut alt = Vec::new();
            for &addr in addrs {
                if addr.is_ipv6() == prefer_ipv6 {
                    pref.push(addr);
                } else {
                    alt.push(addr);
                }
            }
            let mut out = Vec::with_capacity(addrs.len());
            let mut pi = pref.into_iter();
            let mut ai = alt.into_iter();
            loop {
                match (pi.next(), ai.next()) {
                    (Some(p), Some(a)) => {
                        out.push(p);
                        out.push(a);
                    }
                    (Some(p), None) => {
                        out.push(p);
                        out.extend(pi);
                        break;
                    }
                    (None, Some(a)) => {
                        out.push(a);
                        out.extend(ai);
                        break;
                    }
                    (None, None) => break,
                }
            }
            out
        }

        /// Упорядочить список целевых адресов по стратегии DNS и RFC 8305 `Happy Eyeballs v2`.
        pub fn order_addrs_for_strategy(
            mut addrs: Vec<SocketAddr>,
            strategy: Option<crate::dns::Strategy>,
        ) -> Vec<SocketAddr> {
            let eff = strategy.or_else(|| crate::dns::current().map(|s| s.strategy()));
            match eff {
                Some(crate::dns::Strategy::IPv4Only) => {
                    addrs.retain(SocketAddr::is_ipv4);
                    addrs
                }
                Some(crate::dns::Strategy::IPv6Only) => {
                    addrs.retain(SocketAddr::is_ipv6);
                    addrs
                }
                Some(crate::dns::Strategy::PreferIPv6) => interleave_addrs(&addrs, true),
                Some(crate::dns::Strategy::PreferIPv4) => interleave_addrs(&addrs, false),
                None => {
                    let has_v4 = addrs.iter().any(SocketAddr::is_ipv4);
                    let has_v6 = addrs.iter().any(SocketAddr::is_ipv6);
                    if has_v4 && has_v6 {
                        interleave_addrs(&addrs, has_usable_ipv6())
                    } else {
                        addrs
                    }
                }
            }
        }

        pub async fn resolve_for_dial(
            host: &str,
            port: u16,
            _dial: &DialOptions,
        ) -> io::Result<Vec<SocketAddr>> {
            resolve(host, port).await
        }

        pub async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            crate::dns_resolver::resolve_hostname(host, port).await
        }

        /// Переслать сырой DNS-пакет (UDP/53 из TUN) через чистый DNS-резолвер (UDP / DoT / DoH).
        pub async fn forward_clean_dns_udp_packet(
            query_pkt: &[u8],
            orig_dst: SocketAddr,
        ) -> io::Result<Vec<u8>> {
            crate::dns_resolver::forward_tun_dns_packet(query_pkt, orig_dst).await
        }

        #[derive(Clone, Copy, Debug)]
        pub struct PreconnectSyndata<'a> {
            pub payload: &'a [u8],
            pub ttl: u8,
            pub use_badsum: bool,
        }

        pub async fn connect_tcp_addr(
            dst: SocketAddr,
            dial: &DialOptions,
        ) -> io::Result<TcpStream> {
            connect_tcp_addr_with_window(dst, dial, 0, None).await
        }

        pub async fn connect_tcp_addr_with_window_and_syndata(
            dst: SocketAddr,
            dial: &DialOptions,
            wsize: u32,
            wscale: Option<u8>,
            _syndata: Option<PreconnectSyndata<'_>>,
        ) -> io::Result<(TcpStream, bool)> {
            connect_tcp_addr_with_window(dst, dial, wsize, wscale)
                .await
                .map(|s| (s, false))
        }

        pub async fn connect_tcp_addr_with_window(
            dst: SocketAddr,
            dial: &DialOptions,
            wsize: u32,
            wscale: Option<u8>,
        ) -> io::Result<TcpStream> {
            let timeout = dial
                .connect_timeout
                .filter(|d| !d.is_zero())
                .or_else(|| dial.connect_timeout_ms.map(Duration::from_millis))
                .unwrap_or_else(|| Duration::from_millis(4500));
            let sock = if dst.is_ipv6() {
                tokio::net::TcpSocket::new_v6()?
            } else {
                tokio::net::TcpSocket::new_v4()?
            };
            bind_outbound_socket(&sock, dst.is_ipv6());
            let _ = sock.set_nodelay(true);
            #[cfg(target_os = "linux")]
            apply_tcp_congestion_sock(&sock);
            if wscale.is_some() && !dst.ip().to_canonical().is_loopback() {
                super::tlsspoof::apply_preconnect_tcp_window_sock(
                    &socket2::SockRef::from(&sock),
                    wsize,
                    wscale,
                );
            }

            let t0 = std::time::Instant::now();
            let stream = tokio::time::timeout(timeout, sock.connect(dst))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"))??;
            let connect_us = t0.elapsed().as_micros() as u64;
            if !dst.ip().to_canonical().is_loopback() || connect_us >= 5_000 {
                crate::hardware::record_connect_rtt_us(connect_us);
            }
            apply_wan_tcp_keepalive(&stream, dst, dial);
            Ok(stream)
        }

        pub async fn dial_serial<F, Fut, T>(addrs: Vec<SocketAddr>, dial: F) -> io::Result<T>
        where
            F: FnMut(SocketAddr) -> Fut + Send + 'static,
            Fut: Future<Output = io::Result<T>> + Send,
            T: Send + 'static,
        {
            dial_serial_slice(&addrs, dial).await
        }

        async fn dial_serial_slice<F, Fut, T>(addrs: &[SocketAddr], mut dial: F) -> io::Result<T>
        where
            F: FnMut(SocketAddr) -> Fut,
            Fut: Future<Output = io::Result<T>>,
        {
            let mut last = None;
            for &addr in addrs {
                match dial(addr).await {
                    Ok(value) => return Ok(value),
                    Err(err) => last = Some(err),
                }
            }
            Err(last.unwrap_or_else(|| io::Error::other("no address to dial")))
        }

        pub async fn dial_fast_fallback<F, Fut, T>(
            addrs: &[SocketAddr],
            prefer_ipv6: bool,
            fallback_delay: Duration,
            dial: F,
        ) -> io::Result<T>
        where
            F: Fn(SocketAddr) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = io::Result<T>> + Send,
            T: Send + 'static,
        {
            let has_primary = addrs.iter().any(|addr| addr.is_ipv6() == prefer_ipv6);
            let has_fallback = addrs.iter().any(|addr| addr.is_ipv6() != prefer_ipv6);
            if !has_primary || !has_fallback {
                return dial_serial_slice(addrs, dial).await;
            }
            let (primaries, fallbacks): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs
                .iter()
                .copied()
                .partition(|addr| addr.is_ipv6() == prefer_ipv6);

            let primary_fut = dial_serial(primaries, dial.clone());
            tokio::pin!(primary_fut);
            let wait = tokio::time::sleep(fallback_delay);
            tokio::pin!(wait);

            let early_primary = tokio::select! {
                res = &mut primary_fut => Some(res),
                _ = &mut wait => None,
            };
            if let Some(res) = early_primary {
                if res.is_ok() {
                    return res;
                }
                return match dial_serial(fallbacks, dial).await {
                    Ok(val) => Ok(val),
                    Err(_) => res,
                };
            }

            let fallback_fut = dial_serial(fallbacks, dial);
            tokio::pin!(fallback_fut);
            let mut primary_err: Option<io::Error> = None;
            let mut fallback_done = false;
            loop {
                tokio::select! {
                    res = &mut primary_fut, if primary_err.is_none() => match res {
                        Ok(val) => return Ok(val),
                        Err(err) => {
                            if fallback_done {
                                return Err(err);
                            }
                            primary_err = Some(err);
                        }
                    },
                    res = &mut fallback_fut, if !fallback_done => match res {
                        Ok(val) => return Ok(val),
                        Err(_) => {
                            if let Some(err) = primary_err.take() {
                                return Err(err);
                            }
                            fallback_done = true;
                        }
                    },
                }
            }
        }

        pub async fn dial_staggered_race<F, Fut, T>(
            addrs: &[SocketAddr],
            prefer_ipv6: bool,
            fallback_delay: Duration,
            max_inflight: usize,
            dial: F,
        ) -> io::Result<T>
        where
            F: Fn(SocketAddr) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = io::Result<T>> + Send,
            T: Send + 'static,
        {
            if max_inflight <= 1 || addrs.len() <= 1 {
                return dial_serial_slice(addrs, dial).await;
            }
            dial_fast_fallback(addrs, prefer_ipv6, fallback_delay, dial).await
        }

        pub async fn connect_tcp(
            host: &str,
            port: u16,
            dial: &DialOptions,
        ) -> io::Result<TcpStream> {
            let addrs = order_addrs_for_strategy(resolve(host, port).await?, dial.domain_strategy);
            if addrs.is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no address"));
            }
            if ACTIVE_HAPPY_EYEBALLS.load(Ordering::Relaxed) && addrs.len() > 1 {
                let eff = dial
                    .domain_strategy
                    .or_else(|| crate::dns::current().map(|s| s.strategy()));
                let prefer_ipv6 = matches!(
                    eff,
                    Some(crate::dns::Strategy::PreferIPv6 | crate::dns::Strategy::IPv6Only)
                ) || (eff.is_none() && has_usable_ipv6());
                let dial_owned = dial.clone();
                return dial_fast_fallback(
                    &addrs,
                    prefer_ipv6,
                    dial.fallback_delay(),
                    move |addr| {
                        let opts = dial_owned.clone();
                        async move { connect_tcp_addr(addr, &opts).await }
                    },
                )
                .await;
            }
            connect_tcp_addr(addrs[0], dial).await
        }

        pub async fn connect_udp(dst: SocketAddr, _dial: &DialOptions) -> io::Result<UdpSocket> {
            let domain = if dst.is_ipv6() {
                socket2::Domain::IPV6
            } else {
                socket2::Domain::IPV4
            };
            let sock =
                socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            bind_outbound_socket(&sock, dst.is_ipv6());
            sock.set_nonblocking(true)?;
            let bind_addr: SocketAddr = if dst.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            sock.bind(&bind_addr.into())?;
            sock.connect(&dst.into())?;
            let std_udp: std::net::UdpSocket = sock.into();
            UdpSocket::from_std(std_udp)
        }
    }

    include!(concat!(env!("OUT_DIR"), "/upstream_desync/bridge.rs"));
}

#[cfg(test)]
mod compat_tests {
    use super::base64::Engine as _;

    #[test]
    fn pure_rust_base64_roundtrip_and_validation() {
        let std = super::base64::engine::general_purpose::STANDARD;
        for (plain, expected) in [
            (&b""[..], ""),
            (&b"f"[..], "Zg=="),
            (&b"fo"[..], "Zm8="),
            (&b"foo"[..], "Zm9v"),
            (&b"foobar"[..], "Zm9vYmFy"),
            (&[0u8, 1, 2, 253, 254, 255][..], "AAEC/f7/"),
        ] {
            let enc = std.encode(plain);
            assert_eq!(enc, expected);
            let dec = std.decode(&enc).expect("valid base64");
            assert_eq!(dec, plain);
        }
        assert!(std.decode("abc").is_err());
        assert!(std.decode("Zm=8").is_err());
        assert!(std.decode("Zm==Zm==").is_err());
        assert!(std.decode("!!!!").is_err());
    }
}
