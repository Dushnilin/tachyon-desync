//! Категории списков доменов и подсетей (`tachyon-lists`), пользовательские списки,
//! компилятор правил маршрутизации/десинка и DNS-кэш обратного отображения `IP -> Домен`.

use crate::desync::{DesyncConfig, DesyncPreset, ip_in_subnet};
use lru::LruCache;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// Действие, назначаемое списку доменов/подсетей.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListStrategy {
    /// Адаптивный автоподбор из 28 рецептов (`AdaptiveBrain`).
    Auto,
    /// Конкретный именованный пресет (`fake_split`, `fake_disorder`, `tlsrec`, `multi_disorder`, `seven_point_disorder`, `host_fake_split`, `pad_encap`, `multi_split`, `split`, `disorder`, `oob`, `disoob`).
    Preset(String),
    /// Глобальные пользовательские параметры из вкладки «Параметры десинка».
    CustomGlobal,
    /// Именованный пользовательский профиль из Генератора/Конструктора (`profile:<id>`).
    CustomProfile(String),
    /// Перенаправление через внешний прокси (`SOCKS5` / `HTTP CONNECT`, например для списков с гео-ограничениями).
    UpstreamProxy,
    /// Прямое соединение без модификаций пакетов (исключение).
    Direct,
    /// Полная блокировка соединения.
    Block,
}

impl Serialize for ListStrategy {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.as_code())
    }
}

impl<'de> Deserialize<'de> for ListStrategy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let v = serde_json::Value::deserialize(deserializer)?;
        if let Some(s) = v.as_str() {
            return Ok(Self::from_code(s));
        }
        if let Some(obj) = v.as_object()
            && let Some(p) = obj.get("preset").and_then(|x| x.as_str())
        {
            return Ok(Self::from_code(p));
        }
        Ok(Self::Auto)
    }
}

impl ListStrategy {
    pub fn as_code(&self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Preset(p) => p.clone(),
            Self::CustomGlobal => "custom".to_string(),
            Self::CustomProfile(id) => format!("profile:{id}"),
            Self::UpstreamProxy => "upstream".to_string(),
            Self::Direct => "direct".to_string(),
            Self::Block => "block".to_string(),
        }
    }

    pub fn from_code(code: &str) -> Self {
        let trimmed = code.trim();
        let c = trimmed.to_ascii_lowercase();
        if let Some(rest) = c.strip_prefix("profile:") {
            let norm_id = rest.trim().to_lowercase();
            if !norm_id.is_empty() {
                return Self::CustomProfile(norm_id);
            }
        }
        match c.as_str() {
            "auto" | "adaptive" => Self::Auto,
            "direct" | "none" | "bypass" => Self::Direct,
            "block" | "reject" => Self::Block,
            "custom" | "custom_global" => Self::CustomGlobal,
            "upstream" | "proxy" | "socks5" | "http_proxy" => Self::UpstreamProxy,
            other => Self::Preset(other.to_string()),
        }
    }
}

/// Именованный пользовательский профиль параметров десинхронизации,
/// сохранённый в Генераторе или Конструкторе стратегий.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamedCustomProfile {
    pub id: String,
    pub name: String,
    pub config: DesyncConfig,
}

/// Профиль категории или пользовательского списка.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub builtin: bool,
    pub enabled: bool,
    pub strategy: ListStrategy,
    pub block_quic: bool,
    pub udp_fake: bool,
    /// Диапазоны целевых UDP-портов для списка (например, `19294-19344, 50000-50100`).
    #[serde(default)]
    pub udp_ports: String,
    /// Индивидуальный TTL для UDP-фейков списка (`0` = авто: `3` для STUN/Voice, иначе по профилю).
    #[serde(default)]
    pub udp_fake_ttl: u8,
    /// Строки правил: домены (`youtube.com`), ключевые слова (`kw:googlevideo`), подсети (`149.154.160.0/20`).
    pub entries: Vec<String>,
}

/// Решение диспетчера списков для конкретного соединения.
#[derive(Debug, Clone)]
pub enum MatchDecision {
    /// Прямая передача без десинхронизации.
    Direct { matched_list: Option<String> },
    /// Сбросить соединение (блокировка по списку или блокировка QUIC).
    Block { reason: String },
    /// Перенаправить соединение через внешний `SOCKS5` / `HTTP CONNECT` прокси.
    UpstreamProxy {
        proxy_url: String,
        matched_list: String,
    },
    /// Применить конфигурацию десинхронизации.
    Desync {
        config: DesyncConfig,
        matched_list: String,
    },
}

/// Разобрать строку портов и диапазонов вида `"19294-19344, 50000-50100, 3478"`.
pub fn parse_port_ranges(spec: &str) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    for token in spec.split([',', ';', ' ', '\t', '\n', '\r']) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a_str, b_str)) = t.split_once('-') {
            if let (Ok(a), Ok(b)) = (a_str.trim().parse::<u16>(), b_str.trim().parse::<u16>())
                && a > 0
                && b > 0
            {
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                out.push((lo, hi));
            }
        } else if let Ok(p) = t.parse::<u16>()
            && p > 0
        {
            out.push((p, p));
        }
    }
    out
}

/// Скомпилированный без-аллокационный матчер списков.
#[derive(Debug, Clone)]
pub struct CompiledListRule {
    pub id: String,
    pub name: String,
    pub strategy: ListStrategy,
    pub block_quic: bool,
    pub udp_fake: bool,
    pub udp_port_ranges: Vec<(u16, u16)>,
    pub udp_fake_ttl: u8,
    pub exact_domains: HashSet<String>,
    pub domain_suffixes: Vec<String>,
    pub keywords: Vec<String>,
    pub subnets: Vec<(IpAddr, u8)>,
    pub udp_subnets: Vec<(IpAddr, u8)>,
    pub explicit_trs_sets: Vec<Arc<crate::trs::TrsRuleSet>>,
    pub builtin_domain_trs_sets: Vec<Arc<crate::trs::TrsRuleSet>>,
}

fn find_trs_file(name_or_path: &str) -> Option<PathBuf> {
    let raw = name_or_path.trim();
    if raw.is_empty() {
        return None;
    }
    let direct = Path::new(raw);
    if direct.is_file() {
        return Some(direct.to_path_buf());
    }
    let clean = raw.trim_end_matches(".trs");
    let fname = format!("{clean}.trs");
    let app_lists = crate::trs::default_trs_lists_dir(&crate::runtime::resolve_app_data_dir());
    let candidates = [
        app_lists.join(&fname),
        PathBuf::from(r"..\tachyon-lists\release\tachyon").join(&fname),
        PathBuf::from(r"tachyon-lists\release\tachyon").join(&fname),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

impl CompiledListRule {
    pub fn compile(profile: &ListProfile) -> Self {
        let mut exact_domains = HashSet::new();
        let mut domain_suffixes = Vec::new();
        let mut keywords = Vec::new();
        let mut subnets = Vec::new();
        let mut udp_subnets = Vec::new();
        let mut udp_port_ranges = parse_port_ranges(&profile.udp_ports);
        let mut explicit_trs_paths: Vec<PathBuf> = Vec::new();
        let mut builtin_trs_paths: Vec<PathBuf> = Vec::new();
        let mut seen_trs: HashSet<PathBuf> = HashSet::new();
        for tid in crate::trs::builtin_trs_names_for_profile(&profile.id) {
            if let Some(p) = find_trs_file(tid)
                && seen_trs.insert(p.clone())
            {
                builtin_trs_paths.push(p);
            }
        }

        for raw in &profile.entries {
            let line = raw
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if line.is_empty() {
                continue;
            }
            if let Some(udp_spec) = line.strip_prefix("udp:") {
                if let Some((ip_net, prefix)) = parse_cidr_or_ip(udp_spec) {
                    udp_subnets.push((ip_net, prefix));
                } else {
                    udp_port_ranges.extend(parse_port_ranges(udp_spec));
                }
                continue;
            }
            if let Some(port_spec) = line
                .strip_prefix("udp_ports:")
                .or_else(|| line.strip_prefix("ports:"))
            {
                udp_port_ranges.extend(parse_port_ranges(port_spec));
                continue;
            }
            if let Some((dom_part, _ip_part)) = line.split_once('=') {
                let clean_dom = dom_part
                    .trim()
                    .trim_start_matches("*.")
                    .trim_start_matches("domain:")
                    .trim_matches('.');
                if !clean_dom.is_empty() {
                    exact_domains.insert(clean_dom.to_string());
                    domain_suffixes.push(format!(".{clean_dom}"));
                }
                continue;
            }
            if let Some(kw) = line
                .strip_prefix("kw:")
                .or_else(|| line.strip_prefix("keyword:"))
            {
                let kw = kw.trim();
                if !kw.is_empty() {
                    keywords.push(kw.to_string());
                }
                continue;
            }
            if let Some(exact) = line
                .strip_prefix("full:")
                .or_else(|| line.strip_prefix("exact:"))
            {
                let exact = exact.trim().trim_matches('.');
                if !exact.is_empty() {
                    exact_domains.insert(exact.to_string());
                }
                continue;
            }
            if let Some(trs_spec) = line.strip_prefix("trs:") {
                if let Some(p) = find_trs_file(trs_spec)
                    && seen_trs.insert(p.clone())
                {
                    explicit_trs_paths.push(p);
                }
                continue;
            }
            if let Some((ip_net, prefix)) = parse_cidr_or_ip(&line) {
                subnets.push((ip_net, prefix));
                continue;
            }
            let clean_dom = line
                .trim_start_matches("*.")
                .trim_start_matches("domain:")
                .trim_matches('.');
            if !clean_dom.is_empty() {
                exact_domains.insert(clean_dom.to_string());
                domain_suffixes.push(format!(".{clean_dom}"));
            }
        }

        let explicit_trs_sets = explicit_trs_paths
            .iter()
            .filter_map(|p| crate::trs::load_trs_cached(p))
            .collect();
        let builtin_domain_trs_sets = builtin_trs_paths
            .iter()
            .filter_map(|p| crate::trs::load_trs_cached(p))
            .collect();

        Self {
            id: profile.id.clone(),
            name: profile.name.clone(),
            strategy: profile.strategy.clone(),
            block_quic: profile.block_quic,
            udp_fake: profile.udp_fake,
            udp_port_ranges,
            udp_fake_ttl: profile.udp_fake_ttl,
            exact_domains,
            domain_suffixes,
            keywords,
            subnets,
            udp_subnets,
            explicit_trs_sets,
            builtin_domain_trs_sets,
        }
    }

    pub fn matches_domain_or_ip(&self, host: Option<&str>, dst_ip: IpAddr) -> bool {
        for &(net, prefix) in &self.subnets {
            if ip_in_subnet(dst_ip, net, prefix) {
                return true;
            }
        }
        for trs in &self.explicit_trs_sets {
            if trs.matches_ip(dst_ip) {
                return true;
            }
        }
        if let Some(h) = host {
            for trs in self
                .explicit_trs_sets
                .iter()
                .chain(self.builtin_domain_trs_sets.iter())
            {
                if trs.matches_domain(h) {
                    return true;
                }
            }
            let trimmed = h.trim().trim_end_matches('.');
            if trimmed.is_empty() {
                return false;
            }
            let h_lc: std::borrow::Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase())
            {
                std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
            } else {
                std::borrow::Cow::Borrowed(trimmed)
            };
            let h_ref = h_lc.as_ref();
            if self.exact_domains.contains(h_ref) {
                return true;
            }
            for suf in &self.domain_suffixes {
                if h_ref.ends_with(suf.as_str()) {
                    return true;
                }
            }
            for kw in &self.keywords {
                if h_ref.contains(kw.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    #[inline]
    pub fn matches(&self, host: Option<&str>, dst_ip: IpAddr) -> bool {
        self.matches_domain_or_ip(host, dst_ip)
    }

    pub fn matches_udp_subnet(&self, dst_ip: IpAddr) -> bool {
        self.udp_subnets
            .iter()
            .any(|&(net, prefix)| ip_in_subnet(dst_ip, net, prefix))
    }

    pub fn matches_packet(
        &self,
        host: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
        is_udp: bool,
    ) -> bool {
        if !is_udp {
            return self.matches_domain_or_ip(host, dst_ip);
        }
        if !self.udp_port_ranges.is_empty() {
            let in_port_range = self
                .udp_port_ranges
                .iter()
                .any(|&(lo, hi)| (lo..=hi).contains(&dst_port));
            if in_port_range {
                if self.matches_udp_subnet(dst_ip) || self.matches_domain_or_ip(host, dst_ip) {
                    return true;
                }
                return self.exact_domains.is_empty()
                    && self.domain_suffixes.is_empty()
                    && self.keywords.is_empty()
                    && self.subnets.is_empty()
                    && self.udp_subnets.is_empty();
            }
            return dst_port == 443 && self.matches_domain_or_ip(host, dst_ip);
        }
        self.matches_udp_subnet(dst_ip) || self.matches_domain_or_ip(host, dst_ip)
    }
}

/// Режим фильтрации трафика по приложениям (`.exe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppFilterMode {
    /// Все приложения обрабатываются по правилам списков доменов.
    #[default]
    All,
    /// Белый список: через десинк идут только выбранные приложения (`selected_apps`), остальные — напрямую.
    Include,
    /// Чёрный список (обход): выбранные приложения (`selected_apps`) всегда идут напрямую, остальные — через десинк.
    Exclude,
}

impl AppFilterMode {
    pub fn from_code(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "include" | "whitelist" | "only" => Self::Include,
            "exclude" | "bypass" | "except" => Self::Exclude,
            _ => Self::All,
        }
    }
}

/// Полный скомпилированный набор правил для быстрого чтения из всех потоков.
#[derive(Debug, Clone)]
pub struct CompiledMatcher {
    pub rules: Vec<CompiledListRule>,
    pub default_strategy: ListStrategy,
    pub custom_global_config: DesyncConfig,
    pub custom_profiles: std::collections::BTreeMap<String, DesyncConfig>,
    pub app_filter_mode: AppFilterMode,
    pub selected_apps: Vec<String>,
    pub force_desync_selected_apps: bool,
    pub lists_override_game_bypass: bool,
    pub upstream_proxy: String,
    pub app_strategies: Vec<(String, ListStrategy)>,
}

fn log_missing_custom_profile_once(profile_id: &str, list_name: &str) {
    static WARNED: OnceLock<Mutex<LruCache<String, ()>>> = OnceLock::new();
    let cache =
        WARNED.get_or_init(|| Mutex::new(LruCache::new(std::num::NonZeroUsize::new(128).unwrap())));
    if let Ok(mut guard) = cache.lock()
        && guard.get(profile_id).is_none()
    {
        guard.put(profile_id.to_string(), ());
        eprintln!(
            "[warn] custom profile 'profile:{profile_id}' not found for '{list_name}', falling back to Auto"
        );
    }
}

impl CompiledMatcher {
    pub fn build(
        lists: &[ListProfile],
        default_strategy: ListStrategy,
        custom_global_config: DesyncConfig,
    ) -> Self {
        Self::build_with_apps(
            lists,
            default_strategy,
            custom_global_config,
            AppFilterMode::All,
            Vec::new(),
            true,
        )
    }

    pub fn build_with_apps(
        lists: &[ListProfile],
        default_strategy: ListStrategy,
        custom_global_config: DesyncConfig,
        app_filter_mode: AppFilterMode,
        selected_apps: Vec<String>,
        force_desync_selected_apps: bool,
    ) -> Self {
        Self::build_full(
            lists,
            default_strategy,
            custom_global_config,
            app_filter_mode,
            selected_apps,
            force_desync_selected_apps,
            String::new(),
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeMap::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_full(
        lists: &[ListProfile],
        default_strategy: ListStrategy,
        custom_global_config: DesyncConfig,
        app_filter_mode: AppFilterMode,
        selected_apps: Vec<String>,
        force_desync_selected_apps: bool,
        upstream_proxy: String,
        app_strategies_map: &std::collections::BTreeMap<String, String>,
        explicit_dns_overrides: &std::collections::BTreeMap<String, String>,
    ) -> Self {
        // Пользовательские списки проверяются первыми, затем встроенные категории
        let mut rules = Vec::new();
        for p in lists.iter().filter(|p| p.enabled && !p.builtin) {
            rules.push(CompiledListRule::compile(p));
        }
        for p in lists.iter().filter(|p| p.enabled && p.builtin) {
            rules.push(CompiledListRule::compile(p));
        }
        let normalized_apps: Vec<String> = selected_apps
            .into_iter()
            .map(|s| crate::apps::normalize_app_name(&s))
            .filter(|s| !s.is_empty())
            .collect();
        let app_strategies: Vec<(String, ListStrategy)> = app_strategies_map
            .iter()
            .filter_map(|(k, v)| {
                let norm = crate::apps::normalize_app_name(k);
                let code = v.trim();
                if norm.is_empty() || code.is_empty() || code.eq_ignore_ascii_case("default") {
                    None
                } else {
                    Some((norm, ListStrategy::from_code(code)))
                }
            })
            .collect();

        // Обновляем глобальную таблицу DNS-переопределений (домен=IP из настроек и активных списков)
        refresh_dns_overrides_from_config(lists, explicit_dns_overrides);

        Self {
            rules,
            default_strategy,
            custom_global_config,
            custom_profiles: std::collections::BTreeMap::new(),
            app_filter_mode,
            selected_apps: normalized_apps,
            force_desync_selected_apps,
            lists_override_game_bypass: true,
            upstream_proxy: upstream_proxy.trim().to_string(),
            app_strategies,
        }
    }

    /// Разрешить доменным и подсетевым спискам работать поверх встроенного игрового байпаса
    /// (например, для докачки патчей с CDN `cloudfront.net` без десинхронизации всего игрового `.exe`).
    pub fn with_lists_override_game_bypass(mut self, enabled: bool) -> Self {
        self.lists_override_game_bypass = enabled;
        self
    }

    /// Подключить именованные пользовательские профили стратегий (`profile:<id>`).
    pub fn with_custom_profiles(mut self, profiles: &[NamedCustomProfile]) -> Self {
        self.custom_profiles = profiles
            .iter()
            .map(|p| (p.id.trim().to_lowercase(), p.config.clone()))
            .filter(|(k, _)| !k.is_empty())
            .collect();
        self
    }

    fn lookup_custom_profile(&self, profile_id: &str) -> Option<&DesyncConfig> {
        self.custom_profiles
            .get(profile_id)
            .or_else(|| self.custom_profiles.get(&profile_id.to_lowercase()))
    }

    fn find_app_strategy<'a>(
        &'a self,
        app_name: Option<&'a str>,
    ) -> Option<(&'a str, &'a ListStrategy)> {
        let app = app_name?;
        for (rule, strat) in &self.app_strategies {
            if crate::apps::app_matches_rule(app, rule) {
                return Some((app, strat));
            }
        }
        None
    }

    fn matches_selected_app(&self, app_name: Option<&str>) -> bool {
        let Some(app) = app_name else {
            return false;
        };
        self.selected_apps
            .iter()
            .any(|rule| crate::apps::app_matches_rule(app, rule))
    }

    /// Определить политику обработки пакета/потока по `(host, dst_ip, dst_port, is_udp)`.
    pub fn evaluate(
        &self,
        host: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
        is_udp: bool,
    ) -> MatchDecision {
        self.evaluate_with_app(host, dst_ip, dst_port, is_udp, None)
    }

    /// Определить политику обработки пакета/потока с учётом имени приложения `app_name`.
    pub fn evaluate_with_app(
        &self,
        host: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
        is_udp: bool,
        app_name: Option<&str>,
    ) -> MatchDecision {
        // Локальные и приватные адреса всегда идут напрямую
        if is_private_or_loopback(dst_ip) {
            return MatchDecision::Direct {
                matched_list: Some("local".to_string()),
            };
        }

        // 1. Индивидуальная стратегия для конкретного .exe (Per-App Strategy Override)
        if let Some((app_label, app_strat)) = self.find_app_strategy(app_name) {
            let (effective_strat, app_block_quic) = match app_strat {
                ListStrategy::CustomProfile(pid) => {
                    if let Some(prof) = self.lookup_custom_profile(pid) {
                        (app_strat, prof.block_quic)
                    } else {
                        eprintln!(
                            "[warn] custom profile 'profile:{pid}' not found for app '{app_label}', falling back to Auto"
                        );
                        (&ListStrategy::Auto, false)
                    }
                }
                _ => (app_strat, self.custom_global_config.block_quic),
            };
            return self.strategy_to_decision_ext(
                effective_strat,
                app_block_quic,
                true, // для выделенных .exe (Discord.exe, игры) включаем UDP Fake по умолчанию
                0,
                &format!("Профиль .exe ({app_label})"),
                dst_port,
                is_udp,
            );
        }

        // Если имя хоста не передано явно (например, UDP/QUIC или TCP без SNI), проверяем DNS-кэш
        let snooped = if host.is_none() {
            lookup_dns_mapping(dst_ip)
        } else {
            None
        };
        let effective_host = host.or(snooped.as_deref());

        // Домены авторизации античитов и игрового матчмейкинга (Demonware / RICOCHET / Battle.net / EAC / BattlEye)
        // всегда идут напрямую без модификации пакетов.
        if is_anticheat_or_game_auth_domain(effective_host) {
            return MatchDecision::Direct {
                matched_list: Some("Античит / Игровой шлюз".to_string()),
            };
        }

        // 2. Автоматическое прямое соединение (Direct Bypass) для процессов ядерных античитов
        // и защищённых мультиплеерных игр (RICOCHET / Call of Duty, EasyAntiCheat, BattlEye,
        // Riot Vanguard, FACEIT, EA AntiCheat, Battle.net), если пользователь явно не задал
        // индивидуальный профиль для этого .exe выше.
        // При включённой опции `lists_override_game_bypass` доменные и подсетевые списки
        // (например, CloudFront для докачки патчей) срабатывают поверх игрового байпаса,
        // оставляя игровые UDP-порты и шлюзы античитов в прямом соединении.
        if is_anticheat_or_protected_game_process(app_name) {
            if self.lists_override_game_bypass {
                for rule in &self.rules {
                    let allowed_for_game = (!is_udp || dst_port == 443)
                        && rule.matches_domain_or_ip(effective_host, dst_ip);
                    if allowed_for_game {
                        return self.strategy_to_decision_ext(
                            &rule.strategy,
                            rule.block_quic,
                            rule.udp_fake,
                            rule.udp_fake_ttl,
                            &rule.name,
                            dst_port,
                            is_udp,
                        );
                    }
                }
            }
            let app_label = app_name.unwrap_or("anticheat");
            return MatchDecision::Direct {
                matched_list: Some(format!("Античит / Игра ({app_label})")),
            };
        }

        // 3. Общая фильтрация по приложениям (.exe), если список выбранных приложений не пуст
        if !self.selected_apps.is_empty() {
            match self.app_filter_mode {
                AppFilterMode::All => {}
                AppFilterMode::Exclude => {
                    if self.matches_selected_app(app_name) {
                        let app_label = app_name.unwrap_or("app");
                        return MatchDecision::Direct {
                            matched_list: Some(format!("Исключено ({app_label})")),
                        };
                    }
                }
                AppFilterMode::Include => {
                    if !self.matches_selected_app(app_name) {
                        return MatchDecision::Direct {
                            matched_list: Some("Вне списка приложений".to_string()),
                        };
                    }
                }
            }
        }

        for rule in &self.rules {
            if rule.matches_packet(effective_host, dst_ip, dst_port, is_udp) {
                return self.strategy_to_decision_ext(
                    &rule.strategy,
                    rule.block_quic,
                    rule.udp_fake,
                    rule.udp_fake_ttl,
                    &rule.name,
                    dst_port,
                    is_udp,
                );
            }
        }

        // Если включён режим «Только выбранные приложения» с принудительным десинком всего их трафика
        if self.app_filter_mode == AppFilterMode::Include
            && !self.selected_apps.is_empty()
            && self.force_desync_selected_apps
            && self.matches_selected_app(app_name)
        {
            let app_label = app_name.unwrap_or("приложение");
            return self.strategy_to_decision_ext(
                &ListStrategy::Auto,
                self.custom_global_config.block_quic,
                true,
                0,
                &format!("Приложение {app_label}"),
                dst_port,
                is_udp,
            );
        }

        // Для произвольных UDP-портов вне списков (например, игровые UDP-порты 3074, 27015..27050, STUN)
        // никогда не инжектируем фейковые UDP-пакеты по умолчанию, если пакет не попал в целевой список
        // (Discord / YouTube) и пользователь явно не выбрал CustomGlobal / CustomProfile.
        let (effective_default, default_block_quic, default_udp_fake) = match &self.default_strategy
        {
            ListStrategy::CustomProfile(pid) => {
                if let Some(prof) = self.lookup_custom_profile(pid) {
                    (&self.default_strategy, prof.block_quic, prof.udp_fake)
                } else {
                    eprintln!(
                        "[warn] custom profile 'profile:{pid}' not found for default_strategy, falling back to Auto"
                    );
                    (&ListStrategy::Auto, false, true)
                }
            }
            other => (
                other,
                self.custom_global_config.block_quic,
                self.custom_global_config.udp_fake,
            ),
        };

        if is_udp
            && dst_port != 443
            && !matches!(
                effective_default,
                ListStrategy::CustomGlobal | ListStrategy::CustomProfile(_)
            )
        {
            return MatchDecision::Direct {
                matched_list: Some("UDP вне списков (Прямое)".to_string()),
            };
        }

        // Правило по умолчанию для трафика вне списков
        self.strategy_to_decision_ext(
            effective_default,
            default_block_quic,
            default_udp_fake,
            0,
            "По умолчанию",
            dst_port,
            is_udp,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn strategy_to_decision_ext(
        &self,
        strategy: &ListStrategy,
        block_quic: bool,
        udp_fake: bool,
        rule_udp_fake_ttl: u8,
        list_name: &str,
        dst_port: u16,
        is_udp: bool,
    ) -> MatchDecision {
        let is_voice_or_stun = is_udp
            && ((19294..=19344).contains(&dst_port)
                || (50000..=65535).contains(&dst_port)
                || (5000..=5020).contains(&dst_port)
                || matches!(dst_port, 3478 | 5349 | 1400)
                || (19302..=19309).contains(&dst_port));
        let apply_udp_ttl = |cfg: &mut DesyncConfig| {
            if rule_udp_fake_ttl > 0 {
                cfg.udp_fake_ttl = rule_udp_fake_ttl.clamp(1, 64);
                cfg.explicit_udp_fake_ttl = true;
            } else if is_voice_or_stun && cfg.auto {
                cfg.udp_fake_ttl = 3;
                cfg.explicit_udp_fake_ttl = false;
            }
        };
        match strategy {
            ListStrategy::Direct => {
                return MatchDecision::Direct {
                    matched_list: Some(list_name.to_string()),
                };
            }
            ListStrategy::Block => {
                return MatchDecision::Block {
                    reason: format!("Заблокировано правилом «{list_name}»"),
                };
            }
            ListStrategy::UpstreamProxy if !is_udp && !self.upstream_proxy.is_empty() => {
                return MatchDecision::UpstreamProxy {
                    proxy_url: self.upstream_proxy.clone(),
                    matched_list: list_name.to_string(),
                };
            }
            ListStrategy::CustomProfile(profile_id)
                if self.lookup_custom_profile(profile_id).is_none() =>
            {
                log_missing_custom_profile_once(profile_id, list_name);
                let mut cfg = DesyncConfig::from_preset(DesyncPreset::Auto);
                cfg.block_quic = false;
                cfg.udp_fake = udp_fake;
                apply_udp_ttl(&mut cfg);
                return MatchDecision::Desync {
                    config: cfg,
                    matched_list: list_name.to_string(),
                };
            }
            _ => {}
        }

        if is_udp && block_quic && dst_port == 443 {
            return MatchDecision::Block {
                reason: format!("QUIC UDP/443 отключён профилем «{list_name}» (переход на TCP)"),
            };
        }

        let mut cfg = match strategy {
            ListStrategy::UpstreamProxy | ListStrategy::Auto => {
                let mut c = DesyncConfig::from_preset(DesyncPreset::Auto);
                c.fake_sni = self.custom_global_config.fake_sni.clone();
                c.fake_ttl = self.custom_global_config.fake_ttl;
                c.repeats = self.custom_global_config.repeats;
                c
            }
            ListStrategy::Preset(code) => {
                let preset = DesyncPreset::from_name(code).unwrap_or(DesyncPreset::FakeSplit);
                if preset == DesyncPreset::None {
                    return MatchDecision::Direct {
                        matched_list: Some(list_name.to_string()),
                    };
                }
                let mut c = DesyncConfig::from_preset(preset);
                c.fake_sni = self.custom_global_config.fake_sni.clone();
                c.fake_ttl = self.custom_global_config.fake_ttl;
                c
            }
            ListStrategy::CustomGlobal => {
                let mut c = self.custom_global_config.clone();
                c.enabled = true;
                c
            }
            ListStrategy::CustomProfile(profile_id) => {
                let mut c = self
                    .lookup_custom_profile(profile_id)
                    .cloned()
                    .unwrap_or_else(|| DesyncConfig::from_preset(DesyncPreset::Auto));
                c.enabled = true;
                c
            }
            ListStrategy::Direct | ListStrategy::Block => unreachable!(),
        };
        cfg.block_quic = block_quic;
        cfg.udp_fake = udp_fake;
        apply_udp_ttl(&mut cfg);
        MatchDecision::Desync {
            config: cfg,
            matched_list: list_name.to_string(),
        }
    }
}

pub fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Является ли процесс ядерным античитом или защищённым игровым клиентом
/// (RICOCHET / Call of Duty, EasyAntiCheat, BattlEye, Riot Vanguard, FACEIT, EA AntiCheat),
/// чей трафик должен идти напрямую без модификации пакетов.
pub fn is_anticheat_or_protected_game_process(app_name: Option<&str>) -> bool {
    let Some(raw) = app_name else {
        return false;
    };
    let name = crate::apps::normalize_app_name(raw);
    if name.is_empty() {
        return false;
    }
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    if stem.starts_with("easyanticheat")
        || stem.starts_with("beservice")
        || stem.starts_with("eaanticheat")
        || stem.starts_with("faceit")
        || stem.starts_with("cod2")
        || stem.ends_with("-cod")
    {
        return true;
    }
    matches!(
        stem,
        // Call of Duty / RICOCHET / Battle.net
        "cod"
            | "sp22-cod"
            | "mp22-cod"
            | "sp23-cod"
            | "mp23-cod"
            | "sp24-cod"
            | "mp24-cod"
            | "modernwarfare"
            | "blackops6"
            | "blackopscoldwar"
            | "vanguard"
            | "bootstrapper"
            | "bootstrappercrashhandler"
            | "randgrid"
            | "battle.net"
            | "agent"
            | "blizzarderror"
            // EasyAntiCheat / BattlEye / Riot Vanguard / Valve / Anti-Cheat Protected Games
            | "start_protected_game"
            | "belauncher"
            | "vgc"
            | "vgtray"
            | "valorant"
            | "valorant-win64-shipping"
            | "riotclientservices"
            | "riotclientux"
            | "cs2"
            | "dota2"
            | "r5apex"
            | "fortniteclient-win64-shipping"
            | "fortniteclient-win64-shipping_eac"
            | "fortniteclient-win64-shipping_be"
            | " fortlauncher"
            | "tslgame"
            | "pubg-win64-shipping"
            | "rainbowsix"
            | "rainbowsix_be"
            | "escapefromtarkov"
            | "escapefromtarkov_be"
            | "rustclient"
            | "dayz_x64"
            | "dayz_be"
            | "deadbydaylight-win64-shipping"
            | "overwatch"
            | "destiny2"
            | "helldivers2"
            | "thefinals"
            | "discovery"
    )
}

/// Является ли целевой домен сервером авторизации античита или игрового матчмейкинга
/// (Demonware / RICOCHET / Activision / Battle.net / EasyAntiCheat / BattlEye / FACEIT).
pub fn is_anticheat_or_game_auth_domain(host: Option<&str>) -> bool {
    let Some(h) = host else {
        return false;
    };
    let clean = h.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    const DIRECT_DOMAINS: &[&str] = &[
        "demonware.net",
        "callofduty.com",
        "activision.com",
        "battle.net",
        "blizzard.com",
        "bnet.com",
        "easyanticheat.net",
        "eac-cdn.com",
        "battleye.com",
        "faceit.com",
        "pvp.net",
    ];
    for &dom in DIRECT_DOMAINS {
        if clean == dom
            || (clean.len() > dom.len()
                && clean.ends_with(dom)
                && clean.as_bytes()[clean.len() - dom.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

pub fn parse_cidr_or_ip(s: &str) -> Option<(IpAddr, u8)> {
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let ip: IpAddr = ip_part.trim().parse().ok()?;
        let max_p = if ip.is_ipv4() { 32 } else { 128 };
        let p: u8 = prefix_part.trim().parse().ok()?;
        if p <= max_p {
            return Some((ip, p));
        }
        return None;
    }
    let ip: IpAddr = s.trim().parse().ok()?;
    let p = if ip.is_ipv4() { 32 } else { 128 };
    Some((ip, p))
}

// ============================================================================
// Глобальный ограниченный DNS-кэш обратного сопоставления IP -> Домен (4096 записей)
// и таблица пользовательских DNS-переопределений (домен=IP / локальный аналог hosts)
// ============================================================================

type DnsOverrideList = Vec<(String, IpAddr)>;

fn custom_dns_overrides_store() -> &'static Mutex<DnsOverrideList> {
    static OVERRIDES: OnceLock<Mutex<DnsOverrideList>> = OnceLock::new();
    OVERRIDES.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(test)]
pub(crate) fn test_dns_override_lock() -> &'static tokio::sync::Mutex<()> {
    static TEST_DNS_OVERRIDE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &TEST_DNS_OVERRIDE_LOCK
}

pub fn refresh_dns_overrides_from_config(
    lists: &[ListProfile],
    explicit_map: &std::collections::BTreeMap<String, String>,
) {
    let mut vec = Vec::new();
    for (dom, ip_str) in explicit_map {
        let d = dom
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches("domain:")
            .trim_matches('.')
            .to_ascii_lowercase();
        if !d.is_empty()
            && let Ok(ip) = ip_str.trim().parse::<IpAddr>()
        {
            vec.push((d, ip));
        }
    }
    for p in lists.iter().filter(|p| p.enabled) {
        for raw in &p.entries {
            let line = raw.split('#').next().unwrap_or("").trim();
            if let Some((dom_part, ip_part)) = line.split_once('=') {
                let d = dom_part
                    .trim()
                    .trim_start_matches("*.")
                    .trim_start_matches("domain:")
                    .trim_matches('.')
                    .to_ascii_lowercase();
                if !d.is_empty()
                    && let Ok(ip) = ip_part.trim().parse::<IpAddr>()
                {
                    vec.push((d, ip));
                }
            }
        }
    }
    if let Ok(mut guard) = custom_dns_overrides_store().lock() {
        *guard = vec;
    }
}

/// Найти переопределённый IP-адрес для домена (`домен=IP` или суффикс поддомена).
pub fn lookup_custom_dns_override(host: &str) -> Option<IpAddr> {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return None;
    }
    let guard = custom_dns_overrides_store().lock().ok()?;
    for (pattern, ip) in guard.iter() {
        if &clean == pattern {
            return Some(*ip);
        }
        if clean.len() > pattern.len()
            && clean.ends_with(pattern.as_str())
            && clean.as_bytes()[clean.len() - pattern.len() - 1] == b'.'
        {
            return Some(*ip);
        }
    }
    None
}

static REVERSE_MAPPING_ENABLED: AtomicBool = AtomicBool::new(true);

/// Включить или выключить запись обратного отображения `IP -> Домен`.
pub fn set_reverse_mapping_enabled(enabled: bool) {
    REVERSE_MAPPING_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Очистить кэш обратного отображения `IP -> Домен`.
pub fn clear_dns_mapping_cache() {
    if let Ok(mut c) = dns_ip_cache().lock() {
        c.clear();
    }
}

fn dns_ip_cache() -> &'static Mutex<LruCache<IpAddr, String>> {
    static DNS_CACHE: OnceLock<Mutex<LruCache<IpAddr, String>>> = OnceLock::new();
    DNS_CACHE.get_or_init(|| Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())))
}

/// Записать соответствие `IP -> домен` в DNS-кэш.
pub fn record_dns_mapping(ip: IpAddr, domain: &str) {
    if !REVERSE_MAPPING_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return;
    }
    if let Ok(mut c) = dns_ip_cache().lock() {
        c.put(ip, clean);
    }
}

/// Найти имя домена по целевому IP-адресу из перехваченных DNS-ответов.
pub fn lookup_dns_mapping(ip: IpAddr) -> Option<String> {
    if let Ok(mut c) = dns_ip_cache().lock() {
        return c.get(&ip).cloned();
    }
    None
}

/// Разобрать UDP-пакет DNS-ответа (RFC 1035) и сохранить все записи `A` и `AAAA` в кэш `IP -> QNAME`.
pub fn snoop_dns_response_packet(udp_payload: &[u8]) -> usize {
    if !REVERSE_MAPPING_ENABLED.load(Ordering::Relaxed) {
        return 0;
    }
    if udp_payload.len() < 12 {
        return 0;
    }
    let flags = u16::from_be_bytes([udp_payload[2], udp_payload[3]]);
    // Бит QR (0x8000) должен быть 1 (ответ), RCODE (младшие 4 бита) == 0 (NOERROR)
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return 0;
    }
    let qdcount = u16::from_be_bytes([udp_payload[4], udp_payload[5]]) as usize;
    let ancount = u16::from_be_bytes([udp_payload[6], udp_payload[7]]) as usize;
    if qdcount == 0 || ancount == 0 || qdcount > 16 || ancount > 64 {
        return 0;
    }

    let mut pos = 12;
    let mut qname = String::new();
    for q_idx in 0..qdcount {
        let Some((name, next_pos)) = read_dns_name(udp_payload, pos) else {
            return 0;
        };
        if q_idx == 0 {
            qname = name;
        }
        pos = next_pos;
        if pos + 4 > udp_payload.len() {
            return 0;
        }
        pos += 4; // QTYPE + QCLASS
    }

    if qname.is_empty() {
        return 0;
    }

    let mut inserted = 0usize;
    for _ in 0..ancount {
        let Some((_rr_name, next_pos)) = read_dns_name(udp_payload, pos) else {
            break;
        };
        pos = next_pos;
        if pos + 10 > udp_payload.len() {
            break;
        }
        let rtype = u16::from_be_bytes([udp_payload[pos], udp_payload[pos + 1]]);
        let rdlen = u16::from_be_bytes([udp_payload[pos + 8], udp_payload[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > udp_payload.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                udp_payload[pos],
                udp_payload[pos + 1],
                udp_payload[pos + 2],
                udp_payload[pos + 3],
            ));
            record_dns_mapping(ip, &qname);
            inserted += 1;
        } else if rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&udp_payload[pos..pos + 16]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            record_dns_mapping(ip, &qname);
            inserted += 1;
        }
        pos += rdlen;
    }
    inserted
}

fn read_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::with_capacity(6);
    let mut pos = start;
    let mut end_after_first_jump = None;
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() || jumps > 16 {
            return None;
        }
        let b = pkt[pos];
        if b == 0 {
            let final_pos = end_after_first_jump.unwrap_or(pos + 1);
            return Some((labels.join("."), final_pos));
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if end_after_first_jump.is_none() {
                end_after_first_jump = Some(pos + 2);
            }
            let ptr = (((b & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        let label_len = b as usize;
        pos += 1;
        if pos + label_len > pkt.len() {
            return None;
        }
        if let Ok(s) = std::str::from_utf8(&pkt[pos..pos + label_len]) {
            labels.push(s.to_ascii_lowercase());
        }
        pos += label_len;
    }
}

/// Сформировать стартовый набор встроенных списков `tachyon-lists` (с подгрузкой расширенных списков из локального каталога `tachyon-lists`, если он присутствует рядом).
pub fn default_builtin_lists() -> Vec<ListProfile> {
    let mut profiles = vec![
        ListProfile {
            id: "youtube".to_string(),
            name: "YouTube и Google Video".to_string(),
            description:
                "Видеопотоки googlevideo.com, интерфейс YouTube, YouTube Music и статика ytimg"
                    .to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Auto,
            block_quic: false,
            udp_fake: true,
            udp_ports: String::new(),
            udp_fake_ttl: 0,
            entries: vec![
                "youtube.com",
                "googlevideo.com",
                "ytimg.com",
                "youtu.be",
                "ggpht.com",
                "youtubei.googleapis.com",
                "youtube-nocookie.com",
                "youtubekids.com",
                "withyoutube.com",
                "widevine.com",
                "kw:googlevideo",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        ListProfile {
            id: "discord".to_string(),
            name: "Discord и Голосовые каналы".to_string(),
            description:
                "Клиент Discord, CDN вложений, WebSocket-шлюзы и UDP/WebRTC голосовые серверы"
                    .to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Auto,
            block_quic: false,
            udp_fake: true,
            udp_ports: "19294-19344, 50000-50100".to_string(),
            udp_fake_ttl: 3,
            entries: vec![
                "discord.com",
                "discordapp.com",
                "discordapp.net",
                "discord.gg",
                "discord.media",
                "discordcdn.com",
                "discordstatus.com",
                "dis.gd",
                "discord.co",
                "airhorn.solutions",
                "kw:discord",
                "udp:104.16.0.0/12",
                "udp:35.217.0.0/16",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        ListProfile {
            id: "telegram".to_string(),
            name: "Telegram и Медиа-серверы".to_string(),
            description: "Домены Telegram Web/Desktop и подсети дата-центров Telegram".to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Auto,
            block_quic: false,
            udp_fake: true,
            udp_ports: String::new(),
            udp_fake_ttl: 0,
            entries: vec![
                "telegram.org",
                "t.me",
                "tdesktop.com",
                "telegra.ph",
                "telesco.pe",
                "cdn-telegram.org",
                "telegram.me",
                "149.154.160.0/20",
                "91.108.4.0/22",
                "91.108.8.0/22",
                "91.108.12.0/22",
                "91.108.16.0/22",
                "91.108.56.0/22",
                "91.105.192.0/23",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        ListProfile {
            id: "ai_all".to_string(),
            name: "ИИ-платформы (OpenAI, Claude, Gemini, xAI)".to_string(),
            description:
                "ChatGPT, Claude, Google AI Studio, Perplexity, HuggingFace, Grok и GitHub Copilot"
                    .to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Auto,
            block_quic: true,
            udp_fake: false,
            udp_ports: String::new(),
            udp_fake_ttl: 0,
            entries: vec![
                "openai.com",
                "chatgpt.com",
                "oaistatic.com",
                "oaiusercontent.com",
                "anthropic.com",
                "claude.ai",
                "gemini.google.com",
                "aistudio.google.com",
                "perplexity.ai",
                "huggingface.co",
                "hf.co",
                "x.ai",
                "grok.com",
                "midjourney.com",
                "githubcopilot.com",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        ListProfile {
            id: "social_media".to_string(),
            name: "Социальные сети и блоги".to_string(),
            description:
                "X (Twitter), Instagram, Facebook, Threads, Reddit, Patreon, Medium, Quora"
                    .to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Auto,
            block_quic: true,
            udp_fake: false,
            udp_ports: String::new(),
            udp_fake_ttl: 0,
            entries: vec![
                "x.com",
                "twitter.com",
                "twimg.com",
                "t.co",
                "instagram.com",
                "cdninstagram.com",
                "facebook.com",
                "fbcdn.net",
                "threads.net",
                "reddit.com",
                "redd.it",
                "redditmedia.com",
                "patreon.com",
                "medium.com",
                "quora.com",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        ListProfile {
            id: "streaming".to_string(),
            name: "Стриминг и аудио (Twitch, Spotify, SoundCloud)".to_string(),
            description: "Видеопотоки Twitch, аудиопотоки Spotify и SoundCloud".to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Auto,
            block_quic: true,
            udp_fake: true,
            udp_ports: String::new(),
            udp_fake_ttl: 0,
            entries: vec![
                "twitch.tv",
                "ttvnw.net",
                "jtvnw.net",
                "spotify.com",
                "scdn.co",
                "spotifycdn.com",
                "soundcloud.com",
                "sndcdn.com",
                "netflix.com",
                "nflxvideo.net",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        ListProfile {
            id: "gaming".to_string(),
            name: "Игровые сервисы (Steam, Roblox, Epic, Riot)".to_string(),
            description: "Игровые лаунчеры, CDN обновлений и голосовые/игровые UDP-шлюзы"
                .to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Auto,
            block_quic: false,
            udp_fake: true,
            udp_ports: String::new(),
            udp_fake_ttl: 0,
            entries: vec![
                "roblox.com",
                "rbxcdn.com",
                "steampowered.com",
                "steamcommunity.com",
                "steamstatic.com",
                "steamcontent.com",
                "epicgames.com",
                "unrealengine.com",
                "riotgames.com",
                "ea.com",
                "ubisoft.com",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        ListProfile {
            id: "dev_cloud".to_string(),
            name: "Разработка, репозитории и Cloudflare".to_string(),
            description:
                "GitHub, GitLab, Docker Hub, Crates.io, npm, PyPI и Cloudflare Workers/Pages"
                    .to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Auto,
            block_quic: true,
            udp_fake: false,
            udp_ports: String::new(),
            udp_fake_ttl: 0,
            entries: vec![
                "github.com",
                "githubusercontent.com",
                "githubassets.com",
                "gitlab.com",
                "docker.com",
                "docker.io",
                "crates.io",
                "npmjs.org",
                "pypi.org",
                "workers.dev",
                "pages.dev",
                "cloudflare-ech.com",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        ListProfile {
            id: "ru_direct".to_string(),
            name: "Внутренние ресурсы и банки (Прямое соединение)".to_string(),
            description:
                "Домены .ru / .рф, Госуслуги, банки и маркетплейсы — всегда без десинхронизации"
                    .to_string(),
            builtin: true,
            enabled: true,
            strategy: ListStrategy::Direct,
            block_quic: false,
            udp_fake: false,
            udp_ports: String::new(),
            udp_fake_ttl: 0,
            entries: vec![
                "ru",
                "su",
                "xn--p1ai",
                "yandex.com",
                "yandex.net",
                "userapi.com",
                "vkuseraudio.net",
                "vkuservideo.net",
                "mycdn.me",
                "2gis.com",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
    ];

    // Если рядом на диске есть локальный каталог `tachyon-lists/release/domains`, обогащаем списки
    enrich_from_local_tachyon_lists(&mut profiles);
    profiles
}

/// Синхронизировать профили из локального каталога `tachyon-lists` (если он доступен на машине).
pub fn enrich_from_local_tachyon_lists(profiles: &mut [ListProfile]) -> usize {
    let candidate_dirs = [
        Path::new(r"..\tachyon-lists\release\domains"),
        Path::new(r"tachyon-lists\release\domains"),
    ];
    let Some(dir) = candidate_dirs.into_iter().find(|p| p.is_dir()) else {
        return 0;
    };

    let mapping: &[(&str, &[&str])] = &[
        ("youtube", &["youtube.lst"]),
        ("discord", &["discord.lst"]),
        ("telegram", &["telegram.lst"]),
        (
            "ai_all",
            &[
                "ai_all.lst",
                "openai.lst",
                "anthropic.lst",
                "gemini.lst",
                "perplexity.lst",
                "xai.lst",
            ],
        ),
        (
            "social_media",
            &[
                "x.lst",
                "meta.lst",
                "tiktok.lst",
                "patreon.lst",
                "medium.lst",
                "quora.lst",
            ],
        ),
        (
            "streaming",
            &["twitch.lst", "spotify.lst", "soundcloud.lst", "netflix.lst"],
        ),
        (
            "gaming",
            &[
                "roblox.lst",
                "steam.lst",
                "epicgames.lst",
                "ea.lst",
                "ubisoft.lst",
                "riot.lst",
            ],
        ),
        ("dev_cloud", &["github.lst", "docker.lst", "cloudflare.lst"]),
    ];

    let mut total_added = 0usize;
    for (profile_id, files) in mapping {
        let Some(prof) = profiles.iter_mut().find(|p| p.id == *profile_id) else {
            continue;
        };
        let mut existing: HashSet<String> = prof
            .entries
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        for fname in *files {
            let p = dir.join(fname);
            if let Ok(content) = std::fs::read_to_string(&p) {
                for line in content.lines() {
                    let dom = line
                        .split('#')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if !dom.is_empty() && existing.len() < 1500 && existing.insert(dom.clone()) {
                        prof.entries.push(dom);
                        total_added += 1;
                    }
                }
            }
        }
    }
    total_added
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compiled_matcher_and_dns_snooping() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let lists = default_builtin_lists();
        let matcher = CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());

        // 1. YouTube по SNI по умолчанию разрешает QUIC UDP/443 с UDP-десинком (block_quic = false)
        let d_quic = matcher.evaluate(
            Some("rr1---sn-abc.googlevideo.com"),
            "142.250.74.110".parse().unwrap(),
            443,
            true,
        );
        match d_quic {
            MatchDecision::Desync { config, .. } => {
                assert!(!config.block_quic);
                assert!(config.udp_fake);
            }
            other => panic!("Expected Desync for YouTube UDP/443, got {other:?}"),
        }

        // 2. YouTube по TCP/443 должен получать Desync
        let d_tcp = matcher.evaluate(
            Some("www.youtube.com"),
            "142.250.74.110".parse().unwrap(),
            443,
            false,
        );
        assert!(matches!(d_tcp, MatchDecision::Desync { .. }));

        // 3. Домены .ru должны идти напрямую (Direct)
        let d_ru = matcher.evaluate(
            Some("gosuslugi.ru"),
            "213.59.254.8".parse().unwrap(),
            443,
            false,
        );
        assert!(matches!(d_ru, MatchDecision::Direct { .. }));

        // 4. Проверим DNS snooping: сохраняем IP для discord.media и матчим без SNI
        let voice_ip: IpAddr = "66.22.196.10".parse().unwrap();
        record_dns_mapping(voice_ip, "rotterdam1234.discord.media");
        let d_voice = matcher.evaluate(None, voice_ip, 50001, true);
        match d_voice {
            MatchDecision::Desync {
                matched_list,
                config,
            } => {
                assert!(matched_list.contains("Discord"));
                assert!(config.udp_fake);
            }
            other => panic!("Expected Desync for Discord Voice IP, got {other:?}"),
        }
    }

    #[test]
    fn test_snoop_dns_response_packet() {
        // Минимальный валидный DNS-ответ для `youtube.com` -> A `142.250.185.78`
        let pkt: [u8; 45] = [
            0x12, 0x34, 0x81, 0x80, // ID, Flags (QR=1, RCODE=0)
            0x00, 0x01, 0x00, 0x01, // QD=1, AN=1
            0x00, 0x00, 0x00, 0x00, // NS=0, AR=0
            // QNAME: 7youtube3com0
            0x07, b'y', b'o', b'u', b't', b'u', b'b', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
            // Answer: ptr to offset 12 (0xc00c)
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, // TYPE=A, CLASS=IN
            0x00, 0x00, 0x00, 0x3c, // TTL=60
            0x00, 0x04, // RDLENGTH=4
            142, 250, 185, 78, // RDATA
        ];
        let count = snoop_dns_response_packet(&pkt);
        assert_eq!(count, 1);
        let mapped = lookup_dns_mapping("142.250.185.78".parse().unwrap());
        assert_eq!(mapped.as_deref(), Some("youtube.com"));
    }

    #[test]
    fn test_per_application_filtering_include_and_exclude() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let lists = default_builtin_lists();

        // 1. Whitelist (Include): только discord.exe
        let matcher_inc = CompiledMatcher::build_with_apps(
            &lists,
            ListStrategy::Direct,
            DesyncConfig::default(),
            AppFilterMode::Include,
            vec!["discord.exe".to_string()],
            true,
        );

        // Любой процесс не из списка (например, chrome.exe) идёт напрямую даже на youtube.com
        let d_chrome = matcher_inc.evaluate_with_app(
            Some("www.youtube.com"),
            "142.250.74.110".parse().unwrap(),
            443,
            false,
            Some("chrome.exe"),
        );
        assert!(matches!(d_chrome, MatchDecision::Direct { .. }));

        // А выбранный процесс discord.exe с force_desync_selected_apps = true десинхронизируется даже вне списков
        let d_discord = matcher_inc.evaluate_with_app(
            Some("unknown-voice-edge.example.net"),
            "162.159.130.233".parse().unwrap(),
            443,
            false,
            Some("Discord.exe"),
        );
        assert!(matches!(d_discord, MatchDecision::Desync { .. }));

        // 2. Bypass (Exclude): исключаем steam.exe
        let matcher_exc = CompiledMatcher::build_with_apps(
            &lists,
            ListStrategy::Auto,
            DesyncConfig::default(),
            AppFilterMode::Exclude,
            vec!["steam.exe".to_string()],
            true,
        );

        let d_steam = matcher_exc.evaluate_with_app(
            Some("steamcommunity.com"),
            "23.52.74.10".parse().unwrap(),
            443,
            false,
            Some("steam.exe"),
        );
        assert!(matches!(d_steam, MatchDecision::Direct { .. }));

        let d_firefox = matcher_exc.evaluate_with_app(
            Some("steamcommunity.com"),
            "23.52.74.10".parse().unwrap(),
            443,
            false,
            Some("firefox.exe"),
        );
        assert!(matches!(d_firefox, MatchDecision::Desync { .. }));
    }

    #[test]
    fn test_per_app_strategy_upstream_proxy_and_dns_overrides() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let mut lists = default_builtin_lists();
        if let Some(ai) = lists.iter_mut().find(|l| l.id == "ai_all") {
            ai.strategy = ListStrategy::UpstreamProxy;
        }
        let mut app_strats = std::collections::BTreeMap::new();
        app_strats.insert("discord.exe".to_string(), "fake_disorder".to_string());
        app_strats.insert("steam.exe".to_string(), "direct".to_string());

        let mut dns_ov = std::collections::BTreeMap::new();
        dns_ov.insert("chatgpt.com".to_string(), "172.64.155.209".to_string());

        let matcher = CompiledMatcher::build_full(
            &lists,
            ListStrategy::Auto,
            DesyncConfig::default(),
            AppFilterMode::All,
            vec!["discord.exe".to_string(), "steam.exe".to_string()],
            true,
            "127.0.0.1:1080".to_string(),
            &app_strats,
            &dns_ov,
        );

        // 1. DNS override lookup (exact + subdomain)
        assert_eq!(
            lookup_custom_dns_override("chatgpt.com"),
            Some("172.64.155.209".parse().unwrap())
        );
        assert_eq!(
            lookup_custom_dns_override("api.chatgpt.com"),
            Some("172.64.155.209".parse().unwrap())
        );

        // 2. AI list with UpstreamProxy -> MatchDecision::UpstreamProxy
        let d_ai = matcher.evaluate_with_app(
            Some("chatgpt.com"),
            "172.64.155.209".parse().unwrap(),
            443,
            false,
            Some("chrome.exe"),
        );
        match d_ai {
            MatchDecision::UpstreamProxy { proxy_url, .. } => {
                assert_eq!(proxy_url, "127.0.0.1:1080");
            }
            other => panic!("Expected UpstreamProxy for chatgpt.com, got {other:?}"),
        }

        // 3. Per-app override for discord.exe -> Desync (fake_disorder + udp_fake=true) even for unknown raw IP UDP
        let d_disc_udp = matcher.evaluate_with_app(
            None,
            "66.22.244.77".parse().unwrap(),
            50005,
            true,
            Some("Discord.exe"),
        );
        match d_disc_udp {
            MatchDecision::Desync {
                config,
                matched_list,
            } => {
                assert_eq!(config.mode, "fake_disorder");
                assert!(config.udp_fake);
                assert!(matched_list.contains("Discord.exe"));
            }
            other => panic!("Expected per-app Desync for Discord.exe, got {other:?}"),
        }

        // 4. Per-app override for steam.exe -> Direct
        let d_steam = matcher.evaluate_with_app(
            Some("www.youtube.com"),
            "142.250.74.110".parse().unwrap(),
            443,
            false,
            Some("steam.exe"),
        );
        assert!(matches!(d_steam, MatchDecision::Direct { .. }));
    }

    #[test]
    fn test_anticheat_and_game_udp_direct_bypass() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let lists = default_builtin_lists();
        let matcher = CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());

        // 1. RICOCHET / Call of Duty processes (`bootstrapper.exe`, `cod.exe`) -> Direct
        let d_ricochet = matcher.evaluate_with_app(
            Some("prod.umbrella.demonware.net"),
            "185.34.107.129".parse().unwrap(),
            443,
            false,
            Some("bootstrapper.exe"),
        );
        assert!(matches!(d_ricochet, MatchDecision::Direct { .. }));

        let d_cod = matcher.evaluate_with_app(
            None,
            "185.34.107.129".parse().unwrap(),
            3074,
            true,
            Some("cod.exe"),
        );
        assert!(matches!(d_cod, MatchDecision::Direct { .. }));

        // 2. Demonware / Activision / Battle.net domains -> Direct even if process name is unknown
        let d_demonware = matcher.evaluate_with_app(
            Some("auth.demonware.net"),
            "185.34.107.130".parse().unwrap(),
            443,
            false,
            None,
        );
        assert!(matches!(d_demonware, MatchDecision::Direct { .. }));

        // 3. Unmatched game UDP port (e.g. 3074 / 27015) -> Direct without UDP fake injection
        let d_game_udp =
            matcher.evaluate_with_app(None, "155.133.248.34".parse().unwrap(), 27015, true, None);
        assert!(matches!(d_game_udp, MatchDecision::Direct { .. }));
    }

    #[test]
    fn test_multiple_named_custom_profiles_per_list_and_app() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let s = ListStrategy::from_code("Profile:YT_Split");
        assert_eq!(s, ListStrategy::CustomProfile("yt_split".to_string()));
        assert_eq!(s.as_code(), "profile:yt_split");
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"profile:yt_split\"");
        let parsed: ListStrategy = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, ListStrategy::CustomProfile("yt_split".to_string()));

        let mut cfg_yt = DesyncConfig::from_preset(DesyncPreset::FakeSplit);
        cfg_yt.fake_sni = "dl.google.com".to_string();
        cfg_yt.fake_ttl = 5;

        let mut cfg_disc = DesyncConfig::from_preset(DesyncPreset::FakeDisorder);
        cfg_disc.fake_sni = "vk.com".to_string();
        cfg_disc.fake_ttl = 4;
        cfg_disc.repeats = 3;

        let profiles = vec![
            NamedCustomProfile {
                id: "yt_split".to_string(),
                name: "YouTube Custom".to_string(),
                config: cfg_yt,
            },
            NamedCustomProfile {
                id: "disc_ttl4".to_string(),
                name: "Discord TTL=4".to_string(),
                config: cfg_disc,
            },
        ];

        let mut lists = default_builtin_lists();
        if let Some(yt) = lists.iter_mut().find(|l| l.id == "youtube") {
            yt.strategy = ListStrategy::CustomProfile("yt_split".to_string());
        }

        let mut app_strats = std::collections::BTreeMap::new();
        app_strats.insert("discord.exe".to_string(), "profile:disc_ttl4".to_string());

        let matcher = CompiledMatcher::build_full(
            &lists,
            ListStrategy::Auto,
            DesyncConfig::default(),
            AppFilterMode::All,
            Vec::new(),
            true,
            String::new(),
            &app_strats,
            &std::collections::BTreeMap::new(),
        )
        .with_custom_profiles(&profiles);

        let d_yt = matcher.evaluate(
            Some("www.youtube.com"),
            "142.250.74.110".parse().unwrap(),
            443,
            false,
        );
        match d_yt {
            MatchDecision::Desync { config, .. } => {
                assert_eq!(config.mode, "fake_split");
                assert_eq!(config.fake_sni, "dl.google.com");
                assert_eq!(config.fake_ttl, 5);
            }
            other => panic!("Expected Desync with yt_split profile, got {other:?}"),
        }

        let d_disc = matcher.evaluate_with_app(
            Some("gateway.discord.gg"),
            "162.159.135.234".parse().unwrap(),
            443,
            false,
            Some("Discord.exe"),
        );
        match d_disc {
            MatchDecision::Desync { config, .. } => {
                assert_eq!(config.mode, "fake_disorder");
                assert_eq!(config.fake_sni, "vk.com");
                assert_eq!(config.fake_ttl, 4);
                assert_eq!(config.repeats, 3);
            }
            other => panic!("Expected Desync with disc_ttl4 profile, got {other:?}"),
        }
    }

    #[test]
    fn test_discord_voice_udp_ports_and_list_udp_ttl() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let mut lists = default_builtin_lists();
        let matcher = CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());
        let finland_relay: IpAddr = "35.217.14.88".parse().unwrap();

        for port in [19294u16, 19310, 19344, 50000, 50042, 50100] {
            let dec = matcher.evaluate(None, finland_relay, port, true);
            match dec {
                MatchDecision::Desync {
                    config,
                    matched_list,
                } => {
                    assert!(matched_list.contains("Discord"), "port={port}");
                    assert!(config.udp_fake, "port={port}");
                    assert_eq!(config.udp_fake_ttl, 3, "port={port} must use safe TTL=3");
                    assert!(config.explicit_udp_fake_ttl, "port={port}");
                }
                other => panic!("Expected Discord UDP Desync on port {port}, got {other:?}"),
            }
        }

        // Произвольный игровой UDP-порт (3074) вне диапазонов списка идёт напрямую
        let d_other = matcher.evaluate(None, finland_relay, 3074, true);
        assert!(matches!(d_other, MatchDecision::Direct { .. }));

        // Пользовательская переопределённая настройка UDP TTL=4 прямо в списке Discord
        if let Some(disc) = lists.iter_mut().find(|l| l.id == "discord") {
            disc.udp_fake_ttl = 4;
        }
        let matcher4 = CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());
        if let MatchDecision::Desync { config, .. } =
            matcher4.evaluate(None, finland_relay, 50025, true)
        {
            assert_eq!(config.udp_fake_ttl, 4);
            assert!(config.explicit_udp_fake_ttl);
        } else {
            panic!("Expected Desync with UDP TTL=4");
        }
    }

    #[test]
    fn test_lists_override_game_bypass_for_cloudfront_cdn() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let mut lists = default_builtin_lists();
        lists.insert(
            0,
            ListProfile {
                id: "custom_cdn".to_string(),
                name: "CloudFront Patch CDN".to_string(),
                description: "CDN обновлений".to_string(),
                builtin: false,
                enabled: true,
                strategy: ListStrategy::Auto,
                block_quic: true,
                udp_fake: false,
                udp_ports: String::new(),
                udp_fake_ttl: 0,
                entries: vec!["cloudfront.net".to_string()],
            },
        );

        // 1. По умолчанию (lists_override_game_bypass = true):
        // cod.exe -> d2cyf1jgpkmugk.cloudfront.net получает десинк по доменному списку,
        // но авторизация demonware.net и игровые UDP-пакеты cod.exe идут строго напрямую!
        let matcher_on =
            CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());
        let d_patch = matcher_on.evaluate_with_app(
            Some("d2cyf1jgpkmugk.cloudfront.net"),
            "18.165.83.42".parse().unwrap(),
            443,
            false,
            Some("cod.exe"),
        );
        assert!(matches!(d_patch, MatchDecision::Desync { .. }));

        let d_auth = matcher_on.evaluate_with_app(
            Some("prod.umbrella.demonware.net"),
            "185.34.107.129".parse().unwrap(),
            443,
            false,
            Some("cod.exe"),
        );
        assert!(matches!(d_auth, MatchDecision::Direct { .. }));

        let d_udp_voice_range = matcher_on.evaluate_with_app(
            None,
            "185.34.107.129".parse().unwrap(),
            50010,
            true,
            Some("cod.exe"),
        );
        assert!(
            matches!(d_udp_voice_range, MatchDecision::Direct { .. }),
            "port-only UDP rules must never hijack protected game UDP traffic"
        );

        // 2. При отключении переключателя (lists_override_game_bypass = false):
        // весь трафик cod.exe идёт напрямую, игнорируя доменные списки.
        let matcher_off = matcher_on.with_lists_override_game_bypass(false);
        let d_patch_off = matcher_off.evaluate_with_app(
            Some("d2cyf1jgpkmugk.cloudfront.net"),
            "18.165.83.42".parse().unwrap(),
            443,
            false,
            Some("cod.exe"),
        );
        assert!(matches!(d_patch_off, MatchDecision::Direct { .. }));
    }

    #[test]
    fn tdd_youtube_default_allows_quic_udp443_with_udp_fake() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let mut lists = default_builtin_lists();
        let yt = lists
            .iter()
            .find(|l| l.id == "youtube")
            .expect("youtube builtin list");
        assert!(
            !yt.block_quic,
            "YouTube builtin default must have block_quic = false so HTTP/3 works"
        );
        assert!(yt.udp_fake, "YouTube builtin default must enable udp_fake");

        let matcher = CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());
        let d_quic = matcher.evaluate(
            Some("rr1---sn-abc.googlevideo.com"),
            "142.250.74.110".parse().unwrap(),
            443,
            true,
        );
        match d_quic {
            MatchDecision::Desync {
                config,
                matched_list,
            } => {
                assert!(matched_list.contains("YouTube"));
                assert!(!config.block_quic);
                assert!(config.udp_fake);
            }
            other => panic!("Expected Desync for YouTube UDP/443, got {other:?}"),
        }

        // Explicit user opt-in block_quic = true must still block QUIC UDP/443
        if let Some(yt_mut) = lists.iter_mut().find(|l| l.id == "youtube") {
            yt_mut.block_quic = true;
        }
        let matcher_blocked =
            CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());
        let d_blocked = matcher_blocked.evaluate(
            Some("rr1---sn-abc.googlevideo.com"),
            "142.250.74.110".parse().unwrap(),
            443,
            true,
        );
        assert!(matches!(d_blocked, MatchDecision::Block { .. }));
    }

    #[test]
    fn tdd_missing_custom_profile_falls_back_to_auto_never_block_or_poisoned_global() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let mut poisoned_global = DesyncConfig::from_preset(DesyncPreset::None);
        poisoned_global.enabled = false;
        poisoned_global.auto = false;
        poisoned_global.block_quic = true;

        // 1. Missing profile on a list rule
        let mut lists = default_builtin_lists();
        if let Some(yt) = lists.iter_mut().find(|l| l.id == "youtube") {
            yt.strategy = ListStrategy::CustomProfile("missing_list_prof".to_string());
        }
        let mut app_strats = std::collections::BTreeMap::new();
        app_strats.insert(
            "customapp.exe".to_string(),
            "profile:missing_app_prof".to_string(),
        );

        let matcher = CompiledMatcher::build_full(
            &lists,
            ListStrategy::CustomProfile("missing_default_prof".to_string()),
            poisoned_global,
            AppFilterMode::All,
            Vec::new(),
            true,
            String::new(),
            &app_strats,
            &std::collections::BTreeMap::new(),
        );

        for is_udp in [false, true] {
            let dec = matcher.evaluate(
                Some("www.youtube.com"),
                "142.250.74.110".parse().unwrap(),
                443,
                is_udp,
            );
            match dec {
                MatchDecision::Desync { config, .. } => {
                    assert!(config.enabled, "is_udp={is_udp}");
                    assert!(config.auto, "missing list profile must fall back to Auto");
                    assert!(
                        !config.block_quic,
                        "missing list profile must not inherit poisoned block_quic"
                    );
                }
                other => panic!(
                    "Expected Auto Desync fallback for missing list profile (is_udp={is_udp}), got {other:?}"
                ),
            }
        }

        // 2. Missing profile on per-app strategy
        let d_app = matcher.evaluate_with_app(
            Some("example.org"),
            "93.184.216.34".parse().unwrap(),
            443,
            false,
            Some("customapp.exe"),
        );
        match d_app {
            MatchDecision::Desync { config, .. } => {
                assert!(config.enabled);
                assert!(config.auto, "missing app profile must fall back to Auto");
            }
            other => panic!("Expected Auto Desync fallback for missing app profile, got {other:?}"),
        }

        // 3. Missing profile on default_strategy: TCP/UDP 443 -> Auto Desync, non-443 UDP -> Direct
        let d_def_tcp = matcher.evaluate(
            Some("unknown-domain.example.net"),
            "93.184.216.34".parse().unwrap(),
            443,
            false,
        );
        match d_def_tcp {
            MatchDecision::Desync { config, .. } => {
                assert!(config.enabled);
                assert!(
                    config.auto,
                    "missing default_strategy profile must fall back to Auto"
                );
            }
            other => {
                panic!("Expected Auto Desync fallback for missing default profile, got {other:?}")
            }
        }

        let d_def_quic = matcher.evaluate(
            Some("unknown-domain.example.net"),
            "93.184.216.34".parse().unwrap(),
            443,
            true,
        );
        assert!(
            matches!(d_def_quic, MatchDecision::Desync { .. }),
            "missing default_strategy profile must not Block UDP/443: {d_def_quic:?}"
        );

        let d_def_udp_game = matcher.evaluate(None, "93.184.216.34".parse().unwrap(), 30092, true);
        assert!(
            matches!(d_def_udp_game, MatchDecision::Direct { .. }),
            "missing default_strategy profile must not bypass non-443 UDP guard: {d_def_udp_game:?}"
        );
    }

    #[test]
    fn tdd_discord_media_alternative_cloudflare_ports_tcp() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let lists = default_builtin_lists();
        let matcher = CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());

        for port in [443u16, 2053, 2083, 2087, 2096, 8443] {
            for (host, ip) in [
                ("cdn.discord.media", "162.159.135.232"),
                ("media.discordapp.net", "104.16.10.1"),
            ] {
                let dec = matcher.evaluate(Some(host), ip.parse().unwrap(), port, false);
                match dec {
                    MatchDecision::Desync {
                        config,
                        matched_list,
                    } => {
                        assert!(matched_list.contains("Discord"), "{host}:{port}");
                        assert!(config.enabled, "{host}:{port}");
                    }
                    other => {
                        panic!("Expected Discord TCP Desync for {host}:{port}, got {other:?}")
                    }
                }
            }
        }
    }

    #[test]
    fn tdd_discord_voice_subnets_strict_udp_port_isolation_from_games_and_tcp() {
        let _dns_ov_guard = test_dns_override_lock().blocking_lock();
        let lists = default_builtin_lists();
        let matcher = CompiledMatcher::build(&lists, ListStrategy::Auto, DesyncConfig::default());
        let cf_voice_ip: IpAddr = "104.16.50.10".parse().unwrap();
        let gcp_voice_ip: IpAddr = "35.217.14.88".parse().unwrap();
        let non_discord_ip: IpAddr = "8.8.8.8".parse().unwrap();
        let snoop_voice_ip: IpAddr = "66.22.196.10".parse().unwrap();
        record_dns_mapping(snoop_voice_ip, "rotterdam999.discord.media");

        // 1. Both Discord Voice subnets (104.16.0.0/12, 35.217.0.0/16) on Voice UDP ports -> Desync TTL=3
        for ip in [cf_voice_ip, gcp_voice_ip] {
            for port in [19294u16, 19310, 19344, 50000, 50055, 50100] {
                let dec = matcher.evaluate(None, ip, port, true);
                match dec {
                    MatchDecision::Desync {
                        config,
                        matched_list,
                    } => {
                        assert!(matched_list.contains("Discord"), "{ip}:{port}");
                        assert!(config.udp_fake, "{ip}:{port}");
                        assert_eq!(config.udp_fake_ttl, 3, "{ip}:{port}");
                        assert!(config.explicit_udp_fake_ttl, "{ip}:{port}");
                    }
                    other => panic!("Expected Discord UDP Desync for {ip}:{port}, got {other:?}"),
                }
            }
        }

        // 2. Arbitrary non-Discord IP on Discord voice port range must NOT match Discord
        for port in [19300u16, 50010] {
            let dec = matcher.evaluate(None, non_discord_ip, port, true);
            assert!(
                matches!(dec, MatchDecision::Direct { .. }),
                "non-Discord IP {non_discord_ip}:{port} must stay Direct, got {dec:?}"
            );
        }

        // 3. Game UDP port 30092 (Call of Duty / Activision) must NEVER receive Discord UDP fakes
        for ip in [cf_voice_ip, gcp_voice_ip, snoop_voice_ip] {
            for app in [None, Some("cod.exe")] {
                let dec = matcher.evaluate_with_app(None, ip, 30092, true, app);
                assert!(
                    matches!(dec, MatchDecision::Direct { .. }),
                    "game UDP {ip}:30092 (app={app:?}) must be Direct, got {dec:?}"
                );
            }
        }
        let cod_voice_range =
            matcher.evaluate_with_app(None, cf_voice_ip, 50010, true, Some("cod.exe"));
        assert!(
            matches!(cod_voice_range, MatchDecision::Direct { .. }),
            "protected game process UDP must never be hijacked by subnet rule: {cod_voice_range:?}"
        );

        // 4. TCP/443 to 104.16.0.0/12 (Cloudflare) must NOT be hijacked by Discord ahead of AI/RU lists
        let d_chatgpt = matcher.evaluate(Some("chatgpt.com"), cf_voice_ip, 443, false);
        match d_chatgpt {
            MatchDecision::Desync { matched_list, .. } => {
                assert!(
                    !matched_list.contains("Discord"),
                    "chatgpt.com over 104.16.x.x TCP must not match Discord: {matched_list}"
                );
            }
            other => panic!("Expected AI Desync for chatgpt.com, got {other:?}"),
        }
        let d_ru = matcher.evaluate(Some("gosuslugi.ru"), cf_voice_ip, 443, false);
        assert!(
            matches!(d_ru, MatchDecision::Direct { .. }),
            "gosuslugi.ru over 104.16.x.x TCP must stay Direct, got {d_ru:?}"
        );
    }
}
