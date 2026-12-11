//! User-owned network configuration shared with the elevated DNS worker.
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DohProvider {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub bootstrap: Vec<IpAddr>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UdpProvider {
    pub name: String,
    pub addresses: Vec<std::net::Ipv4Addr>,
}

fn default_check_updates() -> bool {
    true
}

fn is_default_check_updates(value: &bool) -> bool {
    *value
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    // Read the marker used by early development builds. Files written by this
    // version use the v2.5.0 schema so the previous binary can read them.
    #[serde(default, skip_serializing)]
    pub provider_defaults_version: u8,
    pub doh: Vec<DohProvider>,
    pub extra_udp: Vec<UdpProvider>,
    pub disabled_providers: Vec<String>,
    pub provider_order: Vec<String>,
    pub watch_region_errors: bool,
    pub log_roots: Vec<PathBuf>,
    #[serde(
        default = "default_check_updates",
        skip_serializing_if = "is_default_check_updates"
    )]
    pub check_updates: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            provider_defaults_version: 3,
            // HTTPS hostname verification still applies to every bootstrap IP.
            // Keep these in sync with the current A records of the default DoH
            // endpoints; stale bootstrap IPs delay failover until system DNS fallback.
            doh: vec![
                DohProvider {
                    name: "pereval.top".into(),
                    url: "https://free.pereval.top/dns-query".into(),
                    bootstrap: vec!["153.80.200.170".parse().unwrap()],
                },
                DohProvider {
                    name: "magicdns.ru".into(),
                    url: "https://dns.magicdns.ru/dns-query".into(),
                    bootstrap: vec![
                        "217.144.190.216".parse().unwrap(),
                        "109.120.187.249".parse().unwrap(),
                    ],
                },
            ],
            extra_udp: vec![],
            disabled_providers: vec![],
            provider_order: vec![],
            watch_region_errors: true,
            log_roots: user_log_roots(),
            check_updates: true,
        }
    }
}

fn user_root() -> PathBuf {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::system::env::expand_env_vars("%USERPROFILE%"));
    #[cfg(not(windows))]
    let base = crate::system::env::expand_env_vars("~").join(if cfg!(target_os = "macos") {
        "Library/Application Support"
    } else {
        ".config"
    });
    base.join("AntigravityBypass").join("network")
}

fn is_forwarder_process() -> bool {
    crate::system::env::args().any(|arg| arg == crate::system::service::FORWARDER_FLAG)
}

fn user_log_roots() -> Vec<PathBuf> {
    if is_forwarder_process() {
        return context()
            .map(|c| c.log_roots.into_iter().filter(|p| p.is_absolute()).collect())
            .unwrap_or_default();
    }
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    #[cfg(not(windows))]
    let base = Some(
        crate::system::env::expand_env_vars("~").join(if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else {
            ".config"
        }),
    )
    .filter(|p| p.is_absolute());
    base.into_iter()
        .flat_map(|base| {
            ["Antigravity", "Antigravity IDE", "Google Antigravity"]
                .map(|product| base.join(product).join("logs"))
        })
        .chain(cli_log_root())
        .filter(|p| p.is_absolute())
        .collect()
}

/// Antigravity CLI writes `cli-*.log` here, including region errors such as
/// `FAILED_PRECONDITION … User location is not supported` (#50, #52).
fn cli_log_root_from_home(home: PathBuf) -> Option<PathBuf> {
    if !home.is_absolute() {
        return None;
    }
    let text = home.to_string_lossy();
    if text == "~" || text.starts_with("~/") || text.contains("%USERPROFILE%") {
        return None;
    }
    let root = home.join(".gemini").join("antigravity-cli").join("log");
    root.is_absolute().then_some(root)
}

fn cli_log_root() -> Option<PathBuf> {
    if is_forwarder_process() {
        return None;
    }
    #[cfg(windows)]
    let home = crate::system::env::expand_env_vars("%USERPROFILE%");
    #[cfg(not(windows))]
    let home = crate::system::env::expand_env_vars("~");
    cli_log_root_from_home(home)
}

/// Configurations saved before the CLI log root existed list exactly the old
/// stock roots: extend those, keep any list the user changed.
fn upgrade_log_roots(roots: &mut Vec<PathBuf>, stock: &[PathBuf], added: &Path) {
    if !added.is_absolute() {
        return;
    }
    let legacy: Vec<_> = stock.iter().filter(|root| *root != added).collect();
    if !roots.iter().any(|root| root == added)
        && roots.len() == legacy.len()
        && roots.iter().zip(&legacy).all(|(root, old)| root == *old)
    {
        roots.push(added.to_path_buf());
    }
}

pub(super) fn context_path() -> PathBuf {
    super::relay::log_dir().join("network-user.json")
}

#[derive(Serialize, Deserialize)]
struct Context {
    directory: PathBuf,
    log_roots: Vec<PathBuf>,
}
fn context() -> Option<Context> {
    serde_json::from_slice(&fs::read(context_path()).ok()?).ok()
}

pub fn directory() -> PathBuf {
    if is_forwarder_process() {
        if let Some(c) = context() {
            if c.directory.is_absolute() {
                return c.directory;
            }
        }
    }
    user_root()
}

pub fn path() -> PathBuf {
    directory().join("network.json")
}

pub fn ensure_directory() -> Result<(), String> {
    let dir = directory();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        // An elevated launch must not leave the user's network state owned by root.
        if let Some(owner) = dir
            .ancestors()
            .skip(1)
            .filter_map(|p| fs::metadata(p).ok())
            .find(|m| m.uid() != 0)
        {
            for path in [dir.parent().unwrap(), &dir] {
                let file = fs::File::open(path).map_err(|e| e.to_string())?;
                let meta = file.metadata().map_err(|e| e.to_string())?;
                if (meta.uid(), meta.gid()) != (owner.uid(), owner.gid())
                    && unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) } != 0
                {
                    return Err(std::io::Error::last_os_error().to_string());
                }
            }
        }
    }
    Ok(())
}

pub fn inherit_directory_owner(path: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        let owner = fs::metadata(path.parent().ok_or("Нет каталога состояния")?)
            .map_err(|e| e.to_string())?;
        let file = fs::File::open(path).map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if (meta.uid(), meta.gid()) != (owner.uid(), owner.gid())
            && unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) } != 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub fn prepare_user() -> Result<(), String> {
    let config = load()?;
    ensure_directory()?;
    if !path().exists() {
        crate::system::fs_utils::robust_write_file(
            &path(),
            &serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?,
        )?;
        inherit_directory_owner(&path())?;
    }
    Ok(())
}

pub fn load() -> Result<Config, String> {
    match fs::read(path()) {
        Ok(bytes) => decode(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let defaults = Config::default();
            validate(&defaults)?;
            Ok(defaults)
        }
        Err(e) => Err(format!("network.json: {e}")),
    }
}

fn decode(bytes: &[u8]) -> Result<Config, String> {
    let mut config = serde_json::from_slice(bytes).map_err(|e| format!("network.json: {e}"))?;
    upgrade_builtin_defaults(&mut config);
    validate(&config)?;
    Ok(config)
}

pub(super) fn keep_downgrade_compatible() -> Result<(), String> {
    let path = path();
    let original = fs::read(&path).map_err(|e| format!("network.json: {e}"))?;
    if let Some(compatible) = without_dev_marker(&original)? {
        crate::system::fs_utils::guarded_write_file(&path, Some(&original), Some(&compatible))?;
    }
    Ok(())
}

fn without_dev_marker(bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut raw: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("network.json: {e}"))?;
    let Some(fields) = raw.as_object_mut() else {
        return Err("network.json: ожидался JSON-объект".into());
    };
    if fields.remove("provider_defaults_version").is_none() {
        return Ok(None);
    }

    let before = decode(bytes)?;
    let mut compatible = serde_json::to_vec_pretty(&raw).map_err(|e| e.to_string())?;
    if decode(&compatible)?.doh != before.doh {
        // Record the already selected DoH list in provider_order so removing
        // provider_defaults_version preserves legacy 1- or 2-entry dev choices.
        let order: Vec<&str> = before.doh.iter().map(|p| p.name.as_str()).collect();
        if !order.is_empty() {
            raw["provider_order"] = serde_json::json!(order);
            compatible = serde_json::to_vec_pretty(&raw).map_err(|e| e.to_string())?;
        }
    }
    Ok(Some(compatible))
}

fn is_legacy_stock_dns_ai(provider: &DohProvider) -> bool {
    use std::net::Ipv4Addr;
    const V2_3: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(192, 144, 59, 14)),
        IpAddr::V4(Ipv4Addr::new(186, 246, 49, 127)),
    ];
    const V2_4: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(192, 144, 59, 14)),
        IpAddr::V4(Ipv4Addr::new(186, 246, 49, 127)),
        IpAddr::V4(Ipv4Addr::new(94, 232, 43, 149)),
    ];
    const V2_5: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(45, 151, 102, 219)),
        IpAddr::V4(Ipv4Addr::new(194, 87, 196, 13)),
    ];
    provider.name == "dns-ai.ru"
        && provider.url == "https://dns.dns-ai.ru/dns-query"
        && [V2_3, V2_4, V2_5].contains(&provider.bootstrap.as_slice())
}

fn is_legacy_stock_geohide_eu(provider: &DohProvider) -> bool {
    use std::net::Ipv4Addr;
    const V2_5: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(217, 60, 245, 219)),
        IpAddr::V4(Ipv4Addr::new(217, 60, 245, 233)),
    ];
    provider.name == "eu.geohide.ru"
        && provider.url == super::provider::GEOHIDE_EU_DOH
        && provider.bootstrap.as_slice() == V2_5
}

fn is_legacy_stock_doh_pool(doh: &[DohProvider]) -> bool {
    match doh {
        [first] => is_legacy_stock_dns_ai(first),
        [first, second] => is_legacy_stock_dns_ai(first) && is_legacy_stock_geohide_eu(second),
        _ => false,
    }
}

// Old network.json files contain the previous defaults explicitly. Upgrade only
// unmodified legacy stock pools; custom endpoints/address lists remain user-owned.
fn upgrade_builtin_defaults(config: &mut Config) {
    let forwarder = is_forwarder_process();
    let defaults = Config::default();
    upgrade_builtin_defaults_with(config, &defaults, forwarder, cli_log_root().as_deref());
}

fn upgrade_builtin_defaults_with(
    config: &mut Config,
    defaults: &Config,
    forwarder: bool,
    cli_root: Option<&Path>,
) {
    // Elevated systemd/launchd/SYSTEM workers run without the initiating user's
    // HOME/SUDO_UID; never mutate user log_roots in forwarder mode (#73, #75, #94, #103).
    if !forwarder {
        if let Some(cli) = cli_root {
            upgrade_log_roots(&mut config.log_roots, &defaults.log_roots, cli);
        }
    }
    for retired in ["xbox-dns.ru", "comss.one"] {
        forget_retired_provider(config, retired);
    }
    if config.provider_defaults_version < defaults.provider_defaults_version {
        // Only migrate unmodified v1/v2 stock pools. Explicit UDP-only, exclusions,
        // custom endpoints/bootstraps and ordered configurations keep their choices.
        if is_legacy_stock_doh_pool(&config.doh)
            && config.extra_udp.is_empty()
            && config.disabled_providers.is_empty()
            && config.provider_order.is_empty()
        {
            config.doh = defaults.doh.clone();
        }
        config.provider_defaults_version = defaults.provider_defaults_version;
    }
    // Keep explicit exclusions/ordering relevant to the stock-pool migration above,
    // then discard dangling references to retired built-in providers (preserving custom definitions).
    for retired in ["geohide.ru", "dns-ai.ru", "eu.geohide.ru"] {
        forget_retired_provider(config, retired);
    }
}

fn forget_retired_provider(config: &mut Config, name: &str) {
    let custom = config.extra_udp.iter().any(|p| p.name == name)
        || config.doh.iter().any(|p| p.name == name);
    if !custom {
        config
            .disabled_providers
            .retain(|provider| provider != name);
        config.provider_order.retain(|provider| provider != name);
    }
}

pub fn validate(config: &Config) -> Result<(), String> {
    if config.doh.len() > 8 || config.extra_udp.len() > 8 || config.log_roots.len() > 16 {
        return Err("Слишком много провайдеров/каталогов в network.json".into());
    }
    if config.doh.is_empty() && config.extra_udp.is_empty() {
        return Err("В network.json не осталось DNS-серверов. Для DoH удалите пустое поле doh. Для UDP добавьте серверы в extra_udp".into());
    }
    let mut names = std::collections::HashSet::new();
    for provider in &config.extra_udp {
        if provider.addresses.is_empty()
            || provider.addresses.len() > 8
            || provider.name.is_empty()
            || provider.name.len() > 64
            || provider.name.chars().any(char::is_control)
            || !names.insert(provider.name.as_str())
        {
            return Err("Некорректный UDP-провайдер в network.json".into());
        }
    }
    for provider in &config.doh {
        let url = reqwest::Url::parse(&provider.url).map_err(|e| e.to_string())?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || provider.bootstrap.len() > 8
            || provider.name.is_empty()
            || provider.name.len() > 64
            || provider.name.chars().any(char::is_control)
            || !names.insert(provider.name.as_str())
        {
            return Err("DoH: нужны уникальное имя и HTTPS URL без пароля/фрагмента".into());
        }
    }
    if config.log_roots.iter().any(|p| !p.is_absolute()) {
        return Err("Каталоги журналов должны быть абсолютными".into());
    }
    for list in [&config.disabled_providers, &config.provider_order] {
        let mut seen = std::collections::HashSet::new();
        if list
            .iter()
            .any(|name| !names.contains(name.as_str()) || !seen.insert(name))
        {
            return Err(
                "Порядок/отключение DNS: неизвестное или повторяющееся имя провайдера".into(),
            );
        }
    }
    if config.disabled_providers.len() == names.len() {
        return Err("Нужен хотя бы один включённый DNS-провайдер. Проверьте doh, extra_udp и disabled_providers в network.json".into());
    }
    Ok(())
}

/// Called before installing the SYSTEM/launchd worker, in the initiating user's context.
pub fn prepare_service() -> Result<(), String> {
    prepare_user()?;
    let dir = directory();
    fs::create_dir_all(super::relay::log_dir()).map_err(|e| e.to_string())?;
    let context = Context {
        directory: dir,
        log_roots: user_log_roots(),
    };
    crate::system::fs_utils::robust_write_file(
        &context_path(),
        &serde_json::to_vec(&context).map_err(|e| e.to_string())?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stock_dns_ai(bootstrap: &[&str]) -> DohProvider {
        DohProvider {
            name: "dns-ai.ru".into(),
            url: "https://dns.dns-ai.ru/dns-query".into(),
            bootstrap: bootstrap.iter().map(|ip| ip.parse().unwrap()).collect(),
        }
    }

    fn stock_geohide_eu() -> DohProvider {
        DohProvider {
            name: "eu.geohide.ru".into(),
            url: super::super::provider::GEOHIDE_EU_DOH.into(),
            bootstrap: vec![
                "217.60.245.219".parse().unwrap(),
                "217.60.245.233".parse().unwrap(),
            ],
        }
    }

    #[test]
    fn generated_config_reads_in_both_new_and_public_schemas() {
        // v2.5.0 accepts only these fields in network.json.
        #[derive(Deserialize, Serialize)]
        #[serde(deny_unknown_fields)]
        struct PublicConfig {
            doh: Vec<DohProvider>,
            extra_udp: Vec<UdpProvider>,
            disabled_providers: Vec<String>,
            provider_order: Vec<String>,
            watch_region_errors: bool,
            log_roots: Vec<PathBuf>,
        }

        let defaults = Config::default();
        assert_eq!(defaults.provider_defaults_version, 3);
        assert_eq!(
            defaults.doh.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["pereval.top", "magicdns.ru"]
        );
        let public: PublicConfig =
            serde_json::from_value(serde_json::to_value(&defaults).unwrap()).unwrap();
        assert_eq!(public.doh, defaults.doh);

        // User keeping only [pereval.top] on disk (no provider_defaults_version) is preserved.
        let mut pereval_only = PublicConfig {
            doh: defaults.doh[..1].to_vec(),
            extra_udp: vec![],
            disabled_providers: vec![],
            provider_order: vec![],
            watch_region_errors: true,
            log_roots: defaults.log_roots.clone(),
        };
        let mut kept: Config =
            serde_json::from_value(serde_json::to_value(&pereval_only).unwrap()).unwrap();
        upgrade_builtin_defaults(&mut kept);
        validate(&kept).unwrap();
        assert_eq!(kept.doh, defaults.doh[..1]);

        // Real v1 stock [dns-ai.ru] and v2/v3.1.0 stock [dns-ai.ru, eu.geohide.ru] upgrade to v3.
        for legacy_doh in [
            vec![stock_dns_ai(&["45.151.102.219", "194.87.196.13"])],
            vec![
                stock_dns_ai(&["45.151.102.219", "194.87.196.13"]),
                stock_geohide_eu(),
            ],
        ] {
            pereval_only.doh = legacy_doh;
            let mut migrated: Config =
                serde_json::from_value(serde_json::to_value(&pereval_only).unwrap()).unwrap();
            assert_eq!(migrated.provider_defaults_version, 0);
            upgrade_builtin_defaults(&mut migrated);
            validate(&migrated).unwrap();
            assert_eq!(migrated.doh, defaults.doh);
            serde_json::from_slice::<PublicConfig>(&serde_json::to_vec(&migrated).unwrap())
                .unwrap();

            // Early dev file with provider_defaults_version = 3 preserves 1- or 2-entry choice
            // when stripped for v2.5.0 schema compatibility.
            let mut early_dev = serde_json::to_value(&pereval_only).unwrap();
            early_dev["provider_defaults_version"] = 3.into();
            let compatible = without_dev_marker(&serde_json::to_vec(&early_dev).unwrap())
                .unwrap()
                .unwrap();
            let restored: PublicConfig = serde_json::from_slice(&compatible).unwrap();
            assert_eq!(restored.doh, pereval_only.doh);
            assert_eq!(decode(&compatible).unwrap().doh, pereval_only.doh);
            assert!(without_dev_marker(&compatible).unwrap().is_none());
        }
    }

    #[test]
    fn without_dev_marker_handles_v3_missing_doh_and_empty_doh_safely() {
        // Missing "doh" with dev marker: must not panic or write provider_order: [""].
        let missing_doh = br#"{"provider_defaults_version": 3}"#;
        let compatible = without_dev_marker(missing_doh).unwrap().unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&compatible).unwrap();
        assert!(raw.get("provider_defaults_version").is_none());
        assert!(raw.get("provider_order").is_none());
        assert_eq!(decode(&compatible).unwrap().doh, Config::default().doh);

        // Empty "doh": [] with UDP provider: must not panic or write provider_order: [""].
        let empty_doh_udp = serde_json::to_vec(&serde_json::json!({
            "provider_defaults_version": 3,
            "doh": [],
            "extra_udp": [{"name": "my-udp", "addresses": ["192.0.2.53"]}]
        }))
        .unwrap();
        let compatible = without_dev_marker(&empty_doh_udp).unwrap().unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&compatible).unwrap();
        assert!(raw.get("provider_defaults_version").is_none());
        assert!(raw.get("provider_order").is_none());
        let decoded = decode(&compatible).unwrap();
        assert!(decoded.doh.is_empty());
        assert_eq!(decoded.extra_udp.len(), 1);

        // Empty "doh": [] with no UDP provider returns validation error instead of panicking.
        let empty_invalid = br#"{"provider_defaults_version": 3, "doh": []}"#;
        assert!(without_dev_marker(empty_invalid).is_err());

        // v3 defaults with dev marker strip cleanly without synthetic provider_order.
        let mut v3_dev = serde_json::to_value(Config::default()).unwrap();
        v3_dev["provider_defaults_version"] = 3.into();
        let compatible = without_dev_marker(&serde_json::to_vec(&v3_dev).unwrap())
            .unwrap()
            .unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&compatible).unwrap();
        assert!(raw.get("provider_defaults_version").is_none());
        assert_eq!(raw["provider_order"], serde_json::json!([]));
        assert_eq!(decode(&compatible).unwrap().doh, Config::default().doh);
    }

    #[test]
    fn old_provider_settings_upgrade_without_resetting_user_choices() {
        let historical_dns_ai = [
            serde_json::json!(["192.144.59.14", "186.246.49.127"]),
            serde_json::json!(["192.144.59.14", "186.246.49.127", "94.232.43.149"]),
            serde_json::json!(["45.151.102.219", "194.87.196.13"]),
        ];
        // Both real v1 stock ([dns-ai.ru]) and real v2/v3.1.0 stock ([dns-ai.ru, eu.geohide.ru])
        // with any of the 3 shipped dns-ai.ru bootstraps upgrade cleanly to v3 defaults.
        for previous in &historical_dns_ai {
            for include_geohide_eu in [false, true] {
                let mut doh = vec![serde_json::json!({
                    "name": "dns-ai.ru",
                    "url": "https://dns.dns-ai.ru/dns-query",
                    "bootstrap": previous
                })];
                if include_geohide_eu {
                    doh.push(serde_json::json!({
                        "name": "eu.geohide.ru",
                        "url": super::super::provider::GEOHIDE_EU_DOH,
                        "bootstrap": ["217.60.245.219", "217.60.245.233"]
                    }));
                }
                let mut config: Config = serde_json::from_value(serde_json::json!({
                    "doh": doh,
                    "provider_order": ["xbox-dns.ru", "comss.one"],
                    "disabled_providers": ["xbox-dns.ru", "comss.one"],
                    "watch_region_errors": false
                }))
                .unwrap();
                assert_eq!(config.provider_defaults_version, 0);
                upgrade_builtin_defaults(&mut config);
                assert_eq!(config.doh, Config::default().doh);
                assert!(!config.watch_region_errors);
                assert!(config.provider_order.is_empty());
                assert!(config.disabled_providers.is_empty());
                assert!(validate(&config).is_ok());

                // Idempotent on second upgrade and after JSON round-trip (no version field on disk).
                let upgraded_json = serde_json::to_vec(&config).unwrap();
                let upgraded_value = serde_json::to_value(&config).unwrap();
                upgrade_builtin_defaults(&mut config);
                assert_eq!(upgraded_value, serde_json::to_value(&config).unwrap());
                assert_eq!(decode(&upgraded_json).unwrap().doh, Config::default().doh);
            }
        }

        // Pool ordering after upgrade puts pereval.top first, magicdns.ru second,
        // and respects explicit provider_order.
        let mut config: Config = serde_json::from_value(serde_json::json!({
            "doh": [
                {"name": "dns-ai.ru", "url": "https://dns.dns-ai.ru/dns-query", "bootstrap": ["45.151.102.219", "194.87.196.13"]},
                {"name": "eu.geohide.ru", "url": super::super::provider::GEOHIDE_EU_DOH, "bootstrap": ["217.60.245.219", "217.60.245.233"]}
            ],
            "watch_region_errors": false
        }))
        .unwrap();
        upgrade_builtin_defaults(&mut config);
        assert!(!config.watch_region_errors);
        let pool = super::super::resolver_pool::from_config(&config).unwrap();
        assert_eq!(
            pool.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["pereval.top", "magicdns.ru"]
        );
        config.provider_order = vec!["magicdns.ru".into(), "pereval.top".into()];
        let pool = super::super::resolver_pool::from_config(&config).unwrap();
        assert_eq!(
            pool.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["magicdns.ru", "pereval.top"]
        );
    }

    #[test]
    fn new_doh_only_replaces_unmodified_legacy_stock_pools() {
        for edit in [
            "udp_only",
            "pereval_only",
            "custom_bootstrap_v1",
            "custom_bootstrap_v2",
            "disabled_geohide",
            "ordered_geohide",
            "ordered_legacy_doh",
            "disabled_legacy_doh",
            "custom_udp",
            "current_version",
        ] {
            let mut config = Config {
                provider_defaults_version: 0,
                doh: vec![
                    stock_dns_ai(&["45.151.102.219", "194.87.196.13"]),
                    stock_geohide_eu(),
                ],
                ..Config::default()
            };
            match edit {
                "udp_only" => {
                    config.doh.clear();
                    config.extra_udp.push(UdpProvider {
                        name: "my-udp".into(),
                        addresses: vec!["192.0.2.53".parse().unwrap()],
                    });
                }
                "pereval_only" => {
                    config.doh = vec![Config::default().doh[0].clone()];
                }
                "custom_bootstrap_v1" => {
                    config.doh.truncate(1);
                    config.doh[0].bootstrap.clear();
                }
                "custom_bootstrap_v2" => {
                    config.doh[1].bootstrap = vec!["192.0.2.44".parse().unwrap()];
                }
                "disabled_geohide" => config.disabled_providers.push("geohide.ru".into()),
                "ordered_geohide" => config.provider_order.push("geohide.ru".into()),
                "ordered_legacy_doh" => config.provider_order.push("eu.geohide.ru".into()),
                "disabled_legacy_doh" => config.disabled_providers.push("eu.geohide.ru".into()),
                "custom_udp" => config.extra_udp.push(UdpProvider {
                    name: "custom".into(),
                    addresses: vec!["192.0.2.10".parse().unwrap()],
                }),
                _ => config.provider_defaults_version = 3,
            }
            let before = config.doh.clone();
            upgrade_builtin_defaults(&mut config);
            assert_eq!(config.doh, before, "{edit}");
            validate(&config).unwrap();
        }
    }

    #[test]
    fn dangling_retired_provider_names_are_pruned_from_saved_provider_lists() {
        let mut config = Config {
            disabled_providers: vec![
                "xbox-dns.ru".into(),
                "comss.one".into(),
                "geohide.ru".into(),
                "dns-ai.ru".into(),
                "eu.geohide.ru".into(),
            ],
            provider_order: vec![
                "xbox-dns.ru".into(),
                "comss.one".into(),
                "geohide.ru".into(),
                "dns-ai.ru".into(),
                "eu.geohide.ru".into(),
                "magicdns.ru".into(),
                "pereval.top".into(),
            ],
            ..Config::default()
        };
        upgrade_builtin_defaults(&mut config);
        assert!(config.disabled_providers.is_empty());
        assert_eq!(config.provider_order, ["magicdns.ru", "pereval.top"]);
        let pool = super::super::resolver_pool::from_config(&config).unwrap();
        assert_eq!(
            pool.iter()
                .map(|provider| provider.name.as_str())
                .collect::<Vec<_>>(),
            ["magicdns.ru", "pereval.top"]
        );
    }

    #[test]
    fn old_implicit_udp_only_requires_an_explicit_provider_after_removal() {
        let mut config: Config = serde_json::from_str(r#"{"doh":[]}"#).unwrap();
        upgrade_builtin_defaults(&mut config);
        let error = validate(&config).unwrap_err();
        assert!(error.contains("удалите пустое поле doh"));
        assert!(error.contains("extra_udp"));
        assert!(config.doh.is_empty());
        config.extra_udp.push(UdpProvider {
            name: "custom".into(),
            addresses: vec!["192.0.2.53".parse().unwrap(), "192.0.2.54".parse().unwrap()],
        });
        let pool = super::super::resolver_pool::from_config(&config).unwrap();
        assert_eq!(pool[0].udp_addresses(), config.extra_udp[0].addresses);
    }

    #[test]
    fn retired_provider_names_preserve_explicit_custom_definitions() {
        for name in [
            "xbox-dns.ru",
            "comss.one",
            "geohide.ru",
            "dns-ai.ru",
            "eu.geohide.ru",
        ] {
            for use_doh in [false, true] {
                let mut config = Config::default();
                if use_doh {
                    config.doh.push(DohProvider {
                        name: name.into(),
                        url: "https://resolver.example/dns-query".into(),
                        bootstrap: vec!["192.0.2.10".parse().unwrap()],
                    });
                } else {
                    config.extra_udp.push(UdpProvider {
                        name: name.into(),
                        addresses: vec!["192.0.2.10".parse().unwrap()],
                    });
                }
                config.provider_order = vec![name.into()];
                config.disabled_providers = vec![name.into()];
                let before = serde_json::to_value(&config).unwrap();
                upgrade_builtin_defaults(&mut config);
                assert_eq!(before, serde_json::to_value(&config).unwrap(), "{name} doh={use_doh}");
                assert!(validate(&config).is_ok());
            }
        }
    }

    #[test]
    fn provider_upgrade_keeps_custom_endpoints_and_rejects_unknown_names() {
        let mut config = Config::default();
        config.doh[0].bootstrap = vec!["192.0.2.9".parse().unwrap()];
        config.extra_udp.push(UdpProvider {
            name: "xbox-dns.ru".into(),
            addresses: vec!["192.0.2.10".parse().unwrap()],
        });
        config.disabled_providers = vec!["xbox-dns.ru".into()];
        upgrade_builtin_defaults(&mut config);
        assert_eq!(
            config.doh[0].bootstrap,
            vec!["192.0.2.9".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(config.disabled_providers, ["xbox-dns.ru"]);
        assert!(validate(&config).is_ok());
        config.provider_order = vec!["typo".into()];
        upgrade_builtin_defaults(&mut config);
        assert!(validate(&config).is_err());

        // Custom URL or edited bootstrap on a legacy dns-ai.ru entry is never overwritten.
        let mut custom_legacy = Config {
            provider_defaults_version: 0,
            doh: vec![DohProvider {
                name: "dns-ai.ru".into(),
                url: "https://custom.test/dns-query".into(),
                bootstrap: vec![
                    "192.144.59.14".parse().unwrap(),
                    "186.246.49.127".parse().unwrap(),
                ],
            }],
            ..Config::default()
        };
        let expected = custom_legacy.doh.clone();
        upgrade_builtin_defaults(&mut custom_legacy);
        assert_eq!(custom_legacy.doh, expected);

        let mut extended_bootstrap = Config {
            provider_defaults_version: 0,
            doh: vec![DohProvider {
                name: "dns-ai.ru".into(),
                url: "https://dns.dns-ai.ru/dns-query".into(),
                bootstrap: vec![
                    "192.144.59.14".parse().unwrap(),
                    "186.246.49.127".parse().unwrap(),
                    "94.232.43.149".parse().unwrap(),
                    "192.0.2.7".parse().unwrap(),
                ],
            }],
            ..Config::default()
        };
        upgrade_builtin_defaults(&mut extended_bootstrap);
        assert_eq!(extended_bootstrap.doh.len(), 1);
        assert_eq!(extended_bootstrap.doh[0].bootstrap.len(), 4);
    }

    fn abs_path(unix_like: &str) -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(format!("C:{}", unix_like.replace('/', "\\")))
        }
        #[cfg(not(windows))]
        {
            PathBuf::from(unix_like)
        }
    }

    #[test]
    fn stock_log_roots_gain_the_cli_log_directory_and_custom_lists_are_kept() {
        let stock: Vec<PathBuf> = [
            "/a/Antigravity/logs",
            "/a/Antigravity IDE/logs",
            "/h/cli/log",
        ]
        .map(abs_path)
        .into();
        let cli = abs_path("/h/cli/log");
        let mut old = stock[..2].to_vec();
        upgrade_log_roots(&mut old, &stock, &cli);
        assert_eq!(old, stock);
        upgrade_log_roots(&mut old, &stock, &cli);
        assert_eq!(old, stock, "already upgraded lists are unchanged");
        let mut custom = vec![abs_path("/custom/logs")];
        upgrade_log_roots(&mut custom, &stock, &cli);
        assert_eq!(custom, vec![abs_path("/custom/logs")]);
        let mut empty = Vec::new();
        upgrade_log_roots(&mut empty, &stock, &cli);
        assert!(empty.is_empty(), "an explicitly empty list stays empty");
        assert!(Config::default()
            .log_roots
            .iter()
            .any(|root| root.ends_with("log")
                && root
                    .parent()
                    .is_some_and(|p| p.ends_with("antigravity-cli"))));
    }

    #[test]
    fn upgrade_log_roots_and_cli_log_root_never_add_relative_or_unexpanded_paths() {
        assert_eq!(cli_log_root_from_home(PathBuf::from("~")), None);
        assert_eq!(cli_log_root_from_home(PathBuf::from("~/subdir")), None);
        assert_eq!(
            cli_log_root_from_home(PathBuf::from("%USERPROFILE%")),
            None
        );
        assert_eq!(cli_log_root_from_home(PathBuf::from("relative")), None);

        let home = abs_path("/home/alice");
        assert_eq!(
            cli_log_root_from_home(home.clone()),
            Some(home.join(".gemini").join("antigravity-cli").join("log"))
        );

        let user_roots = vec![
            abs_path("/home/alice/.config/Antigravity/logs"),
            abs_path("/home/alice/.config/Antigravity IDE/logs"),
            abs_path("/home/alice/.config/Google Antigravity/logs"),
            abs_path("/home/alice/.gemini/antigravity-cli/log"),
        ];
        // Simulates systemd running without HOME/SUDO_UID: stock has the 4 user
        // roots from network-user.json while an unexpanded `~` path is passed as added.
        let mut roots = user_roots.clone();
        upgrade_log_roots(
            &mut roots,
            &user_roots,
            Path::new("~/.gemini/antigravity-cli/log"),
        );
        assert_eq!(roots, user_roots);
        upgrade_log_roots(
            &mut roots,
            &user_roots,
            Path::new("%USERPROFILE%\\.gemini\\antigravity-cli\\log"),
        );
        assert_eq!(roots, user_roots);
    }

    #[test]
    fn forwarder_upgrade_skips_log_roots_and_validates_without_home_or_sudo_uid() {
        let user_roots = vec![
            abs_path("/home/alice/.config/Antigravity/logs"),
            abs_path("/home/alice/.config/Antigravity IDE/logs"),
            abs_path("/home/alice/.config/Google Antigravity/logs"),
            abs_path("/home/alice/.gemini/antigravity-cli/log"),
        ];
        let defaults = Config {
            log_roots: user_roots.clone(),
            ..Config::default()
        };
        let mut config = Config {
            log_roots: user_roots.clone(),
            ..Config::default()
        };

        // Even if a service account has a system profile path or an unexpanded ~ path,
        // forwarder mode must never touch config.log_roots and validate() must pass.
        let system_cli = abs_path("/var/root/.gemini/antigravity-cli/log");
        upgrade_builtin_defaults_with(&mut config, &defaults, true, Some(&system_cli));
        assert_eq!(config.log_roots, user_roots);
        assert!(validate(&config).is_ok());

        upgrade_builtin_defaults_with(
            &mut config,
            &defaults,
            true,
            Some(Path::new("~/.gemini/antigravity-cli/log")),
        );
        assert_eq!(config.log_roots, user_roots);
        assert!(validate(&config).is_ok());

        upgrade_builtin_defaults_with(&mut config, &defaults, true, None);
        assert_eq!(config.log_roots, user_roots);
        assert!(validate(&config).is_ok());

        // Non-forwarder with unset HOME (cli_root = None or relative ~) also validates cleanly.
        upgrade_builtin_defaults_with(
            &mut config,
            &defaults,
            false,
            Some(Path::new("~/.gemini/antigravity-cli/log")),
        );
        assert_eq!(config.log_roots, user_roots);
        assert!(validate(&config).is_ok());
    }

    #[test]
    fn config_rejects_plaintext_credentials_duplicates_and_relative_log_roots() {
        let mut c = Config::default();
        assert!(validate(&c).is_ok());
        for bad in [
            "http://resolver.test/dns-query",
            "https://user:secret@resolver.test/dns-query",
        ] {
            c.doh[0].url = bad.into();
            assert!(validate(&c).is_err());
        }
        c = Config::default();
        c.doh.push(c.doh[0].clone());
        assert!(validate(&c).is_err());
        c = Config::default();
        c.log_roots = vec!["relative".into()];
        assert!(validate(&c).is_err());
    }

    #[test]
    fn check_updates_defaults_to_true_and_supports_explicit_opt_out() {
        let defaults = Config::default();
        assert!(defaults.check_updates);
        // Default `true` is omitted during serialization to preserve v2.5.0 schema compatibility.
        let serialized = serde_json::to_value(&defaults).unwrap();
        assert!(serialized.get("check_updates").is_none());

        let parsed_missing: Config = serde_json::from_str(r"{}").unwrap();
        assert!(parsed_missing.check_updates);

        let parsed_disabled: Config = serde_json::from_str(r#"{"check_updates": false}"#).unwrap();
        assert!(!parsed_disabled.check_updates);
        let serialized_disabled = serde_json::to_value(&parsed_disabled).unwrap();
        assert_eq!(serialized_disabled["check_updates"], false);
    }
}
