//! Live `pools.scruple.money` directory poller, decentralization-weighted prepopulation,
//! and active-pool concentration advisories for `scruple-gui`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use scruple::params::Network;
#[cfg(test)]
use scruple::pool::pick_weighted_decentralized_pool_with_unit;
use scruple::pool::{
    canonical_pool_url_key, clamp_pool_pct, fetch_pool_directory_cancellable,
    is_pool_decentralization_recommended, is_unencrypted_remote_pool_url,
    pick_weighted_decentralized_pool, sanitize_pool_display_str, sort_pools_for_decentralization,
    PoolDirectoryEntry, PoolDirectorySnapshot, DEFAULT_POOL_DIRECTORY_URL,
    POOL_DIRECTORY_SHARE_CAUTION_PCT, POOL_DIRECTORY_SHARE_CRITICAL_PCT,
    POOL_DIRECTORY_SHARE_WARNING_PCT,
};

use crate::miner::SavedPoolEntry;
use crate::visualizer::now_unix_secs;

pub(crate) const POOL_DIRECTORY_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PoolRegionFilter {
    #[default]
    Any,
    Us,
    Eu,
    Global,
}

impl PoolRegionFilter {
    pub(crate) fn matches(self, pool: &PoolDirectoryEntry) -> bool {
        match self {
            PoolRegionFilter::Any => true,
            PoolRegionFilter::Us => pool.regions.iter().any(|r| r.eq_ignore_ascii_case("US")),
            PoolRegionFilter::Eu => pool.regions.iter().any(|r| r.eq_ignore_ascii_case("EU")),
            PoolRegionFilter::Global => {
                pool.regions.len() > 1
                    || pool.regions.iter().any(|r| {
                        r.eq_ignore_ascii_case("GLOBAL") || r.eq_ignore_ascii_case("ANYCAST")
                    })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolAdvisorySeverity {
    Caution,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PoolDecentralizationAdvisory {
    pub severity: PoolAdvisorySeverity,
    pub title: String,
    pub message: String,
}

#[derive(Debug, Default)]
pub(crate) struct PoolDirectoryShared {
    pub snapshot: Option<Arc<PoolDirectorySnapshot>>,
    pub last_error: Option<String>,
    pub loading: bool,
    pub last_updated_unix: u64,
    pub generation: u64,
}

/// Resolve the default pool directory URL for a given network and optional CLI override.
///
/// - On `Network::Mainnet`, defaults to `https://pools.scruple.money`.
/// - On `Network::Testnet` and `Network::Devnet`, disabled (`None`) by default so tests
///   and local networks never pull mainnet pools or contact external servers.
/// - Passing `"none"`, `"off"`, or `""` explicitly disables the directory on any network.
pub(crate) fn resolve_pool_directory_url(
    network: Network,
    cli_override: Option<&str>,
) -> Option<String> {
    if let Some(raw) = cli_override {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            return None;
        }
        return Some(trimmed.to_string());
    }
    match network {
        Network::Mainnet => Some(DEFAULT_POOL_DIRECTORY_URL.to_string()),
        Network::Testnet | Network::Devnet => None,
    }
}

/// Spawn a cancellable background thread that fetches `pools.scruple.money/api/v1/pools`.
///
/// Fetches once immediately on startup when `needs_prepopulate` is set (fresh Mainnet install
/// with no `pools.json`), and refreshes every 60s while `Tab::Pool` is open or when `wake` is set.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_pool_directory_poller(
    directory_url: Option<String>,
    network: Network,
    shared: Arc<Mutex<PoolDirectoryShared>>,
    active: Arc<AtomicBool>,
    needs_prepopulate: Arc<AtomicBool>,
    wake: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let Some(url) = directory_url else {
            exited.store(true, Ordering::Release);
            return;
        };

        let mut last_poll: Option<Instant> = None;
        let mut startup_prepop_attempted = false;

        while !stop.load(Ordering::Relaxed) {
            let forced = wake.swap(false, Ordering::AcqRel);
            let prepop_due = !startup_prepop_attempted && needs_prepopulate.load(Ordering::Acquire);
            let tab_due = active.load(Ordering::Acquire)
                && last_poll.is_none_or(|t| t.elapsed() >= POOL_DIRECTORY_REFRESH_INTERVAL);

            if forced || prepop_due || tab_due {
                if prepop_due {
                    startup_prepop_attempted = true;
                }
                {
                    let mut g = shared.lock().unwrap();
                    g.loading = true;
                }

                let res = fetch_pool_directory_cancellable(&url, network, &stop);
                {
                    let mut g = shared.lock().unwrap();
                    g.loading = false;
                    match res {
                        Ok(snap) => {
                            g.snapshot = Some(Arc::new(snap));
                            g.last_error = None;
                            g.last_updated_unix = now_unix_secs();
                            g.generation = g.generation.saturating_add(1);
                        }
                        Err(e) => {
                            g.last_error = Some(sanitize_pool_display_str(&e, 180));
                        }
                    }
                }
                last_poll = Some(Instant::now());
            }

            thread::sleep(Duration::from_millis(200));
        }

        exited.store(true, Ordering::Release);
    })
}

/// Convert a sanitized directory entry into a [`SavedPoolEntry`].
///
/// Always leaves `custom_address` empty so a remote directory can never redirect payouts
/// away from the user's open wallet.
pub(crate) fn directory_entry_to_saved_pool(entry: &PoolDirectoryEntry) -> SavedPoolEntry {
    let worker = {
        let w = sanitize_pool_display_str(&entry.default_worker, 32);
        if w.is_empty() {
            "desktop".to_string()
        } else {
            w
        }
    };
    let name = {
        let n = sanitize_pool_display_str(&entry.name, 40);
        if n.is_empty() {
            "Mining Pool".to_string()
        } else {
            n
        }
    };
    SavedPoolEntry {
        name,
        url: entry.ws_url.clone(),
        worker,
        custom_address: String::new(),
    }
}

fn build_prepopulated_with_picker(
    snapshot: &PoolDirectorySnapshot,
    pick: impl FnOnce(&[PoolDirectoryEntry]) -> Option<PoolDirectoryEntry>,
) -> (Vec<SavedPoolEntry>, Option<PoolDirectoryEntry>) {
    let mut recommended: Vec<PoolDirectoryEntry> = snapshot
        .pools
        .iter()
        .filter(|p| is_pool_decentralization_recommended(p))
        .cloned()
        .collect();
    if recommended.is_empty() {
        return (Vec::new(), None);
    }

    sort_pools_for_decentralization(&mut recommended);
    let picked = pick(&recommended).unwrap_or_else(|| recommended[0].clone());
    let picked_key = canonical_pool_url_key(&picked.ws_url);

    let mut ordered = Vec::with_capacity(recommended.len());
    ordered.push(directory_entry_to_saved_pool(&picked));
    for entry in &recommended {
        if canonical_pool_url_key(&entry.ws_url) != picked_key {
            ordered.push(directory_entry_to_saved_pool(entry));
        }
    }

    (ordered, Some(picked))
}

/// Build the initial prepopulated pool list from a `pools.scruple.money` snapshot.
///
/// Only includes decentralization-recommended pools (online, TLS `wss://`, synced, `<25%` share).
/// Places one inverse-share-weighted selection at index `0` so new `scruple-gui` users are
/// distributed across smaller healthy pools and keep that decentralized default across restarts.
#[cfg(test)]
pub(crate) fn build_prepopulated_saved_pools_with_unit(
    snapshot: &PoolDirectorySnapshot,
    unit_sample: f64,
) -> (Vec<SavedPoolEntry>, Option<PoolDirectoryEntry>) {
    build_prepopulated_with_picker(snapshot, |rec| {
        pick_weighted_decentralized_pool_with_unit(rec, None, unit_sample).cloned()
    })
}

/// Randomly weighted variant of [`build_prepopulated_saved_pools_with_unit`] for runtime prepopulation.
pub(crate) fn build_prepopulated_saved_pools(
    snapshot: &PoolDirectorySnapshot,
) -> (Vec<SavedPoolEntry>, Option<PoolDirectoryEntry>) {
    build_prepopulated_with_picker(snapshot, |rec| {
        pick_weighted_decentralized_pool(rec, None).cloned()
    })
}

/// Merge any missing recommended pools from `snapshot` into `existing` without altering
/// existing saved entries, custom worker names, or custom payout addresses.
pub(crate) fn merge_recommended_saved_pools(
    existing: &[SavedPoolEntry],
    snapshot: &PoolDirectorySnapshot,
) -> (Vec<SavedPoolEntry>, usize) {
    let mut seen: HashSet<String> = existing
        .iter()
        .map(|e| canonical_pool_url_key(&e.url))
        .collect();
    let mut merged = existing.to_vec();
    let mut added = 0usize;

    let mut recommended: Vec<PoolDirectoryEntry> = snapshot
        .pools
        .iter()
        .filter(|p| is_pool_decentralization_recommended(p))
        .cloned()
        .collect();
    sort_pools_for_decentralization(&mut recommended);

    for entry in &recommended {
        let key = canonical_pool_url_key(&entry.ws_url);
        if seen.insert(key) {
            merged.push(directory_entry_to_saved_pool(entry));
            added += 1;
        }
    }

    (merged, added)
}

/// Look up a directory entry matching `url` using canonical URL normalization.
pub(crate) fn find_directory_entry_for_url<'a>(
    snapshot: &'a PoolDirectorySnapshot,
    url: &str,
) -> Option<&'a PoolDirectoryEntry> {
    let needle = canonical_pool_url_key(url);
    snapshot
        .pools
        .iter()
        .find(|p| canonical_pool_url_key(&p.ws_url) == needle)
}

/// Evaluate whether the currently selected pool should display a decentralization advisory banner.
pub(crate) fn selected_pool_decentralization_advisory(
    selected_url: &str,
    selected_name: &str,
    live_rest_share_pct: Option<f64>,
    snapshot: Option<&PoolDirectorySnapshot>,
) -> Option<PoolDecentralizationAdvisory> {
    let display_name = {
        let s = sanitize_pool_display_str(selected_name, 40);
        if s.is_empty() {
            "Selected pool".to_string()
        } else {
            s
        }
    };

    let dir_entry = snapshot.and_then(|s| find_directory_entry_for_url(s, selected_url));
    let dir_share = dir_entry.map(|e| clamp_pool_pct(e.stats.network_share_pct, 100.0));
    let rest_share = live_rest_share_pct
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| clamp_pool_pct(v, 100.0));
    let effective_share = match (dir_share, rest_share) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => 0.0,
    };

    if effective_share >= POOL_DIRECTORY_SHARE_CRITICAL_PCT {
        return Some(PoolDecentralizationAdvisory {
            severity: PoolAdvisorySeverity::Critical,
            title: format!(
                "{display_name} controls {effective_share:.1}% of network hashrate (≥45% critical)"
            ),
            message: "A single pool this close to 51% threatens consensus security. Switch to a smaller recommended pool or solo mine immediately.".into(),
        });
    }
    if effective_share >= POOL_DIRECTORY_SHARE_WARNING_PCT {
        return Some(PoolDecentralizationAdvisory {
            severity: PoolAdvisorySeverity::Warning,
            title: format!(
                "{display_name} controls {effective_share:.1}% of network hashrate (≥33% warning)"
            ),
            message: "Concentrating over one-third of network hashrate increases selfish-mining and censorship risk. Switch to a smaller pool with the same expected long-term XSL yield.".into(),
        });
    }
    if effective_share >= POOL_DIRECTORY_SHARE_CAUTION_PCT {
        return Some(PoolDecentralizationAdvisory {
            severity: PoolAdvisorySeverity::Caution,
            title: format!(
                "{display_name} controls {effective_share:.1}% of network hashrate (≥25% cap)"
            ),
            message: "To keep Scruple resilient, avoid mining on pools above 25% of network hashrate. Pick a smaller recommended pool or try 0%-fee solo mining.".into(),
        });
    }

    if let Some(entry) = dir_entry {
        if !entry.status.eq_ignore_ascii_case("online") {
            return Some(PoolDecentralizationAdvisory {
                severity: PoolAdvisorySeverity::Warning,
                title: format!("{display_name} is currently offline on pools.scruple.money"),
                message: "Switch to an online, synced, TLS-encrypted pool under 25% share.".into(),
            });
        }
        if !entry.decentralization.synced {
            return Some(PoolDecentralizationAdvisory {
                severity: PoolAdvisorySeverity::Caution,
                title: format!(
                    "{display_name} lags the chain tip by {} block(s)",
                    entry.decentralization.height_lag
                ),
                message: "Mining on a lagging pool risks stale work. Consider switching to a synced recommended pool.".into(),
            });
        }
    }

    if is_unencrypted_remote_pool_url(selected_url) {
        return Some(PoolDecentralizationAdvisory {
            severity: PoolAdvisorySeverity::Warning,
            title: format!("{display_name} uses unencrypted ws://"),
            message: "Remote plaintext WebSockets expose shares and payout addresses in transit. Prefer a TLS (wss://) recommended pool.".into(),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::pool::{
        PoolDirectoryDecentralizationScore, PoolDirectoryDecentralizationSummary,
        PoolDirectoryPoolStats, PROTOCOL_VERSION,
    };

    #[allow(clippy::too_many_arguments)]
    fn sample_entry(
        id: &str,
        name: &str,
        url: &str,
        region: &str,
        share: f64,
        score: u32,
        rec: bool,
        online: bool,
    ) -> PoolDirectoryEntry {
        PoolDirectoryEntry {
            id: id.into(),
            name: name.into(),
            network: "mainnet".into(),
            protocol: PROTOCOL_VERSION.into(),
            ws_url: url.into(),
            tls: url.starts_with("wss://"),
            regions: vec![region.into()],
            region_label: region.into(),
            payout_scheme: "PPLNS".into(),
            privacy_mode: "private".into(),
            fee_bps: 50,
            min_payout_grains: 100_000,
            status: if online { "online" } else { "offline" }.into(),
            stats: PoolDirectoryPoolStats {
                network_share_pct: share,
                hashrate_hps: (share * 100_000.0) as u64,
                miners: 5,
                workers: 8,
                ..Default::default()
            },
            decentralization: PoolDirectoryDecentralizationScore {
                recommended: rec,
                score,
                synced: true,
                height_lag: 0,
                reasons: vec!["Online & synced".into()],
                caution_reasons: if share >= 25.0 {
                    vec![format!("Controls {share:.1}% of network hashrate")]
                } else {
                    Vec::new()
                },
            },
            default_worker: "desktop".into(),
            ..Default::default()
        }
    }

    fn sample_snapshot() -> PoolDirectorySnapshot {
        PoolDirectorySnapshot {
            schema_version: "1.0".into(),
            network: "mainnet".into(),
            updated_at: 1_798_516_155,
            network_hashrate_hps: 10_000_000,
            decentralization: PoolDirectoryDecentralizationSummary {
                tracked_hashrate_hps: 3_300_000,
                tracked_pool_share_pct: 33.0,
                solo_unknown_hashrate_hps: 6_700_000,
                solo_unknown_share_pct: 67.0,
                top1_share_pct: 28.5,
                largest_pool_name: Some("Big EU Pool".into()),
                hhi_network: 830,
                hhi_network_label: "Healthy".into(),
                risk_level: "caution".into(),
                online_pool_count: 3,
                total_pool_count: 4,
                ..Default::default()
            },
            pools: vec![
                sample_entry(
                    "big-eu",
                    "Big EU Pool",
                    "wss://big.example/ws",
                    "EU",
                    28.5,
                    58,
                    false,
                    true,
                ),
                sample_entry(
                    "small-us",
                    "Small US Pool",
                    "wss://small-us.example/ws",
                    "US",
                    0.15,
                    100,
                    true,
                    true,
                ),
                sample_entry(
                    "small-eu",
                    "Small EU Pool",
                    "wss://small-eu.example/ws",
                    "EU",
                    0.4,
                    98,
                    true,
                    true,
                ),
                sample_entry(
                    "mid-global",
                    "Mid Global Pool",
                    "wss://mid.example/ws",
                    "GLOBAL",
                    4.2,
                    92,
                    true,
                    true,
                ),
                sample_entry(
                    "offline-pool",
                    "Offline Pool",
                    "wss://offline.example/ws",
                    "US",
                    0.0,
                    10,
                    false,
                    false,
                ),
            ],
        }
    }

    #[test]
    fn prepopulation_excludes_concentrated_and_offline_pools_and_puts_weighted_pick_first() {
        let snap = sample_snapshot();

        // Low unit sample picks the first recommended pool (Small US); higher sample picks Small EU or Mid Global.
        let (pools_a, picked_a) = build_prepopulated_saved_pools_with_unit(&snap, 0.05);
        assert_eq!(
            pools_a.len(),
            3,
            "only the 3 recommended pools should be saved"
        );
        assert!(
            pools_a
                .iter()
                .all(|p| p.url != "wss://big.example/ws" && p.url != "wss://offline.example/ws"),
            "concentrated and offline pools must not be prepopulated"
        );
        assert!(
            pools_a.iter().all(|p| p.custom_address.is_empty()),
            "prepopulated pools must never carry a remote custom_address"
        );
        assert_eq!(pools_a[0].url, picked_a.unwrap().ws_url);

        let (pools_b, picked_b) = build_prepopulated_saved_pools_with_unit(&snap, 0.70);
        assert_eq!(pools_b.len(), 3);
        assert_eq!(pools_b[0].url, picked_b.unwrap().ws_url);
        assert_ne!(
            pools_a[0].url, pools_b[0].url,
            "different weighted samples must spread default index-0 pool across recommended pools"
        );
    }

    #[test]
    fn merge_recommended_preserves_existing_custom_settings_and_deduplicates() {
        let snap = sample_snapshot();
        let existing = vec![
            SavedPoolEntry {
                name: "My Custom Small US".into(),
                url: "WSS://SMALL-US.EXAMPLE:443/ws/".into(),
                worker: "rig-42".into(),
                custom_address: "xsl1:custom".into(),
            },
            SavedPoolEntry {
                name: "Private LAN Pool".into(),
                url: "ws://127.0.0.1:4444/ws".into(),
                worker: "lan".into(),
                custom_address: String::new(),
            },
        ];

        let (merged, added) = merge_recommended_saved_pools(&existing, &snap);
        assert_eq!(
            added, 2,
            "only Small EU and Mid Global should be newly added"
        );
        assert_eq!(merged.len(), 4);
        assert_eq!(
            merged[0], existing[0],
            "existing user config must stay intact"
        );
        assert_eq!(merged[1], existing[1]);
    }

    #[test]
    fn advisory_flags_concentrated_offline_and_unencrypted_pools() {
        let snap = sample_snapshot();

        // Healthy small pool -> no advisory
        assert!(selected_pool_decentralization_advisory(
            "wss://small-us.example/ws",
            "Small US Pool",
            Some(0.15),
            Some(&snap)
        )
        .is_none());

        // >=25% pool -> Caution
        let caution = selected_pool_decentralization_advisory(
            "wss://big.example/ws",
            "Big EU Pool",
            None,
            Some(&snap),
        )
        .unwrap();
        assert_eq!(caution.severity, PoolAdvisorySeverity::Caution);
        assert!(caution.title.contains("28.5%"));

        // Live REST share >= 45% even without directory -> Critical
        let crit = selected_pool_decentralization_advisory(
            "wss://unknown.example/ws",
            "Huge Pool",
            Some(47.2),
            None,
        )
        .unwrap();
        assert_eq!(crit.severity, PoolAdvisorySeverity::Critical);

        // Offline directory pool -> Warning
        let off = selected_pool_decentralization_advisory(
            "wss://offline.example/ws",
            "Offline Pool",
            None,
            Some(&snap),
        )
        .unwrap();
        assert_eq!(off.severity, PoolAdvisorySeverity::Warning);

        // Plaintext remote ws:// -> Warning
        let plain = selected_pool_decentralization_advisory(
            "ws://remote.example/ws",
            "Plain Remote",
            None,
            None,
        )
        .unwrap();
        assert_eq!(plain.severity, PoolAdvisorySeverity::Warning);
    }

    #[test]
    fn resolve_pool_directory_url_defaults_mainnet_only_and_supports_disable_override() {
        assert_eq!(
            resolve_pool_directory_url(Network::Mainnet, None).as_deref(),
            Some(DEFAULT_POOL_DIRECTORY_URL)
        );
        assert_eq!(resolve_pool_directory_url(Network::Testnet, None), None);
        assert_eq!(resolve_pool_directory_url(Network::Devnet, None), None);
        assert_eq!(
            resolve_pool_directory_url(Network::Mainnet, Some("off")),
            None
        );
        assert_eq!(
            resolve_pool_directory_url(Network::Devnet, Some("http://127.0.0.1:8080")).as_deref(),
            Some("http://127.0.0.1:8080")
        );
    }
}
