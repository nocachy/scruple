//! Block explorer URL builders and safe cross-platform browser launcher for
//! `https://explorer.scruple.money` (and `/testnet` on Testnet).

use std::process::{Command, Stdio};

use scruple::params::Network;

pub const EXPLORER_BASE_URL: &str = "https://explorer.scruple.money";
pub const POOLS_DIRECTORY_WEB_URL: &str = "https://pools.scruple.money";

/// Network-aware base URL for the Scruple block explorer (no trailing slash).
///
/// - `Network::Mainnet` -> `https://explorer.scruple.money`
/// - `Network::Testnet` -> `https://explorer.scruple.money/testnet`
/// - `Network::Devnet`  -> `https://explorer.scruple.money` (devnet is local-only;
///   preserves the existing mainnet fallback with an explicit tooltip note)
pub fn explorer_base_url(network: Network) -> &'static str {
    match network {
        Network::Testnet => "https://explorer.scruple.money/testnet",
        Network::Mainnet | Network::Devnet => EXPLORER_BASE_URL,
    }
}

/// Build a full network-aware explorer URL for `path`.
///
/// Leading `/` characters are stripped from `path` so double slashes are never
/// produced. An empty (or slash/whitespace-only) `path` returns the network's
/// explorer root URL.
pub fn explorer_url(network: Network, path: &str) -> String {
    let base = explorer_base_url(network);
    let clean = path.trim().trim_start_matches('/');
    if clean.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{clean}")
    }
}

pub fn tx_url(network: Network, txid_hex: &str) -> String {
    explorer_url(network, &format!("tx/{}", txid_hex.trim()))
}

pub fn address_url(network: Network, address: &str) -> String {
    explorer_url(network, &format!("address/{}", address.trim()))
}

pub fn block_height_url(network: Network, height: u64) -> String {
    explorer_url(network, &format!("block/{height}"))
}

pub fn block_hash_url(network: Network, hash_hex: &str) -> String {
    explorer_url(network, &format!("block/{}", hash_hex.trim()))
}

pub fn explorer_tooltip(kind: &str, url: &str, network: Network) -> String {
    match network {
        Network::Mainnet => format!("View {kind} on explorer.scruple.money\n{url}"),
        Network::Testnet => format!("View {kind} on explorer.scruple.money/testnet\n{url}"),
        Network::Devnet => {
            format!("View {kind} on explorer.scruple.money (mainnet explorer)\n{url}")
        }
    }
}

pub fn pools_directory_pool_url(pool_id: &str) -> String {
    let clean = pool_id.trim().trim_matches('/');
    if clean.is_empty() {
        POOLS_DIRECTORY_WEB_URL.to_string()
    } else {
        format!("{POOLS_DIRECTORY_WEB_URL}/pool/{clean}")
    }
}

fn validate_scruple_web_url(url: &str, base: &str, label: &str) -> Result<(), String> {
    if !url.starts_with(base) {
        return Err(format!("Refusing to open non-{label} URL."));
    }
    let rest = &url[base.len()..];
    if !rest.is_empty() && !rest.starts_with('/') {
        return Err(format!("Invalid {label} URL path."));
    }
    if !url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'_' | b'-'))
    {
        return Err(format!("{label} URL contains unexpected characters."));
    }
    Ok(())
}

/// Validate that `url` is strictly an `https://explorer.scruple.money/...` URL with
/// safe ASCII characters before handing it to the OS launcher.
pub fn validate_explorer_url(url: &str) -> Result<(), String> {
    validate_scruple_web_url(url, EXPLORER_BASE_URL, "explorer")
}

/// Validate that `url` is strictly an `https://pools.scruple.money/...` URL with
/// safe ASCII characters before handing it to the OS launcher.
pub fn validate_pools_directory_url(url: &str) -> Result<(), String> {
    validate_scruple_web_url(url, POOLS_DIRECTORY_WEB_URL, "pools directory")
}

fn spawn_browser_for_validated_url(url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };

    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };

    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not launch browser: {e}"))
}

/// Open a validated `explorer.scruple.money` URL in the user's default system browser.
pub fn open_explorer_url(url: &str) -> Result<(), String> {
    validate_explorer_url(url)?;
    spawn_browser_for_validated_url(url)
}

/// Open a validated `pools.scruple.money` URL in the user's default system browser.
pub fn open_pools_directory_url(url: &str) -> Result<(), String> {
    validate_pools_directory_url(url)?;
    spawn_browser_for_validated_url(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TXID: &str = "969532205c206fff13dbb815aae3e05aa9654aaa15e01cfc34f62ddcb74d9a77";
    const SAMPLE_MAINNET_ADDR: &str =
        "xsl1:b1c07281f9376149ca75b838bbb128f5db64bd13ec7a2aab89f88abaf0381f8a";
    const SAMPLE_TESTNET_ADDR: &str =
        "txsl1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2z0s6d";
    const SAMPLE_BLOCK_HASH: &str =
        "cbec6e97c9d8e8ca9b47d9e8a48dd5b46b6d159ceac1bdf3954bf7ee3cf02b5a";

    #[test]
    fn explorer_base_and_generic_paths() {
        assert_eq!(
            explorer_base_url(Network::Mainnet),
            "https://explorer.scruple.money"
        );
        assert_eq!(
            explorer_base_url(Network::Testnet),
            "https://explorer.scruple.money/testnet"
        );
        assert_eq!(
            explorer_base_url(Network::Devnet),
            "https://explorer.scruple.money"
        );

        // Root paths (empty, whitespace, or slash-only) produce no trailing slash.
        for empty_path in ["", "/", "///", "  /  "] {
            let main_root = explorer_url(Network::Mainnet, empty_path);
            assert_eq!(main_root, "https://explorer.scruple.money");
            assert!(validate_explorer_url(&main_root).is_ok());

            let test_root = explorer_url(Network::Testnet, empty_path);
            assert_eq!(test_root, "https://explorer.scruple.money/testnet");
            assert!(validate_explorer_url(&test_root).is_ok());
        }

        // Paths with and without leading slashes normalize identically without double slashes.
        for path in ["tx/abc123", "/tx/abc123", "///tx/abc123", "  /tx/abc123  "] {
            assert_eq!(
                explorer_url(Network::Mainnet, path),
                "https://explorer.scruple.money/tx/abc123"
            );
            assert_eq!(
                explorer_url(Network::Testnet, path),
                "https://explorer.scruple.money/testnet/tx/abc123"
            );
        }
        assert_eq!(
            explorer_url(Network::Mainnet, "/block/42"),
            "https://explorer.scruple.money/block/42"
        );
        assert_eq!(
            explorer_url(Network::Testnet, "/block/42"),
            "https://explorer.scruple.money/testnet/block/42"
        );
        assert_eq!(
            explorer_url(Network::Testnet, "/address/txsl1abc"),
            "https://explorer.scruple.money/testnet/address/txsl1abc"
        );
    }

    #[test]
    fn explorer_urls_and_validation_mainnet() {
        let tx = tx_url(Network::Mainnet, SAMPLE_TXID);
        assert_eq!(
            tx,
            format!("https://explorer.scruple.money/tx/{SAMPLE_TXID}")
        );
        assert!(validate_explorer_url(&tx).is_ok());

        let addr = address_url(Network::Mainnet, SAMPLE_MAINNET_ADDR);
        assert_eq!(
            addr,
            format!("https://explorer.scruple.money/address/{SAMPLE_MAINNET_ADDR}")
        );
        assert!(validate_explorer_url(&addr).is_ok());

        let blk_h = block_height_url(Network::Mainnet, 287);
        assert_eq!(blk_h, "https://explorer.scruple.money/block/287");
        assert!(validate_explorer_url(&blk_h).is_ok());

        let blk_hash = block_hash_url(Network::Mainnet, SAMPLE_BLOCK_HASH);
        assert_eq!(
            blk_hash,
            format!("https://explorer.scruple.money/block/{SAMPLE_BLOCK_HASH}")
        );
        assert!(validate_explorer_url(&blk_hash).is_ok());

        assert!(validate_explorer_url("https://evil.example/tx/00").is_err());
        assert!(validate_explorer_url("https://explorer.scruple.money.evil.com/tx/00").is_err());
        assert!(
            validate_explorer_url("https://explorer.scruple.money.evil.com/testnet/tx/00").is_err()
        );
        assert!(validate_explorer_url("https://explorer.scruple.money/tx/00;rm -rf /").is_err());
        assert!(
            validate_explorer_url("https://explorer.scruple.money/testnet/tx/00;rm -rf /").is_err()
        );
    }

    #[test]
    fn explorer_urls_and_validation_testnet() {
        let tx = tx_url(Network::Testnet, SAMPLE_TXID);
        assert_eq!(
            tx,
            format!("https://explorer.scruple.money/testnet/tx/{SAMPLE_TXID}")
        );
        assert!(validate_explorer_url(&tx).is_ok());

        let addr = address_url(Network::Testnet, SAMPLE_TESTNET_ADDR);
        assert_eq!(
            addr,
            format!("https://explorer.scruple.money/testnet/address/{SAMPLE_TESTNET_ADDR}")
        );
        assert!(validate_explorer_url(&addr).is_ok());

        let blk_h = block_height_url(Network::Testnet, 287);
        assert_eq!(blk_h, "https://explorer.scruple.money/testnet/block/287");
        assert!(validate_explorer_url(&blk_h).is_ok());

        let blk_hash = block_hash_url(Network::Testnet, SAMPLE_BLOCK_HASH);
        assert_eq!(
            blk_hash,
            format!("https://explorer.scruple.money/testnet/block/{SAMPLE_BLOCK_HASH}")
        );
        assert!(validate_explorer_url(&blk_hash).is_ok());
    }

    #[test]
    fn explorer_tooltips_match_network() {
        let main_url = tx_url(Network::Mainnet, "abcd");
        let test_url = tx_url(Network::Testnet, "abcd");
        let dev_url = tx_url(Network::Devnet, "abcd");

        assert_eq!(
            explorer_tooltip("transaction", &main_url, Network::Mainnet),
            "View transaction on explorer.scruple.money\nhttps://explorer.scruple.money/tx/abcd"
        );
        assert_eq!(
            explorer_tooltip("transaction", &test_url, Network::Testnet),
            "View transaction on explorer.scruple.money/testnet\nhttps://explorer.scruple.money/testnet/tx/abcd"
        );
        assert_eq!(
            explorer_tooltip("transaction", &dev_url, Network::Devnet),
            "View transaction on explorer.scruple.money (mainnet explorer)\nhttps://explorer.scruple.money/tx/abcd"
        );
    }

    #[test]
    fn pools_directory_urls_and_validation() {
        assert_eq!(pools_directory_pool_url(""), "https://pools.scruple.money");
        assert_eq!(
            pools_directory_pool_url("scruplepool"),
            "https://pools.scruple.money/pool/scruplepool"
        );
        assert!(validate_pools_directory_url(POOLS_DIRECTORY_WEB_URL).is_ok());
        assert!(validate_pools_directory_url("https://pools.scruple.money/pool/mycelium").is_ok());
        assert!(validate_pools_directory_url("https://pools.scruple.money.evil.com/").is_err());
        assert!(validate_pools_directory_url("https://evil.example/pool/foo").is_err());
        assert!(validate_pools_directory_url("https://pools.scruple.money/pool/a;rm").is_err());
    }
}
