//! Opaque identity of the network the machine is on (port of
//! `src/NetworkIdentity.cpp`). Learned profiles are scoped to it, so the id
//! must be byte-identical to the C++ build's: `nla-` + FNV-1a-64 (16 lowercase
//! hex digits) over the sorted GUIDs of connected networks with Internet
//! connectivity, each as uppercase `StringFromGUID2` text without braces,
//! followed by `|`.

use std::sync::Mutex;

pub const DEFAULT_ID: &str = "network-default";

fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Builds the id from network GUID texts (order-independent).
pub fn id_from_guids(mut guids: Vec<String>) -> String {
    if guids.is_empty() {
        return DEFAULT_ID.into();
    }
    guids.sort();
    let joined: String = guids.iter().map(|g| format!("{g}|")).collect();
    format!("nla-{:016x}", fnv1a(&joined))
}

/// Asks Windows (NLA) for the current identity; `network-default` when it
/// cannot tell.
pub fn current() -> String {
    let networks = platform::connected_networks().unwrap_or_default();
    // Behind a captive portal no network has Internet access; what happens
    // there must not be filed under the network used before it.
    let online = networks.iter().any(|(_, internet)| *internet);
    id_from_guids(
        networks
            .into_iter()
            .filter(|(_, internet)| *internet || !online)
            .map(|(id, _)| id)
            .collect(),
    )
}

#[cfg(windows)]
mod platform {
    use windows::Win32::Networking::NetworkListManager::{
        INetwork, INetworkListManager, NLM_CONNECTIVITY_IPV4_INTERNET,
        NLM_CONNECTIVITY_IPV6_INTERNET, NLM_ENUM_NETWORK_CONNECTED, NetworkListManager,
    };
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::core::GUID;

    /// `StringFromGUID2` form without braces: uppercase, dashed.
    fn guid_text(id: &GUID) -> String {
        let d4 = id.data4;
        format!(
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            id.data1, id.data2, id.data3, d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
        )
    }

    /// (network GUID, it has Internet access)
    pub fn connected_networks() -> Option<Vec<(String, bool)>> {
        // SAFETY: plain COM initialization; balanced below when it succeeded.
        let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        // RPC_E_CHANGED_MODE: COM is already up in another mode, still usable.
        let uninitialize = init.is_ok();
        let result = (|| {
            // SAFETY: COM is initialized on this thread.
            let manager: INetworkListManager =
                unsafe { CoCreateInstance(&NetworkListManager, None, CLSCTX_INPROC_SERVER) }
                    .ok()?;
            // SAFETY: valid interface pointer.
            let networks = unsafe { manager.GetNetworks(NLM_ENUM_NETWORK_CONNECTED) }.ok()?;
            let mut ids = Vec::new();
            loop {
                let mut slot: [Option<INetwork>; 1] = [None];
                let mut fetched = 0u32;
                // SAFETY: one-element buffer and a valid counter pointer.
                if unsafe { networks.Next(&mut slot, Some(&mut fetched)) }.is_err() || fetched == 0
                {
                    break;
                }
                let Some(network) = slot[0].take() else { break };
                // SAFETY: valid interface pointer.
                let connectivity = unsafe { network.GetConnectivity() }.ok();
                let has_internet = connectivity.is_some_and(|c| {
                    c.0 & NLM_CONNECTIVITY_IPV4_INTERNET.0 != 0
                        || c.0 & NLM_CONNECTIVITY_IPV6_INTERNET.0 != 0
                });
                // SAFETY: valid interface pointer.
                if let Ok(id) = unsafe { network.GetNetworkId() } {
                    ids.push((guid_text(&id), has_internet));
                }
            }
            Some(ids)
        })();
        if uninitialize {
            // SAFETY: balances the successful CoInitializeEx above.
            unsafe { CoUninitialize() };
        }
        result
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn connected_networks() -> Option<Vec<(String, bool)>> {
        None
    }
}

static LAST_KNOWN: Mutex<String> = Mutex::new(String::new());

/// The fallback id means "could not tell": a real identity we knew stays.
fn remember(known: &mut String, fetched: String) {
    if known.is_empty() || fetched != DEFAULT_ID {
        *known = fetched;
    }
}

/// Asks Windows again. The COM call takes milliseconds, longer while the
/// network is changing: never call this from the packet loop.
pub fn refresh() {
    let fetched = current();
    remember(
        &mut LAST_KNOWN.lock().unwrap_or_else(|p| p.into_inner()),
        fetched,
    );
}

/// The identity the last `refresh` found; asks Windows itself only when there
/// was none yet.
pub fn last_known() -> String {
    let known = || LAST_KNOWN.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let id = known();
    if !id.is_empty() {
        return id;
    }
    refresh();
    known()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_matches_the_cpp_hash_shape() {
        assert_eq!(id_from_guids(Vec::new()), DEFAULT_ID);
        let one = id_from_guids(vec!["B".into(), "A".into()]);
        let two = id_from_guids(vec!["A".into(), "B".into()]);
        assert_eq!(one, two);
        assert!(one.starts_with("nla-") && one.len() == 20);
        // FNV-1a 64 of "A|B|": known value keeps the format byte-compatible.
        assert_eq!(one, format!("nla-{:016x}", fnv1a("A|B|")));
        assert_eq!(fnv1a(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a("a"), 0xaf63_dc4c_8601_ec8c);
    }

    /// Compare by hand with the "Ag profili: nla-..." line the C++ engine logs
    /// on the same network. Run with `-- --ignored --nocapture`.
    #[test]
    #[ignore = "prints this machine's network id"]
    fn compat_print_current_id() {
        println!("network id: {}", current());
    }

    #[test]
    fn identity_is_stable_and_opaque() {
        let first = current();
        assert_eq!(first, current());
        assert!(first.starts_with("nla-") || first == DEFAULT_ID);
        assert_eq!(last_known(), first);
    }

    #[test]
    fn a_failed_lookup_keeps_the_last_known_identity() {
        let mut known = String::new();
        remember(&mut known, DEFAULT_ID.into());
        assert_eq!(known, DEFAULT_ID);
        remember(&mut known, "nla-home".into());
        // COM failure / no connected network: current() yields the fallback id.
        remember(&mut known, DEFAULT_ID.into());
        assert_eq!(known, "nla-home");
        remember(&mut known, "nla-cafe".into());
        assert_eq!(known, "nla-cafe");
    }
}
