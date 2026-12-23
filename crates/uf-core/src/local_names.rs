//! Names only the local network can resolve. A public resolver answers
//! NXDOMAIN for them, so their queries must stay with the DNS server Windows
//! chose (the router, a company or VPN server).

use std::sync::RwLock;

/// Never delegated on the public Internet, or reserved for private use.
const LOCAL_SUFFIXES: [&str; 17] = [
    "local",
    "localdomain",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "private",
    "corp",
    // Reverse zones of the private address ranges.
    "10.in-addr.arpa",
    "168.192.in-addr.arpa",
    "254.169.in-addr.arpa",
    "c.f.ip6.arpa",
    "d.f.ip6.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
];

/// Suffixes of the connected networks, from the last `refresh`.
static NETWORK_SUFFIXES: RwLock<Vec<String>> = RwLock::new(Vec::new());

fn ends_with_label(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// 172.16.0.0/12 and 100.64.0.0/10 span many reverse zones each.
fn is_private_reverse(name: &str) -> bool {
    let Some(rest) = name.strip_suffix(".in-addr.arpa") else {
        return false;
    };
    let mut labels = rest.rsplit('.').map(str::parse::<u8>);
    match (labels.next(), labels.next()) {
        (Some(Ok(172)), Some(Ok(second))) => (16..32).contains(&second),
        (Some(Ok(100)), Some(Ok(second))) => (64..128).contains(&second),
        _ => false,
    }
}

fn matches(name: &str, network: &[String]) -> bool {
    !name.is_empty()
        && (!name.contains('.')
            || LOCAL_SUFFIXES.iter().any(|s| ends_with_label(name, s))
            || network.iter().any(|s| ends_with_label(name, s))
            || is_private_reverse(name))
}

/// `name` is lower case without a trailing dot, as `parse_query` returns it.
pub fn is_local(name: &str) -> bool {
    matches(
        name,
        &NETWORK_SUFFIXES.read().unwrap_or_else(|p| p.into_inner()),
    )
}

/// Reads the suffixes of the connected networks again. Not for the packet loop.
pub fn refresh() {
    let mut suffixes: Vec<String> = platform::suffixes()
        .into_iter()
        .map(|s| s.trim_matches('.').to_ascii_lowercase())
        // A network that hands out "com" must not take every .com name with it.
        .filter(|s| s.contains('.'))
        .collect();
    suffixes.sort();
    suffixes.dedup();
    let mut known = NETWORK_SUFFIXES.write().unwrap_or_else(|p| p.into_inner());
    if *known != suffixes {
        tracing::info!("Yerel ag adlari sistem DNS'ine birakiliyor: {suffixes:?}");
        *known = suffixes;
    }
}

#[cfg(windows)]
mod platform {
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsDomain, GetComputerNameExW,
    };
    use windows::core::PWSTR;

    // shortcut: a VPN that hands out names only through an NRPT rule is not
    // seen; read DnsPolicyConfig in the registry if one is reported.
    pub fn suffixes() -> Vec<String> {
        let mut found = adapter_suffixes();
        // The domain this PC is joined to, also while it is away from it.
        let mut name = [0u16; 256];
        let mut length = name.len() as u32;
        // SAFETY: `name` is valid for `length` UTF-16 units.
        let read = unsafe {
            GetComputerNameExW(
                ComputerNamePhysicalDnsDomain,
                Some(PWSTR(name.as_mut_ptr())),
                &mut length,
            )
        };
        if read.is_ok() {
            found.push(String::from_utf16_lossy(&name[..length as usize]));
        }
        found
    }

    fn adapter_suffixes() -> Vec<String> {
        const ERROR_BUFFER_OVERFLOW: u32 = 111;
        const AF_UNSPEC: u32 = 0;
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size = 16 * 1024u32;
        for _ in 0..4 {
            // u64 words: the records hold pointers and need their alignment.
            let mut buffer = vec![0u64; size.div_ceil(8) as usize];
            let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: `first` points to at least `size` writable bytes.
            let status =
                unsafe { GetAdaptersAddresses(AF_UNSPEC, flags, None, Some(first), &mut size) };
            if status == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if status != 0 {
                return Vec::new();
            }
            let mut found = Vec::new();
            let mut next = first.cast_const();
            // SAFETY: on success Windows filled a null-terminated list of
            // records inside `buffer`, which outlives this loop.
            while let Some(adapter) = unsafe { next.as_ref() } {
                if adapter.OperStatus == IfOperStatusUp {
                    // SAFETY: as above; the strings are null-terminated.
                    if let Ok(suffix) = unsafe { adapter.DnsSuffix.to_string() } {
                        found.push(suffix);
                    }
                }
                next = adapter.Next;
            }
            return found;
        }
        Vec::new()
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn suffixes() -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_local_names_from_public_ones() {
        let network = ["office.example".to_owned()];
        for name in [
            "nas",
            "printer.local",
            "router.lan",
            "nas.home.arpa",
            "1.1.168.192.in-addr.arpa",
            "5.0.16.172.in-addr.arpa",
            "9.0.100.100.in-addr.arpa",
            "office.example",
            "files.office.example",
        ] {
            assert!(matches(name, &network), "{name}");
        }
        for name in [
            "",
            "example.com",
            "mylan.com",
            "notoffice.example",
            "8.8.8.8.in-addr.arpa",
            "5.0.32.172.in-addr.arpa",
            "home.example",
        ] {
            assert!(!matches(name, &network), "{name}");
        }
    }

    #[test]
    fn reads_this_machine_without_failing() {
        refresh();
        assert!(!is_local("example.com"));
    }
}
