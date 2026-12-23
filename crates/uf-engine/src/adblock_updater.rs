//! Keeps the global ad-block list filled (port of `adblock::Updater`,
//! `src/AdBlock.cpp`): loads the cached lists at once, refreshes each when
//! older than a day (from a mirror when its first source does not answer),
//! re-reads the allow file the tray appends to, and publishes the state and
//! recent-blocks file for the tray and the panel.
//!
//! Fixes a C++ shortcoming: downloads dial the private connect port, so they
//! no longer loop back through the engine's own relay.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use uf_adblock::{CompactSet, DomainSet, for_each_domain, parse_domains};
use uf_dns::Resolver;
use uf_net::http::{HttpClient, Request};

const REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// Short at first: the service starts with Windows, before the network is up.
const RETRY_MIN: Duration = Duration::from_secs(60);
const RETRY_MAX: Duration = Duration::from_secs(60 * 60);
const TICK: Duration = Duration::from_secs(5);
const RECENT_PUBLISH_INTERVAL: Duration = Duration::from_secs(30);
/// Floor for a list that does not declare its size.
const MIN_PLAUSIBLE_ENTRIES: usize = 1000;
const MAX_LIST_BYTES: usize = 32 * 1024 * 1024;

pub struct UpdaterFiles {
    pub cache_dir: PathBuf,
    /// One domain per line; the tray appends to it.
    pub allow_file: PathBuf,
    /// `#name<TAB>N` state lines (`total` blocks, `rules` in force, `updated`
    /// in Unix seconds), then `host<TAB>count` lines; read by tray and panel.
    pub recent_file: PathBuf,
}

/// How downloads reach the Internet.
pub struct Route {
    pub http: Arc<HttpClient>,
    /// Resolves the list hosts (Worker DNS when available).
    pub resolver: Option<Arc<Resolver>>,
    /// Port dialed at addresses resolved here; 0 leaves resolving to the HTTP client.
    pub connect_port: u16,
}

struct Source {
    name: String,
    /// (host, path) of the original and its mirrors.
    urls: Vec<(&'static str, String)>,
    /// The one to ask next.
    url: usize,
    cache_file: PathBuf,
    next_attempt: Instant,
    retry: Duration,
}

impl Source {
    /// Moves on to the next mirror at once; waits once all have failed.
    fn failed(&mut self, now: Instant) {
        self.url = (self.url + 1) % self.urls.len();
        if self.url == 0 {
            self.next_attempt = now + self.retry;
            self.retry = (self.retry * 2).min(RETRY_MAX);
        }
    }
}

fn modified_age(path: &PathBuf) -> Option<Duration> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now().duration_since(modified).ok()
}

async fn list_addresses(route: &Route, host: &str) -> Option<Vec<IpAddr>> {
    match &route.resolver {
        Some(resolver) => {
            Some(resolver.resolve(host, 0).await.candidates(8)).filter(|a| !a.is_empty())
        }
        None => tokio::net::lookup_host((host, 443))
            .await
            .ok()
            .map(|a| a.map(|s| s.ip()).collect()),
    }
}

async fn download(route: &Route, source: &Source) -> bool {
    let (host, path) = &source.urls[source.url];
    let mut request = Request::get(*host, path.clone());
    // The whole download, over a slow line too.
    request.timeout = Duration::from_secs(90);
    request.max_body = MAX_LIST_BYTES;
    if route.connect_port != 0 {
        let Some(addresses) = list_addresses(route, host).await else {
            tracing::warn!(
                "Reklam listesi '{}' indirilemedi: {host} adresi cozulemedi",
                source.name
            );
            return false;
        };
        request.connect = Some((addresses, route.connect_port));
    }
    let response = route.http.perform(request).await;
    if !response.ok() {
        tracing::warn!(
            "Reklam listesi '{}' indirilemedi: {host} HTTP {}",
            source.name,
            response.status
        );
        return false;
    }
    tokio::task::block_in_place(|| store(source, &response.body))
}

/// Keeps a downloaded list if it is a complete one.
fn store(source: &Source, body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    let mut entries = 0;
    for_each_domain(&text, |_| entries += 1);
    if !plausible(&text, entries) {
        tracing::warn!(
            "Reklam listesi '{}' reddedildi: cok az gecerli girdi",
            source.name
        );
        return false;
    }
    if let Err(error) = uf_core::fsutil::write_atomic(&source.cache_file, body) {
        tracing::warn!(
            "Reklam listesi diske yazilamadi: {}: {error}",
            source.cache_file.display()
        );
        return false;
    }
    true
}

/// An error page or a truncated body must not replace a good list. HaGeZi
/// lists declare their entry count, so a complete one is recognised whatever
/// its size (the Windows/Office tracker list has a few hundred names); a list
/// without that line has to clear a size floor instead.
fn plausible(text: &str, entries: usize) -> bool {
    let declared = text
        .lines()
        .take_while(|line| line.starts_with('#'))
        .find_map(|line| {
            line.strip_prefix("# Number of entries:")?
                .trim()
                .parse()
                .ok()
        });
    match declared {
        Some(declared) => entries != 0 && entries * 10 >= usize::saturating_mul(declared, 9),
        None => entries >= MIN_PLAUSIBLE_ENTRIES,
    }
}

/// One list file at a time is in memory as text; names go straight into the
/// compact hash set, so peak memory is the largest file plus the set. Returns
/// the names the lists themselves exempt. The set in use is kept when no list
/// could be read, except at the `first` build: that one belongs to an earlier
/// run with other settings.
fn rebuild(sources: &[Source], first: bool) -> DomainSet {
    let mut merged = CompactSet::default();
    let mut exempt = DomainSet::new();
    for source in sources {
        let Some(bytes) = uf_core::fsutil::read_all(&source.cache_file) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut parsed = CompactSet::default();
        for_each_domain(&text, |name| parsed.push(name));
        if !plausible(&text, parsed.len()) {
            continue;
        }
        tracing::info!(
            "Reklam listesi '{}': {} alan adi",
            source.name,
            parsed.len()
        );
        merged.append(parsed);
        exempt.extend(uf_adblock::exceptions(&text));
    }
    let merged = merged.finish();
    if first || !merged.is_empty() {
        tracing::info!("Reklam engeli aktif: toplam {} alan adi", merged.len());
        uf_adblock::global().replace(merged);
    }
    exempt
}

fn refresh_allow(files: &UpdaterFiles, config_allow: &[String], exempt: &DomainSet) {
    let file = uf_core::fsutil::read_all(&files.allow_file).unwrap_or_default();
    let mut allowed = allowed_names(config_allow, &String::from_utf8_lossy(&file));
    allowed.extend(exempt.iter().cloned());
    uf_adblock::global().set_allow(&allowed);
}

/// People paste addresses ("https://site.com/page") where a name is meant.
fn allowed_names(config_allow: &[String], file: &str) -> Vec<String> {
    let mut text: String = config_allow
        .iter()
        .map(|entry| uf_net::http::host_from_url(entry) + "\n")
        .collect();
    text.push_str(file);
    parse_domains(&text).into_iter().collect()
}

/// When the oldest list in use was downloaded; None while one is missing.
fn updated(sources: &[Source]) -> Option<u64> {
    let mut oldest = u64::MAX;
    for source in sources {
        let modified = std::fs::metadata(&source.cache_file)
            .ok()?
            .modified()
            .ok()?;
        oldest = oldest.min(
            modified
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok()?
                .as_secs(),
        );
    }
    (!sources.is_empty()).then_some(oldest)
}

fn publish_recent(files: &UpdaterFiles, sources: &[Source]) {
    let mut content = format!(
        "#total\t{}\n#rules\t{}\n",
        uf_adblock::blocked_count(),
        uf_adblock::global().len()
    );
    if let Some(updated) = updated(sources) {
        content.push_str(&format!("#updated\t{updated}\n"));
    }
    for (host, count) in uf_adblock::top_blocked(10) {
        content.push_str(&format!("{host}\t{count}\n"));
    }
    let _ = uf_core::fsutil::write_atomic(&files.recent_file, content.as_bytes());
}

/// Runs until aborted, which is safe at any await: files are replaced whole.
/// Parsing and disk work on multi-megabyte lists runs in `block_in_place`, so
/// it never holds up the DNS queries sharing the runtime.
pub async fn run(
    files: UpdaterFiles,
    mut list_names: Vec<String>,
    config_allow: Vec<String>,
    route: Route,
) {
    let has = |name: &str| list_names.iter().any(|n| n == name);
    if (has("pro") || has("pro.plus")) && !has(uf_adblock::ADGUARD) {
        list_names.push(uf_adblock::ADGUARD.into());
    }
    let mut sources: Vec<Source> = list_names
        .iter()
        .filter_map(|name| match uf_adblock::list_sources(name) {
            Some(urls) => Some(Source {
                name: name.clone(),
                urls,
                url: 0,
                cache_file: files.cache_dir.join(format!("adblock-{name}.txt")),
                next_attempt: Instant::now(),
                retry: RETRY_MIN,
            }),
            None => {
                tracing::warn!("ad_block_lists: bilinmeyen liste '{name}' atlandi");
                None
            }
        })
        .collect();

    let mut exempt = tokio::task::block_in_place(|| rebuild(&sources, true));
    refresh_allow(&files, &config_allow, &exempt);
    // Windows still holds the answers given before: a listed name's address,
    // or the refusal of a name allowed since.
    crate::engine::flush_system_dns_cache();
    let mut allow_stamp = std::fs::metadata(&files.allow_file)
        .and_then(|m| m.modified())
        .ok();
    let mut published = u64::MAX;
    let mut last_publish = Instant::now() - RECENT_PUBLISH_INTERVAL;

    loop {
        let mut changed = false;
        for source in &mut sources {
            if Instant::now() < source.next_attempt {
                continue;
            }
            if modified_age(&source.cache_file).is_some_and(|age| age < REFRESH_INTERVAL) {
                continue;
            }
            if download(&route, source).await {
                source.url = 0;
                source.retry = RETRY_MIN;
                changed = true;
            } else {
                source.failed(Instant::now());
            }
        }
        if changed {
            exempt = tokio::task::block_in_place(|| rebuild(&sources, false));
            refresh_allow(&files, &config_allow, &exempt);
            crate::engine::flush_system_dns_cache();
            published = u64::MAX;
        }
        // A tray click appends to the allow file: pick it up without a restart.
        let stamp = std::fs::metadata(&files.allow_file)
            .and_then(|m| m.modified())
            .ok();
        if stamp.is_some() && stamp != allow_stamp {
            allow_stamp = stamp;
            refresh_allow(&files, &config_allow, &exempt);
            crate::engine::flush_system_dns_cache();
        }
        // The count changes constantly while browsing; the tray and panel
        // only need a fresh file now and then, not a fsync'd write per tick.
        let total = uf_adblock::blocked_count();
        if total != published && last_publish.elapsed() >= RECENT_PUBLISH_INTERVAL {
            published = total;
            last_publish = Instant::now();
            publish_recent(&files, &sources);
        }
        tokio::time::sleep(TICK).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_entries_may_be_pasted_addresses() {
        let config = ["https://www.site.com/page", "*.shop.com", "plain.org"].map(String::from);
        let mut names = allowed_names(&config, "file.net\n");
        names.sort();
        assert_eq!(names, ["file.net", "plain.org", "shop.com", "www.site.com"]);
    }

    fn list(declared: Option<usize>, names: usize) -> (String, usize) {
        let mut text = String::from("# Title: test\n");
        if let Some(declared) = declared {
            text.push_str(&format!("# Number of entries: {declared}\n#\n"));
        }
        for i in 0..names {
            text.push_str(&format!("host{i}.example\n"));
        }
        let mut entries = 0;
        for_each_domain(&text, |_| entries += 1);
        (text, entries)
    }

    /// Needs the Internet: every source of the default lists delivers a list
    /// the updater accepts.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn live_sources_deliver() {
        let route = Route {
            http: Arc::default(),
            resolver: None,
            connect_port: 0,
        };
        for name in ["pro", uf_adblock::ADGUARD] {
            let urls = uf_adblock::list_sources(name).unwrap();
            for url in 0..urls.len() {
                let cache_file = std::env::temp_dir()
                    .join(format!("sh-live-{name}-{url}-{}", std::process::id()));
                let source = Source {
                    name: name.into(),
                    urls: urls.clone(),
                    url,
                    cache_file: cache_file.clone(),
                    next_attempt: Instant::now(),
                    retry: RETRY_MIN,
                };
                let started = Instant::now();
                assert!(download(&route, &source).await, "{:?}", urls[url]);
                let taken = started.elapsed();
                let exempt = rebuild(&[source], false);
                std::fs::remove_file(&cache_file).unwrap();
                println!(
                    "{}: {} names, {} exempt, {taken:?}",
                    urls[url].0,
                    uf_adblock::global().len(),
                    exempt.len()
                );
            }
        }
    }

    #[test]
    fn mirrors_are_tried_before_waiting() {
        let now = Instant::now();
        let urls = uf_adblock::list_sources("pro").unwrap();
        let mirrors = urls.len();
        let mut source = Source {
            name: "pro".into(),
            urls,
            url: 0,
            cache_file: PathBuf::new(),
            next_attempt: now,
            retry: RETRY_MIN,
        };
        for tried in 1..mirrors {
            source.failed(now);
            assert_eq!((source.url, source.next_attempt), (tried, now));
        }
        source.failed(now);
        assert_eq!((source.url, source.next_attempt), (0, now + RETRY_MIN));
        assert_eq!(source.retry, RETRY_MIN * 2);
    }

    #[test]
    fn a_small_complete_list_is_kept_and_a_truncated_one_is_not() {
        let (text, entries) = list(Some(365), 365);
        assert!(plausible(&text, entries));
        let (text, entries) = list(Some(224_729), 5_000);
        assert!(!plausible(&text, entries));
        let (text, entries) = list(Some(365), 0);
        assert!(!plausible(&text, entries));
        // No declared size (not a HaGeZi file, or an error page): the floor.
        let (text, entries) = list(None, 365);
        assert!(!plausible(&text, entries));
        let (text, entries) = list(None, MIN_PLAUSIBLE_ENTRIES);
        assert!(plausible(&text, entries));
        assert!(!plausible("<html>Not Found</html>", 0));
    }
}
