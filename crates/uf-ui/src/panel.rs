//! The panel (successor of `DashboardPanel`): an egui window in its own
//! process, opened by the tray with `--panel`. It reads the files in the
//! config folder; settings it saves are applied by asking the tray to
//! restart the engine. The look lives in `theme`.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Margin, RichText};
use uf_core::config::{Config, DNS_PROVIDERS, DnsMode, dns_provider_index};
use uf_proto::packet::PROFILES;

use crate::theme::{self, icon, palette};
use crate::tray::{self, EngineState};

/// Ad-blocking strengths, weakest first: HaGeZi list names in
/// `ad_block_lists` (see `uf_adblock::list_sources`), the label, the size in
/// thousands of names (the height of its bar) and what to expect.
const STRENGTHS: [(&str, &str, u16, &str); 4] = [
    ("light", "Hafif", 103, "Neredeyse hiç yanlış engel yok."),
    ("multi", "Normal", 197, "Günlük kullanım için dengeli."),
    (
        "pro",
        "Pro",
        362,
        "AdGuard filtresiyle birlikte. Önerilen seviye.",
    ),
    (
        "pro.plus",
        "Pro++",
        392,
        "AdGuard filtresiyle birlikte. En sıkı seviye, nadiren bir siteyi bozabilir.",
    ),
];
const TRACKING: &str = "native.winoffice";
const ANNOYANCES: &str = "popupads";
const DOH: &str = "doh";
const SECURITY: [&str; 2] = ["tif", "fake"];
const GAMBLING: &str = "gambling";
const ADULT: &str = "nsfw";
const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
/// What each entry of `PROFILES` does, by position.
const PROFILE_LABELS: [&str; PROFILES.len()] = [
    "sahte paket, otomatik TTL",
    "sıra örtüşmesi",
    "ters sırada parçalar",
    "IP parçalama",
    "sahte paket, hatalı sıra numarası",
    "sahte paket, hatalı sağlama toplamı",
];
/// Kinds the learned-sites filter offers, by index.
const LEARNED_KINDS: [&str; 3] = ["Tümü", "Siteler", "IP adresleri"];
const ALLOW_FILE: &str = "adblock-allow.txt";
/// Learned sites shown before "daha göster".
const LEARNED_SHORT: usize = 8;
/// Entries of each list on the overview.
const OVERVIEW_ROWS: usize = 7;

pub fn run() -> i32 {
    let icon =
        eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/unfence-icon.png"))
            .unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Unfence")
            .with_icon(icon)
            .with_inner_size(theme::WINDOW_SIZE)
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };
    let result = eframe::run_native(
        "Unfence",
        options,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(Panel::new()))
        }),
    );
    match result {
        Ok(()) => 0,
        Err(error) => {
            tracing::error!("Panel acilamadi: {error}");
            1
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Dpi,
    AdBlock,
    Dns,
    Processes,
    Log,
}

/// What the panel edits in config.json; compared with the saved copy to show
/// the save bar only when something changed. Protection features map onto
/// `ad_block_lists` names; names the panel does not know are kept as they are.
#[derive(Clone, PartialEq, Eq, Default)]
struct Settings {
    ads: bool,
    strength: usize, // index into STRENGTHS
    tracking: bool,
    annoyances: bool,
    doh: bool,
    security: bool,
    gambling: bool,
    adult: bool,
    other_lists: Vec<String>,
    dns_worker: bool,
    dns_provider: usize, // index into DNS_PROVIDERS
    dpi_manual: bool,
    dpi_profile: usize, // index into PROFILES; kept while automatic
    allow: Vec<String>,
    include: Vec<String>,
    exclude: Vec<String>,
}

impl Settings {
    fn from_config(config: &Config) -> Self {
        let listed = |name: &str| config.ad_block_lists.iter().any(|l| l == name);
        // With blocking off every feature shows off, whatever the lists say.
        let has = |name: &str| config.ad_block && listed(name);
        let strongest = STRENGTHS.iter().rposition(|(name, ..)| listed(name));
        let managed: Vec<&str> = STRENGTHS
            .iter()
            .map(|(name, ..)| *name)
            .chain([TRACKING, ANNOYANCES, DOH, GAMBLING, ADULT])
            .chain(SECURITY)
            .collect();
        let profile = PROFILES
            .iter()
            .position(|(name, _)| *name == config.dpi_strategy);
        Self {
            ads: config.ad_block && strongest.is_some(),
            strength: strongest.unwrap_or(2),
            tracking: has(TRACKING),
            annoyances: has(ANNOYANCES),
            doh: has(DOH),
            security: SECURITY.iter().any(|name| has(name)),
            gambling: has(GAMBLING),
            adult: has(ADULT),
            other_lists: config
                .ad_block_lists
                .iter()
                .filter(|l| !managed.contains(&l.as_str()))
                .cloned()
                .collect(),
            dns_worker: config.dns_mode == DnsMode::Worker,
            dns_provider: dns_provider_index(&config.dns_provider),
            dpi_manual: profile.is_some(),
            dpi_profile: profile.unwrap_or(0),
            allow: config.ad_block_allow.clone(),
            include: config.process_include.clone(),
            exclude: config.process_exclude.clone(),
        }
    }

    fn lists(&self) -> Vec<String> {
        let mut lists: Vec<&str> = Vec::new();
        if self.ads {
            lists.push(STRENGTHS[self.strength].0);
        }
        for (on, names) in [
            (self.tracking, &[TRACKING][..]),
            (self.annoyances, &[ANNOYANCES][..]),
            (self.doh, &[DOH][..]),
            (self.security, &SECURITY[..]),
            (self.gambling, &[GAMBLING][..]),
            (self.adult, &[ADULT][..]),
        ] {
            if on {
                lists.extend(names);
            }
        }
        lists
            .into_iter()
            .map(String::from)
            .chain(self.other_lists.iter().cloned())
            .collect()
    }

    fn apply(&self, config: &mut Config) {
        let lists = self.lists();
        config.ad_block = lists.len() > self.other_lists.len();
        if config.ad_block {
            config.ad_block_lists = lists;
        }
        // DnsMode::Worker means "encrypted DNS on"; the Worker is only a fallback now.
        config.dns_mode = if self.dns_worker {
            DnsMode::Worker
        } else {
            DnsMode::System
        };
        config.dns_provider = DNS_PROVIDERS[self.dns_provider].id.into();
        config.dpi_strategy = if self.dpi_manual {
            PROFILES[self.dpi_profile].0.into()
        } else {
            String::new()
        };
        config.ad_block_allow = self.allow.clone();
        config.process_include = self.include.clone();
        config.process_exclude = self.exclude.clone();
    }
}

struct Panel {
    /// As the tray last answered; None without a tray.
    engine: Option<EngineState>,
    engine_at: Option<Instant>,
    /// The setup console this panel started.
    setup: Option<std::process::Child>,
    worker_url: String,
    learned: Vec<(String, &'static str)>, // (site, profile)
    page: Page,
    dir: Option<PathBuf>,
    settings: Settings,
    saved: Settings,
    /// Whether `saved` came from the file; saving defaults over it would erase it.
    loaded: bool,
    // Add-field contents, kept out of Settings so typing is not "unsaved".
    allow_draft: String,
    include_draft: String,
    exclude_draft: String,
    learned_query: String,
    learned_kind: usize, // index into LEARNED_KINDS
    learned_all: bool,
    status: Option<(String, bool)>, // (message, success)
    recent: Vec<(String, u64)>,
    total_blocked: u64,
    /// Names in force and when their lists were downloaded (Unix seconds).
    rules: u64,
    lists_updated: Option<u64>,
    files_at: Option<Instant>,
    log: String,
}

impl Panel {
    fn new() -> Self {
        let mut panel = Self {
            engine: None,
            engine_at: None,
            setup: None,
            worker_url: String::new(),
            learned: Vec::new(),
            page: Page::Overview,
            dir: uf_core::paths::config_dir(),
            settings: Settings::default(),
            saved: Settings::default(),
            loaded: false,
            allow_draft: String::new(),
            include_draft: String::new(),
            exclude_draft: String::new(),
            learned_query: String::new(),
            learned_kind: 0,
            learned_all: false,
            status: None,
            recent: Vec::new(),
            total_blocked: 0,
            rules: 0,
            lists_updated: None,
            files_at: None,
            log: String::new(),
        };
        if !panel.load_settings() {
            panel.status = Some(("Yapılandırma okunamadı.".into(), false));
        }
        panel.learned = panel.dir.as_deref().map(learned_sites).unwrap_or_default();
        panel
    }

    fn load_config(&self) -> Option<Config> {
        let mut config = Config::default();
        config.load_from(self.dir.as_ref()?);
        (!config.load_failed).then_some(config)
    }

    fn load_settings(&mut self) -> bool {
        let (Some(dir), Some(config)) = (&self.dir, self.load_config()) else {
            return false;
        };
        let mut fresh = Settings::from_config(&config);
        // shortcut: with only other features on, the file names no strength and
        // it is known until the panel closes; give it a key if that is missed.
        if self.loaded && !fresh.ads {
            fresh.strength = self.settings.strength;
        }
        add_missing(&mut fresh.allow, released(dir));
        self.saved = fresh.clone();
        self.settings = fresh;
        self.worker_url = config.worker_url;
        self.loaded = true;
        true
    }

    /// Opens `unfence.exe --setup-only` (or `--redeploy`) in its own console.
    fn launch_setup(&mut self, redeploy: bool) {
        use std::os::windows::process::CommandExt;
        if self.setup.is_some() {
            return;
        }
        let spawned = std::env::current_exe().and_then(|exe| {
            std::process::Command::new(exe)
                .arg(if redeploy {
                    "--redeploy"
                } else {
                    "--setup-only"
                })
                .creation_flags(CREATE_NEW_CONSOLE)
                .spawn()
        });
        match spawned {
            Ok(child) => self.setup = Some(child),
            Err(error) => self.status = Some((format!("Kurulum açılamadı: {error}"), false)),
        }
    }

    fn poll_setup(&mut self) {
        let Some(child) = &mut self.setup else {
            return;
        };
        let Ok(Some(status)) = child.try_wait() else {
            return;
        };
        self.setup = None;
        let Some(config) = self.load_config() else {
            return;
        };
        self.worker_url = config.worker_url.clone();
        if !status.success() || config.worker_url.is_empty() {
            self.status = Some((
                "Kurulum tamamlanamadı. Nedeni kurulum penceresinde yazıyordu; yeniden deneyebilirsin."
                    .into(),
                false,
            ));
            return;
        }
        tray::notify_tray_restart();
        let text = if self.stopped() {
            "Worker hazır. Koruma açılınca kullanılır."
        } else {
            "Worker hazır; ağ motoru yeniden başlıyor."
        };
        self.status = Some((text.into(), true));
    }

    /// The tray leaves a stopped engine alone when settings change.
    fn stopped(&self) -> bool {
        matches!(
            self.engine,
            Some(EngineState::Stopped | EngineState::Stopping)
        )
    }

    /// Re-reads config.json and changes only what this panel edits, so a
    /// concurrent change (tray DNS toggle, setup) is not overwritten.
    fn save_settings(&mut self) {
        let (true, Some(dir), Some(mut config)) =
            (self.loaded, self.dir.clone(), self.load_config())
        else {
            self.status = Some(("Yapılandırma okunamadı; kaydedilmedi.".into(), false));
            return;
        };
        if self.settings.dns_worker == self.saved.dns_worker {
            // Not edited here; the tray may have switched it since.
            self.settings.dns_worker = config.dns_mode == DnsMode::Worker;
        }
        // Released in the tray since the last look at the file.
        let mut new = released(&dir);
        new.retain(|name| !self.saved.allow.contains(name));
        add_missing(&mut self.settings.allow, new);
        self.settings.apply(&mut config);
        if let Err(error) = config.save_to(&dir) {
            self.status = Some((format!("Kaydedilemedi: {error}"), false));
            return;
        }
        // config.json has these names now, and the engine reads it again.
        let _ = std::fs::remove_file(dir.join(ALLOW_FILE));
        let told = tray::notify_tray_restart()
            || crate::service::Control::open().is_some_and(|service| service.reload());
        let text = if !told {
            "Kaydedildi. Unfence çalışmıyor; ayarlar bir sonraki başlatmada geçerli."
        } else if self.stopped() {
            "Kaydedildi. Koruma açılınca geçerli olur."
        } else {
            "Kaydedildi. Ağ motoru yeni ayarlarla yeniden başlıyor."
        };
        self.status = Some((text.into(), true));
        self.load_settings();
    }

    fn refresh_files(&mut self, force: bool) {
        if !force
            && self
                .files_at
                .is_some_and(|at| at.elapsed() < Duration::from_secs(3))
        {
            return;
        }
        self.files_at = Some(Instant::now());
        // The tray's menu and the setup window change the file as well.
        if !self.loaded || self.settings == self.saved {
            self.load_settings();
        }
        let Some(dir) = &self.dir else {
            return;
        };
        // Written by the engine: "#name<TAB>N" lines, then "host<TAB>count".
        let recent = std::fs::read_to_string(dir.join("adblock-recent.txt")).unwrap_or_default();
        self.recent.clear();
        self.lists_updated = None;
        for line in recent.lines() {
            if let Some((host, count)) = line.split_once('\t') {
                let count = count.trim().parse().unwrap_or(0);
                match host {
                    "#total" => self.total_blocked = count,
                    "#rules" => self.rules = count,
                    "#updated" => self.lists_updated = Some(count),
                    _ if host.starts_with('#') => {}
                    _ => self.recent.push((host.to_string(), count)),
                }
            }
        }
        if self.page == Page::Log {
            self.log = tail(&dir.join(uf_core::paths::LOG_FILE), 96 * 1024);
        }
    }

    fn allow_host(&mut self, host: &str) {
        use std::io::Write;
        let written = self.dir.as_ref().is_some_and(|dir| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(ALLOW_FILE))
                .and_then(|mut file| writeln!(file, "{host}"))
                .is_ok()
        });
        if written {
            add_missing(&mut self.saved.allow, vec![host.into()]);
            add_missing(&mut self.settings.allow, vec![host.into()]);
        }
        self.status = Some(if written {
            (
                format!("{host} serbest bırakıldı; birkaç saniye içinde geçerli olur."),
                true,
            )
        } else {
            ("İzin listesine yazılamadı.".into(), false)
        });
    }
}

/// Names released with "İzin ver", here or in the tray's menu; the running
/// engine reads this file every few seconds.
fn released(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let text = std::fs::read_to_string(dir.join(ALLOW_FILE)).unwrap_or_default();
    uf_adblock::for_each_domain(&text, |name| names.push(name.to_owned()));
    names
}

fn add_missing(list: &mut Vec<String>, names: Vec<String>) {
    for name in names {
        if !list.contains(&name) {
            list.push(name);
        }
    }
}

/// How the block lists stand: "362 bin adres, 3 saat önce güncellendi".
fn lists_state(rules: u64, age: Option<Duration>) -> String {
    let Some(age) = age else {
        return "Listeler internet gelince indirilecek".into();
    };
    let when = match age.as_secs() / 3600 {
        0 => "az önce".to_owned(),
        hours @ 1..48 => format!("{hours} saat önce"),
        hours => format!("{} gün önce", hours / 24),
    };
    let rules = match rules {
        0..1000 => rules.to_string(),
        _ => format!("{} bin", rules / 1000),
    };
    format!("{rules} adres, {when} güncellendi")
}

/// 1284 as "1.284".
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push('.');
        }
        text.push(digit);
    }
    text
}

/// "[2026-12-23 16:41:05.123] [1234] [info] message" as its time, level and
/// message; None for a line of another shape.
fn split_log(line: &str) -> Option<(&str, &str, &str)> {
    let (stamp, rest) = line.strip_prefix('[')?.split_once("] [")?;
    let (_, rest) = rest.split_once("] [")?;
    let (level, message) = rest.split_once("] ")?;
    Some((stamp.get(5..19)?, level, message))
}

/// The sites the engine learned a profile for, as (site, profile). The same
/// site on two networks shows once per profile.
fn learned_sites(dir: &Path) -> Vec<(String, &'static str)> {
    let learner = uf_strategy::Learner::new(dir.join(uf_core::paths::STRATEGY_FILE));
    learner.load();
    let mut sites: Vec<_> = learner
        .learned()
        .into_iter()
        .map(|(key, profile)| match key.split_once('|') {
            Some((_, site)) => (site.to_owned(), profile),
            None => (key, profile),
        })
        .collect();
    sites.sort();
    sites.dedup();
    sites
}

/// Learned entries whose site contains `query` (any case), of the
/// `LEARNED_KINDS` kind: 0 all, 1 host names, 2 IP addresses.
fn filter_learned<'a>(
    learned: &'a [(String, &'static str)],
    query: &str,
    kind: usize,
) -> Vec<&'a (String, &'static str)> {
    let query = query.trim().to_lowercase();
    learned
        .iter()
        .filter(|(site, _)| {
            let ip = site.parse::<std::net::IpAddr>().is_ok();
            (kind == 0 || (kind == 2) == ip) && site.to_lowercase().contains(&query)
        })
        .collect()
}

/// What a learned profile does, in words.
fn method(profile: &str) -> &str {
    PROFILES
        .iter()
        .position(|(name, _)| *name == profile)
        .map_or(profile, |index| PROFILE_LABELS[index])
}

/// The last `limit` bytes of a text file, starting at a line boundary.
fn tail(path: &Path, limit: usize) -> String {
    use std::io::{Read, Seek, SeekFrom};
    // Reads only the tail, not the whole (up to 512 KiB) file.
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    let length = file.metadata().map_or(0, |m| m.len());
    let start = length.saturating_sub(limit as u64);
    let mut bytes = Vec::with_capacity(limit);
    if file.seek(SeekFrom::Start(start)).is_err() || file.read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    match (start, text.find('\n')) {
        (0, _) | (_, None) => text.into_owned(),
        (_, Some(newline)) => text[newline + 1..].to_string(),
    }
}

impl eframe::App for Panel {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.refresh_files(false);
        self.poll_setup();
        if self
            .engine_at
            .is_none_or(|at| at.elapsed() > Duration::from_millis(700))
        {
            self.engine_at = Some(Instant::now());
            self.engine = tray::engine_state(self.engine);
        }
        ui.ctx().request_repaint_after(Duration::from_secs(1));
        let p = palette(ui);

        egui::Panel::left("nav")
            .resizable(false)
            .exact_size(theme::SIDEBAR_WIDTH)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.ground)
                    .inner_margin(Margin::symmetric(14, 20)),
            )
            .show(ui, |ui| self.sidebar(ui));

        if self.settings != self.saved {
            egui::Panel::bottom("save")
                .show_separator_line(false)
                .frame(
                    egui::Frame::new()
                        .fill(p.raised)
                        .inner_margin(Margin::symmetric(32, 12)),
                )
                .show(ui, |ui| {
                    theme::bar(
                        ui,
                        42.0,
                        |ui| {
                            ui.label("Kaydedilmemiş değişiklikler var");
                        },
                        |ui| {
                            if theme::primary_button(ui, "Kaydet ve uygula").clicked() {
                                self.save_settings();
                            }
                            if theme::button(ui, "Geri al").clicked() {
                                self.settings = self.saved.clone();
                            }
                        },
                    );
                });
        } else {
            // Ids on the page count on from here: the focus stays when the bar comes.
            ui.skip_ahead_auto_ids(1);
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.ground))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(self.page as usize)
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        if self.page == Page::Overview {
                            self.hero(ui);
                        }
                        egui::Frame::new()
                            .inner_margin(Margin {
                                left: 32,
                                right: 32,
                                top: if self.page == Page::Overview { 14 } else { 26 },
                                bottom: 32,
                            })
                            .show(ui, |ui| {
                                // set_max_width can also widen; never past the window.
                                let width = ui.available_width().min(theme::CONTENT_MAX_WIDTH);
                                ui.set_max_width(width);
                                self.status_banner(ui);
                                match self.page {
                                    Page::Overview => self.overview_page(ui),
                                    Page::Dpi => self.dpi_page(ui),
                                    Page::AdBlock => self.ad_block_page(ui),
                                    Page::Dns => self.dns_page(ui),
                                    Page::Processes => self.process_page(ui),
                                    Page::Log => self.log_page(ui),
                                }
                            });
                    });
            });
    }
}

impl Panel {
    fn sidebar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            theme::logo(ui, 36.0);
            ui.label(RichText::new("Unfence").font(theme::semibold(21.0)));
        });
        ui.add_space(16.0);
        ui.spacing_mut().item_spacing.y = 4.0;
        for (page, glyph, label) in [
            (Page::Overview, icon::HOME, "Özet"),
            (Page::Dpi, icon::LINK, "DPI"),
            (Page::AdBlock, icon::BLOCKED, "Reklam Engelleme"),
            (Page::Dns, icon::GLOBE, "DNS"),
            (Page::Processes, icon::APPS, "Uygulamalar"),
            (Page::Log, icon::DOCUMENT, "Kayıtlar"),
        ] {
            if theme::nav_item(ui, glyph, label, self.page == page).clicked() && self.page != page {
                self.open(page);
            }
        }
    }

    fn open(&mut self, page: Page) {
        self.page = page;
        self.status = None;
        match page {
            Page::Log => self.refresh_files(true),
            Page::Overview | Page::Dpi => {
                self.learned = self.dir.as_deref().map(learned_sites).unwrap_or_default();
            }
            _ => {}
        }
    }

    fn status_banner(&mut self, ui: &mut egui::Ui) {
        let Some((text, success)) = self.status.clone() else {
            ui.skip_ahead_auto_ids(2); // as the banner takes, see the save bar
            return;
        };
        let p = palette(ui);
        theme::surface(ui, Margin::symmetric(16, 6), |ui| {
            theme::bar(
                ui,
                32.0,
                |ui| {
                    let color = if success { p.text } else { p.red };
                    ui.add(egui::Label::new(RichText::new(text).color(color)).truncate());
                },
                |ui| {
                    if theme::link(ui, "Kapat").clicked() {
                        self.status = None;
                    }
                },
            );
        });
        ui.add_space(12.0);
    }

    /// The state in words and as the fence, with the button that changes it.
    fn hero(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui);
        let (title, text) = match self.engine {
            Some(EngineState::Running) => ("Koruma açık", self.what_is_on()),
            Some(EngineState::Starting) => ("Başlatılıyor", "Ağ motoru açılıyor.".into()),
            Some(EngineState::Stopping) => (
                "Durduruluyor",
                "Trafik birazdan olağan yoluna döner.".into(),
            ),
            Some(EngineState::Stopped) => (
                "Koruma kapalı",
                "Trafik olduğu gibi geçiyor. Engelli siteler açılmaz, reklamlar engellenmez."
                    .into(),
            ),
            Some(EngineState::Failed) => (
                "Başlatılamadı",
                "Trafik olduğu gibi geçiyor. Nedeni Kayıtlar sayfasında yazar.".into(),
            ),
            None => (
                "Durum bilinmiyor",
                "Unfence'in saatin yanındaki simgesi çalışmıyor. Unfence'i yeniden aç.".into(),
            ),
        };
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), 272.0),
            egui::Sense::hover(),
        );
        ui.painter().rect_filled(rect, 0.0, p.surface);
        let mut words = rect;
        words.min += egui::vec2(32.0, 46.0);
        words.max.x = rect.left() + 392.0;
        let mut picture = rect;
        picture.min.x = words.right() + 12.0;
        theme::fence(ui, picture, self.engine == Some(EngineState::Running));
        theme::at(ui, words, egui::Layout::top_down(egui::Align::LEFT), |ui| {
            ui.label(RichText::new(title).font(theme::semibold(44.0)));
            ui.label(RichText::new(text).size(16.0).color(p.soft));
            ui.add_space(8.0);
            let clicked = match self.engine {
                Some(EngineState::Running | EngineState::Starting) => {
                    theme::button(ui, "Durdur").clicked().then_some(false)
                }
                Some(EngineState::Stopped | EngineState::Failed) => {
                    theme::primary_button(ui, "Başlat")
                        .clicked()
                        .then_some(true)
                }
                _ => None,
            };
            if let Some(on) = clicked {
                tray::set_engine(on);
                self.engine_at = None;
            }
        });
    }

    /// What the running engine does, from the saved settings.
    fn what_is_on(&self) -> String {
        let mut parts = vec!["Engelli siteler açılıyor"];
        if self.saved.ads {
            parts.push("reklamlar engelleniyor");
        }
        if self.saved.dns_worker {
            parts.push("şifreli DNS açık");
        }
        parts.join(", ") + "."
    }

    fn lists_line(&self) -> String {
        let age = self.lists_updated.map(|at| {
            let at = UNIX_EPOCH + Duration::from_secs(at);
            SystemTime::now().duration_since(at).unwrap_or_default()
        });
        lists_state(self.rules, age)
    }

    fn overview_page(&mut self, ui: &mut egui::Ui) {
        let line = egui::Stroke::new(1.0, palette(ui).line);
        let top = ui.cursor().min;
        let width = ui.available_width();
        let mut go = None;
        let lists = self.lists_line();
        theme::split(ui, 48.0, &[1.0, 1.0, 1.0], |columns| {
            let (value, note) = if self.saved.dpi_manual {
                (
                    "Tek yöntem".to_owned(),
                    PROFILE_LABELS[self.saved.dpi_profile].to_owned(),
                )
            } else if self.learned.is_empty() {
                (
                    "Henüz site yok".to_owned(),
                    "Engelli bir siteye girince öğrenilir".to_owned(),
                )
            } else {
                (
                    format!("{} site öğrenildi", thousands(self.learned.len() as u64)),
                    "Yenileri kendiliğinden öğreniliyor".to_owned(),
                )
            };
            fact(&mut columns[0], "Engelli siteler", &value, &note, |ui| {
                if theme::link(ui, "Ayarla").clicked() {
                    go = Some(Page::Dpi);
                }
            });
            let s = &mut self.settings;
            let (value, note) = if s.ads {
                (
                    format!("{} engellendi", thousands(self.total_blocked)),
                    lists,
                )
            } else {
                ("Kapalı".to_owned(), "Reklamlar engellenmiyor".to_owned())
            };
            fact(&mut columns[1], "Reklam engelleme", &value, &note, |ui| {
                theme::switch(ui, &mut s.ads, "Reklam engelleme");
            });
            let next = DNS_PROVIDERS[usize::from(s.dns_provider == 0)].name;
            let (value, note) = if s.dns_worker {
                (
                    DNS_PROVIDERS[s.dns_provider].name,
                    format!("Yanıt vermezse {next} sorulur"),
                )
            } else {
                ("Kapalı", "Sorgular Windows'un DNS'ine gidiyor".to_owned())
            };
            fact(&mut columns[2], "Şifreli DNS", value, &note, |ui| {
                theme::switch(ui, &mut s.dns_worker, "Şifreli DNS");
            });
        });
        let bottom = ui.cursor().top() - 8.0;
        for third in [1.0, 2.0] {
            let x = top.x + third * (width + 48.0) / 3.0 - 24.0;
            ui.painter().vline(x, top.y + 4.0..=bottom, line);
        }
        ui.add_space(12.0);

        let mut allow = None;
        theme::split(ui, 48.0, &[1.5, 1.0], |columns| {
            let ui = &mut columns[0];
            theme::section_title(ui, "En çok engellenenler", |_| {});
            if self.recent.is_empty() {
                theme::soft(ui, "Henüz engellenen adres yok.");
            }
            let most = self
                .recent
                .iter()
                .map(|(_, n)| *n)
                .max()
                .unwrap_or(1)
                .max(1);
            for (host, count) in self.recent.iter().take(OVERVIEW_ROWS) {
                theme::list_row(
                    ui,
                    43.0,
                    |ui| {
                        ui.add(egui::Label::new(host).truncate());
                    },
                    |ui| {
                        if theme::link(ui, "İzin ver")
                            .on_hover_text(format!("{host} artık engellenmesin"))
                            .clicked()
                        {
                            allow = Some(host.clone());
                        }
                        share_bar(ui, *count, *count as f32 / most as f32);
                    },
                );
            }
            let ui = &mut columns[1];
            theme::section_title(ui, "Öğrenilen siteler", |ui| {
                if theme::link(ui, "Hepsini gör").clicked() {
                    go = Some(Page::Dpi);
                }
            });
            if self.learned.is_empty() {
                theme::soft(ui, "Engelli bir siteye girdiğinde burada görünür.");
            }
            for (site, profile) in self.learned.iter().take(OVERVIEW_ROWS) {
                let method = method(profile).split(',').next().unwrap_or_default();
                theme::list_row(
                    ui,
                    43.0,
                    |ui| {
                        ui.add(egui::Label::new(site).truncate());
                    },
                    |ui| theme::soft(ui, method),
                );
            }
        });
        if let Some(host) = allow {
            self.allow_host(&host);
        }
        if let Some(page) = go {
            self.open(page);
        }
    }

    fn ad_block_page(&mut self, ui: &mut egui::Ui) {
        let lists = self.lists_line();
        let s = &mut self.settings;
        theme::page_header(
            ui,
            "Reklam engelleme",
            &format!("Tarayıcı, oyun ve diğer bütün uygulamalarda çalışır. {lists}."),
            |ui| {
                theme::switch(ui, &mut s.ads, "Reklam engelleme");
            },
        );
        let on = s.ads;
        ui.add_enabled_ui(on, |ui| {
            theme::surface(ui, Margin::symmetric(28, 20), |ui| {
                strength_chart(ui, &mut s.strength);
            });
        });
        ui.add_space(14.0);
        theme::split(ui, 48.0, &[1.2, 1.0], |columns| {
            let ui = &mut columns[0];
            theme::section_title(ui, "Ek koruma", |_| {});
            for (on, title, text) in [
                (
                    &mut s.tracking,
                    "İzleyici koruması",
                    "Windows ve Office telemetrisini keser. Web izleyicilerini reklam listesi engeller.",
                ),
                (
                    &mut s.annoyances,
                    "Açılır pencereler",
                    "Açılır pencere reklam ağlarını engeller. Çerez uyarıları için tarayıcı eklentisi gerekir.",
                ),
                (
                    &mut s.security,
                    "Gezinme güvenliği",
                    "Zararlı yazılım, dolandırıcılık ve sahte alışveriş siteleri.",
                ),
                (
                    &mut s.gambling,
                    "Kumar ve bahis",
                    "Bahis ve casino siteleri.",
                ),
                (
                    &mut s.adult,
                    "Yetişkin içerik",
                    "Yetişkinlere yönelik siteler.",
                ),
            ] {
                theme::feature_row(ui, on, title, text);
            }
            let ui = &mut columns[1];
            theme::section_title(ui, "Her zaman izin verilenler", |_| {});
            theme::soft(ui, "Bu adresler ve alt adresleri hiç engellenmez.");
            ui.add_space(4.0);
            if let Some(index) = theme::tags(ui, &s.allow) {
                s.allow.remove(index);
            }
            theme::add_field(ui, &mut s.allow, &mut self.allow_draft, "ornek.com");
        });
    }

    fn dpi_page(&mut self, ui: &mut egui::Ui) {
        // The page describes the mode chosen here; it applies once saved.
        let s = &mut self.settings;
        let mut mode = usize::from(s.dpi_manual);
        theme::page_header(
            ui,
            "DPI",
            if s.dpi_manual {
                "Seçtiğin yöntem bütün sitelere uygulanır, öğrenme durur."
            } else {
                "Engellenen siteler kendiliğinden öğrenilir, diğer sitelere dokunulmaz."
            },
            |ui| {
                theme::segmented(ui, &mut mode, &["Otomatik", "Elle seç"]);
            },
        );
        s.dpi_manual = mode == 1;
        if !s.dpi_manual {
            // An unsaved profile pick must not keep the save bar up.
            s.dpi_profile = self.saved.dpi_profile;
        }
        // Automatic learning starts with the first profile.
        let shown = if s.dpi_manual { s.dpi_profile } else { 0 };
        theme::surface(ui, Margin::symmetric(28, 24), |ui| {
            method_picture(ui, shown)
        });
        ui.add_space(14.0);
        if s.dpi_manual {
            theme::section_title(ui, "Bütün sitelere uygulanacak yöntem", |_| {});
            theme::split(ui, 8.0, &[1.0, 1.0], |columns| {
                for (index, label) in PROFILE_LABELS.iter().enumerate() {
                    let ui = &mut columns[index % 2];
                    if method_button(ui, label, s.dpi_profile == index).clicked() {
                        s.dpi_profile = index;
                    }
                }
            });
            ui.add_space(14.0);
        }
        self.learned_list(ui);
    }

    fn learned_list(&mut self, ui: &mut egui::Ui) {
        let counts: Vec<String> = LEARNED_KINDS
            .iter()
            .enumerate()
            .map(|(kind, label)| {
                let count = filter_learned(&self.learned, &self.learned_query, kind).len();
                format!("{label} {count}")
            })
            .collect();
        let counts: Vec<&str> = counts.iter().map(String::as_str).collect();
        let any = !self.learned.is_empty();
        theme::section_title(ui, "Öğrenilen siteler", |ui| {
            if any {
                theme::segmented(ui, &mut self.learned_kind, &counts);
                let room = (ui.available_width() - 150.0).clamp(80.0, 170.0);
                theme::text_field(ui, &mut self.learned_query, "Ara", room);
            }
        });
        if !any {
            theme::soft(ui, "Henüz yok. Engelli bir siteye ilk girişinde öğrenilir.");
            return;
        }
        ui.add_space(6.0);
        let found = filter_learned(&self.learned, &self.learned_query, self.learned_kind);
        if found.is_empty() {
            theme::soft(ui, "Eşleşen site yok.");
        }
        let short = found.len() > LEARNED_SHORT && !self.learned_all;
        let shown = if short { LEARNED_SHORT } else { found.len() };
        for (site, profile) in &found[..shown] {
            let half = ui.available_width() * 0.55;
            theme::list_row(
                ui,
                43.0,
                |ui| {
                    ui.add(egui::Label::new(site).truncate());
                },
                |ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(half, 43.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(half);
                            theme::soft(ui, method(profile));
                        },
                    );
                },
            );
        }
        let rest = found.len() - shown;
        if short && theme::link(ui, &format!("{rest} site daha göster")).clicked() {
            self.learned_all = true;
        }
    }

    fn dns_page(&mut self, ui: &mut egui::Ui) {
        let s = &mut self.settings;
        theme::page_header(
            ui,
            "DNS",
            "Adres sorguları şifreli gider, internet sağlayıcının sahte yanıtları işe yaramaz.",
            |ui| {
                theme::switch(ui, &mut s.dns_worker, "Şifreli DNS");
            },
        );
        let on = s.dns_worker;
        ui.add_enabled_ui(on, |ui| {
            theme::surface(ui, Margin::symmetric(28, 22), |ui| {
                provider_chart(ui, &mut s.dns_provider);
                ui.add_space(8.0);
                theme::soft(
                    ui,
                    "İlk sıraya koymak istediğine tıkla. Yanıt vermeyen sağlayıcı bir dakika atlanır, sıradakine sorulur.",
                );
            });
        });
        ui.add_space(14.0);

        let mut action = None;
        theme::split(ui, 48.0, &[1.0, 1.0], |columns| {
            let ui = &mut columns[0];
            theme::section_title(ui, "Uygulamalar", |_| {});
            theme::feature_row(
                ui,
                &mut s.doh,
                "Uygulamaların kendi DNS'ini kapat",
                "Reklam engelini kendi şifreli DNS'iyle atlayan uygulamaları durdurur. \
                 Windows'un kendi şifreli DNS'i açıksa kapalı bırak.",
            );
            let ui = &mut columns[1];
            theme::section_title(ui, "Yedek Worker", |_| {});
            theme::soft(
                ui,
                "Bütün sağlayıcıların engellendiği ağlar için kendi ücretsiz Cloudflare hesabında \
                 çalışır. Oradan yalnızca DNS sorguları geçer.",
            );
            let installed = !self.worker_url.is_empty();
            if installed {
                let host = uf_net::http::host_from_url(&self.worker_url);
                ui.add(egui::Label::new(format!("Kurulu: {host}")).truncate());
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if self.setup.is_some() {
                    ui.spinner();
                    theme::soft(ui, "Kurulum penceresi açık");
                    return;
                }
                let label = if installed {
                    "Yeniden kur"
                } else {
                    "Kurulumu başlat"
                };
                if theme::button(ui, label).clicked() {
                    action = Some(false);
                }
                if installed && theme::button(ui, "Worker'ı güncelle").clicked() {
                    action = Some(true);
                }
            });
        });
        if let Some(redeploy) = action {
            self.launch_setup(redeploy);
        }
    }

    fn process_page(&mut self, ui: &mut egui::Ui) {
        theme::page_header(
            ui,
            "Uygulamalar",
            "Unfence hangi uygulamaların trafiğine dokunsun?",
            |_| {},
        );
        let s = &mut self.settings;
        theme::split(ui, 48.0, &[1.0, 1.0], |columns| {
            name_list(
                &mut columns[0],
                "Hariç tutulanlar",
                "Bağlantılarına dokunulmaz. Windows üzerinden sorulan adreslerde reklam engeli ve \
                 şifreli DNS yine geçerlidir. İki listede birden olan uygulama hariç tutulur.",
                "Hariç tutulan uygulama yok.",
                "oyun.exe",
                &mut s.exclude,
                &mut self.exclude_draft,
            );
            name_list(
                &mut columns[1],
                "Yalnızca bunlar",
                "Doldurursan başka uygulamalara dokunulmaz. Windows üzerinden sorulan adreslerde \
                 reklam engeli ve şifreli DNS yine geçerlidir.",
                "Liste boş, bütün uygulamalar korunuyor.",
                "chrome.exe",
                &mut s.include,
                &mut self.include_draft,
            );
        });
        ui.add_space(14.0);
        // The engine's own parser, for the "invalid include" warning.
        let rules = uf_divert::rules::Rules::new(&s.include, &s.exclude);
        if rules.include_list_invalid() {
            let red = palette(ui).red;
            ui.label(
                RichText::new("\"Yalnızca bunlar\" listesi geçersiz: koruma başlamaz.").color(red),
            );
        }
        theme::soft(
            ui,
            "Dosya adı ya da tam yol yazabilirsin. * her şeyin, ? tek bir harfin yerini tutar.",
        );
    }

    fn log_page(&mut self, ui: &mut egui::Ui) {
        let mut refresh = false;
        theme::page_header(
            ui,
            "Kayıtlar",
            "Son kayıtlar. Dosya dolunca en eskiler silinir.",
            |ui| refresh = theme::button(ui, "Yenile").clicked(),
        );
        if refresh {
            self.refresh_files(true);
        }
        let p = palette(ui);
        let height = (ui.clip_rect().bottom() - ui.cursor().top() - 68.0).max(260.0);
        theme::surface(ui, Margin::symmetric(22, 16), |ui| {
            let lines: Vec<&str> = self.log.lines().collect();
            if lines.is_empty() {
                theme::soft(ui, "Henüz kayıt yok.");
            }
            ui.spacing_mut().item_spacing.y = 6.0;
            // Or every line would be as tall as a button.
            ui.spacing_mut().interact_size.y = 17.0;
            egui::ScrollArea::both()
                .auto_shrink(false)
                .max_height(height)
                .stick_to_bottom(true)
                .show_rows(ui, 17.0, lines.len(), |ui, rows| {
                    for line in &lines[rows] {
                        ui.horizontal(|ui| {
                            let text = |text: &str, color| {
                                let text = RichText::new(text).monospace().color(color);
                                egui::Label::new(text).extend()
                            };
                            let Some((time, level, message)) = split_log(line) else {
                                ui.add(text(line, p.text));
                                return;
                            };
                            let (level, color) = match level {
                                "warning" => ("uyarı", theme::ACCENT),
                                "error" => ("hata ", p.red),
                                _ => ("bilgi", p.soft),
                            };
                            ui.add(text(time, p.soft));
                            ui.add(text(level, color));
                            ui.add(text(message, p.text));
                        });
                    }
                });
        });
    }
}

/// One of the overview's three figures: name and control, value, note.
fn fact(
    ui: &mut egui::Ui,
    name: &str,
    value: &str,
    note: &str,
    control: impl FnOnce(&mut egui::Ui),
) {
    let p = palette(ui);
    ui.spacing_mut().item_spacing.y = 2.0;
    theme::bar(ui, 38.0, |ui| theme::soft(ui, name), control);
    let size = (ui.available_width() / 9.0).clamp(19.0, 25.0);
    ui.add(egui::Label::new(RichText::new(value).font(theme::semibold(size))).truncate());
    ui.label(RichText::new(note).size(14.0).color(p.soft));
}

/// A count with a bar for its share of the largest one (right to left).
fn share_bar(ui: &mut egui::Ui, count: u64, share: f32) {
    let p = palette(ui);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(150.0, 20.0), egui::Sense::hover());
    ui.painter().text(
        rect.right_center(),
        egui::Align2::RIGHT_CENTER,
        thousands(count),
        egui::FontId::proportional(14.0),
        p.soft,
    );
    let mut bar = egui::Rect::from_center_size(rect.center(), egui::vec2(0.0, 8.0));
    bar.min.x = rect.left();
    bar.max.x = rect.left() + 84.0;
    ui.painter().rect_filled(bar, 2.0, p.raised);
    bar.max.x = bar.left() + 84.0 * share.max(0.05);
    ui.painter().rect_filled(bar, 2.0, p.soft);
}

/// The strengths as fence slats, each as tall as its list is long.
fn strength_chart(ui: &mut egui::Ui, strength: &mut usize) {
    const HEIGHT: f32 = 222.0;
    const BAR: f32 = 150.0;
    let p = palette(ui);
    let largest = f32::from(STRENGTHS[STRENGTHS.len() - 1].2);
    theme::split(ui, 40.0, &[2.0, 1.0], |columns| {
        let ui = &mut columns[0];
        let (area, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), HEIGHT),
            egui::Sense::hover(),
        );
        let step = (area.width() + 14.0) / STRENGTHS.len() as f32;
        for (index, (_, label, size, _)) in STRENGTHS.iter().enumerate() {
            let mut column = area;
            column.min.x += step * index as f32;
            column.max.x = column.min.x + step - 14.0;
            let mut slat = column;
            slat.max.y -= 34.0;
            slat.min.y = slat.max.y - BAR * f32::from(*size) / largest;
            let chosen = *strength == index;
            if theme::slat_choice(ui, column, slat, chosen, label).clicked() {
                *strength = index;
            }
            let color = if chosen { p.text } else { p.soft };
            ui.painter().text(
                slat.center_top() - egui::vec2(0.0, 6.0),
                egui::Align2::CENTER_BOTTOM,
                format!("{size} bin"),
                egui::FontId::proportional(15.0),
                color,
            );
            ui.painter().text(
                egui::pos2(column.center().x, column.bottom() - 12.0),
                egui::Align2::CENTER_CENTER,
                label,
                theme::semibold(17.0),
                color,
            );
        }
        let ui = &mut columns[1];
        let (_, label, _, about) = STRENGTHS[*strength];
        ui.add_space(98.0);
        theme::soft(ui, "Seviye");
        ui.label(RichText::new(label).font(theme::semibold(30.0)));
        theme::soft(ui, about);
    });
}

/// The DNS providers as slats, tallest first in the order they are asked.
fn provider_chart(ui: &mut egui::Ui, chosen: &mut usize) {
    const HEIGHTS: [f32; DNS_PROVIDERS.len()] = [188.0, 140.0, 110.0, 90.0];
    const RANKS: [&str; DNS_PROVIDERS.len()] = ["Önce", "Sonra", "Üçüncü", "Dördüncü"];
    let p = palette(ui);
    let enabled = ui.is_enabled();
    let (area, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), 216.0),
        egui::Sense::hover(),
    );
    let step = (area.width() + 14.0) / DNS_PROVIDERS.len() as f32;
    let first = *chosen;
    for (index, provider) in DNS_PROVIDERS.iter().enumerate() {
        // The chosen one, then the others in the table's order.
        let rank = match index.cmp(&first) {
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Less => index + 1,
            std::cmp::Ordering::Greater => index,
        };
        let mut column = area;
        column.min.x += step * index as f32;
        column.max.x = column.min.x + step - 14.0;
        let mut slat = column;
        slat.min.y = slat.max.y - HEIGHTS[rank];
        if theme::slat_choice(ui, column, slat, rank == 0, provider.name).clicked() {
            *chosen = index;
        }
        let text = |offset: egui::Vec2, align, text: &str, font, color| {
            ui.painter()
                .text(slat.min + offset, align, text, font, color);
        };
        let color = if rank == 0 && enabled {
            theme::ON_ACCENT
        } else {
            theme::ON_SLAT
        };
        let bottom = slat.height();
        text(
            egui::vec2(0.0, -4.0),
            egui::Align2::LEFT_BOTTOM,
            RANKS[rank],
            egui::FontId::proportional(14.0),
            p.soft,
        );
        text(
            egui::vec2(14.0, bottom - 34.0),
            egui::Align2::LEFT_BOTTOM,
            provider.name,
            theme::semibold(18.0),
            color,
        );
        text(
            egui::vec2(14.0, bottom - 14.0),
            egui::Align2::LEFT_BOTTOM,
            provider.host,
            egui::FontId::proportional(14.0),
            color,
        );
    }
}

fn method_button(ui: &mut egui::Ui, label: &str, chosen: bool) -> egui::Response {
    let p = palette(ui);
    let mut letters = label.chars();
    let label: String = letters
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .chain(letters)
        .collect();
    let (fill, color) = if chosen {
        (theme::ACCENT, theme::ON_ACCENT)
    } else {
        (p.surface, p.text)
    };
    let response = ui.add(
        // The growing atom keeps the text at the left.
        egui::Button::new((RichText::new(label).color(color), egui::Atom::grow()))
            .fill(fill)
            .stroke(egui::Stroke::NONE)
            .selected(chosen)
            .min_size(egui::vec2(ui.available_width(), 46.0)),
    );
    theme::with_ring(ui, response)
}

/// How the profile at `index` gets a site's name past the inspection box.
fn method_picture(ui: &mut egui::Ui, index: usize) {
    use egui::{Align2, FontId, Sense, Stroke, pos2, vec2};
    const CHIP: egui::Vec2 = vec2(132.0, 40.0);
    let p = palette(ui);
    // 0, 4 and 5 send a decoy ahead; the others cut the name in two.
    let decoy = matches!(index, 0 | 4 | 5);
    let (upper, lower, notes) = match index {
        0 => (
            "sahte ad",
            "ornek.com",
            [
                "Sağlayıcının cihazı bunu okur. Paket siteye varmadan söner.",
                "Asıl bağlantı hemen arkasından geçer ve doğrudan siteye gider.",
            ],
        ),
        4 | 5 => (
            "sahte ad",
            "ornek.com",
            [
                "Sağlayıcının cihazı bunu okur. Site ise geçersiz sayıp atar.",
                "Asıl bağlantı hemen arkasından geçer ve doğrudan siteye gider.",
            ],
        ),
        _ => (
            "orn",
            "ek.com",
            [
                "Site adı iki pakete bölünür.",
                "Cihaz tam adı göremez. Site parçaları birleştirir.",
            ],
        ),
    };
    let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), 150.0), Sense::hover());
    let fence = area.left() + 232.0;
    for slat in 0..3 {
        let left = fence + 34.0 * slat as f32;
        let slat =
            egui::Rect::from_min_max(pos2(left, area.top()), pos2(left + 22.0, area.bottom()));
        theme::draw_slat(ui.painter(), slat, 9.0, p.slat);
    }
    for (lane, (chip, note)) in [upper, lower].into_iter().zip(notes).enumerate() {
        let y = area.top() + if lane == 0 { 37.0 } else { 113.0 };
        let rect = egui::Rect::from_min_size(pos2(area.left(), y - CHIP.y / 2.0), CHIP);
        let passes = lane == 1 || !decoy;
        let painter = ui.painter();
        if passes {
            let end = area.left() + 394.0;
            // Keeps the slats clear of the arrow, as the logo does.
            let gap =
                egui::Rect::from_min_max(pos2(fence - 2.0, y - 9.0), pos2(fence + 92.0, y + 9.0));
            painter.rect_filled(gap, 0.0, p.surface);
            painter.hline(rect.right()..=end, y, Stroke::new(6.0, theme::ACCENT));
            painter.add(egui::Shape::convex_polygon(
                vec![
                    pos2(end, y - 14.0),
                    pos2(end + 18.0, y),
                    pos2(end, y + 14.0),
                ],
                theme::ACCENT,
                Stroke::NONE,
            ));
            painter.rect_filled(rect, 6.0, theme::ACCENT);
        } else {
            let dash = Stroke::new(2.0, p.off);
            let line = [pos2(rect.right(), y), pos2(fence, y)];
            painter.extend(egui::Shape::dashed_line(&line, dash, 6.0, 5.0));
            painter.rect_stroke(rect, 6.0, dash, egui::StrokeKind::Inside);
        }
        let (font, color) = if passes {
            (theme::semibold(15.0), theme::ON_ACCENT)
        } else {
            (FontId::proportional(15.0), p.text)
        };
        painter.text(rect.center(), Align2::CENTER_CENTER, chip, font, color);
        let words = egui::Rect::from_min_max(
            pos2(area.left() + 430.0, y - 37.0),
            pos2(area.right(), y + 37.0),
        );
        let layout = egui::Layout::left_to_right(egui::Align::Center);
        theme::at(ui, words, layout, |ui| {
            ui.add(egui::Label::new(RichText::new(note).size(14.0).color(p.soft)).wrap());
        });
    }
}

/// A list of names with "Kaldır" beside each and a field to add one.
fn name_list(
    ui: &mut egui::Ui,
    title: &str,
    about: &str,
    empty: &str,
    hint: &str,
    items: &mut Vec<String>,
    draft: &mut String,
) {
    theme::section_title(ui, title, |_| {});
    theme::soft(ui, about);
    ui.add_space(6.0);
    let mut remove = None;
    for (index, item) in items.iter().enumerate() {
        theme::list_row(
            ui,
            46.0,
            |ui| {
                ui.add(egui::Label::new(item).truncate());
            },
            |ui| {
                if theme::link(ui, "Kaldır").clicked() {
                    remove = Some(index);
                }
            },
        );
    }
    if items.is_empty() {
        theme::list_row(ui, 46.0, |ui| theme::soft(ui, empty), |_| {});
    }
    if let Some(index) = remove {
        items.remove(index);
    }
    ui.add_space(4.0);
    theme::add_field(ui, items, draft, hint);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_round_trip_through_config_lists() {
        let mut config = Config {
            ad_block: true,
            ad_block_lists: vec![
                "light".into(),
                "pro".into(),
                "tif".into(),
                "future-list".into(),
            ],
            ..Config::default()
        };
        let mut settings = Settings::from_config(&config);
        assert!(settings.ads && settings.security && !settings.tracking);
        assert_eq!(STRENGTHS[settings.strength].0, "pro"); // strongest wins
        assert_eq!(settings.other_lists, ["future-list"]);

        settings.strength = 0;
        settings.tracking = true;
        settings.apply(&mut config);
        assert_eq!(
            config.ad_block_lists,
            ["light", "native.winoffice", "tif", "fake", "future-list"]
        );
        assert!(config.ad_block);

        // Everything off: blocking off, list names left for next time.
        let mut off = Settings::from_config(&config);
        off.ads = false;
        off.tracking = false;
        off.security = false;
        off.apply(&mut config);
        assert!(!config.ad_block);
        assert_eq!(Settings::from_config(&config).strength, 0);
        assert!(!Settings::from_config(&config).ads);
    }

    #[test]
    fn list_state_tells_the_age_in_words() {
        let hours = |h: u64| Some(Duration::from_secs(h * 3600 + 5));
        assert_eq!(
            lists_state(362_438, hours(3)),
            "362 bin adres, 3 saat önce güncellendi"
        );
        assert!(lists_state(401, hours(0)).starts_with("401 adres, az önce"));
        assert!(lists_state(401, hours(72)).contains("3 gün önce"));
        assert!(lists_state(0, None).contains("indirilecek"));
        assert_eq!(
            [0, 999, 1284, 1_250_000].map(thousands),
            ["0", "999", "1.284", "1.250.000"]
        );
    }

    #[test]
    fn released_names_join_the_allow_list_once() {
        let dir = std::env::temp_dir().join(format!("uf-ui-released-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(ALLOW_FILE), "a.com\n# note\nb.com\na.com\n").unwrap();
        let mut allow = vec!["b.com".to_owned()];
        add_missing(&mut allow, released(&dir));
        assert_eq!(allow, ["b.com", "a.com"]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(released(&dir).is_empty());
    }

    #[test]
    fn log_lines_split_into_time_level_and_message() {
        assert_eq!(
            split_log("[2026-12-23 16:41:05.123] [1234] [warning] DNS: [::1] yanitsiz"),
            Some(("12-23 16:41:05", "warning", "DNS: [::1] yanitsiz"))
        );
        assert_eq!(split_log("  devam satiri"), None);
    }

    #[test]
    fn learned_sites_drop_the_network_and_repeats() {
        let dir = std::env::temp_dir().join(format!("uf-ui-learned-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(uf_core::paths::STRATEGY_FILE),
            r#"{"version":3,"domains":{"home|b.test":"packet-seqovl","home|a.test":"packet-autottl","cafe|a.test":"packet-autottl"}}"#,
        )
        .unwrap();
        assert_eq!(
            learned_sites(&dir),
            [
                ("a.test".to_owned(), "packet-autottl"),
                ("b.test".to_owned(), "packet-seqovl")
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dpi_mode_round_trips_through_config() {
        let mut config = Config::default();
        let mut settings = Settings::from_config(&config);
        assert!(!settings.dpi_manual);
        settings.dpi_manual = true;
        settings.dpi_profile = 3;
        settings.apply(&mut config);
        assert_eq!(config.dpi_strategy, "packet-ipfrag");
        assert!(Settings::from_config(&config) == settings);

        settings.dpi_manual = false;
        settings.apply(&mut config);
        assert!(config.dpi_strategy.is_empty());
        config.dpi_strategy = "packet-unknown".into();
        assert!(!Settings::from_config(&config).dpi_manual);
    }

    #[test]
    fn filter_learned_by_text_and_kind() {
        let learned = [
            ("Discord.com".to_owned(), "packet-autottl"),
            ("10.0.0.1".to_owned(), "packet-seqovl"),
            ("2001:db8::1".to_owned(), "packet-seqovl"),
            ("cdn.discordapp.com".to_owned(), "packet-reverse"),
        ];
        let sites = |query, kind| -> Vec<&str> {
            filter_learned(&learned, query, kind)
                .into_iter()
                .map(|(site, _)| site.as_str())
                .collect()
        };
        assert_eq!(sites(" DISCORD ", 0), ["Discord.com", "cdn.discordapp.com"]);
        assert_eq!(sites("", 2), ["10.0.0.1", "2001:db8::1"]);
        assert_eq!(sites("", 1), ["Discord.com", "cdn.discordapp.com"]);
        assert_eq!(sites("10.", 2), ["10.0.0.1"]);
        assert!(sites("10.", 1).is_empty());
    }

    #[test]
    fn tail_starts_at_a_line_boundary() {
        let path = std::env::temp_dir().join(format!("uf-ui-tail-{}.txt", std::process::id()));
        std::fs::write(&path, "first line\nsecond line\nthird\n").unwrap();
        assert_eq!(tail(&path, 15), "third\n");
        assert_eq!(tail(&path, 1000), "first line\nsecond line\nthird\n");
        std::fs::remove_file(&path).unwrap();
    }
}
