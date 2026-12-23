//! The engine as a Windows service (`--service`, started by the SCM as
//! LocalSystem). Elevation is granted once, at install time; the tray and
//! panel then run as the normal user and control the service through the SCM.
//!
//! The engine runs in-process. Transient exits (fail-open, port races) are
//! restarted within the same budget the tray used; exits that need the user
//! (bad config, missing Worker, WinDivert refused) stop the service with that
//! code as the service-specific exit code, which the tray explains. A stop or
//! start that hangs ends the process: the kernel then drops the WinDivert
//! filter, so traffic fails open.

use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use uf_core::clock::now_ms;
use uf_core::recovery::{self, RestartBudget};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows::core::{PWSTR, w};

use crate::options::{Action, Options};
use crate::win;

/// Legacy id: installed services keep this name; the display name is Unfence.
pub const SERVICE_NAME: &str = "SplitHello";
/// User-defined control: re-read the configuration (restart the engine).
pub const CONTROL_RELOAD: u32 = 128;

const START_LIMIT: Duration = Duration::from_secs(30);
const STOP_LIMIT: Duration = Duration::from_secs(10);
const ERROR_SERVICE_SPECIFIC: u32 = 1066;

static STATUS: AtomicIsize = AtomicIsize::new(0);
static CHECKPOINT: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static STOP_AT_MS: AtomicU64 = AtomicU64::new(0);
static RELOAD: AtomicBool = AtomicBool::new(false);

/// Same rule as the tray: restarting cannot fix these.
fn needs_user_action(code: u32) -> bool {
    matches!(code, 12 | 13 | 16)
}

/// Windows crashed repeatedly, so the driver was not loaded.
const EXIT_AFTER_CRASHES: u32 = 17;
const CRASHES: usize = 2;
const CRASH_WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Its date: blue screens before it no longer count.
const CRASHES_SEEN_FILE: &str = "crashes-seen";

/// Blue screens Windows recorded within `window`.
fn blue_screens(window: Duration) -> usize {
    let query = format!(
        "/q:*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41 and \
         TimeCreated[timediff(@SystemTime) <= {}]] and \
         EventData[Data[@Name='BugcheckCode']!='0']]",
        window.as_millis()
    );
    crate::engine::system_tool("wevtutil.exe", &["qe", "System", &query, "/f:xml"])
        .stdout(std::process::Stdio::piped())
        .output()
        .map_or(0, |output| {
            String::from_utf8_lossy(&output.stdout)
                .matches("<Event ")
                .count()
        })
}

/// The service starts with Windows: were our driver, or another one it does
/// not get along with, behind a blue screen, every boot could bring the next.
/// shortcut: counts blue screens of any cause; read the faulting module from
/// the dump if this turns protection off for unrelated ones.
fn crashed_repeatedly(dir: &std::path::Path) -> bool {
    let since_seen = std::fs::metadata(dir.join(CRASHES_SEEN_FILE))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|at| at.elapsed().ok())
        .unwrap_or(CRASH_WINDOW);
    blue_screens(since_seen.min(CRASH_WINDOW)) >= CRASHES
}

/// The user chose Start: earlier blue screens no longer hold the engine back.
fn forget_crashes(dir: &std::path::Path) {
    let _ = uf_core::fsutil::write_atomic(dir.join(CRASHES_SEEN_FILE), b"1");
}

fn report(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32, wait_hint_ms: u32) {
    let handle = STATUS.load(Ordering::SeqCst);
    if handle == 0 {
        return;
    }
    let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_STOPPED || state == SERVICE_STOP_PENDING {
            0
        } else {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        },
        dwWin32ExitCode: if exit_code == 0 {
            0
        } else {
            ERROR_SERVICE_SPECIFIC
        },
        dwServiceSpecificExitCode: exit_code,
        dwCheckPoint: if pending {
            CHECKPOINT.fetch_add(1, Ordering::SeqCst) + 1
        } else {
            0
        },
        dwWaitHint: wait_hint_ms,
    };
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW.
    let _ = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(handle as _), &status) };
}

unsafe extern "system" fn handler(
    control: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP.store(true, Ordering::SeqCst);
            STOP_AT_MS.store(now_ms(), Ordering::SeqCst);
            report(SERVICE_STOP_PENDING, 0, STOP_LIMIT.as_millis() as u32);
            win::request_shutdown();
            0
        }
        CONTROL_RELOAD => {
            RELOAD.store(true, Ordering::SeqCst);
            win::request_shutdown();
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(argc: u32, _argv: *mut PWSTR) {
    // SAFETY: registers our static handler for the service started by the SCM.
    let Ok(handle) =
        (unsafe { RegisterServiceCtrlHandlerExW(w!("SplitHello"), Some(handler), None) })
    else {
        return;
    };
    STATUS.store(handle.0 as isize, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0, START_LIMIT.as_millis() as u32);
    let dir = crate::config_dir();
    if let Some(dir) = &dir {
        uf_core::logging::init(false, Some(&dir.join(uf_core::paths::LOG_FILE)));
        // Only the user's own Start passes an argument after the name. Noted
        // here: not every user may write to the folder.
        if argc > 1 {
            forget_crashes(dir);
        }
    }
    let code = if dir.is_some_and(|dir| crashed_repeatedly(&dir)) {
        tracing::error!("Windows son gunlerde birden cok mavi ekran verdi; surucu yuklenmedi");
        EXIT_AFTER_CRASHES
    } else {
        supervise()
    };
    tracing::info!("Unfence hizmeti durdu (kod {code})");
    report(SERVICE_STOPPED, code, 0);
}

/// Waits `delay`, returning early (true) when a stop was requested.
fn stop_during(delay: Duration) -> bool {
    let until = Instant::now() + delay;
    while Instant::now() < until {
        if STOP.load(Ordering::SeqCst) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    STOP.load(Ordering::SeqCst)
}

fn supervise() -> u32 {
    let mut budget = RestartBudget::default();
    loop {
        win::reset();
        RELOAD.store(false, Ordering::SeqCst);
        let options = Options {
            action: Action::Service,
            ..Options::default()
        };
        let engine = std::thread::spawn(move || crate::engine::run(&options));
        let started = Instant::now();
        let mut running = false;
        while !engine.is_finished() {
            if !running && win::engine_ready() {
                running = true;
                report(SERVICE_RUNNING, 0, 0);
            }
            let stopping = STOP.load(Ordering::SeqCst);
            let stuck_stopping = stopping
                && now_ms().saturating_sub(STOP_AT_MS.load(Ordering::SeqCst))
                    > STOP_LIMIT.as_millis() as u64;
            let stuck_starting = !running && !stopping && started.elapsed() > START_LIMIT;
            if stuck_stopping || stuck_starting {
                // Ending the process closes the WinDivert handle in the kernel.
                tracing::error!(
                    "Ag motoru {} takildi; surec sonlandiriliyor (fail-open)",
                    if stuck_stopping {
                        "durdurulurken"
                    } else {
                        "baslatilirken"
                    }
                );
                report(
                    SERVICE_STOPPED,
                    if stuck_stopping { 0 } else { 0xDEAD_0001 },
                    0,
                );
                std::process::exit(1);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let code = engine.join().map_or(1, |code| code as u32);
        if STOP.load(Ordering::SeqCst) {
            return 0;
        }
        if RELOAD.swap(false, Ordering::SeqCst) {
            tracing::info!("Yapilandirma degisti; ag motoru yeniden baslatiliyor");
            report(SERVICE_START_PENDING, 0, START_LIMIT.as_millis() as u32);
            continue;
        }
        if code == 0 || needs_user_action(code) {
            return code;
        }
        let attempt = budget.consume(now_ms());
        if attempt == 0 {
            tracing::error!("Ag motoru cok sik durdu (son cikis={code}); hizmet durduruluyor");
            return code;
        }
        let delay = recovery::automatic_restart_delay_ms(attempt);
        tracing::warn!(
            "Ag motoru beklenmedik cikis={code}; yeniden baslatma {attempt}/{} ({delay} ms)",
            recovery::MAX_AUTOMATIC_RESTARTS
        );
        report(
            SERVICE_START_PENDING,
            0,
            delay + START_LIMIT.as_millis() as u32,
        );
        if stop_during(Duration::from_millis(u64::from(delay))) {
            return 0;
        }
    }
}

/// Entry point for `--service`; only the SCM can start it successfully.
pub fn run() -> i32 {
    let mut name: Vec<u16> = SERVICE_NAME.encode_utf16().chain([0]).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table and name outlive the dispatcher, which returns only
    // after the service stopped.
    match unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        Ok(()) => 0,
        Err(error) => {
            eprintln!(
                "--service yalnizca Windows hizmeti olarak calisir (kurulum: --install-service): {error}"
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "reads this PC's System event log"]
    fn counts_the_blue_screens_in_the_event_log() {
        println!(
            "7 days: {}, 60 days: {}",
            blue_screens(CRASH_WINDOW),
            blue_screens(Duration::from_secs(60 * 24 * 60 * 60))
        );
    }
}
