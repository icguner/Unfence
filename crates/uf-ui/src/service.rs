//! Service install/uninstall (installer, elevated) and service control from
//! the unelevated tray.
//!
//! Install grants the interactive user only start, stop, status and the
//! reload control on the service: never "change config", which would let a
//! standard user point a SYSTEM service at another binary.

use std::path::Path;

use uf_engine::service::{CONTROL_RELOAD, SERVICE_NAME};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
    SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_START,
    SERVICE_STATUS, SERVICE_STOP, SERVICE_USER_DEFINED_CONTROL, StartServiceW,
};
use windows::core::w;

/// Default service DACL plus start/stop/status/user-control for interactive users.
const SERVICE_SDDL: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)\
                            (A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWRPWPLOCRRC;;;IU)";
/// Started first at boot: the filtering engine WinDivert needs, and the event
/// log that tells whether Windows crashed.
const NEEDED_SERVICES: &str = "BFE/EventLog";
const STATE_FILES: [&str; 3] = ["config.json", "strategies.json", "adblock-allow.txt"];

fn system_tool(name: &str) -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .map(|root| Path::new(&root).join("System32").join(name))
        .unwrap_or_else(|| name.into())
}

fn run(tool: &str, arguments: &[&str]) -> Option<i32> {
    use std::os::windows::process::CommandExt;
    std::process::Command::new(system_tool(tool))
        .args(arguments)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?
        .code()
}

/// Copies the per-user state into the shared folder once, then rewrites the
/// config so the Worker secret is machine-scoped (readable by the service).
fn migrate(shared: &Path) {
    if shared.join("config.json").exists() {
        return;
    }
    let Some(user) = uf_core::paths::user_dir().filter(|d| d.is_dir()) else {
        return;
    };
    for name in STATE_FILES {
        let source = user.join(name);
        if source.is_file()
            && let Err(error) = std::fs::read(&source)
                .and_then(|content| uf_core::fsutil::write_atomic(shared.join(name), &content))
        {
            eprintln!("{name} tasinamadi: {error}");
        }
    }
    let mut config = uf_core::config::Config::default();
    config.load_from(shared);
    if !config.load_failed {
        let _ = config.save_to(shared);
    }
    println!("Ayarlar {} klasorune tasindi.", shared.display());
}

/// SYSTEM and Administrators full; the user may add files and change those
/// there, but not delete or empty the folder. An empty one could be turned
/// into a link, and the service would follow it as SYSTEM.
fn protect(shared: &Path, user: &str) -> bool {
    let folder = shared.to_string_lossy().into_owned();
    let marker_path = shared.join(".keep");
    let marker = marker_path.to_string_lossy().into_owned();
    let folder_right = format!("{user}:(RD,WD,REA,X,RA,RC,S)");
    let file_right = format!("{user}:(OI)(IO)M");
    let icacls = |arguments: &[&str]| run("icacls.exe", arguments) == Some(0);
    icacls(&[&folder, "/setowner", "*S-1-5-32-544"])
        && icacls(&[
            &folder,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            &folder_right,
        ])
        // Made and locked before new files become the user's to change.
        && uf_core::fsutil::write_atomic(&marker_path, b"").is_ok()
        && icacls(&[
            &marker,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
        ])
        && icacls(&[&folder, "/grant", &file_right])
}

pub fn install() -> i32 {
    let Ok(exe) = std::env::current_exe() else {
        return 1;
    };
    // The service runs this file as SYSTEM: a user-writable location would
    // be a privilege escalation.
    if !crate::startup::location_is_admin_only(&exe) {
        eprintln!("Hizmet yalnizca yonetici korumali bir klasorden (Program Files) kurulabilir.");
        return 1;
    }
    let Some(shared) = uf_core::paths::shared_dir() else {
        return 1;
    };
    // Any user may create this name in ProgramData first, also as a link that
    // would send what the service writes somewhere else.
    if std::fs::symlink_metadata(&shared).is_ok_and(|m| m.is_symlink()) {
        let _ = std::fs::remove_dir(&shared);
    }
    if let Err(error) = std::fs::create_dir_all(&shared) {
        eprintln!("{} olusturulamadi: {error}", shared.display());
        return 1;
    }
    let Some(user) = crate::startup::session_user() else {
        return 1;
    };
    if !protect(&shared, &user) {
        eprintln!("{} izinleri ayarlanamadi.", shared.display());
        return 1;
    }
    migrate(&shared);

    let binary = format!("\"{}\" --service", exe.display());
    // At boot, before logon: apps opened before the tray would otherwise get
    // the ISP's poisoned DNS answers and keep them for their TTL.
    let exists = run("sc.exe", &["query", SERVICE_NAME]) == Some(0);
    let registered = if exists {
        run(
            "sc.exe",
            &[
                "config",
                SERVICE_NAME,
                "binPath=",
                &binary,
                "start=",
                "auto",
                "depend=",
                NEEDED_SERVICES,
                "DisplayName=",
                "Unfence",
            ],
        )
    } else {
        run(
            "sc.exe",
            &[
                "create",
                SERVICE_NAME,
                "binPath=",
                &binary,
                "start=",
                "auto",
                "depend=",
                NEEDED_SERVICES,
                "DisplayName=",
                "Unfence",
            ],
        )
    };
    if registered != Some(0) {
        eprintln!("Unfence hizmeti kaydedilemedi.");
        return 1;
    }
    let _ = run(
        "sc.exe",
        &[
            "description",
            SERVICE_NAME,
            "Unfence ag motoru: DPI atlatma ve reklam engeli.",
        ],
    );
    // A crash is restarted by the SCM; the service restarts its own
    // transient engine exits.
    let _ = run(
        "sc.exe",
        &[
            "failure",
            SERVICE_NAME,
            "reset=",
            "86400",
            "actions=",
            "restart/5000/restart/15000//0",
        ],
    );
    if run("sc.exe", &["sdset", SERVICE_NAME, SERVICE_SDDL]) != Some(0) {
        eprintln!("Hizmet izinleri ayarlanamadi; tray hizmeti kontrol edemeyebilir.");
    }
    // The elevated logon task of pre-service installs is replaced by a
    // per-user Run entry (see `startup`).
    let _ = run("schtasks.exe", &["/Delete", "/TN", "\\SplitHello", "/F"]);
    println!("Unfence hizmeti kuruldu.");
    0
}

pub fn uninstall() -> i32 {
    let _ = run("sc.exe", &["stop", SERVICE_NAME]);
    for _ in 0..30 {
        // `sc query` succeeds while it exists; stop is asynchronous.
        if Control::open()
            .and_then(|c| c.status())
            .is_none_or(|s| s.state == State::Stopped)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let _ = run("sc.exe", &["delete", SERVICE_NAME]);
    let _ = crate::startup::set_run_entry(false);
    0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Stopped,
    Starting,
    Running,
    Stopping,
}

#[derive(Debug, Clone, Copy)]
pub struct Status {
    pub state: State,
    /// The engine's exit code once stopped (0: clean stop).
    pub exit_code: u32,
}

pub struct Control {
    manager: SC_HANDLE,
    service: SC_HANDLE,
}

impl Control {
    /// None when the service is not installed (or not accessible).
    pub fn open() -> Option<Self> {
        // SAFETY: handles are closed on drop.
        unsafe {
            let manager = OpenSCManagerW(None, None, SC_MANAGER_CONNECT).ok()?;
            let access =
                SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | SERVICE_USER_DEFINED_CONTROL;
            let service = OpenServiceW(manager, w!("SplitHello"), access)
                .or_else(|_| OpenServiceW(manager, w!("SplitHello"), SERVICE_QUERY_STATUS));
            match service {
                Ok(service) => Some(Self { manager, service }),
                Err(_) => {
                    let _ = CloseServiceHandle(manager);
                    None
                }
            }
        }
    }

    pub fn status(&self) -> Option<Status> {
        use windows::Win32::System::Services::{
            SERVICE_CONTINUE_PENDING, SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING,
            SERVICE_STOP_PENDING,
        };
        let mut status = SERVICE_STATUS::default();
        // SAFETY: valid handle and output struct.
        unsafe { QueryServiceStatus(self.service, &mut status) }.ok()?;
        let state = match status.dwCurrentState {
            SERVICE_RUNNING | SERVICE_PAUSED => State::Running,
            SERVICE_START_PENDING | SERVICE_CONTINUE_PENDING => State::Starting,
            SERVICE_STOP_PENDING => State::Stopping,
            _ => State::Stopped,
        };
        let exit_code = if status.dwWin32ExitCode == 1066 {
            status.dwServiceSpecificExitCode
        } else {
            status.dwWin32ExitCode
        };
        Some(Status { state, exit_code })
    }

    /// `by_user`: chosen in the menu or the panel, so earlier blue screens no
    /// longer hold the service back; it takes any argument for that.
    pub fn start(&self, by_user: bool) -> bool {
        use windows::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING;
        let argument = [w!("--by-user")];
        let arguments = by_user.then_some(&argument[..]);
        // SAFETY: valid handle and static strings.
        match unsafe { StartServiceW(self.service, arguments) } {
            Ok(()) => true,
            // Started at boot before the tray's logon start.
            Err(error) => error.code() == ERROR_SERVICE_ALREADY_RUNNING.to_hresult(),
        }
    }

    fn control(&self, code: u32) -> bool {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: valid handle and output struct.
        unsafe { ControlService(self.service, code, &mut status) }.is_ok()
    }

    pub fn stop(&self) -> bool {
        self.control(SERVICE_CONTROL_STOP)
    }

    /// Asks the running engine to re-read its configuration.
    pub fn reload(&self) -> bool {
        self.control(CONTROL_RELOAD)
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        // SAFETY: both handles are owned and closed once.
        unsafe {
            let _ = CloseServiceHandle(self.service);
            let _ = CloseServiceHandle(self.manager);
        }
    }
}

pub fn installed() -> bool {
    Control::open().is_some()
}
