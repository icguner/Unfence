//! Unfence (Rust): tray, engine, panel and one-shot commands in one exe,
//! dispatched like the C++ `main`.

use uf_engine::options::{self, Action};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match options::parse(&args) {
        Ok(options) => options,
        Err(code) => std::process::exit(code),
    };
    let code = match options.action {
        Action::Panel => {
            uf_ui::detach_console();
            uf_ui::panel::run()
        }
        Action::EnableStartup => uf_ui::startup::enable_from_command_line(),
        Action::InstallService => uf_ui::service::install(),
        Action::UninstallService => uf_ui::service::uninstall(),
        Action::Run if options.tray_mode() => uf_ui::run_tray(&args),
        _ => {
            let action = options.action;
            let code = uf_engine::run(options);
            // Also after a failure: a deployment that could not be verified
            // has replaced the secret already.
            if matches!(
                action,
                Action::SetupOnly | Action::Redeploy | Action::ForgetStrategies
            ) {
                reload_running_engine();
            }
            if code != 0 && matches!(action, Action::SetupOnly | Action::Redeploy) {
                // The console closes on exit, and the reason with it. The tray or
                // the panel reports a success.
                uf_engine::wait_for_enter();
            }
            code
        }
    };
    std::process::exit(code);
}

/// Setup and redeploy rotate the Worker secret, and an engine still holding
/// the old one would be refused; one that still holds the forgotten sites
/// would write them back. The tray restarts the engine it
/// supervises; without a tray the service is asked directly. A launcher that
/// reloads again afterwards (tray, panel) only costs one more quick restart.
fn reload_running_engine() {
    if !uf_ui::tray::notify_tray_restart()
        && let Some(service) = uf_ui::service::Control::open()
    {
        service.reload();
    }
}
