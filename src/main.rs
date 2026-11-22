mod app;
mod icons;
mod layers;
mod picker;
mod popup;
mod sessions;
mod theme;
use beaucold::audit::AuditLogger;
use beaucold::cli::{parse_cli_args, version_text, CliAction, Tab};
use beaucold::config::{AppPaths, Config};
use iced::Application;
use std::{process::ExitCode, time::Duration};

fn main() -> ExitCode {
    // Folder passwords pass through this process: no core dumps or crash
    // reports of its memory, and other programs of this account can't attach
    // to read it. Started programs (gocryptfs, the alert window) reset this.
    // SAFETY: plain system call with constant arguments.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    // Internal: the always-on-top alert window the running app opens.
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args[..] {
        [flag, mode] if flag == "--alert" => return popup::run(mode, "OK"),
        [flag, mode, button] if flag == "--alert" => return popup::run(mode, button),
        _ => (),
    }
    match parse_cli_args(args) {
        Ok(CliAction::PrintVersion) => {
            println!("{}", version_text());
            ExitCode::SUCCESS
        }
        Ok(CliAction::RunGui { initial_tab }) => {
            // One BeauCold per account. After an update, the new copy starts
            // (with --settings) while the old one is still closing: wait for
            // it. At login, leave a running copy alone; otherwise show it.
            let restarting =
                std::env::var_os("BEAUCOLD_RESTART").is_some() || initial_tab == Tab::Settings;
            let login =
                std::env::var_os("SCREENGUARD_LOGIN").as_deref() == Some(std::ffi::OsStr::new("1"));
            let wait = Duration::from_secs(if restarting { 15 } else { 0 });
            match beaucold::instance::claim(wait, !login) {
                Ok(beaucold::instance::Start::First) => (),
                Ok(beaucold::instance::Start::Running { asked_to_show }) => {
                    if asked_to_show {
                        eprintln!("BeauCold is already running; its window was brought forward.");
                    } else {
                        eprintln!("BeauCold is already running.");
                    }
                    return ExitCode::SUCCESS;
                }
                // Running matters more than being the only copy.
                Err(e) => eprintln!("Warning: {e}; not checking for other running copies"),
            }
            let (paths, moved) = match AppPaths::from_env() {
                Ok(p) => p.migrate_legacy(),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            // Show BeauCold's icon for its program file in Files; off the
            // main thread, since it starts a program and may write a file.
            {
                let home = paths.home_dir.clone();
                let _ = std::thread::Builder::new()
                    .name("file icon".into())
                    .spawn(move || beaucold::desktop::show_icon_in_files(&home));
            }
            for note in &moved {
                eprintln!("{note}");
                let _ =
                    AuditLogger::new(paths.audit_log.clone()).log_event("FOLDER_MIGRATION", note);
            }
            let config = match Config::load_with_fallback(&paths) {
                Ok((c, warnings)) => {
                    if !warnings.is_empty() {
                        for w in &warnings {
                            eprintln!("Config warning: {w}");
                        }
                        let _ = AuditLogger::new(paths.audit_log.clone())
                            .log_event("CONFIG_WARNING", &warnings.join("; "));
                    }
                    c
                }
                Err(e) => {
                    eprintln!("Warning: {e}; using default configuration");
                    let _ = AuditLogger::new(paths.audit_log.clone())
                        .log_event("CONFIG_WARNING", &e.to_string());
                    Config::default()
                }
            };
            let mut settings = iced::Settings::with_flags((paths, config, initial_tab));
            settings.window.size = iced::Size::new(980., 640.);
            settings.window.min_size = Some(iced::Size::new(780., 520.));
            // BeauCold draws its own macOS-style title bar.
            settings.window.decorations = false;
            settings
                .fonts
                .push(std::borrow::Cow::Borrowed(icons::FONT_BYTES));
            settings.window.position = iced::window::Position::Centered;
            // 128×128 RGBA, generated from assets/beaucold.png.
            settings.window.icon = iced::window::icon::from_rgba(
                include_bytes!("../assets/beaucold-128.rgba").to_vec(),
                128,
                128,
            )
            .ok();
            // Lets the desktop match this window to beaucold.desktop and its icon.
            settings.window.platform_specific.application_id = "beaucold".into();
            settings.window.exit_on_close_request = false;
            settings.default_font = iced::Font::with_name(theme::choose_fonts());
            settings.default_text_size = iced::Pixels(13.);
            match app::App::run(settings) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::from(2)
        }
    }
}
