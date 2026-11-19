#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Monitor,
    Vault,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliAction {
    RunGui { initial_tab: Tab },
    PrintVersion,
}

pub fn version_text() -> &'static str {
    concat!("screenguard ", env!("CARGO_PKG_VERSION"))
}

pub fn usage_text() -> &'static str {
    "Usage: screenguard [OPTIONS]\n\
     \n\
     Options:\n\
     \x20 --gui       Launch GUI on Live VNC Monitor tab (default)\n\
     \x20 --settings  Launch GUI on Alert & Crypto Settings tab\n\
     \x20 --version, -V  Print version information and exit\n\
     \x20 --help, -h     Print this help information"
}

pub fn parse_cli_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliAction, String> {
    let mut has_settings = false;
    let mut has_version = false;

    for arg in args {
        match arg.as_str() {
            "--gui" => {}
            "--settings" => {
                has_settings = true;
            }
            "--version" | "-V" => {
                has_version = true;
            }
            "--help" | "-h" => {
                return Err(usage_text().to_string());
            }
            other => {
                return Err(format!("Unknown argument: '{other}'\n\n{}", usage_text()));
            }
        }
    }

    if has_version {
        return Ok(CliAction::PrintVersion);
    }

    let initial_tab = if has_settings {
        Tab::Settings
    } else {
        Tab::Monitor
    };
    Ok(CliAction::RunGui { initial_tab })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<CliAction, String> {
        parse_cli_args(args.iter().map(|s| (*s).to_string()))
    }

    fn gui(initial_tab: Tab) -> Result<CliAction, String> {
        Ok(CliAction::RunGui { initial_tab })
    }

    #[test]
    fn cli_no_args_defaults_to_monitor() {
        assert_eq!(parse(&[]), gui(Tab::Monitor));
    }

    #[test]
    fn cli_gui_flag_selects_monitor() {
        assert_eq!(parse(&["--gui"]), gui(Tab::Monitor));
    }

    #[test]
    fn cli_settings_flag_selects_settings() {
        assert_eq!(parse(&["--settings"]), gui(Tab::Settings));
    }

    #[test]
    fn cli_combined_flags_are_order_independent() {
        assert_eq!(parse(&["--gui", "--settings"]), gui(Tab::Settings));
        assert_eq!(parse(&["--settings", "--gui"]), gui(Tab::Settings));
    }

    #[test]
    fn cli_version_and_short_v_return_print_version() {
        assert_eq!(parse(&["--version"]), Ok(CliAction::PrintVersion));
        assert_eq!(parse(&["-V"]), Ok(CliAction::PrintVersion));
        assert_eq!(parse(&["--gui", "--version"]), Ok(CliAction::PrintVersion));
    }

    #[test]
    fn cli_version_still_validates_remaining_args() {
        let err = parse(&["--version", "--unknown"]).unwrap_err();
        assert!(err.contains("Unknown argument: '--unknown'"));
    }

    #[test]
    fn cli_rejects_unknown_empty_positional_and_removed_args() {
        assert!(parse(&["--bogus"]).is_err());
        assert!(parse(&[""]).is_err());
        assert!(parse(&["unexpected-positional"]).is_err());
        assert!(parse(&["--logout"]).is_err());
        assert!(parse(&["--help"]).is_err());
        assert!(parse(&["-h"]).is_err());
    }
}
