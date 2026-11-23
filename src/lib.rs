/// The name every background thread gets, so ps and top don't describe
/// what BeauCold is doing.
pub const THREAD_NAME: &str = "worker";

pub mod audit;
pub mod browsers;
pub mod cli;
pub mod config;
pub mod desktop;
pub mod devices;
pub mod face;
pub mod foreign;
pub mod instance;
pub mod logins;
pub mod manik;
pub mod net_watch;
pub mod procs;
pub mod report;
pub mod screenshots;
pub mod tools;
pub mod updates;
pub mod vault;
