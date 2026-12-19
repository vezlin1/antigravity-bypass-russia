pub mod dashboard;
pub mod menu;
pub mod style;
pub mod terminal;
#[cfg(target_os = "linux")]
mod update;

pub use menu::run_app;
pub use terminal::init_terminal;
