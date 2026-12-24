#![cfg(windows)]
pub mod gateway;
pub mod geo;
pub mod model;
pub mod platform;
pub mod startup;
pub mod preferences;
pub mod help;
pub mod help_en;
pub mod locale;
pub mod history;
pub mod transfer;
pub mod controller;
pub mod protection_cache;
pub mod custom_apps;
pub mod app_presence;
pub const PORT: u16 = 18819;
pub const ENGINE_SHA256: &str = "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb";
pub type SafeResult<T> = Result<T, String>;
