pub mod bootstrap;
pub mod connection;
pub mod host;
pub mod mcp;
pub mod platform;
pub mod protocol;

pub mod pairing;

mod cua;
pub mod desktop;
mod relay;
#[cfg(all(windows, any(winremote_cua_embedded, winremote_relay_embedded)))]
mod worker;

pub mod fileshare;
pub mod transfer;

pub mod desktop_input;

pub mod qr;

pub mod access;
pub mod access_client;
pub mod pairing_ui;
