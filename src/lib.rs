pub mod upstream_compat;
pub use upstream_compat::{
    cache_file, clash_state, core_tls, dns, hardware, inbound, logging, network_state, outbound,
    route, tls_client, util,
};

pub mod apps;
pub mod cli;
pub mod desync;
pub mod dns_resolver;
pub mod flows;
#[cfg(feature = "gui")]
pub mod gui;
pub mod lists;
pub mod proxy;
pub mod runtime;
#[cfg(feature = "gui")]
pub mod tray;
pub mod trs;
pub mod tun;
pub mod updater;
