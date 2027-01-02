pub use audit_log::{AUDIT_LOG_TIMEOUT, AuditLogError, AuditLogInternalErrorKind, send_audit_log};
pub use client::{
    AsyncControlClient, ControlHandle, LoginFlags, LoginPermit, SubmitError, signs_new_node_key,
};
use connect::connect;
pub(crate) use connect::{CONNECT_TIMEOUT, KEY_FETCH_TIMEOUT};
pub use connect::{
    CONTROL_PROTOCOL_VERSION, fetch_control_key, read_challenge_packet, upgrade_ts2021,
};
pub use fold::{
    ControlKnobs, DerpHomeParams, DisplayMessage, FilterChunk, FoldedDerpMap, FoldedMap,
    GoDerpNode, GoDerpRegion, PacketFilterRules, PeerMap, resolve_peer_overlap,
};
pub use id_token::{IdTokenError, fetch_id_token};
pub use logout::{LogoutError, LogoutInternalErrorKind, logout};
pub use map_stream::{FilterUpdate, NetmapFrameDecoder, PeerUpdate, StateUpdate};
pub use map_watchdog::MapPollState;
pub use netmap_cache::{
    NETMAP_CACHE_FILE, NODE_ATTR_CACHE_NETWORK_MAPS, NODE_ATTR_DISABLE_CACHE_NETWORK_MAPS,
    NetmapCache, TKA_CHAIN_CACHE_FILE, TKA_CHAIN_LOCK_FILE, netmap_caching_enabled,
};
pub use netmap_cache_writer::{NetmapCacheAck, NetmapCacheWriter};
#[cfg(feature = "acme")]
pub use ping::TlsCertInfo;
#[cfg(feature = "acme")]
pub(crate) use ping::tls_cert_info;
pub use ping::unescape_path;
#[cfg(feature = "acme")]
pub(crate) use rate_limit::parse_http_date;
pub use rate_limit::wait_retry_after;
#[cfg(test)]
use register::register;
pub use status::{
    AuthFailure, AuthKind, AuthOutcome, ControlTimeSample, Epoch, FoldCursor, LoginGen, MapChange,
    MapUpdate, Persist, SessionId, SessionOpen, Sideband, Status, StatusError, StatusReceiver,
    StatusSource,
};
// `set_dns` is a generic control RPC. It is exposed unconditionally because the `tailscale` facade
// surfaces it as `Device::set_dns` (Go `LocalClient.SetDNS`), independent of the `acme` feature;
// the (feature-gated) ACME DNS-01 engine is a second caller, not the only one.
pub use register::{TAILNET_LOCK_DEMAND, TAILNET_LOCK_REFUSAL};
pub use set_dns::{SetDnsError, SetDnsInternalErrorKind, set_dns};
pub use ssh_action::{SshActionClient, fetch_ssh_action};
pub use tka_mutation::{
    tka_affected_sigs, tka_disable, tka_init_begin, tka_init_finish, tka_submit_signature,
};
pub use tka_sync::{
    TkaSyncError, TkaSyncInternalErrorKind, tka_bootstrap, tka_sync_offer, tka_sync_send,
};
pub use web_client::{
    DEFAULT_WEB_CLIENT_WAIT_TIMEOUT, MAX_WEB_CLIENT_WAIT_TIMEOUT, WEB_CLIENT_INIT_TIMEOUT,
    WebClientError, WebClientInternalErrorKind, clamp_web_client_wait_timeout, web_client_init,
    web_client_wait,
};

mod audit_log;
mod client;
mod connect;
pub(crate) mod control_tls;
#[cfg(test)]
mod fake_control;
mod fold;
mod id_token;
mod logout;
#[cfg(test)]
mod map_decode_tests;
mod map_stream;
mod map_watchdog;
mod netmap_aggregate;
mod netmap_cache;
mod netmap_cache_writer;
mod ping;
mod prefixed_reader;
mod rate_limit;
mod register;
mod set_dns;
mod ssh_action;
mod status;
mod tka_mutation;
mod tka_sync;
mod web_client;
