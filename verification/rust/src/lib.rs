//! Verification-only crate. Each proof or concurrency harness imports the
//! production module directly. No release binary depends on this crate.

#[cfg(kani)]
#[path = "timer_positions.rs"]
mod fxhash;
#[cfg(kani)]
mod proofs;
#[cfg(kani)]
#[path = "../../../src/scheduler.rs"]
mod scheduler;
#[cfg(feature = "concurrency")]
use loom::sync as shared_sync;
#[cfg(feature = "concurrency")]
type AdmissionHash = std::hash::BuildHasherDefault<std::hash::DefaultHasher>;
#[cfg(feature = "concurrency")]
mod account;
#[cfg(feature = "concurrency")]
#[allow(dead_code)]
#[path = "../../../src/admission.rs"]
mod admission;
#[cfg(feature = "concurrency")]
#[allow(dead_code)]
#[path = "../../../src/tunnel/ip_mtu.rs"]
mod ip_mtu;
#[cfg(feature = "concurrency")]
#[allow(dead_code)]
#[path = "../../../src/routing.rs"]
mod routing;
#[cfg(feature = "concurrency")]
mod fxhash {
    pub(super) type FxHashMap<K, V> = std::collections::HashMap<K, V>;
}
// HTTP/2 route payloads are opaque to route publication and lookup.
#[cfg(feature = "concurrency")]
mod metrics {
    pub(super) struct ShardMetrics;
}
#[cfg(feature = "concurrency")]
pub mod concurrency;
#[cfg(feature = "concurrency")]
mod resolver;
#[cfg(feature = "concurrency")]
#[allow(dead_code)]
#[path = "../../../src/server/tun_dispatch/batch.rs"]
mod tun_batch;

#[cfg(kani)]
#[allow(dead_code)]
#[path = "../../../src/server/request_headers.rs"]
mod request_headers;
