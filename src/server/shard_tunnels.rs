//! HTTP/3 shard tunnels operations.

use std::net::IpAddr;

use super::*;
use crate::connection::streams::PendingIpResponse;
use crate::server::tun_dispatch::{
    IpLeaseError, lease_ip_addresses_for_scope, prepare_ip_setup_capsules,
};
use crate::server::udp_response::{UdpDatagrams, UdpResponsePayload};
use crate::tunnel::ip::IpTunnel;
use crate::tunnel::ip_scope::ConnectIpScope;
use crate::tunnel::target::TargetSetupFailure;
use crate::tunnel::tcp::{PendingTcpTunnel, TcpTunnel, spawn_tcp_connect};
use crate::tunnel::udp::{
    Http3TokioUdpTarget, PendingUdpTunnel, PreparedHttp3Udp, PreparedUdpSetup, UdpSetupResult,
    UdpTunnel, spawn_udp_setup,
};
use crate::tunnel::udp_bind::{BoundUdpConfig, BoundUdpTunnelState};

const TCP_UPLOAD_SCRATCH_SIZE: usize = 16 * 1024;
const TCP_UPLOAD_POOL_SLOTS: usize = 32;

#[derive(Debug, Clone, Copy)]
pub(super) struct Ipv6MtuPolicy {
    pub(super) discover_pmtu: bool,
    pub(super) pmtud_max_probes: u8,
    pub(super) local_max_datagram_size: usize,
    pub(super) probe_timeout: Duration,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct QuicIpv6MtuSnapshot {
    pub(super) native_datagrams: bool,
    pub(super) dgram_max_writable_len: Option<usize>,
    pub(super) active_path_pmtu: Option<usize>,
    pub(super) dcid_len: usize,
    pub(super) on_initial_path: bool,
    pub(super) pmtu_confirmed: bool,
    pub(super) migrated_validation: crate::connection::migrated_probe::MigratedValidationState,
    pub(super) peer_max_udp_payload_size: Option<u64>,
    pub(super) peer_max_datagram_frame_size: Option<u64>,
}

impl QuicIpv6MtuSnapshot {
    pub(super) fn from_client(client: &ClientConnection) -> Self {
        let peer_params = client.quic.peer_transport_params();
        let active_path = client.quic.path_stats().find(|p| p.active);
        let active_tuple = active_path.as_ref().map(|p| (p.local_addr, p.peer_addr));
        let on_initial_path = active_tuple.is_some() && active_tuple == client.initial_path;
        Self {
            native_datagrams: client.native_datagrams(),
            dgram_max_writable_len: client.quic.dgram_max_writable_len(),
            active_path_pmtu: active_path.map(|p| p.pmtu),
            dcid_len: client.quic.destination_id().len(),
            on_initial_path,
            pmtu_confirmed: client.quic.pmtu().is_some(),
            migrated_validation: client.migrated_path_probe.validation_for(active_tuple),
            peer_max_udp_payload_size: peer_params.map(|p| p.max_udp_payload_size),
            peer_max_datagram_frame_size: peer_params.and_then(|p| p.max_datagram_frame_size),
        }
    }

    pub(super) fn path_validation(
        self,
        discover_pmtu: bool,
    ) -> crate::tunnel::ip_mtu::PathMtuValidation {
        if !discover_pmtu {
            crate::tunnel::ip_mtu::PathMtuValidation::DiscoveryDisabled
        } else if self.on_initial_path {
            crate::tunnel::ip_mtu::PathMtuValidation::NativePmtud {
                confirmed: self.pmtu_confirmed,
            }
        } else {
            self.migrated_validation.into_path_validation()
        }
    }

    pub(super) fn classify(
        self,
        has_ipv6: bool,
        datagram_header_len: usize,
        policy: Ipv6MtuPolicy,
        probe_deadline_expired: bool,
    ) -> (Option<usize>, crate::tunnel::ip_mtu::Ipv6MtuStatus) {
        let path_validation = self.path_validation(policy.discover_pmtu);
        let candidate_mtu = if self.native_datagrams {
            crate::tunnel::ip_mtu::validated_h3_ip_mtu(
                self.dgram_max_writable_len,
                self.active_path_pmtu,
                self.dcid_len,
                datagram_header_len,
            )
        } else {
            None
        };
        let max_probable = crate::tunnel::ip_mtu::max_probable_h3_ip_mtu(
            policy.local_max_datagram_size,
            self.peer_max_udp_payload_size,
            self.peer_max_datagram_frame_size,
            datagram_header_len,
        );
        let forwarding_mtu = if self.native_datagrams {
            crate::tunnel::ip_mtu::validated_forwarding_h3_ip_mtu(
                self.dgram_max_writable_len,
                self.active_path_pmtu,
                self.dcid_len,
                datagram_header_len,
                path_validation,
            )
        } else {
            None
        };
        let effective_for_status = match path_validation {
            crate::tunnel::ip_mtu::PathMtuValidation::MigratedVerified { .. } => forwarding_mtu,
            _ => candidate_mtu,
        };
        let status = crate::tunnel::ip_mtu::classify_h3_ipv6_mtu(
            self.native_datagrams,
            has_ipv6,
            effective_for_status,
            path_validation,
            max_probable,
            probe_deadline_expired,
        );
        (forwarding_mtu, status)
    }
}

impl Ipv6MtuPolicy {
    pub(super) fn from_config(config: &ServerConfig, local_max_datagram_size: usize) -> Self {
        Self {
            discover_pmtu: config.quic.discover_pmtu,
            pmtud_max_probes: config.quic.pmtud_max_probes,
            local_max_datagram_size,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS)
                .min(Duration::from_secs(config.server.idle_timeout_secs.max(1))),
        }
    }
}

impl Shard {
    pub(super) fn ipv6_mtu_policy(&self) -> Ipv6MtuPolicy {
        Ipv6MtuPolicy::from_config(&self.config, self.max_datagram_size)
    }
}

struct UploadReturnPool {
    returned: mpsc::Sender<Vec<u8>>,
}

struct TcpUploadChunk {
    buffer: Vec<u8>,
    len: usize,
    pool: Arc<UploadReturnPool>,
}

impl AsRef<[u8]> for TcpUploadChunk {
    fn as_ref(&self) -> &[u8] {
        &self.buffer[..self.len]
    }
}

impl Drop for TcpUploadChunk {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.buffer);
        if buffer.len() == TCP_UPLOAD_SCRATCH_SIZE {
            let _ = self.pool.returned.try_send(buffer);
        }
    }
}

/// Bounded shard-local pool for HTTP/3 TCP request body reads.
///
/// Full-sized slabs travel to the target writer and return without
/// reallocating or re-zeroing; short reads copy out so slow writers cannot pin
/// a 16 KiB slab behind a tiny payload.
pub(super) struct TcpUploadPool {
    current: Option<Vec<u8>>,
    available: mpsc::Receiver<Vec<u8>>,
    pool: Arc<UploadReturnPool>,
}

impl Default for TcpUploadPool {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpUploadPool {
    pub(super) fn new() -> Self {
        let (returned, available) = mpsc::channel(TCP_UPLOAD_POOL_SLOTS);
        Self {
            current: None,
            available,
            pool: Arc::new(UploadReturnPool { returned }),
        }
    }

    pub(super) fn acquire_mut(&mut self) -> &mut [u8] {
        if self.current.is_none() {
            let recycled = self
                .available
                .try_recv()
                .ok()
                .filter(|buf| buf.len() == TCP_UPLOAD_SCRATCH_SIZE);
            self.current = Some(recycled.unwrap_or_else(|| vec![0u8; TCP_UPLOAD_SCRATCH_SIZE]));
        }
        self.current
            .as_mut()
            .expect("upload scratch buffer")
            .as_mut_slice()
    }

    pub(super) fn take_chunk(&mut self, len: usize) -> bytes::Bytes {
        if len >= TCP_UPLOAD_SCRATCH_SIZE / 2 {
            let buffer = self
                .current
                .take()
                .expect("upload scratch acquired before take_chunk");
            bytes::Bytes::from_owner(TcpUploadChunk {
                buffer,
                len,
                pool: Arc::clone(&self.pool),
            })
        } else {
            let buffer = self
                .current
                .as_ref()
                .expect("upload scratch acquired before take_chunk");
            bytes::Bytes::copy_from_slice(&buffer[..len])
        }
    }
}

fn account_key_and_policy<'a>(
    basic: Option<&'a crate::auth::BasicAccount>,
    identity: Option<&'a crate::client_identity::ClientIdentity>,
) -> Option<(
    crate::account::AccountKey,
    &'a crate::account::AccountPolicy,
)> {
    if let Some(account) = basic {
        Some((account.account_key(), &account.policy))
    } else {
        identity.map(|identity| (identity.account_key(), &identity.policy))
    }
}

impl Shard {
    /// Apply the tunnel setups a batch of CONNECT requests produced.
    ///
    /// Split out of `handle_packet` because a request whose credentials are
    /// verified off the event loop arrives here later, through
    /// `handle_auth_result`, rather than in the same pass as its headers.
    pub(super) fn apply_connect_setups(&mut self, conn_idx: u64, pending: PendingConnectSetups) {
        if pending.is_empty() {
            return;
        }
        let PendingConnectSetups {
            tcp: pending_tcp_setups,
            udp: pending_udp_setups,
            ip: pending_ip_setups,
        } = pending;
        let Some(client) = self.connections.get_mut(&conn_idx) else {
            return;
        };
        let max_tunnels = self.config.server.max_tunnels_per_connection;

        // A replacement CONNECT can share a packet with STOP_SENDING, or
        // STOP_SENDING may have arrived in an earlier packet while cold auth was
        // still in progress.
        Self::reap_stopped_tunnels(&self.shared, client, true);
        for (stream_id, target, basic_account) in pending_tcp_setups {
            if !client.streams.get::<PendingTcpTunnel>(&stream_id).is_some() {
                continue;
            }
            if client.tunnel_count() > max_tunnels {
                warn!(
                    stream_id,
                    total_tunnels = client.tunnel_count(),
                    "tunnel limit reached, rejecting TCP tunnel"
                );
                if let Some(h3) = &mut client.h3 {
                    Self::send_error_response(
                        h3,
                        &mut client.quic,
                        &mut client.pending_error_responses,
                        stream_id,
                        503,
                    );
                }
                client.streams.remove::<PendingTcpTunnel>(&stream_id);
                continue;
            }
            let (account_guard, tcp_policy) = match account_key_and_policy(
                basic_account.as_deref(),
                client.identity.as_deref(),
            ) {
                Some((key, policy)) => {
                    let Some(guard) = self
                        .shared
                        .account_tunnels
                        .try_acquire(key, policy.max_tunnels)
                    else {
                        warn!(
                            stream_id,
                            max_tunnels = policy.max_tunnels,
                            "per-account tunnel quota reached, rejecting TCP tunnel"
                        );
                        if let Some(h3) = &mut client.h3 {
                            Self::send_error_response(
                                h3,
                                &mut client.quic,
                                &mut client.pending_error_responses,
                                stream_id,
                                503,
                            );
                        }
                        client.streams.remove::<PendingTcpTunnel>(&stream_id);
                        continue;
                    };
                    (Some(guard), policy.effective_tcp_policy(&self.tcp_policy))
                }
                None => (None, self.tcp_policy.clone()),
            };

            let connect_task = spawn_tcp_connect(
                conn_idx,
                stream_id,
                target,
                tcp_policy,
                Duration::from_secs(self.config.tcp_proxy.connect_timeout_secs),
                self.tcp_event_tx.clone(),
                client.resolver.clone(),
            );
            if let Some(pending) = client.streams.get_mut::<PendingTcpTunnel>(&stream_id) {
                pending.account_guard = account_guard;
                pending.start_connect(connect_task);
            }
        }

        // The listener itself cannot receive a larger UDP datagram than this,
        // so matching that effective QUIC limit keeps target responses intact
        // without allowing a bad configuration to allocate unbounded buffers
        // per tunnel.
        let target_datagram_size = self.max_datagram_size.clamp(1, MAX_DATAGRAM_SIZE);
        let enable_target_udp_gso = self.config.udp_proxy.enable_udp_gso;
        let bound_config = BoundUdpConfig {
            listener_ip: self.listen_addr.ip(),
            public_addresses: self.config.udp_proxy.bind_public_addresses.clone(),
            local_addresses: self.config.udp_proxy.bind_local_addresses.clone(),
            max_contexts: self.config.udp_proxy.bind_max_contexts,
        };
        for (stream_id, mode, _header, basic_account) in pending_udp_setups {
            if !client.streams.get::<PendingUdpTunnel>(&stream_id).is_some() {
                continue;
            }
            if client.tunnel_count() > max_tunnels {
                warn!(
                    stream_id,
                    total_tunnels = client.tunnel_count(),
                    "tunnel limit reached, rejecting"
                );
                if let Some(h3) = &mut client.h3 {
                    Self::send_error_response(
                        h3,
                        &mut client.quic,
                        &mut client.pending_error_responses,
                        stream_id,
                        503,
                    );
                }
                client.streams.remove::<PendingUdpTunnel>(&stream_id);
                continue;
            }
            let (account_guard, udp_policy) = match account_key_and_policy(
                basic_account.as_deref(),
                client.identity.as_deref(),
            ) {
                Some((key, policy)) => {
                    let Some(guard) = self
                        .shared
                        .account_tunnels
                        .try_acquire(key, policy.max_tunnels)
                    else {
                        warn!(
                            stream_id,
                            max_tunnels = policy.max_tunnels,
                            "per-account tunnel quota reached, rejecting UDP tunnel"
                        );
                        if let Some(h3) = &mut client.h3 {
                            Self::send_error_response(
                                h3,
                                &mut client.quic,
                                &mut client.pending_error_responses,
                                stream_id,
                                503,
                            );
                        }
                        client.streams.remove::<PendingUdpTunnel>(&stream_id);
                        continue;
                    };
                    (Some(guard), policy.effective_udp_policy(&self.udp_policy))
                }
                None => (None, self.udp_policy.clone()),
            };
            let setup_task = spawn_udp_setup(
                conn_idx,
                stream_id,
                mode,
                bound_config.clone(),
                udp_policy,
                Duration::from_secs(self.config.udp_proxy.connect_timeout_secs),
                enable_target_udp_gso,
                target_datagram_size,
                self.udp_setup_tx.clone(),
                client.resolver.clone(),
            );
            if let Some(pending) = client.streams.get_mut::<PendingUdpTunnel>(&stream_id) {
                pending.account_guard = account_guard;
                pending.start_setup(setup_task);
            }
        }

        // Handle pending CONNECT-IP tunnel setups: allocate addresses,
        // register routes, send capsules.
        for (stream_id, scope, basic_account) in pending_ip_setups {
            if client.tunnel_count() >= max_tunnels {
                warn!(
                    stream_id,
                    total_tunnels = client.tunnel_count(),
                    "tunnel limit reached, rejecting IP tunnel"
                );
                if let Some(h3) = &mut client.h3 {
                    Self::send_error_response(
                        h3,
                        &mut client.quic,
                        &mut client.pending_error_responses,
                        stream_id,
                        503,
                    );
                }
                continue;
            }
            let account_guard = match account_key_and_policy(
                basic_account.as_deref(),
                client.identity.as_deref(),
            ) {
                Some((key, policy)) => {
                    let Some(guard) = self
                        .shared
                        .account_tunnels
                        .try_acquire(key, policy.max_tunnels)
                    else {
                        warn!(
                            stream_id,
                            max_tunnels = policy.max_tunnels,
                            "per-account tunnel quota reached, rejecting IP tunnel"
                        );
                        if let Some(h3) = &mut client.h3 {
                            Self::send_error_response(
                                h3,
                                &mut client.quic,
                                &mut client.pending_error_responses,
                                stream_id,
                                503,
                            );
                        }
                        continue;
                    };
                    Some(guard)
                }
                None => None,
            };
            let mtu_policy = Ipv6MtuPolicy::from_config(&self.config, self.max_datagram_size);
            Self::setup_ip_tunnel(
                &self.shared,
                client,
                stream_id,
                scope,
                basic_account,
                account_guard,
                conn_idx,
                self.config.ip_proxy.tun_mtu,
                self.index,
                mtu_policy,
                false,
            );
        }
    }

    /// Allocate addresses, register routes, send capsules for a new IP tunnel.
    #[allow(clippy::too_many_arguments)]
    fn setup_ip_tunnel(
        shared: &Shared,
        client: &mut ClientConnection,
        stream_id: u64,
        scope: ConnectIpScope,
        basic_account: Option<Arc<crate::auth::BasicAccount>>,
        account_guard: Option<crate::account::AccountTunnelGuard>,
        conn_idx: u64,
        max_payload: usize,
        shard: usize,
        mtu_policy: Ipv6MtuPolicy,
        probe_deadline_expired: bool,
    ) {
        if !matches!(
            client.streams.phase(&stream_id),
            None | Some(crate::connection::streams::Phase::AwaitingIpResponse)
        ) {
            return;
        }
        let effective_ip_policy =
            match account_key_and_policy(basic_account.as_deref(), client.identity.as_deref()) {
                Some((_, policy)) => policy.effective_ip_policy(&shared.ip_policy),
                None => shared.ip_policy.clone(),
            };
        let mut tunnel = IpTunnel::new_with_policy(stream_id, scope, effective_ip_policy.clone());

        let (addresses, pinned) = match lease_ip_addresses_for_scope(
            shared,
            client.identity.as_deref(),
            scope,
            &effective_ip_policy,
        ) {
            Ok(leased) => leased,
            Err(IpLeaseError::PinnedConflict(e)) => {
                let name = client
                    .identity
                    .as_ref()
                    .map_or("<unknown>", |identity| identity.name.as_str());
                warn!(
                    stream_id,
                    client = %name,
                    %e,
                    "cannot attach IP tunnel to this client's fixed addresses"
                );
                if let Some(h3) = &mut client.h3 {
                    Self::send_error_response(
                        h3,
                        &mut client.quic,
                        &mut client.pending_error_responses,
                        stream_id,
                        503,
                    );
                }
                return;
            }
            Err(IpLeaseError::PoolExhausted) => {
                warn!(stream_id, "address pool exhausted for IP tunnel");
                if let Some(h3) = &mut client.h3 {
                    Self::send_error_response(
                        h3,
                        &mut client.quic,
                        &mut client.pending_error_responses,
                        stream_id,
                        503,
                    );
                }
                return;
            }
        };

        for ip in &addresses {
            tunnel.assigned_addrs.push(*ip);
        }

        // RFC 9484 §7.2: if a CONNECT-IP tunnel using native QUIC DATAGRAMs carries
        // IPv6 and cannot carry the 1280-byte IPv6 minimum MTU, defer while
        // DPLPMTUD probing or independent migrated-path verification can still
        // prove 1280 bytes (releasing temporary leases), or abort the request
        // stream once confirmed below 1280.
        client.sync_migrated_path_probe();
        let mtu_snapshot = QuicIpv6MtuSnapshot::from_client(client);
        let (effective_mtu, mut mtu_status) = mtu_snapshot.classify(
            addresses.iter().any(IpAddr::is_ipv6),
            tunnel.header.len(),
            mtu_policy,
            probe_deadline_expired,
        );
        if mtu_status == crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing
            && mtu_policy.discover_pmtu
            && !mtu_snapshot.on_initial_path
            && client.ensure_migrated_path_probe(
                stream_id,
                mtu_policy.pmtud_max_probes,
                Instant::now(),
            ) == crate::connection::migrated_probe::MigratedValidationState::Failed
        {
            mtu_status = crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedInsufficient;
        }
        match mtu_status {
            crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient => {}
            crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing => {
                shared
                    .address_pool
                    .lock()
                    .expect("address pool poisoned")
                    .release_all(&addresses);
                if client
                    .streams
                    .get::<PendingIpResponse>(&stream_id)
                    .is_none()
                {
                    client.streams.insert(
                        stream_id,
                        PendingIpResponse {
                            started: Instant::now(),
                            scope,
                            basic_account,
                            account_guard,
                            waiting_for_pmtu: true,
                        },
                    );
                }
                debug!(
                    stream_id,
                    effective_mtu = ?effective_mtu,
                    "deferring IPv6 CONNECT-IP setup while DPLPMTUD probe is in progress"
                );
                return;
            }
            crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedInsufficient => {
                shared
                    .address_pool
                    .lock()
                    .expect("address pool poisoned")
                    .release_all(&addresses);
                client.streams.remove::<PendingIpResponse>(&stream_id);
                client.request_datagrams.remove(&stream_id);
                warn!(
                    stream_id,
                    effective_mtu = ?effective_mtu,
                    probe_deadline_expired,
                    "aborting CONNECT-IP setup: native QUIC DATAGRAM MTU below IPv6 minimum 1280"
                );
                let error = quiche::h3::WireErrorCode::ConnectError as u64;
                let _ = client
                    .quic
                    .stream_shutdown(stream_id, quiche::Shutdown::Read, error);
                let _ = client
                    .quic
                    .stream_shutdown(stream_id, quiche::Shutdown::Write, error);
                return;
            }
        }

        // Validate family intersection and bounded route advertisement before
        // acknowledging with 200 or publishing return routes.
        let capsules = match prepare_ip_setup_capsules(&addresses, &scope, &effective_ip_policy) {
            Ok(capsules) => capsules,
            Err(error) => {
                shared
                    .address_pool
                    .lock()
                    .expect("address pool poisoned")
                    .release_all(&addresses);
                client.streams.remove::<PendingIpResponse>(&stream_id);
                warn!(
                    stream_id,
                    ?error,
                    "CONNECT-IP setup failed route capacity check"
                );
                if let Some(h3) = &mut client.h3 {
                    Self::send_error_response(
                        h3,
                        &mut client.quic,
                        &mut client.pending_error_responses,
                        stream_id,
                        503,
                    );
                }
                return;
            }
        };

        // Do not acknowledge the CONNECT until every address and route is ready.
        // HTTP/3 permits only one response header block, so a 200 sent before
        // allocation cannot later be corrected to a 503.
        let headers = [
            quiche::h3::Header::new(b":status", b"200"),
            quiche::h3::Header::new(b"capsule-protocol", b"?1"),
        ];
        let Some(h3) = &mut client.h3 else {
            shared
                .address_pool
                .lock()
                .expect("address pool poisoned")
                .release_all(&addresses);
            warn!(
                stream_id,
                "HTTP/3 state disappeared during CONNECT-IP setup"
            );
            return;
        };
        if let Err(e) = h3.send_response(&mut client.quic, stream_id, &headers, false) {
            shared
                .address_pool
                .lock()
                .expect("address pool poisoned")
                .release_all(&addresses);
            if matches!(
                e,
                quiche::h3::Error::StreamBlocked | quiche::h3::Error::Done
            ) {
                if client
                    .streams
                    .get::<PendingIpResponse>(&stream_id)
                    .is_none()
                {
                    client.streams.insert(
                        stream_id,
                        PendingIpResponse {
                            started: Instant::now(),
                            scope,
                            basic_account,
                            account_guard,
                            waiting_for_pmtu: false,
                        },
                    );
                }
                return;
            }
            warn!(stream_id, %e, "failed to send CONNECT-IP 200");
            return;
        }
        client.streams.remove::<PendingIpResponse>(&stream_id);
        tunnel.basic_account = basic_account;
        tunnel.account_guard = account_guard;

        // A reconnect using the same registered key may briefly overlap its
        // stale predecessor. Inserting replaces the return route atomically;
        // remove_owned() prevents the predecessor's later cleanup from deleting
        // this newer route.
        let owner = TunnelOwner {
            conn_id: conn_idx,
            stream_id,
        };
        shared.routing_table.insert_targets(
            &addresses,
            &crate::routing::RouteTarget::Http3 { owner, shard },
        );
        for ip in &addresses {
            info!(stream_id, addr = %ip, pinned, "assigned address to IP tunnel");
        }

        // Control capsules use the same bounded, partial-write-aware queue as
        // fallback data. A small peer receive window must not truncate setup.
        client
            .capsule_streams
            .insert(stream_id, capsules::CapsuleStream::new_ip(max_payload));
        client.streams.insert(stream_id, tunnel);
        // DATA/FIN may already have been polled while authentication or the
        // response headers were pending. Resume from QUIC's bounded storage.
        client.capsule_readable.insert(stream_id);
        if !client.queue_capsule_bytes(stream_id, capsules) {
            Self::teardown_ip_tunnel(shared, client, stream_id, conn_idx);
            let error = quiche::h3::WireErrorCode::ExcessiveLoad as u64;
            let _ = client
                .quic
                .stream_shutdown(stream_id, quiche::Shutdown::Read, error);
            let _ = client
                .quic
                .stream_shutdown(stream_id, quiche::Shutdown::Write, error);
            return;
        }
        info!(stream_id, "CONNECT-IP tunnel established");
    }

    pub(super) fn retry_ip_connect_responses(&mut self, dirty: &[u64]) {
        let now = Instant::now();
        let mtu_policy = self.ipv6_mtu_policy();
        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };
            if client.streams.rows::<PendingIpResponse>().is_empty() {
                continue;
            }
            let streams: Vec<u64> = client
                .streams
                .keys::<PendingIpResponse>()
                .copied()
                .collect();
            for stream_id in streams {
                let pending = client
                    .streams
                    .remove::<PendingIpResponse>(&stream_id)
                    .expect("pending response exists");
                let probe_deadline_expired = pending.waiting_for_pmtu
                    && now.saturating_duration_since(pending.started) >= mtu_policy.probe_timeout;
                Self::setup_ip_tunnel(
                    &self.shared,
                    client,
                    stream_id,
                    pending.scope,
                    pending.basic_account,
                    pending.account_guard,
                    *index,
                    self.config.ip_proxy.tun_mtu,
                    self.index,
                    mtu_policy,
                    probe_deadline_expired,
                );
                if let Some(blocked) = client.streams.get_mut::<PendingIpResponse>(&stream_id) {
                    blocked.started = pending.started;
                }
            }
        }
    }

    pub(super) fn abort_ip_tunnel(
        shared: &Shared,
        client: &mut ClientConnection,
        stream_id: u64,
        conn_idx: u64,
        error: quiche::h3::WireErrorCode,
    ) {
        Self::teardown_ip_tunnel(shared, client, stream_id, conn_idx);
        client.streams.remove::<PendingIpResponse>(&stream_id);
        client.request_datagrams.remove(&stream_id);
        let code = error as u64;
        let _ = client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Read, code);
        let _ = client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Write, code);
    }

    /// Poll in-flight migrated-path IPv6 MTU probes on dirty connections and
    /// enforce RFC 9484 §7.2 when a probe verifies or fails.
    pub(super) fn poll_migrated_path_probes(&mut self, dirty: &[u64]) {
        let mtu_policy = self.ipv6_mtu_policy();
        if !mtu_policy.discover_pmtu {
            return;
        }
        let now = Instant::now();
        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };
            if client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                continue;
            }
            if client.migrated_path_probe.is_active_probe()
                && client.quic.timeout_instant().is_some_and(|t| t <= now)
            {
                client.quic.on_timeout();
                if client.quic.local_error().is_some()
                    || client.quic.is_draining()
                    || client.quic.is_closed()
                {
                    continue;
                }
            }
            if client.poll_migrated_path_probe(
                mtu_policy.pmtud_max_probes,
                mtu_policy.probe_timeout,
                now,
            ) {
                Self::enforce_ipv6_min_datagram_mtu(&self.shared, client, mtu_policy, now);
            }
        }
    }

    /// Enforce RFC 9484 §7.2 on established and DPLPMTUD-deferred CONNECT-IP
    /// streams when native QUIC DATAGRAMs are active: keep probing paths alive
    /// within the bounded probe deadline and terminate paths whose confirmed or
    /// expired effective inner IP MTU is below 1280 bytes.
    pub(super) fn enforce_ipv6_min_datagram_mtu(
        shared: &Shared,
        client: &mut ClientConnection,
        policy: Ipv6MtuPolicy,
        now: Instant,
    ) -> bool {
        if !client.native_datagrams() {
            return false;
        }
        client.sync_migrated_path_probe();
        let mut aborted_any = false;
        let mut queued_probe = false;
        for attempt in 0..2 {
            let snapshot = QuicIpv6MtuSnapshot::from_client(client);
            let mut migrated_probe_stream: Option<u64> = None;
            let mut doomed_tunnels: Vec<(u64, Option<usize>, bool)> = Vec::new();
            for (stream_id, tunnel) in client.streams.iter_mut::<IpTunnel>() {
                let probe_deadline_expired = tunnel.ipv6_mtu_probe_started.is_some_and(|started| {
                    now.saturating_duration_since(started) >= policy.probe_timeout
                });
                let has_ipv6 = tunnel.assigned_addrs.iter().any(IpAddr::is_ipv6);
                let (effective, status) = snapshot.classify(
                    has_ipv6,
                    tunnel.header.len(),
                    policy,
                    probe_deadline_expired,
                );
                match status {
                    crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient => {
                        tunnel.ipv6_mtu_probe_started = None;
                    }
                    crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing => {
                        tunnel.ipv6_mtu_probe_started.get_or_insert(now);
                        if migrated_probe_stream.is_none() {
                            migrated_probe_stream = Some(*stream_id);
                        }
                    }
                    crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedInsufficient => {
                        doomed_tunnels.push((*stream_id, effective, probe_deadline_expired));
                    }
                }
            }
            let mut doomed_pending: Vec<(u64, Option<usize>, bool)> = Vec::new();
            for (stream_id, pending) in client.streams.rows::<PendingIpResponse>() {
                if !pending.waiting_for_pmtu {
                    continue;
                }
                let header_len =
                    crate::datagram::DatagramHeader::new(*stream_id).map_or(2, |h| h.len());
                let probe_deadline_expired =
                    now.saturating_duration_since(pending.started) >= policy.probe_timeout;
                let (effective, status) =
                    snapshot.classify(true, header_len, policy, probe_deadline_expired);
                match status {
                    crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing => {
                        if migrated_probe_stream.is_none() {
                            migrated_probe_stream = Some(*stream_id);
                        }
                    }
                    crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedInsufficient => {
                        doomed_pending.push((*stream_id, effective, probe_deadline_expired));
                    }
                    crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient => {}
                }
            }
            let conn_idx = client.index;
            for (stream_id, effective_mtu, probe_deadline_expired) in &doomed_tunnels {
                warn!(
                    stream_id = *stream_id,
                    effective_mtu = ?effective_mtu,
                    probe_deadline_expired = *probe_deadline_expired,
                    "closing IPv6 CONNECT-IP tunnel: native QUIC DATAGRAM MTU below 1280"
                );
                Self::abort_ip_tunnel(
                    shared,
                    client,
                    *stream_id,
                    conn_idx,
                    quiche::h3::WireErrorCode::ConnectError,
                );
                aborted_any = true;
            }
            for (stream_id, effective_mtu, probe_deadline_expired) in &doomed_pending {
                warn!(
                    stream_id = *stream_id,
                    effective_mtu = ?effective_mtu,
                    probe_deadline_expired = *probe_deadline_expired,
                    "aborting deferred IPv6 CONNECT-IP request: native QUIC DATAGRAM MTU below 1280"
                );
                Self::abort_ip_tunnel(
                    shared,
                    client,
                    *stream_id,
                    conn_idx,
                    quiche::h3::WireErrorCode::ConnectError,
                );
                aborted_any = true;
            }

            if attempt == 0
                && policy.discover_pmtu
                && !snapshot.on_initial_path
                && let Some(probe_stream) = migrated_probe_stream
            {
                let was_active = client.migrated_path_probe.is_active_probe();
                let validation =
                    client.ensure_migrated_path_probe(probe_stream, policy.pmtud_max_probes, now);
                if !was_active && client.migrated_path_probe.is_active_probe() {
                    queued_probe = true;
                }
                if validation == crate::connection::migrated_probe::MigratedValidationState::Failed
                {
                    continue;
                }
            }
            break;
        }
        aborted_any || queued_probe
    }

    /// Release addresses and remove routes for a closing IP tunnel.
    pub(super) fn teardown_ip_tunnel(
        shared: &Shared,
        client: &mut ClientConnection,
        stream_id: u64,
        conn_idx: u64,
    ) {
        if let Some(tunnel) = client.streams.remove::<IpTunnel>(&stream_id) {
            client.remove_capsule_stream(stream_id);
            info!(stream_id, "IP tunnel closed");

            // Release addresses back to the pool.
            shared
                .address_pool
                .lock()
                .expect("address pool poisoned")
                .release_all(&tunnel.assigned_addrs);

            // Remove this tunnel's routes by key — the tunnel knows exactly
            // which addresses it holds, so there is no need to scan the table.
            shared.routing_table.remove_owned(
                &tunnel.assigned_addrs,
                &TunnelOwner {
                    conn_id: conn_idx,
                    stream_id,
                },
            );
        }
    }

    /// Drain HTTP/3 request-body data for a standard CONNECT stream and queue
    /// it for the target TCP writer. An error asks the caller to reset; true
    /// means recv_body stopped at framing while QUIC still has buffered bytes.
    pub(super) fn relay_tcp_request_body(
        h3: &mut quiche::h3::Connection,
        quic: &mut crate::connection::ServerQuic,
        stream_id: u64,
        streams: &mut crate::connection::streams::Streams,
        upload_pool: &mut TcpUploadPool,
    ) -> Result<bool, ()> {
        if !streams.get::<PendingTcpTunnel>(&stream_id).is_some()
            && !streams.get::<TcpTunnel>(&stream_id).is_some()
        {
            debug!(stream_id, "H3 data event for a non-TCP tunnel");
            return Ok(false);
        }

        loop {
            // A capacity wakeup can drain the final bytes without another
            // packet/H3 poll. Propagate FIN now, after all body bytes, rather
            // than relying on a future Finished event to wake the shard.
            if quic.stream_finished(stream_id) {
                if let Some(tunnel) = streams.get_mut::<TcpTunnel>(&stream_id) {
                    tunnel.finish_client();
                } else if let Some(tunnel) = streams.get_mut::<PendingTcpTunnel>(&stream_id) {
                    tunnel.client_finished = true;
                }
                return Ok(false);
            }
            let capacity = if let Some(tunnel) = streams.get::<TcpTunnel>(&stream_id) {
                tunnel.client_capacity()
            } else {
                streams
                    .get::<PendingTcpTunnel>(&stream_id)
                    .expect("pending TCP stream")
                    .client_capacity()
            };
            if capacity == 0 {
                // Leave the bytes in QUIC so its receive window applies
                // backpressure. Connect completion or a writer notification
                // explicitly retries this edge-triggered HTTP/3 Data event.
                return Ok(false);
            }
            let read_limit = TCP_UPLOAD_SCRATCH_SIZE.min(capacity);
            let len = {
                let scratch = upload_pool.acquire_mut();
                match h3.recv_body(quic, stream_id, &mut scratch[..read_limit]) {
                    Ok(len) => len,
                    Err(quiche::h3::Error::Done) => return Ok(quic.stream_readable(stream_id)),
                    Err(error) => {
                        warn!(stream_id, %error, "failed to receive CONNECT body");
                        return Err(());
                    }
                }
            };
            if len == 0 {
                continue;
            }
            let chunk = upload_pool.take_chunk(len);

            if let Some(tunnel) = streams.get_mut::<TcpTunnel>(&stream_id) {
                if !tunnel.queue_client_data(chunk) {
                    warn!(stream_id, "TCP client-to-target buffer exhausted");
                    return Err(());
                }
                continue;
            }
            if let Some(tunnel) = streams.get_mut::<PendingTcpTunnel>(&stream_id)
                && !tunnel.buffer_client_data(chunk)
            {
                warn!(stream_id, "pending TCP tunnel buffer exhausted");
                return Err(());
            }
        }
    }

    /// Install a target socket prepared by the asynchronous CONNECT-UDP setup
    /// task, then send the first successful response for the stream.
    pub(super) fn handle_udp_setup_result(&mut self, setup: UdpSetupResult) {
        #[cfg(target_os = "linux")]
        self.handle_udp_setup_result_inner(setup, None);
        #[cfg(not(target_os = "linux"))]
        self.handle_udp_setup_result_inner(setup);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn handle_udp_setup_result_uring(
        &mut self,
        setup: UdpSetupResult,
        uring: &mut crate::net::quic_uring::ShardUring,
    ) {
        self.handle_udp_setup_result_inner(setup, Some(uring));
    }

    fn send_udp_setup_failure(
        client: &mut ClientConnection,
        stream_id: u64,
        failure: TargetSetupFailure,
        include_proxy_status: bool,
        has_auth: bool,
    ) {
        let Some(h3) = client.h3.as_mut() else {
            return;
        };
        let proxy_status = if include_proxy_status && (has_auth || client.identity.is_some()) {
            failure.proxy_status
        } else {
            None
        };
        client.pending_error_responses.send_with_proxy_status(
            h3,
            &mut client.quic,
            stream_id,
            failure.status,
            proxy_status,
        );
    }

    fn send_udp_connect_200(
        client: &mut ClientConnection,
        stream_id: u64,
        mut pending: PendingUdpTunnel,
        ready: PreparedHttp3Udp,
    ) -> Option<(PendingUdpTunnel, PreparedHttp3Udp)> {
        let h3 = client.h3.as_mut()?;
        let result = match &ready {
            PreparedHttp3Udp::Bound(bound) => {
                let public_addrs =
                    crate::wire_udp_bind::format_proxy_public_address(&bound.public_addresses);
                let headers = [
                    quiche::h3::Header::new(b":status", b"200"),
                    quiche::h3::Header::new(b"capsule-protocol", b"?1"),
                    quiche::h3::Header::new(b"connect-udp-bind", b"?1"),
                    quiche::h3::Header::new(b"proxy-public-address", public_addrs.as_bytes()),
                ];
                h3.send_response(&mut client.quic, stream_id, &headers, false)
            }
            PreparedHttp3Udp::Tokio(_) => {
                let headers = [
                    quiche::h3::Header::new(b":status", b"200"),
                    quiche::h3::Header::new(b"capsule-protocol", b"?1"),
                ];
                h3.send_response(&mut client.quic, stream_id, &headers, false)
            }
            #[cfg(target_os = "linux")]
            PreparedHttp3Udp::Uring(_) => {
                let headers = [
                    quiche::h3::Header::new(b":status", b"200"),
                    quiche::h3::Header::new(b"capsule-protocol", b"?1"),
                ];
                h3.send_response(&mut client.quic, stream_id, &headers, false)
            }
        };
        if let Err(error) = result {
            if matches!(
                error,
                quiche::h3::Error::StreamBlocked | quiche::h3::Error::Done
            ) {
                pending.prepared = Some(ready);
                client.streams.insert(stream_id, pending);
                return None;
            }
            warn!(stream_id, %error, "failed to send CONNECT-UDP response");
            return None;
        }
        Some((pending, ready))
    }

    fn prepare_and_send_udp_setup_response(
        client: &mut ClientConnection,
        stream_id: u64,
        pending: PendingUdpTunnel,
        result: Result<PreparedUdpSetup, TargetSetupFailure>,
        include_proxy_status: bool,
        has_auth: bool,
        prepare: impl FnOnce(PreparedUdpSetup) -> std::io::Result<PreparedHttp3Udp>,
    ) -> Option<(PendingUdpTunnel, PreparedHttp3Udp)> {
        let prepared = match result {
            Ok(prepared) => prepared,
            Err(failure) => {
                warn!(
                    stream_id,
                    status = failure.status,
                    reason = %failure.reason,
                    "UDP tunnel setup failed"
                );
                Self::send_udp_setup_failure(
                    client,
                    stream_id,
                    failure,
                    include_proxy_status,
                    has_auth,
                );
                return None;
            }
        };
        client.h3.as_ref()?;
        let ready = match prepare(prepared) {
            Ok(ready) => ready,
            Err(error) => {
                warn!(
                    stream_id,
                    %error,
                    "failed to prepare UDP target receive socket"
                );
                Self::send_udp_setup_failure(
                    client,
                    stream_id,
                    TargetSetupFailure::connect("UDP", error),
                    include_proxy_status,
                    has_auth,
                );
                return None;
            }
        };
        Self::send_udp_connect_200(client, stream_id, pending, ready)
    }

    fn handle_udp_setup_result_inner(
        &mut self,
        setup: UdpSetupResult,
        #[cfg(target_os = "linux")] uring: Option<&mut crate::net::quic_uring::ShardUring>,
    ) {
        let UdpSetupResult {
            connection_index,
            stream_id,
            result,
        } = setup;
        let include_proxy_status = self.config.udp_proxy.include_proxy_status;
        let has_auth = self.auth.is_some();
        let Some(client) = self.connections.get_mut(&connection_index) else {
            return;
        };
        let Some(pending) = client.streams.remove::<PendingUdpTunnel>(&stream_id) else {
            // The stream or connection disappeared while DNS was in flight.
            return;
        };
        self.dirty.mark(connection_index);

        #[cfg(target_os = "linux")]
        let use_uring = uring.is_some() && client.native_datagrams();
        #[cfg(not(target_os = "linux"))]
        let use_uring = false;

        let Some((pending, ready)) = Self::prepare_and_send_udp_setup_response(
            client,
            stream_id,
            pending,
            result,
            include_proxy_status,
            has_auth,
            |prepared| match prepared {
                PreparedUdpSetup::Connected(connected) => {
                    #[cfg(target_os = "linux")]
                    if use_uring {
                        return Ok(PreparedHttp3Udp::Uring(connected));
                    }
                    let _ = use_uring;
                    connected.into_http3().map(PreparedHttp3Udp::Tokio)
                }
                PreparedUdpSetup::Bound(bound) => bound.into_http3().map(PreparedHttp3Udp::Bound),
            },
        ) else {
            return;
        };

        #[cfg(target_os = "linux")]
        Self::install_ready_udp_tunnel(
            client,
            connection_index,
            stream_id,
            pending,
            ready,
            &self.udp_response_tx,
            &self.metrics,
            self.max_datagram_size,
            uring,
        );
        #[cfg(not(target_os = "linux"))]
        Self::install_ready_udp_tunnel(
            client,
            connection_index,
            stream_id,
            pending,
            ready,
            &self.udp_response_tx,
            &self.metrics,
            self.max_datagram_size,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn install_ready_udp_tunnel(
        client: &mut ClientConnection,
        connection_index: u64,
        stream_id: u64,
        mut pending: PendingUdpTunnel,
        ready: PreparedHttp3Udp,
        response_tx: &WakeSender<UdpResponse>,
        metrics: &Arc<ShardMetrics>,
        max_datagram_size: usize,
        #[cfg(target_os = "linux")] uring: Option<&mut crate::net::quic_uring::ShardUring>,
    ) {
        let header = pending.header();
        let early_datagrams = pending.take_early_datagrams();
        let basic_account = pending.basic_account.take();
        let account_guard = pending.account_guard.take();
        drop(pending);
        let capsule_transport = !client.native_datagrams();
        let is_bound = matches!(ready, PreparedHttp3Udp::Bound(_));

        let (mut tunnel, target_addr, target_udp_gso) = match ready {
            #[cfg(target_os = "linux")]
            PreparedHttp3Udp::Uring(prepared) => {
                let (send_socket, target_addr, target_udp_gso) = prepared.into_http3_uring();
                let send_socket = Arc::new(send_socket);
                let cancel_guard = uring
                    .expect("io_uring setup selected without active ShardUring")
                    .register_target_recv(
                        connection_index,
                        stream_id,
                        header,
                        Arc::clone(&send_socket),
                    );
                let tunnel = UdpTunnel::from_uring_socket(
                    stream_id,
                    target_addr,
                    send_socket,
                    target_udp_gso,
                    cancel_guard,
                );
                (tunnel, target_addr, target_udp_gso)
            }
            PreparedHttp3Udp::Tokio(Http3TokioUdpTarget {
                send_socket,
                socket,
                target_addr,
                udp_gso: target_udp_gso,
            }) => {
                let recv_socket = Arc::clone(&socket);
                let response_tx = response_tx.clone();
                let metrics = Arc::clone(metrics);
                let target_datagram_size = max_datagram_size.clamp(1, MAX_DATAGRAM_SIZE);
                let recv_task = tokio::spawn(async move {
                    if capsule_transport {
                        // Large reliable fallback payloads use one receive buffer and
                        // one packet per queued message, keeping memory independent of
                        // the native path's Linux batch size.
                        let mut buffer = vec![0; capsules::MAX_UDP_PAYLOAD + 1];
                        loop {
                            let len = match recv_socket.recv(&mut buffer).await {
                                Ok(len) => len,
                                #[cfg(target_os = "linux")]
                                Err(error)
                                    if crate::net::target_udp::is_message_too_large(&error) =>
                                {
                                    continue;
                                }
                                Err(error) => {
                                    report_udp_receive_error(
                                        &response_tx,
                                        connection_index,
                                        stream_id,
                                        error,
                                    )
                                    .await;
                                    return;
                                }
                            };
                            if len > capsules::MAX_UDP_PAYLOAD {
                                metrics.record_udp_target_oversize(1);
                                continue;
                            }
                            if response_tx
                                .send(UdpResponse {
                                    connection_index,
                                    stream_id,
                                    payload: Ok(UdpResponsePayload::Connected(
                                        UdpDatagrams::single(header.encode_bytes(&buffer[..len])),
                                    )),
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    // One `recvmmsg` per readiness instead of a `recvfrom` per
                    // datagram, and one channel send per batch.
                    let mut batch = TargetRecvBatch::new(target_datagram_size);
                    let mut encode_scratch = bytes::BytesMut::with_capacity(
                        crate::net::target_udp::TARGET_BATCH_SIZE
                            * (target_datagram_size + header.len()),
                    );
                    loop {
                        let received = match recv_target_batch(&recv_socket, &mut batch).await {
                            Ok(received) => received,
                            #[cfg(target_os = "linux")]
                            Err(error) if crate::net::target_udp::is_message_too_large(&error) => {
                                continue;
                            }
                            Err(error) => {
                                report_udp_receive_error(
                                    &response_tx,
                                    connection_index,
                                    stream_id,
                                    error,
                                )
                                .await;
                                break;
                            }
                        };

                        let datagrams = UdpDatagrams::from_batch_into(
                            &batch,
                            received,
                            &header,
                            &mut encode_scratch,
                        );
                        metrics.record_udp_target_oversize(
                            received - datagrams.as_ref().map_or(0, UdpDatagrams::len),
                        );
                        let Some(datagrams) = datagrams else {
                            continue;
                        };
                        if response_tx
                            .send(UdpResponse {
                                connection_index,
                                stream_id,
                                payload: Ok(UdpResponsePayload::Connected(datagrams)),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                let tunnel = UdpTunnel::from_socket(
                    stream_id,
                    target_addr,
                    send_socket,
                    socket,
                    recv_task,
                    target_udp_gso,
                );
                (tunnel, target_addr, target_udp_gso)
            }
            PreparedHttp3Udp::Bound(bound) => {
                let recv_limit = if capsule_transport {
                    capsules::MAX_UDP_PAYLOAD
                } else {
                    max_datagram_size.clamp(1, MAX_DATAGRAM_SIZE)
                };
                let send_v4 = bound.send_v4.map(Arc::new);
                let send_v6 = bound.send_v6.map(Arc::new);
                let mut recv_tasks = Vec::new();
                for recv_socket in [bound.recv_v4, bound.recv_v6].into_iter().flatten() {
                    let tx = response_tx.clone();
                    let task_metrics = Arc::clone(metrics);
                    let policy = bound.policy.clone();
                    recv_tasks.push(tokio::spawn(async move {
                        const INGRESS_SLAB_BYTES: usize = 64 * 1024;
                        const MAX_BURST_PACKETS: usize = 32;
                        let mut buffer = vec![0u8; recv_limit + 1];
                        let mut slab = bytes::BytesMut::with_capacity(INGRESS_SLAB_BYTES);
                        loop {
                            let first = match recv_socket.recv_from(&mut buffer).await {
                                Ok(received) => received,
                                #[cfg(target_os = "linux")]
                                Err(error)
                                    if crate::net::target_udp::is_message_too_large(&error) =>
                                {
                                    continue;
                                }
                                Err(error) => {
                                    report_udp_receive_error(
                                        &tx,
                                        connection_index,
                                        stream_id,
                                        error,
                                    )
                                    .await;
                                    return;
                                }
                            };
                            let mut current = Some(first);
                            for _ in 0..MAX_BURST_PACKETS {
                                let (len, raw_peer) = match current.take() {
                                    Some(received) => received,
                                    None => match recv_socket.try_recv_from(&mut buffer) {
                                        Ok(received) => received,
                                        Err(error)
                                            if error.kind() == std::io::ErrorKind::WouldBlock =>
                                        {
                                            break;
                                        }
                                        #[cfg(target_os = "linux")]
                                        Err(error)
                                            if crate::net::target_udp::is_message_too_large(
                                                &error,
                                            ) =>
                                        {
                                            continue;
                                        }
                                        Err(error) => {
                                            report_udp_receive_error(
                                                &tx,
                                                connection_index,
                                                stream_id,
                                                error,
                                            )
                                            .await;
                                            return;
                                        }
                                    },
                                };
                                if len > recv_limit {
                                    task_metrics.record_udp_target_oversize(1);
                                    continue;
                                }
                                let peer =
                                    crate::tunnel::udp_bind::state::canonical_socket_addr(raw_peer);
                                if !crate::tunnel::udp_bind::state::is_valid_unicast_udp_peer(peer)
                                    || !policy.is_allowed_socket(peer)
                                {
                                    task_metrics.record_udp_bind_policy_drop(1);
                                    continue;
                                }
                                let payload = if len <= INGRESS_SLAB_BYTES / 4 {
                                    if slab.capacity() < len {
                                        slab = bytes::BytesMut::with_capacity(INGRESS_SLAB_BYTES);
                                    }
                                    slab.extend_from_slice(&buffer[..len]);
                                    slab.split().freeze()
                                } else {
                                    bytes::Bytes::copy_from_slice(&buffer[..len])
                                };
                                if tx
                                    .send(UdpResponse {
                                        connection_index,
                                        stream_id,
                                        payload: Ok(UdpResponsePayload::Bound { peer, payload }),
                                    })
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }));
                }
                let state = BoundUdpTunnelState::new(
                    send_v4,
                    send_v6,
                    recv_tasks,
                    bound.policy,
                    bound.initial_context_zero,
                    bound.max_contexts,
                );
                let tunnel = UdpTunnel::from_bound(stream_id, state);
                let target_addr = tunnel.target_addr;
                (tunnel, target_addr, false)
            }
        };
        tunnel.basic_account = basic_account;
        tunnel.account_guard = account_guard;
        info!(
            stream_id,
            target = %target_addr,
            bound = is_bound,
            udp_gso = target_udp_gso,
            "UDP tunnel established"
        );
        client.streams.insert(stream_id, tunnel);
        let capsule_stream = if is_bound {
            capsules::CapsuleStream::new_udp_bind(capsules::MAX_UDP_PAYLOAD, early_datagrams)
        } else {
            capsules::CapsuleStream::new_udp(capsules::MAX_UDP_PAYLOAD, early_datagrams)
        };
        client.capsule_streams.insert(stream_id, capsule_stream);
        // Also run for HEADERS+FIN: there may be no future Data/Finished event
        // after async authentication/setup or a blocked 200 response.
        client.capsule_readable.insert(stream_id);
    }

    pub(super) fn retry_udp_connect_responses(&mut self, dirty: &[u64]) {
        let ready = self.collect_ready_udp_connects(dirty);
        for (connection_index, stream_id, ready_target) in ready {
            let Some(client) = self.connections.get_mut(&connection_index) else {
                continue;
            };
            let Some(pending) = client.streams.remove::<PendingUdpTunnel>(&stream_id) else {
                continue;
            };
            self.dirty.mark(connection_index);
            if let Some((pending, ready_target)) =
                Self::send_udp_connect_200(client, stream_id, pending, ready_target)
            {
                #[cfg(target_os = "linux")]
                Self::install_ready_udp_tunnel(
                    client,
                    connection_index,
                    stream_id,
                    pending,
                    ready_target,
                    &self.udp_response_tx,
                    &self.metrics,
                    self.max_datagram_size,
                    None,
                );
                #[cfg(not(target_os = "linux"))]
                Self::install_ready_udp_tunnel(
                    client,
                    connection_index,
                    stream_id,
                    pending,
                    ready_target,
                    &self.udp_response_tx,
                    &self.metrics,
                    self.max_datagram_size,
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn retry_udp_connect_responses_uring(
        &mut self,
        dirty: &[u64],
        uring: &mut crate::net::quic_uring::ShardUring,
    ) {
        let ready = self.collect_ready_udp_connects(dirty);
        for (connection_index, stream_id, ready_target) in ready {
            let Some(client) = self.connections.get_mut(&connection_index) else {
                continue;
            };
            let Some(pending) = client.streams.remove::<PendingUdpTunnel>(&stream_id) else {
                continue;
            };
            self.dirty.mark(connection_index);
            if let Some((pending, ready_target)) =
                Self::send_udp_connect_200(client, stream_id, pending, ready_target)
            {
                Self::install_ready_udp_tunnel(
                    client,
                    connection_index,
                    stream_id,
                    pending,
                    ready_target,
                    &self.udp_response_tx,
                    &self.metrics,
                    self.max_datagram_size,
                    Some(uring),
                );
            }
        }
    }

    fn collect_ready_udp_connects(&mut self, dirty: &[u64]) -> Vec<(u64, u64, PreparedHttp3Udp)> {
        let mut ready = Vec::new();
        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };
            if client.streams.rows::<PendingUdpTunnel>().is_empty() {
                continue;
            }
            for (stream_id, pending) in client.streams.iter_mut::<PendingUdpTunnel>() {
                if let Some(prepared) = pending.prepared.take() {
                    ready.push((*index, *stream_id, prepared));
                }
            }
        }
        ready
    }

    /// Apply an event generated by an asynchronous target TCP task.
    pub(super) fn handle_tcp_event_batch(&mut self, first: TcpRelayEvent) {
        let mut next = Some(first);
        let mut events = 0usize;
        let mut bytes = 0usize;

        while let Some(event) = next {
            bytes = bytes.saturating_add(event.payload_len());
            events += 1;
            self.handle_tcp_event(event);

            if events >= MAX_TCP_RELAY_EVENTS_PER_ROUND || bytes >= MAX_TCP_RELAY_BYTES_PER_ROUND {
                break;
            }
            next = self.tcp_event_rx.try_recv().ok();
        }

        self.metrics.record_tcp_relay_batch(events, bytes);
    }

    /// Apply one event generated by an asynchronous target TCP task.
    fn handle_tcp_event(&mut self, event: TcpRelayEvent) {
        let resume_body = matches!(
            &event,
            TcpRelayEvent::ConnectResult { .. } | TcpRelayEvent::Writable { .. }
        );
        let (connection_index, stream_id) = match &event {
            TcpRelayEvent::ConnectResult {
                connection_index,
                stream_id,
                ..
            }
            | TcpRelayEvent::Data {
                connection_index,
                stream_id,
                ..
            }
            | TcpRelayEvent::Writable {
                connection_index,
                stream_id,
            }
            | TcpRelayEvent::WriteFinished {
                connection_index,
                stream_id,
            }
            | TcpRelayEvent::Eof {
                connection_index,
                stream_id,
            }
            | TcpRelayEvent::Error {
                connection_index,
                stream_id,
                ..
            } => (*connection_index, *stream_id),
        };
        let Some(client) = self.connections.get_mut(&connection_index) else {
            return;
        };
        // Every arm can change stream output, receive credit or completion,
        // so all of them need a following drive and metrics synchronization.
        self.dirty.mark(connection_index);

        match event {
            TcpRelayEvent::ConnectResult { result, .. } => {
                let Some(mut pending) = client.streams.remove::<PendingTcpTunnel>(&stream_id)
                else {
                    return;
                };

                match result {
                    Ok((stream, target_addr)) => {
                        let Some(h3) = client.h3.as_mut() else {
                            return;
                        };
                        let headers = [quiche::h3::Header::new(b":status", b"200")];
                        if let Err(error) =
                            h3.send_response(&mut client.quic, stream_id, &headers, false)
                        {
                            if matches!(
                                error,
                                quiche::h3::Error::StreamBlocked | quiche::h3::Error::Done
                            ) {
                                pending.connected = Some((stream, target_addr));
                                pending.response_blocked_at.get_or_insert_with(Instant::now);
                                client.streams.insert(stream_id, pending);
                                return;
                            }
                            warn!(
                                stream_id,
                                %error,
                                "failed to send standard CONNECT response"
                            );
                            Self::reset_tcp_stream(client, stream_id);
                            return;
                        }

                        let early_data = std::mem::take(&mut pending.early_data);
                        let client_finished = pending.client_finished;
                        let basic_account = pending.basic_account.take();
                        let account_guard = pending.account_guard.take();
                        drop(pending);

                        let mut tunnel = TcpTunnel::from_stream_with_wake(
                            connection_index,
                            stream_id,
                            target_addr,
                            stream,
                            self.tcp_event_tx.clone(),
                            Arc::clone(&self.shared.tcp_read_retention),
                        );
                        tunnel.basic_account = basic_account;
                        tunnel.account_guard = account_guard;
                        for data in early_data {
                            if !tunnel.queue_client_data(data) {
                                warn!(stream_id, "failed to transfer early CONNECT body");
                                Self::reset_tcp_stream(client, stream_id);
                                return;
                            }
                        }
                        if client_finished {
                            tunnel.finish_client();
                        }
                        client.streams.insert(stream_id, tunnel);
                        info!(
                            stream_id,
                            target = %target_addr,
                            "TCP tunnel established"
                        );
                    }
                    Err(failure) => {
                        warn!(
                            stream_id,
                            status = failure.status,
                            reason = %failure.reason,
                            "TCP tunnel setup failed"
                        );
                        if let Some(h3) = client.h3.as_mut() {
                            let include = self.config.tcp_proxy.include_proxy_status
                                && (self.auth.is_some() || client.identity.is_some());
                            client.pending_error_responses.send_with_proxy_status(
                                h3,
                                &mut client.quic,
                                stream_id,
                                failure.status,
                                failure.proxy_status.filter(|_| include),
                            );
                        }
                    }
                }
            }
            TcpRelayEvent::Data {
                data, shareable, ..
            } => {
                let accepted = client
                    .streams
                    .get_mut::<TcpTunnel>(&stream_id)
                    .is_some_and(|tunnel| tunnel.queue_response(data, shareable));
                if !accepted && client.streams.get::<TcpTunnel>(&stream_id).is_some() {
                    warn!(stream_id, "TCP response chunk after the response closed");
                    Self::reset_tcp_stream(client, stream_id);
                }
            }
            TcpRelayEvent::Writable { .. } => {}
            TcpRelayEvent::WriteFinished { .. } => {
                if let Some(tunnel) = client.streams.get_mut::<TcpTunnel>(&stream_id) {
                    tunnel.writer_finished = true;
                    tunnel.last_activity = Instant::now();
                }
            }
            TcpRelayEvent::Eof { .. } => {
                if let Some(tunnel) = client.streams.get_mut::<TcpTunnel>(&stream_id) {
                    tunnel.upstream_finished = true;
                    tunnel.last_activity = Instant::now();
                }
            }
            TcpRelayEvent::Error { reason, .. } => {
                if client.streams.get::<TcpTunnel>(&stream_id).is_some() {
                    warn!(stream_id, %reason, "TCP relay failed");
                    Self::reset_tcp_stream(client, stream_id);
                }
            }
        }
        if resume_body {
            self.resume_tcp_request_body(connection_index, stream_id);
        }
    }

    /// Resume the HTTP/3 Data edge after a target-write or setup wakeup.
    /// Empty DATA frames can require poll() to advance framing without issuing
    /// another Data event. Alternate both operations while buffered wire bytes
    /// decrease; never spin on incomplete framing or missing target capacity.
    pub(super) fn resume_tcp_request_body(&mut self, index: u64, stream_id: u64) {
        const MAX_FRAMING_RETRIES: usize = 64;
        let mut framing_before = None;
        for attempt in 0..MAX_FRAMING_RETRIES {
            let Some(client) = self.connections.get_mut(&index) else {
                return;
            };
            client.tcp_read_resumes.remove(&stream_id);
            if client.quic.local_error().is_some() || client.quic.is_draining() {
                return;
            }
            let Some(h3) = client.h3.as_mut() else {
                return;
            };
            let needs_poll = match Self::relay_tcp_request_body(
                h3,
                &mut client.quic,
                stream_id,
                &mut client.streams,
                &mut self.tcp_body_pool,
            ) {
                Ok(needs_poll) => needs_poll,
                Err(()) => {
                    Self::reset_tcp_stream(client, stream_id);
                    return;
                }
            };
            // Scan buffered chunks only once per bounded framing batch,
            // never per empty frame or on ordinary full-queue writer wakes.
            if needs_poll && framing_before.is_none() {
                framing_before = Some(client.quic.stream_readable_len(stream_id, usize::MAX));
            }
            self.poll_http3_events(index);
            if !needs_poll {
                return;
            }
            let Some(client) = self.connections.get_mut(&index) else {
                return;
            };
            client.tcp_read_resumes.remove(&stream_id);
            let capacity = client
                .streams
                .get::<TcpTunnel>(&stream_id)
                .map(TcpTunnel::client_capacity)
                .or_else(|| {
                    client
                        .streams
                        .get::<PendingTcpTunnel>(&stream_id)
                        .map(PendingTcpTunnel::client_capacity)
                })
                .unwrap_or(0);
            if capacity == 0
                || client.quic.local_error().is_some()
                || !client.quic.stream_readable(stream_id)
            {
                return;
            }
            if attempt + 1 == MAX_FRAMING_RETRIES {
                let after = client.quic.stream_readable_len(stream_id, usize::MAX);
                if framing_before.is_some_and(|before| after < before) {
                    // One set entry per tunnel, serviced through the existing
                    // connection timer. No task or unbounded retry queue is added.
                    client.tcp_read_resumes.insert(stream_id);
                }
            }
        }
    }

    pub(super) fn retry_tcp_request_bodies(&mut self, dirty: &[u64]) {
        let mut streams = std::mem::take(&mut self.stream_work);
        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };
            if client.tcp_read_resumes.is_empty() {
                continue;
            }
            streams.extend(client.tcp_read_resumes.drain());
            for stream_id in streams.drain(..) {
                self.resume_tcp_request_body(*index, stream_id);
            }
        }
        self.stream_work = streams;
    }

    /// Reap cancelled tunnels and retry TCP setup on dirty connections. A
    /// blocked response does not mark itself dirty, avoiding a busy loop.
    pub(super) fn retry_tcp_connect_responses(&mut self, dirty: &[u64]) {
        let mut ready = Vec::new();
        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };
            Self::reap_stopped_tunnels(&self.shared, client, false);
            if client.streams.rows::<PendingTcpTunnel>().is_empty() {
                continue;
            }
            for (stream_id, pending) in client.streams.iter_mut::<PendingTcpTunnel>() {
                if let Some(connected) = pending.connected.take() {
                    ready.push(TcpRelayEvent::ConnectResult {
                        connection_index: *index,
                        stream_id: *stream_id,
                        result: Ok(connected),
                    });
                }
            }
        }
        for event in ready {
            self.handle_tcp_event(event);
        }
    }

    /// Move target TCP response bytes into HTTP/3 with partial-write support.
    ///
    /// A blocked stream unblocks only when the peer grants more flow-control
    /// credit, which arrives as a packet and marks the connection dirty again,
    /// so visiting just `dirty` cannot strand a pending response.
    pub(super) fn flush_tcp_responses(&mut self, dirty: &[u64]) {
        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };
            if client.streams.rows::<TcpTunnel>().is_empty() {
                continue;
            }

            let mut failed = Vec::new();
            let mut completed = Vec::new();

            {
                let Some(h3) = client.h3.as_mut() else {
                    continue;
                };

                for (stream_id, tunnel) in client.streams.iter_mut::<TcpTunnel>() {
                    // Drain as many queued chunks as HTTP/3 will take. Each
                    // write releases that many bytes of the reader's budget, so
                    // the reader keeps running ahead instead of waiting for a
                    // round trip through this loop.
                    while let Some(response) = tunnel.front_response() {
                        let result = if response.shareable {
                            let mut remaining = response.data.slice(response.offset..);
                            h3.send_body_zc(&mut client.quic, *stream_id, &mut remaining, false)
                        } else {
                            let remaining = &response.data[response.offset..];
                            h3.send_body(&mut client.quic, *stream_id, remaining, false)
                        };
                        match result {
                            Ok(0) => break,
                            Ok(written) => tunnel.advance_response(written),
                            Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => {
                                break;
                            }
                            Err(error) => {
                                warn!(
                                    stream_id,
                                    %error,
                                    "failed to send CONNECT response body"
                                );
                                failed.push(*stream_id);
                                break;
                            }
                        }
                    }

                    if !failed.contains(stream_id)
                        && !tunnel.has_pending_response()
                        && tunnel.upstream_finished
                        && !tunnel.response_finished
                    {
                        match h3.send_body(&mut client.quic, *stream_id, b"", true) {
                            Ok(_) => tunnel.response_finished = true,
                            Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => {}
                            Err(error) => {
                                warn!(
                                    stream_id,
                                    %error,
                                    "failed to finish CONNECT response body"
                                );
                                failed.push(*stream_id);
                            }
                        }
                    }

                    if tunnel.is_complete() {
                        completed.push(*stream_id);
                    }
                }
            }

            failed.sort_unstable();
            failed.dedup();
            for stream_id in failed {
                Self::reset_tcp_stream(client, stream_id);
            }
            for stream_id in completed {
                if client.streams.remove::<TcpTunnel>(&stream_id).is_some() {
                    info!(stream_id, "TCP tunnel closed cleanly");
                }
            }
        }
    }

    /// quiche handles STOP_SENDING without emitting an H3 event. Check active
    /// streams before admission and output even when the target has no data.
    fn reap_stopped_tunnels(shared: &Shared, client: &mut ClientConnection, force: bool) {
        let quic = &mut client.quic;
        let peer_packets = std::mem::take(&mut client.peer_packets_received);
        if !force
            && !peer_packets
            && quic.local_error().is_none()
            && !quic.is_draining()
            && !quic.is_closed()
        {
            return;
        }
        let resumes = &mut client.tcp_read_resumes;
        let mut keep_tcp = |stream_id: &u64, response_finished| {
            if !Self::reap_stopped_response(quic, *stream_id, response_finished) {
                return true;
            }
            resumes.remove(stream_id);
            false
        };
        if !client.streams.rows::<PendingTcpTunnel>().is_empty() {
            client
                .streams
                .retain::<PendingTcpTunnel>(|id, _| keep_tcp(id, false));
        }
        if !client.streams.rows::<TcpTunnel>().is_empty() {
            client
                .streams
                .retain::<TcpTunnel>(|id, tunnel| keep_tcp(id, tunnel.response_finished));
        }

        client
            .streams
            .retain::<AwaitingAuth>(|id, _| !Self::reap_stopped_response(quic, *id, false));
        client
            .streams
            .retain::<PendingUdpTunnel>(|id, _| !Self::reap_stopped_response(quic, *id, false));
        client
            .streams
            .retain::<PendingIpResponse>(|id, _| !Self::reap_stopped_response(quic, *id, false));

        // A native HTTP Datagram is independent of stream send credit, so it
        // would otherwise still be sent successfully on a cancelled response.
        if !client.streams.rows::<UdpTunnel>().is_empty()
            || !client.streams.rows::<IpTunnel>().is_empty()
        {
            let stopped: Vec<_> = client
                .streams
                .keys::<UdpTunnel>()
                .chain(client.streams.keys::<IpTunnel>())
                .copied()
                .filter(|id| Self::reap_stopped_response(quic, *id, false))
                .collect();
            for stream_id in stopped {
                if client.streams.remove::<UdpTunnel>(&stream_id).is_some() {
                    client.remove_capsule_stream(stream_id);
                } else {
                    Self::teardown_ip_tunnel(shared, client, stream_id, client.index);
                }
            }
        }
    }

    fn reap_stopped_response(
        quic: &mut crate::connection::ServerQuic,
        stream_id: u64,
        response_finished: bool,
    ) -> bool {
        match quic.stream_capacity(stream_id) {
            Err(quiche::Error::StreamStopped(_)) => {
                // quiche has already scheduled RESET_STREAM on the response.
                let _ = quic.stream_shutdown(
                    stream_id,
                    quiche::Shutdown::Read,
                    quiche::h3::WireErrorCode::RequestCancelled as u64,
                );
                true
            }
            // Consuming a request FIN can collect the stopped stream before
            // we see StreamStopped. After our own graceful TCP response FIN,
            // leave the TCP writer to drain already accepted uploads.
            Err(quiche::Error::InvalidStreamState(_)) => {
                !response_finished && quic.stream_closed(stream_id)
            }
            _ => false,
        }
    }

    pub(super) fn reset_tcp_stream(client: &mut ClientConnection, stream_id: u64) {
        client.streams.remove::<PendingTcpTunnel>(&stream_id);
        client.streams.remove::<TcpTunnel>(&stream_id);
        client.tcp_read_resumes.remove(&stream_id);
        let error = quiche::h3::WireErrorCode::ConnectError as u64;
        client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Read, error)
            .ok();
        client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Write, error)
            .ok();
    }
}

/// A failed receiver must wake its owning shard even if the response queue is
/// full. Awaiting this existing bounded channel adds no retry queue, and tunnel
/// teardown aborts this wait with the rest of the receive task.
async fn report_udp_receive_error(
    response_tx: &WakeSender<UdpResponse>,
    connection_index: u64,
    stream_id: u64,
    error: std::io::Error,
) {
    let _ = response_tx
        .send(UdpResponse {
            connection_index,
            stream_id,
            payload: Err(error),
        })
        .await;
}

#[cfg(test)]
mod udp_receive_tests {
    use super::*;

    fn response() -> UdpResponse {
        UdpResponse {
            connection_index: 7,
            stream_id: 4,
            payload: Ok(UdpResponsePayload::Connected(UdpDatagrams::single(
                bytes::Bytes::from_static(&[0]),
            ))),
        }
    }

    #[tokio::test]
    async fn udp_receive_failure_waits_for_full_queue_instead_of_losing_close() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(response()).await.unwrap();
        let wake_tx = WakeSender::from(tx);
        let task = tokio::spawn(async move {
            report_udp_receive_error(&wake_tx, 7, 4, std::io::ErrorKind::ConnectionRefused.into())
                .await;
        });
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        assert!(rx.recv().await.unwrap().payload.is_ok());
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        let failed = rx.recv().await.unwrap();
        assert_eq!(failed.connection_index, 7);
        assert_eq!(failed.stream_id, 4);
        assert_eq!(
            failed.payload.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn udp_receive_failure_wait_is_cancelled_when_tunnel_is_dropped() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(response()).await.unwrap();
        let wake_tx = WakeSender::from(tx);
        let task = tokio::spawn(async move {
            report_udp_receive_error(&wake_tx, 7, 4, std::io::ErrorKind::ConnectionRefused.into())
                .await;
        });
        let abort = task.abort_handle();
        let mut tunnel = UdpTunnel::new(4, "127.0.0.1:9".parse().unwrap())
            .await
            .unwrap();
        tunnel.recv_task = Some(task);
        tokio::task::yield_now().await;
        assert!(!abort.is_finished());
        drop(tunnel);
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
        assert!(rx.recv().await.unwrap().payload.is_ok());
        assert!(rx.recv().await.is_none());
    }

    #[test]
    fn tcp_upload_chunks_compact_short_reads_and_recycle_large_slabs() {
        let mut pool = TcpUploadPool::new();
        let slab_ptr = {
            let scratch = pool.acquire_mut();
            let ptr = scratch.as_ptr();
            scratch[..128].fill(0x11);
            ptr
        };
        let short = pool.take_chunk(128);
        assert_eq!(short.len(), 128);
        assert_ne!(short.as_ptr(), slab_ptr);
        assert_eq!(pool.acquire_mut().as_ptr(), slab_ptr);

        let bulk_len = TCP_UPLOAD_SCRATCH_SIZE / 2;
        pool.acquire_mut()[..bulk_len].fill(0x22);
        let bulk = pool.take_chunk(bulk_len);
        assert_eq!(bulk.len(), bulk_len);
        assert_eq!(bulk.as_ptr(), slab_ptr);
        assert!(pool.current.is_none());

        drop(bulk);
        assert_eq!(pool.acquire_mut().as_ptr(), slab_ptr);
    }

    fn udp_h3_handshake(
        max_data: u64,
        max_stream_data: u64,
    ) -> (
        quiche::test_utils::Pipe<crate::connection::ServerBufFactory>,
        quiche::h3::Connection,
        ClientConnection,
    ) {
        use crate::connection::ServerBufFactory;
        use crate::test_support::{TempDir, write_ec_identity};
        use quiche::test_utils::Pipe;

        let dir = TempDir::new("connect-udp-setup");
        let (cert, key, _) = write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        config
            .load_cert_chain_from_pem_file(cert.to_str().unwrap())
            .unwrap();
        config
            .load_priv_key_from_pem_file(key.to_str().unwrap())
            .unwrap();
        config.set_application_protos(&[b"h3"]).unwrap();
        config.verify_peer(false);
        config.set_initial_max_streams_bidi(8);
        config.set_initial_max_streams_uni(8);
        config.set_initial_max_stream_data_bidi_remote(4096);
        config.set_initial_max_stream_data_bidi_local(max_stream_data);
        config.set_initial_max_stream_data_uni(4096);
        config.set_initial_max_data(max_data);
        config.enable_dgram(true, 8, 8);

        let mut pipe = Pipe::<ServerBufFactory>::with_config_and_buf(&mut config).unwrap();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();

        let mut h3_config = quiche::h3::Config::new().unwrap();
        h3_config.enable_extended_connect(true);
        let client_h3 =
            quiche::h3::Connection::with_transport(&mut pipe.client, &h3_config).unwrap();
        let server_h3 =
            quiche::h3::Connection::with_transport(&mut pipe.server, &h3_config).unwrap();
        pipe.advance().unwrap();

        let local: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
        let peer: std::net::SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let metrics = Metrics::new(false)
            .register_listener(local, "http3", "none", 1, false, false)
            .remove(0);
        let quic = std::mem::replace(&mut pipe.server, unsafe_dummy_quic_for_swap());
        let mut client = ClientConnection::new(
            quic,
            0,
            metrics,
            SourceAdmissionLimiter::new(1)
                .try_acquire(peer.ip())
                .unwrap(),
            [0xaa; CONN_ID_LEN],
            ResolverBudget::default().connection(),
        );
        client.h3 = Some(server_h3);
        (pipe, client_h3, client)
    }

    fn unsafe_dummy_quic_for_swap() -> crate::connection::ServerQuic {
        let local = "127.0.0.1:10000".parse().unwrap();
        let peer = "127.0.0.1:10001".parse().unwrap();
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        let id = [0xbb; CONN_ID_LEN];
        quiche::connect_with_buffer_factory(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&id),
            local,
            peer,
            &mut config,
        )
        .unwrap()
    }

    #[test]
    fn connect_udp_socket_init_failure_sends_502_never_200() {
        use quiche::h3::NameValue as _;

        let (mut pipe, mut client_h3, mut client) = udp_h3_handshake(65_536, 4096);
        let req = [
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"connect-udp"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", b"/.well-known/masque/udp/127.0.0.1/9999/"),
        ];
        let stream_id = client_h3
            .send_request(&mut pipe.client, &req, false)
            .unwrap();

        pipe.server = std::mem::replace(&mut client.quic, unsafe_dummy_quic_for_swap());
        pipe.advance().unwrap();
        let h3 = client.h3.as_mut().unwrap();
        assert!(matches!(
            h3.poll(&mut pipe.server),
            Ok((id, quiche::h3::Event::Headers { .. })) if id == stream_id
        ));
        client.quic = std::mem::replace(&mut pipe.server, unsafe_dummy_quic_for_swap());

        let header = crate::datagram::DatagramHeader::new(stream_id).unwrap();
        let pending = PendingUdpTunnel::new(header, client.early_udp_budget.clone());
        let target: std::net::SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let dummy_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        dummy_sock.connect(target).unwrap();
        let connected = crate::tunnel::udp::connect_udp_target_for_test(dummy_sock, target);

        let ready = Shard::prepare_and_send_udp_setup_response(
            &mut client,
            stream_id,
            pending,
            Ok(PreparedUdpSetup::Connected(connected)),
            false,
            false,
            |_| Err(std::io::Error::other("injected socket clone failure")),
        );
        assert!(ready.is_none());
        assert!(!client.streams.get::<UdpTunnel>(&stream_id).is_some());
        assert!(!client.streams.get::<PendingUdpTunnel>(&stream_id).is_some());

        pipe.server = std::mem::replace(&mut client.quic, unsafe_dummy_quic_for_swap());
        pipe.advance().unwrap();

        let mut status = None;
        let mut finished = false;
        while let Ok((id, ev)) = client_h3.poll(&mut pipe.client) {
            if id != stream_id {
                continue;
            }
            match ev {
                quiche::h3::Event::Headers { list, .. } => {
                    for hdr in list {
                        if hdr.name() == b":status" {
                            status = Some(hdr.value().to_vec());
                        }
                    }
                }
                quiche::h3::Event::Finished => finished = true,
                _ => {}
            }
        }
        assert_eq!(status.as_deref(), Some(b"502".as_slice()));
        assert!(finished);
    }

    #[tokio::test]
    async fn connect_udp_blocked_response_reuses_prepared_socket() {
        use quiche::h3::NameValue as _;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Connection data budget is small enough that flooding stream 0 exhausts
        // peer flow control until the client drains stream 0.
        let (mut pipe, mut client_h3, mut client) = udp_h3_handshake(180, 4096);
        let filler_req = [
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", b"/filler"),
        ];
        let filler_id = client_h3
            .send_request(&mut pipe.client, &filler_req, true)
            .unwrap();
        let udp_req = [
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"connect-udp"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", b"/.well-known/masque/udp/127.0.0.1/9999/"),
        ];
        let udp_id = client_h3
            .send_request(&mut pipe.client, &udp_req, false)
            .unwrap();

        pipe.server = std::mem::replace(&mut client.quic, unsafe_dummy_quic_for_swap());
        pipe.advance().unwrap();
        {
            let h3 = client.h3.as_mut().unwrap();
            let mut seen = Vec::new();
            while let Ok((id, ev)) = h3.poll(&mut pipe.server) {
                if matches!(ev, quiche::h3::Event::Headers { .. }) {
                    seen.push(id);
                }
            }
            assert!(seen.contains(&filler_id));
            assert!(seen.contains(&udp_id));
            // Consume connection flow control on filler stream so `udp_id` hits StreamBlocked.
            let ok_hdr = [quiche::h3::Header::new(b":status", b"200")];
            h3.send_response(&mut pipe.server, filler_id, &ok_hdr, false)
                .unwrap();
            let _ = h3.send_body(&mut pipe.server, filler_id, &[b'a'; 170], true);
        }
        client.quic = std::mem::replace(&mut pipe.server, unsafe_dummy_quic_for_swap());

        let header = crate::datagram::DatagramHeader::new(udp_id).unwrap();
        let pending = PendingUdpTunnel::new(header, client.early_udp_budget.clone());
        let target: std::net::SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let dummy_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        dummy_sock.connect(target).unwrap();
        let connected = crate::tunnel::udp::connect_udp_target_for_test(dummy_sock, target);

        let prepare_calls = AtomicUsize::new(0);
        let ready = Shard::prepare_and_send_udp_setup_response(
            &mut client,
            udp_id,
            pending,
            Ok(PreparedUdpSetup::Connected(connected)),
            false,
            false,
            |prepared| {
                let PreparedUdpSetup::Connected(c) = prepared else {
                    panic!("expected connected setup");
                };
                prepare_calls.fetch_add(1, Ordering::Relaxed);
                c.into_http3().map(PreparedHttp3Udp::Tokio)
            },
        );
        assert!(ready.is_none(), "expected initial 200 to block on credit");
        assert_eq!(prepare_calls.load(Ordering::Relaxed), 1);
        assert!(
            client
                .streams
                .get::<PendingUdpTunnel>(&udp_id)
                .is_some_and(|p| p.prepared.is_some())
        );

        // Drain filler stream on client to issue MAX_DATA back to server.
        pipe.server = std::mem::replace(&mut client.quic, unsafe_dummy_quic_for_swap());
        pipe.advance().unwrap();
        let mut sink = [0u8; 256];
        while let Ok((id, ev)) = client_h3.poll(&mut pipe.client) {
            if id == filler_id && matches!(ev, quiche::h3::Event::Data) {
                let _ = client_h3.recv_body(&mut pipe.client, filler_id, &mut sink);
            }
        }
        pipe.advance().unwrap();
        client.quic = std::mem::replace(&mut pipe.server, unsafe_dummy_quic_for_swap());

        let mut pending = client.streams.remove::<PendingUdpTunnel>(&udp_id).unwrap();
        let prepared = pending.prepared.take().unwrap();
        let sent = Shard::send_udp_connect_200(&mut client, udp_id, pending, prepared);
        assert!(sent.is_some(), "retry should send 200 without re-preparing");
        assert_eq!(prepare_calls.load(Ordering::Relaxed), 1);

        pipe.server = std::mem::replace(&mut client.quic, unsafe_dummy_quic_for_swap());
        pipe.advance().unwrap();

        let mut udp_status = None;
        while let Ok((id, ev)) = client_h3.poll(&mut pipe.client) {
            if id == udp_id
                && let quiche::h3::Event::Headers { list, .. } = ev
            {
                for hdr in list {
                    if hdr.name() == b":status" {
                        udp_status = Some(hdr.value().to_vec());
                    }
                }
            }
        }
        assert_eq!(udp_status.as_deref(), Some(b"200".as_slice()));
    }
}
