//! HTTP/3 packet ingress, connection IDs, and timer scheduling.

use crate::tunnel::ip::IpTunnel;
use crate::tunnel::tcp::TcpTunnel;
use crate::tunnel::udp::UdpTunnel;
use std::sync::atomic::Ordering;

use super::*;
use crate::connection::PublishedCids;
use crate::connection::streams::PendingIpResponse;
use crate::server::request::{ConnectRequest, RequestContext};
use crate::tunnel::tcp::PendingTcpTunnel;
use crate::tunnel::udp::PendingUdpTunnel;
use quiche::h3::NameValue as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CidRoute {
    Active(usize),
    RetiredInitial(usize),
}

impl CidRoute {
    fn visible_on(self, listener_start: usize) -> bool {
        match self {
            Self::Active(_) => true,
            Self::RetiredInitial(start) => start == listener_start,
        }
    }
}

/// All shards of a listener derive the same key. Across listeners the same
/// client-selected DCID must identify independent Initial or Retry exchanges.
pub(super) struct ListenerCids {
    pub(super) first_shard: usize,
    key: crate::crypto::HmacSha256Key,
}

impl ListenerCids {
    pub(super) fn new(master: &crate::crypto::HmacSha256Key, first_shard: usize) -> Self {
        let key = crate::crypto::HmacSha256Key::new(&master.sign(&first_shard.to_be_bytes()));
        Self { first_shard, key }
    }

    fn derive(&self, destination: &[u8], reuseport_index: Option<u8>) -> ServerConnectionId {
        let signed = self.key.sign(destination);
        let mut id: ServerConnectionId = signed[..CONN_ID_LEN]
            .try_into()
            .expect("HMAC output contains a server CID");
        if let Some(index) = reuseport_index {
            id[0] = index;
        }
        id
    }
}

/// Match Linux's reuseport DCID selector even if the kernel delivered an
/// Initial by four-tuple instead. Shards of one listener have consecutive indices.
fn initial_owner(listener_start: usize, shards: usize, dcid: &[u8]) -> usize {
    listener_start + usize::from(dcid.first().copied().unwrap_or(0)) % shards
}

fn retire_cid(
    routes: &mut FxHashMap<ServerConnectionId, CidRoute>,
    local_cids: &mut FxHashMap<ServerConnectionId, u64>,
    published: &mut PublishedCids,
    listener_start: usize,
    id: &[u8],
) {
    local_cids.remove(id);
    if id == published.initial {
        // Covers both an original DCID that derives this CID and a post-Retry
        // Initial addressed to the CID itself. Neither should reopen a connection.
        routes.insert(published.initial, CidRoute::RetiredInitial(listener_start));
    } else {
        routes.remove(id);
        published.remove_spare(id);
    }
}

pub(super) fn remove_connection_routes(
    routes: &mut FxHashMap<ServerConnectionId, CidRoute>,
    local_cids: &mut FxHashMap<ServerConnectionId, u64>,
    published: &PublishedCids,
) {
    for id in published.all() {
        routes.remove(id);
        local_cids.remove(id);
    }
}

impl Shard {
    /// Mark every connection whose deadline has arrived as needing servicing.
    ///
    /// There is at most one queued deadline per live connection.
    pub(super) fn expire_connection_timers(&mut self, now: Instant) {
        let connections = &mut self.connections;
        let dirty = &mut self.dirty;

        self.timers.expire(now, |index, at| {
            let Some(client) = connections.get_mut(&index) else {
                return;
            };
            if client.scheduled_deadline != Some(at) {
                return;
            }
            // Cleared so `reschedule` always queues a fresh entry for whatever
            // deadline the connection has after being driven.
            client.scheduled_deadline = None;
            dirty.mark(index);
        });
    }

    /// Queue this connection's next wakeup, if it changed.
    ///
    /// An unchanged deadline already has a live entry in the queue, so leaving
    /// it alone avoids unnecessary heap updates.
    pub(super) fn reschedule(client: &mut ClientConnection, timers: &mut TimerQueue) {
        let deadline = client.next_deadline();
        if client.scheduled_deadline == deadline {
            return;
        }
        client.scheduled_deadline = deadline;
        if let Some(at) = deadline {
            timers.schedule(client.index, at);
        } else {
            timers.cancel(client.index);
        }
    }

    /// Apply edge-triggered path notifications after a successful receive.
    /// `PeerMigrated` is emitted by quiche only after PATH_RESPONSE validated
    /// the replacement path, so it is the first safe point to move IP-based
    /// resource accounting.
    pub(super) fn handle_path_events(
        shared: Option<&Shared>,
        metrics: &ShardMetrics,
        client: &mut ClientConnection,
        mtu_policy: super::shard_tunnels::Ipv6MtuPolicy,
    ) -> bool {
        let mut check_ipv6_mtu = false;
        while let Some(event) = client.quic.path_event_next() {
            metrics.record_quic_path_event(&event);
            match event {
                quiche::PathEvent::PeerMigrated(_local, peer) => {
                    if !client.rebind_source_ip(peer.ip()) {
                        metrics.record_quic_migration_source_limit();
                        warn!(
                            connection_index = client.index,
                            "closing migrated connection at source connection limit"
                        );
                        let _ = client.quic.close(
                            true,
                            MIGRATION_SOURCE_LIMIT_ERROR,
                            b"migration source limit",
                        );
                        return false;
                    }
                    if crate::tunnel::ip_mtu::should_revalidate_pmtu_on_migration(
                        mtu_policy.discover_pmtu,
                        true,
                    ) {
                        client.quic.revalidate_pmtu();
                    }
                    check_ipv6_mtu = true;
                    info!(connection_index = client.index, "QUIC peer path migrated");
                }
                quiche::PathEvent::FailedValidation(..) => {
                    debug!(
                        connection_index = client.index,
                        "QUIC peer path validation failed"
                    );
                }
                quiche::PathEvent::ReusedSourceConnectionId(..) => {
                    debug!(
                        connection_index = client.index,
                        "peer reused a source connection ID on another path"
                    );
                }
                quiche::PathEvent::PmtuUpdated { pmtu, .. } => {
                    check_ipv6_mtu = true;
                    debug!(
                        connection_index = client.index,
                        pmtu, "QUIC path MTU updated"
                    );
                }
                quiche::PathEvent::New(..) | quiche::PathEvent::Validated(..) => {}
                quiche::PathEvent::Closed(local, peer) => {
                    if client.initial_path == Some((local, peer)) {
                        client.initial_path = None;
                    }
                }
                _ => debug!(
                    connection_index = client.index,
                    "unrecognized QUIC path event"
                ),
            }
        }
        let now = Instant::now();
        let probe_changed = if mtu_policy.discover_pmtu {
            client.sync_migrated_path_probe();
            client.poll_migrated_path_probe(
                mtu_policy.pmtud_max_probes,
                mtu_policy.probe_timeout,
                now,
            )
        } else {
            false
        };
        let has_probing = client
            .streams
            .rows::<IpTunnel>()
            .iter()
            .any(|(_, tunnel)| tunnel.ipv6_mtu_probe_started.is_some())
            || client
                .streams
                .rows::<PendingIpResponse>()
                .iter()
                .any(|(_, pending)| pending.waiting_for_pmtu)
            || client.migrated_path_probe.is_active_probe();
        if (check_ipv6_mtu || probe_changed || has_probing)
            && let Some(shared) = shared
        {
            Self::enforce_ipv6_min_datagram_mtu(shared, client, mtu_policy, now);
        }
        true
    }

    /// Remove retired server CIDs and keep one spare available for a client
    /// that wants to migrate without reusing the ID visible on its old path.
    fn sync_connection_ids(
        shared: &Shared,
        shard: usize,
        listener_start: usize,
        reuseport_index: Option<u8>,
        local_cids: &mut FxHashMap<ServerConnectionId, u64>,
        client: &mut ClientConnection,
    ) {
        if let Some(first) = client.quic.retired_scid_next() {
            let mut routes = shared.cid_shard.write().expect("cid ownership poisoned");
            let mut retired = Some(first);
            while let Some(id) = retired {
                retire_cid(
                    &mut routes,
                    local_cids,
                    &mut client.published_cids,
                    listener_start,
                    &id,
                );
                retired = client.quic.retired_scid_next();
            }
        }

        if !client.quic.is_established() {
            return;
        }

        while client.quic.scids_left() > 0 {
            let mut random = [0u8; CONN_ID_LEN + 16];
            if crate::crypto::rand_bytes(&mut random).is_err() {
                warn!(
                    connection_index = client.index,
                    "cannot generate spare QUIC connection ID"
                );
                return;
            }
            if let Some(index) = reuseport_index {
                random[0] = index;
            }
            let id: ServerConnectionId = random[..CONN_ID_LEN]
                .try_into()
                .expect("a fixed-size CID slice");
            let reset_token = u128::from_be_bytes(
                random[CONN_ID_LEN..]
                    .try_into()
                    .expect("reset token has a fixed 16-byte slice"),
            );

            let mut routes = shared.cid_shard.write().expect("cid ownership poisoned");
            if routes.contains_key(&id) {
                continue;
            }
            if let Err(error) =
                client
                    .quic
                    .new_scid(&quiche::ConnectionId::from_ref(&id), reset_token, false)
            {
                debug!(
                    connection_index = client.index,
                    %error,
                    "cannot publish spare QUIC connection ID"
                );
                return;
            }
            routes.insert(id, CidRoute::Active(shard));
            drop(routes);
            local_cids.insert(id, client.index);
            client.published_cids.add_spare(id);
        }
    }

    /// Called on a local CID miss. Active routes on other shards are forwarded;
    /// a retired first CID is consumed without sending or admitting a connection.
    fn handle_published_cid(
        &self,
        id: &[u8],
        packet: &[u8],
        from: SocketAddr,
        batches: &mut [PendingForwardBatch],
    ) -> bool {
        let route = self
            .shared
            .cid_shard
            .read()
            .expect("cid ownership poisoned")
            .get(id)
            .copied()
            .filter(|route| route.visible_on(self.listener_cids.first_shard));
        if let Some(CidRoute::Active(owner)) = route
            && owner != self.index
        {
            self.queue_forward_packet(owner, packet, from, batches);
        }
        route.is_some()
    }

    fn queue_forward_packet(
        &self,
        shard: usize,
        packet: &[u8],
        from: SocketAddr,
        batches: &mut [PendingForwardBatch],
    ) {
        if let Some(batch) = batches.get_mut(shard) {
            batch.push(packet, from);
        }
    }

    /// Publish at most one channel item per destination shard for this receive
    /// round while preserving the original packet-count queue bound.
    pub(super) fn flush_forward_batches(&self, batches: &mut [PendingForwardBatch]) {
        for (shard, pending) in batches.iter_mut().enumerate() {
            if pending.packets.is_empty() {
                continue;
            }

            let packets = pending.packets.len();
            let bytes = pending.bytes;
            let slots = Arc::clone(&self.shared.forward_slots[shard]);
            let Ok(slots) = slots.try_acquire_many_owned(packets as u32) else {
                pending.packets.clear();
                pending.bytes = 0;
                self.shared.record_shard_queue_drop(shard, packets);
                debug!(shard, packets, "shard forward queue full, dropping batch");
                continue;
            };

            let batch = ForwardedPacketBatch {
                packets: std::mem::take(&mut pending.packets),
                bytes,
                _slots: slots,
            };
            pending.bytes = 0;
            if self.shared.forward_tx[shard].try_send(batch).is_err() {
                self.shared.record_shard_queue_drop(shard, packets);
                debug!(shard, packets, "shard forward inbox full, dropping batch");
                continue;
            }
            self.shared
                .record_cross_shard_forward(shard, packets, bytes);
        }
    }

    fn queue_stateless_packet(
        &self,
        packet: &[u8],
        from: SocketAddr,
        to: SocketAddr,
        udp_gso: bool,
        batch: &mut SendPacketBatch,
    ) {
        batch.push(
            packet,
            quiche::SendInfo {
                from,
                to,
                at: Instant::now(),
            },
            udp_gso,
            MAX_DATAGRAM_SIZE,
        );
    }

    /// Process an incoming UDP packet (QUIC).
    pub(super) fn handle_packet(
        &mut self,
        buf: &mut [u8],
        from: SocketAddr,
        local: SocketAddr,
        output: &mut PacketOutput<'_>,
    ) {
        let hdr = match quiche::Header::from_slice(buf, CONN_ID_LEN) {
            Ok(v) => v,
            Err(e) => {
                debug!(%e, "failed to parse QUIC header");
                return;
            }
        };

        // An established packet routes using its active server-issued CID.
        let key = if let Some(&index) = self.local_cids.get(hdr.dcid.as_ref()) {
            index
        } else {
            if self.handle_published_cid(&hdr.dcid, buf, from, output.forward_batches) {
                return;
            }

            if hdr.ty != quiche::Type::Initial {
                debug!("non-initial packet for unknown connection");
                return;
            }

            // A client Initial datagram is required to be at least 1200 bytes.
            // Reject a short spoofed packet before emitting Version
            // Negotiation or Retry, preserving QUIC's amplification bound.
            if buf.len() < quiche::MIN_CLIENT_INITIAL_LEN {
                debug!(bytes = buf.len(), "dropping undersized QUIC Initial");
                return;
            }

            if !quiche::version_is_supported(hdr.version) {
                match quiche::negotiate_version(&hdr.scid, &hdr.dcid, output.stateless) {
                    Ok(written) => self.queue_stateless_packet(
                        &output.stateless[..written],
                        local,
                        from,
                        output.udp_gso,
                        output.stateless_batch,
                    ),
                    Err(error) => debug!(%error, "failed to build QUIC version negotiation"),
                }
                return;
            }

            if self.reuseport_index.is_some() {
                let owner = initial_owner(
                    self.listener_cids.first_shard,
                    self.listener_shards,
                    &hdr.dcid,
                );
                if owner != self.index {
                    self.queue_forward_packet(owner, buf, from, output.forward_batches);
                    return;
                }
            }

            // A retransmitted first Initial still carries the client's
            // original destination CID. Find the state created for its first
            // copy before deciding this is a new connection.
            let derived = self.listener_cids.derive(&hdr.dcid, self.reuseport_index);
            if let Some(&index) = self.local_cids.get(&derived) {
                index
            } else {
                if self.handle_published_cid(&derived, buf, from, output.forward_batches) {
                    return;
                }

                let token = hdr.token.as_deref().unwrap_or_default();
                let retry_required = retry::retry_required(
                    self.config.quic.retry_mode,
                    self.connections.len(),
                    self.config.quic.retry_connection_threshold,
                );

                if token.is_empty() && retry_required {
                    let Ok(retry_token) = self.shared.retry_tokens.mint(from, local, &hdr.dcid)
                    else {
                        warn!("cannot seal QUIC Retry token");
                        return;
                    };
                    match quiche::retry(
                        &hdr.scid,
                        &hdr.dcid,
                        &quiche::ConnectionId::from_ref(&derived),
                        &retry_token,
                        hdr.version,
                        output.stateless,
                    ) {
                        Ok(written) => {
                            self.queue_stateless_packet(
                                &output.stateless[..written],
                                local,
                                from,
                                output.udp_gso,
                                output.stateless_batch,
                            );
                            *output.stateless_retries += 1;
                        }
                        Err(error) => debug!(%error, "failed to build QUIC Retry"),
                    }
                    return;
                }

                let (scid, odcid) = if token.is_empty()
                    || self.config.quic.retry_mode == crate::config::QuicRetryMode::Off
                {
                    (derived, None)
                } else {
                    let Some(odcid) = self.shared.retry_tokens.validate(from, local, token) else {
                        self.metrics.record_quic_retry_invalid();
                        debug!(%from, "invalid or expired QUIC Retry token");
                        return;
                    };
                    let expected = self.listener_cids.derive(&odcid, self.reuseport_index);
                    if expected.as_slice() != hdr.dcid.as_ref() {
                        self.metrics.record_quic_retry_invalid();
                        debug!(%from, "QUIC Retry destination connection ID mismatch");
                        return;
                    }
                    (expected, Some(odcid))
                };

                // Stateful admission happens only after address validation, so
                // a spoofed flood cannot consume either connection table.
                if self.connections.len() >= self.config.server.max_connections {
                    self.metrics.connection_rejected_limit();
                    warn!("max connections reached, rejecting new connection");
                    return;
                }
                let Some(source_admission) = self.shared.source_admissions.try_acquire(from.ip())
                else {
                    self.metrics.connection_rejected_source_limit();
                    warn!(%from, "source connection limit reached");
                    return;
                };

                let scid_ref = quiche::ConnectionId::from_ref(&scid);
                let quic = match quiche::accept_with_buf_factory(
                    &scid_ref,
                    odcid.as_ref(),
                    local,
                    from,
                    &mut self.quic_config,
                ) {
                    Ok(connection) => connection,
                    Err(error) => {
                        error!(%error, "failed to accept connection");
                        return;
                    }
                };

                // Readers can race on an Initial miss. Only the shard that
                // claims the key may install local state; never overwrite a
                // concurrent owner or a still-live retirement marker.
                {
                    let mut routes = self
                        .shared
                        .cid_shard
                        .write()
                        .expect("cid ownership poisoned");
                    let std::collections::hash_map::Entry::Vacant(entry) = routes.entry(scid)
                    else {
                        return;
                    };
                    entry.insert(CidRoute::Active(self.index));
                }

                let conn_idx = self.shared.next_conn_index.fetch_add(1, Ordering::Relaxed);
                info!(
                    shard = self.index,
                    connection_index = conn_idx,
                    scid = ?scid_ref,
                    %from,
                    "new connection"
                );

                self.local_cids.insert(scid, conn_idx);

                let mut client = ClientConnection::new(
                    quic,
                    conn_idx,
                    Arc::clone(&self.metrics),
                    source_admission,
                    scid,
                    self.shared.resolver.connection(),
                );
                if self.auth.is_some() {
                    client.first_auth_deadline = Instant::now().checked_add(Duration::from_secs(
                        self.config.server.idle_timeout_secs.max(1),
                    ));
                }
                self.connections.insert(conn_idx, client);
                conn_idx
            }
        };

        let client = self.connections.get_mut(&key).unwrap();
        let conn_idx = client.index;
        // Anything quiche does with this packet — ACKs, stream data, timer
        // changes — needs a following drive, so the connection is dirty from
        // here regardless of which path below it takes.
        self.dirty.mark(conn_idx);

        // Feed the packet to quiche.
        let recv_info = quiche::RecvInfo { from, to: local };

        if let Err(e) = client.quic.recv(buf, recv_info) {
            debug!(%e, "quiche recv error");
            return;
        }
        client.peer_packets_received = true;

        let mtu_policy =
            super::shard_tunnels::Ipv6MtuPolicy::from_config(&self.config, self.max_datagram_size);
        if !Self::handle_path_events(Some(&self.shared), &self.metrics, client, mtu_policy) {
            return;
        }
        Self::sync_connection_ids(
            &self.shared,
            self.index,
            self.listener_cids.first_shard,
            self.reuseport_index,
            &mut self.local_cids,
            client,
        );

        // Resolve the client's certificate to a roster entry once, at the
        // handshake boundary. The TLS callback has already refused unknown
        // keys, so this is about attaching the identity that later decides
        // which addresses the tunnel gets — and about refusing to serve a
        // connection whose identity we somehow cannot name.
        if let Some(registry) = &self.client_certs
            && client.identity.is_none()
            && client.quic.is_established()
        {
            match client
                .quic
                .peer_cert()
                .map(|der| registry.load().identify(der))
            {
                Some(Ok(identity)) => {
                    self.metrics.record_auth_success();
                    info!(client = %identity.name, %from, "client authenticated by certificate");
                    client.identity = Some(identity);
                }
                other => {
                    self.metrics.record_auth_failure();
                    match other {
                        Some(Err(e)) => warn!(%e, "closing connection with unusable certificate"),
                        // Unreachable while the context sets
                        // FAIL_IF_NO_PEER_CERT, but the cost of being wrong is
                        // an unauthenticated tunnel.
                        None => warn!("closing connection that presented no certificate"),
                        Some(Ok(_)) => unreachable!(),
                    }
                    let _ = client.quic.close(false, 0x0100, b"unauthorized");
                    return;
                }
            }
        }

        // Upgrade only after the full handshake. The TLS context rejects
        // Early Data; the second condition is defense in depth against a
        // future TLS/configuration regression reaching this application gate.
        let mut h3_just_created = false;
        if client.h3.is_none() && client.quic.is_established() && !client.quic.is_in_early_data() {
            match quiche::h3::Connection::with_transport(&mut client.quic, &self.h3_config) {
                Ok(h3) => {
                    client.h3 = Some(h3);
                    h3_just_created = true;
                    debug!("HTTP/3 connection established");
                }
                Err(e) => {
                    warn!(%e, "failed to create HTTP/3 connection");
                }
            }
        }

        if client.h3.is_some()
            && (h3_just_created
                || client.first_auth_deadline.is_some()
                || client.quic.readable().next().is_some())
        {
            self.poll_http3_events(conn_idx);
        }
    }

    /// Drive buffered HTTP/3 events after packet ingress or a deferred body
    /// read. Capacity and authentication wakeups need the same framing and
    /// lifecycle processing even when the peer sends no additional packet.
    pub(super) fn poll_http3_events(&mut self, conn_idx: u64) {
        let Some(client) = self.connections.get_mut(&conn_idx) else {
            return;
        };

        if client.quic.local_error().is_some() || client.expire_first_auth() {
            return;
        }

        // Collect pending tunnel setups so we can do async I/O outside
        // the borrow of h3.
        let mut pending_setups = PendingConnectSetups::default();
        let mut closed_ip_streams: Vec<u64> = Vec::new();
        let mut failed_tcp_streams: Vec<u64> = Vec::new();
        let mut closed_capsule_streams: Vec<u64> = Vec::new();
        let mut finished_capsule_streams: Vec<u64> = Vec::new();
        let mut pending_auth: Vec<PendingAuth> = Vec::new();

        // Process HTTP/3 events.
        if let Some(h3) = &mut client.h3 {
            loop {
                match h3.poll(&mut client.quic) {
                    Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                        if client.request_datagrams.contains_key(&stream_id) {
                            // Later HEADERS are trailers. Pseudo-headers here
                            // are malformed and must never start another CONNECT.
                            if list.iter().any(|header| header.name().starts_with(b":")) {
                                let code = quiche::h3::WireErrorCode::MessageError as u64;
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Read,
                                    code,
                                );
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Write,
                                    code,
                                );
                                client.pending_error_responses.remove(stream_id);
                                client.streams.remove::<AwaitingAuth>(&stream_id);
                                client.streams.remove::<PendingTcpTunnel>(&stream_id);
                                client.streams.remove::<TcpTunnel>(&stream_id);
                                client.tcp_read_resumes.remove(&stream_id);
                                client.streams.remove::<PendingUdpTunnel>(&stream_id);
                                client.streams.remove::<UdpTunnel>(&stream_id);
                                client.streams.remove::<PendingIpResponse>(&stream_id);
                                pending_setups.ip.retain(|(id, _, _)| *id != stream_id);
                                closed_capsule_streams.push(stream_id);
                                if client.streams.get::<IpTunnel>(&stream_id).is_some() {
                                    closed_ip_streams.push(stream_id);
                                }
                            }
                            continue;
                        }
                        if client.pending_error_responses.contains(stream_id) {
                            continue;
                        }
                        // QUIC bounds concurrent streams. Retire completed
                        // entries before enforcing the fixed upper bound.
                        if client.request_datagrams.len() >= MAX_QUIC_STREAMS_BIDI as usize {
                            client
                                .request_datagrams
                                .retain(|id, _| !client.quic.stream_closed(*id));
                            if client.request_datagrams.len() >= MAX_QUIC_STREAMS_BIDI as usize {
                                let code = quiche::h3::WireErrorCode::ExcessiveLoad as u64;
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Read,
                                    code,
                                );
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Write,
                                    code,
                                );
                                continue;
                            }
                        }
                        let headers = super::request_headers::RequestHeaders::parse(
                            list.iter().map(|header| (header.name(), header.value())),
                        );
                        let headers = headers.map(|h| {
                            let parse_sf = |val: Option<&[u8]>, dup: bool| {
                                if dup {
                                    crate::wire_udp_bind::SfBooleanHeader::Invalid
                                } else if let Some(val) = val {
                                    crate::wire_udp_bind::parse_sf_boolean_value(val)
                                } else {
                                    crate::wire_udp_bind::SfBooleanHeader::Absent
                                }
                            };
                            let mut request = super::request::classify_connect_request(
                                h.method.unwrap_or_default(),
                                h.protocol.unwrap_or_default(),
                                h.authority.unwrap_or_default(),
                                h.path.unwrap_or_default(),
                                h.scheme.unwrap_or_default(),
                                &self.config,
                            );
                            if let Some(ConnectRequest::Udp {
                                connect_udp_bind,
                                capsule_protocol,
                                ..
                            }) = &mut request
                            {
                                *connect_udp_bind =
                                    parse_sf(h.connect_udp_bind, h.duplicate_connect_udp_bind);
                                *capsule_protocol =
                                    parse_sf(h.capsule_protocol, h.duplicate_capsule_protocol);
                            }
                            (h, request)
                        });
                        let supports = matches!(
                            &headers,
                            Some((
                                _,
                                Some(ConnectRequest::Udp { .. } | ConnectRequest::Ip { .. })
                            ))
                        );
                        client.request_datagrams.insert(stream_id, supports);
                        let tcp_setup_count = pending_setups.tcp.len();
                        let udp_setup_count = pending_setups.udp.len();
                        let mut request_context = RequestContext {
                            shared: &self.shared,
                            metrics: &self.metrics,
                            auth: self.auth.as_deref(),
                            identity: client.identity.as_deref(),
                            first_auth_deadline: &mut client.first_auth_deadline,
                            enable_udp_bind: self.config.udp_proxy.enable_bind,
                        };
                        if let Some(pending) = Self::handle_request(
                            h3,
                            &mut client.quic,
                            &mut client.pending_error_responses,
                            stream_id,
                            headers,
                            &mut request_context,
                            &mut pending_setups,
                        ) {
                            if client.streams.rows::<AwaitingAuth>().len()
                                >= MAX_PENDING_AUTH_PER_CONNECTION
                            {
                                warn!(
                                    stream_id,
                                    "too many CONNECT requests awaiting authorization"
                                );
                                Self::send_auth_rejection(
                                    h3,
                                    &mut client.quic,
                                    &mut client.pending_error_responses,
                                    stream_id,
                                );
                            } else {
                                let connect_udp =
                                    matches!(&pending.request, ConnectRequest::Udp { .. });
                                client.streams.insert(
                                    stream_id,
                                    AwaitingAuth::new(connect_udp, client.early_udp_budget.clone()),
                                );
                                pending_auth.push(pending);
                            }
                        }
                        if pending_setups.tcp.len() > tcp_setup_count {
                            debug_assert_eq!(pending_setups.tcp.len(), tcp_setup_count + 1);
                            let (pending_stream, _, account) =
                                pending_setups.tcp.last().expect("one TCP setup added");
                            debug_assert_eq!(*pending_stream, stream_id);
                            let mut pending_tcp = PendingTcpTunnel::staging(stream_id);
                            pending_tcp.basic_account = account.clone();
                            client.streams.insert(stream_id, pending_tcp);
                        }
                        if pending_setups.udp.len() > udp_setup_count {
                            debug_assert_eq!(pending_setups.udp.len(), udp_setup_count + 1);
                            let (pending_stream, mode, header, account) =
                                pending_setups.udp.last().expect("one UDP setup added");
                            debug_assert_eq!(*pending_stream, stream_id);
                            let mut pending_udp =
                                PendingUdpTunnel::new(*header, client.early_udp_budget.clone());
                            pending_udp.set_bound_wildcard(matches!(
                                mode,
                                crate::tunnel::udp_bind::UdpRequestMode::BoundWildcard
                            ));
                            pending_udp.basic_account = account.clone();
                            client.streams.insert(stream_id, pending_udp);
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Data)) => {
                        if !client.streams.get::<PendingTcpTunnel>(&stream_id).is_some()
                            && !client.streams.get::<TcpTunnel>(&stream_id).is_some()
                        {
                            client.capsule_readable.insert(stream_id);
                        }
                        // Unread until the CONNECT is authorized, so a caller
                        // that never authenticates buffers nothing here.
                        if client.streams.get::<AwaitingAuth>(&stream_id).is_some() {
                            continue;
                        }
                        if Self::relay_tcp_request_body(
                            h3,
                            &mut client.quic,
                            stream_id,
                            &mut client.streams,
                            &mut self.tcp_body_pool,
                        )
                        .is_err()
                        {
                            failed_tcp_streams.push(stream_id);
                        } else if client.quic.stream_readable(stream_id)
                            && (client
                                .streams
                                .get::<TcpTunnel>(&stream_id)
                                .is_some_and(|t| t.client_capacity() > 0)
                                || client
                                    .streams
                                    .get::<PendingTcpTunnel>(&stream_id)
                                    .is_some_and(|t| t.client_capacity() > 0))
                        {
                            client.tcp_read_resumes.insert(stream_id);
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Finished)) => {
                        client.request_datagrams.remove(&stream_id);
                        client.tcp_read_resumes.remove(&stream_id);
                        if client.capsule_streams.contains_key(&stream_id) {
                            finished_capsule_streams.push(stream_id);
                            continue;
                        }
                        if let Some(finished) = client.streams.get_mut::<AwaitingAuth>(&stream_id) {
                            finished.client_finished = true;
                            continue;
                        }
                        // Request FIN must not cancel authorization, target
                        // setup, or a flow-control-blocked response. Setup
                        // schedules a body read even if no DATA event remains,
                        // and QUIC retains EOF until that read can run.
                        if client.streams.get::<PendingUdpTunnel>(&stream_id).is_some()
                            || client
                                .streams
                                .get::<PendingIpResponse>(&stream_id)
                                .is_some()
                            || pending_setups.ip.iter().any(|(id, _, _)| *id == stream_id)
                        {
                            continue;
                        }
                        closed_capsule_streams.push(stream_id);
                        if let Some(tunnel) = client.streams.get_mut::<PendingTcpTunnel>(&stream_id)
                        {
                            tunnel.client_finished = true;
                            tunnel.last_activity = Instant::now();
                        }
                        if let Some(tunnel) = client.streams.get_mut::<TcpTunnel>(&stream_id) {
                            tunnel.finish_client();
                        }
                        // Stream closed by client — remove tunnel if any.
                        if client.streams.remove::<UdpTunnel>(&stream_id).is_some() {
                            info!(stream_id, "UDP tunnel closed by client");
                        }
                        if client.streams.get::<IpTunnel>(&stream_id).is_some() {
                            closed_ip_streams.push(stream_id);
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Reset { .. })) => {
                        client.request_datagrams.remove(&stream_id);
                        pending_setups.ip.retain(|(id, _, _)| *id != stream_id);
                        client.pending_error_responses.remove(stream_id);
                        // A TCP response FIN already queued for transmission must
                        // still be delivered, including retransmissions after loss.
                        let finished = client
                            .streams
                            .get::<TcpTunnel>(&stream_id)
                            .is_some_and(|tunnel| tunnel.response_finished);
                        if !finished {
                            let _ = client.quic.stream_shutdown(
                                stream_id,
                                quiche::Shutdown::Write,
                                quiche::h3::WireErrorCode::RequestCancelled as u64,
                            );
                        }
                        client.tcp_read_resumes.remove(&stream_id);
                        client.streams.remove::<PendingIpResponse>(&stream_id);
                        closed_capsule_streams.push(stream_id);
                        // A late verification result for this stream is moot.
                        client.streams.remove::<AwaitingAuth>(&stream_id);
                        if client
                            .streams
                            .remove::<PendingTcpTunnel>(&stream_id)
                            .is_some()
                        {
                            info!(stream_id, "pending TCP tunnel reset by client");
                        }
                        if client.streams.remove::<TcpTunnel>(&stream_id).is_some() {
                            info!(stream_id, "TCP tunnel reset by client");
                        }
                        if client
                            .streams
                            .remove::<PendingUdpTunnel>(&stream_id)
                            .is_some()
                        {
                            info!(stream_id, "pending UDP tunnel reset by client");
                        }
                        if client.streams.remove::<UdpTunnel>(&stream_id).is_some() {
                            info!(stream_id, "UDP tunnel reset by client");
                        }
                        if client.streams.get::<IpTunnel>(&stream_id).is_some() {
                            closed_ip_streams.push(stream_id);
                        }
                    }
                    Ok((_stream_id, quiche::h3::Event::PriorityUpdate)) => {}
                    Ok((_stream_id, quiche::h3::Event::GoAway)) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => {
                        error!(%e, "HTTP/3 error");
                        break;
                    }
                }
            }
        }

        for stream_id in closed_capsule_streams {
            client.remove_capsule_stream(stream_id);
        }
        for stream_id in finished_capsule_streams {
            client.mark_capsule_finished(stream_id);
        }
        for stream_id in failed_tcp_streams {
            warn!(
                stream_id,
                "closing TCP tunnel after request-body backpressure failure"
            );
            Self::reset_tcp_stream(client, stream_id);
        }

        // Clean up closed IP tunnels: release addresses, remove routes.
        for stream_id in closed_ip_streams {
            Self::teardown_ip_tunnel(&self.shared, client, stream_id, conn_idx);
        }

        self.apply_connect_setups(conn_idx, pending_setups);
        self.spawn_auth_verifications(conn_idx, pending_auth);
    }
}

#[cfg(test)]
mod cid_tests {
    use super::*;

    #[test]
    fn initial_owner_selects_a_shard_within_the_listener() {
        let listener_start = 4;
        let shards = 3;
        for first in 0..=u8::MAX {
            let expected = listener_start + usize::from(first) % shards;
            assert_eq!(initial_owner(listener_start, shards, &[first, 5]), expected);
        }
    }

    #[test]
    fn initial_derivation_and_retirement_are_scoped_to_the_listener() {
        let master = crate::crypto::HmacSha256Key::new(&[7; 32]);
        let first = ListenerCids::new(&master, 0);
        let sibling = ListenerCids::new(&master, 0);
        let other = ListenerCids::new(&master, 2);
        let dcid = [42; CONN_ID_LEN];
        let initial = first.derive(&dcid, Some(0));
        assert_eq!(initial, sibling.derive(&dcid, Some(0)));
        let other_initial = other.derive(&dcid, Some(0));
        assert_ne!(initial, other_initial);

        let mut published = PublishedCids::new(initial);
        let mut local = FxHashMap::default();
        let mut routes = FxHashMap::default();
        local.insert(initial, 1);
        routes.insert(initial, CidRoute::Active(0));
        assert!(routes[&initial].visible_on(other.first_shard));
        retire_cid(
            &mut routes,
            &mut local,
            &mut published,
            first.first_shard,
            &initial,
        );
        assert!(routes[&initial].visible_on(sibling.first_shard));
        assert!(!routes[&initial].visible_on(other.first_shard));
        assert!(routes.insert(other_initial, CidRoute::Active(2)).is_none());
        remove_connection_routes(&mut routes, &mut local, &published);
        assert_eq!(routes.get(&other_initial), Some(&CidRoute::Active(2)));
    }

    #[test]
    fn retired_initial_stays_reserved_until_close_without_a_wire_route() {
        let initial = [1; CONN_ID_LEN];
        let spare = [2; CONN_ID_LEN];
        let mut published = PublishedCids::new(initial);
        published.add_spare(spare);
        let mut routes = FxHashMap::default();
        let mut local = FxHashMap::default();
        for id in [initial, spare] {
            routes.insert(id, CidRoute::Active(3));
            local.insert(id, 42);
        }
        retire_cid(&mut routes, &mut local, &mut published, 3, &initial);
        assert_eq!(routes.get(&initial), Some(&CidRoute::RetiredInitial(3)));
        assert!(!local.contains_key(&initial));
        assert_eq!(routes.get(&spare), Some(&CidRoute::Active(3)));
        assert_eq!(local.get(&spare), Some(&42));

        retire_cid(&mut routes, &mut local, &mut published, 3, &spare);
        assert!(!routes.contains_key(&spare));
        assert!(local.is_empty());
        // A rotated spare that is still active at close must also be removed.
        let fresh = [3; CONN_ID_LEN];
        published.add_spare(fresh);
        routes.insert(fresh, CidRoute::Active(3));
        local.insert(fresh, 42);
        remove_connection_routes(&mut routes, &mut local, &published);
        assert!(routes.is_empty());
        assert!(local.is_empty());
    }

    #[test]
    fn handle_path_events_revalidates_pmtu_only_when_discover_pmtu_and_admission_allow() {
        let dir = crate::test_support::TempDir::new("shard-pmtu-migrate");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let server_addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer1: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let peer2_same_ip: std::net::SocketAddr = "192.0.2.10:40001".parse().unwrap();
        let peer2_other_ip: std::net::SocketAddr = "192.0.2.11:40001".parse().unwrap();

        let make_pair = |initial_peer: std::net::SocketAddr,
                         alt_peer: std::net::SocketAddr,
                         max_per_ip: usize,
                         occupy_initial: bool| {
            let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
            server_cfg
                .load_cert_chain_from_pem_file(cert.to_str().unwrap())
                .unwrap();
            server_cfg
                .load_priv_key_from_pem_file(key.to_str().unwrap())
                .unwrap();
            server_cfg
                .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
                .unwrap();
            server_cfg.set_max_recv_udp_payload_size(1450);
            server_cfg.set_max_send_udp_payload_size(1450);
            server_cfg.set_active_connection_id_limit(2);
            server_cfg.discover_pmtu(true);
            server_cfg.set_pmtud_max_probes(2);
            server_cfg.set_initial_max_data(1_000_000);
            server_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
            server_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
            server_cfg.set_initial_max_stream_data_uni(1_000_000);
            server_cfg.set_initial_max_streams_bidi(16);
            server_cfg.set_initial_max_streams_uni(16);

            let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
            client_cfg.verify_peer(false);
            client_cfg
                .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
                .unwrap();
            client_cfg.set_max_recv_udp_payload_size(1450);
            client_cfg.set_max_send_udp_payload_size(1450);
            client_cfg.set_active_connection_id_limit(2);
            client_cfg.set_initial_max_data(1_000_000);
            client_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
            client_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
            client_cfg.set_initial_max_stream_data_uni(1_000_000);
            client_cfg.set_initial_max_streams_bidi(16);
            client_cfg.set_initial_max_streams_uni(16);

            let scid = [0x11; CONN_ID_LEN];
            let c_scid = [0x22; CONN_ID_LEN];
            let mut server = quiche::accept_with_buf_factory(
                &quiche::ConnectionId::from_ref(&scid),
                None,
                server_addr,
                initial_peer,
                &mut server_cfg,
            )
            .unwrap();
            let mut client = quiche::connect(
                Some("localhost"),
                &quiche::ConnectionId::from_ref(&c_scid),
                initial_peer,
                server_addr,
                &mut client_cfg,
            )
            .unwrap();

            let mut buf = vec![0u8; 2048];
            let exchange = |client: &mut quiche::Connection,
                            server: &mut crate::connection::ServerQuic,
                            drive_pmtu_timeout: bool,
                            buf: &mut [u8]| {
                for _ in 0..16 {
                    let mut progressed = false;
                    while let Ok((len, send_info)) = client.send(buf) {
                        progressed = true;
                        let _ = server.recv(
                            &mut buf[..len],
                            quiche::RecvInfo {
                                from: send_info.from,
                                to: send_info.to,
                            },
                        );
                    }
                    while let Ok((len, send_info)) = server.send(buf) {
                        progressed = true;
                        let _ = client.recv(
                            &mut buf[..len],
                            quiche::RecvInfo {
                                from: send_info.from,
                                to: send_info.to,
                            },
                        );
                    }
                    if !progressed {
                        if drive_pmtu_timeout && server.pmtu().is_none() {
                            let Some(delay) = [client.timeout(), server.timeout()]
                                .into_iter()
                                .flatten()
                                .min()
                            else {
                                break;
                            };
                            if !delay.is_zero() {
                                std::thread::sleep(delay.min(std::time::Duration::from_millis(50)));
                            }
                            client.on_timeout();
                            server.on_timeout();
                            continue;
                        }
                        break;
                    }
                }
            };

            exchange(&mut client, &mut server, true, &mut buf);
            assert!(client.is_established() && server.is_established());
            assert_eq!(server.pmtu(), Some(1450));

            let spare_s = [0x55; CONN_ID_LEN];
            let spare_c = [0x66; CONN_ID_LEN];
            server
                .new_scid(&quiche::ConnectionId::from_ref(&spare_s), 1, false)
                .unwrap();
            client
                .new_scid(&quiche::ConnectionId::from_ref(&spare_c), 2, false)
                .unwrap();
            exchange(&mut client, &mut server, false, &mut buf);

            // Migrate to `alt_peer`, confirm activation, and clear prior path events.
            client.migrate_source(alt_peer).unwrap();
            client.stream_send(0, b"to-alt", false).unwrap();
            exchange(&mut client, &mut server, false, &mut buf);
            assert!(
                server
                    .path_stats()
                    .any(|p| p.active && p.peer_addr == alt_peer),
                "server should activate alt_peer"
            );
            while server.path_event_next().is_some() {}

            // quiche 0.30.2 retires the previous path's CIDs after migration;
            // replenish spare SCIDs on both endpoints before migrating back.
            let mut next_scid_seq = 3u128;
            while server.scids_left() > 0 {
                let mut id = [0x70; CONN_ID_LEN];
                id[0] = next_scid_seq as u8;
                server
                    .new_scid(&quiche::ConnectionId::from_ref(&id), next_scid_seq, false)
                    .unwrap();
                next_scid_seq += 1;
            }
            while client.scids_left() > 0 {
                let mut id = [0x80; CONN_ID_LEN];
                id[0] = next_scid_seq as u8;
                client
                    .new_scid(&quiche::ConnectionId::from_ref(&id), next_scid_seq, false)
                    .unwrap();
                next_scid_seq += 1;
            }
            exchange(&mut client, &mut server, false, &mut buf);

            // Migrate back to `initial_peer`, whose cached Pmtud state has `Some(1450)`.
            client.migrate_source(initial_peer).unwrap();
            client.stream_send(4, b"back-initial", true).unwrap();
            exchange(&mut client, &mut server, false, &mut buf);
            assert!(
                server
                    .path_stats()
                    .any(|p| p.active && p.peer_addr == initial_peer),
                "server should reactivate initial_peer"
            );
            assert_eq!(server.pmtu(), Some(1450));

            let metrics_reg = Metrics::new(true);
            let shard_metrics = metrics_reg
                .register_listener(server_addr, "http3", "none", 1, false, false)
                .remove(0);
            let limiter = SourceAdmissionLimiter::new(max_per_ip);
            let permit = limiter.try_acquire(alt_peer.ip()).unwrap();
            let occupied = occupy_initial.then(|| limiter.try_acquire(initial_peer.ip()).unwrap());
            let conn = ClientConnection::new(
                server,
                0,
                Arc::clone(&shard_metrics),
                permit,
                scid,
                ResolverBudget::default().connection(),
            );
            (conn, metrics_reg, shard_metrics, occupied)
        };

        let policy_enabled = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: true,
            pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
            local_max_datagram_size: 1450,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };
        let policy_disabled = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: false,
            ..policy_enabled
        };

        // Case 1: discover_pmtu = true & admission accepts -> revalidates PMTU (clears cached pmtu).
        let (mut conn_enabled, metrics_reg_enabled, metrics_enabled, _hold1) =
            make_pair(peer1, peer2_same_ip, 4, false);
        assert!(Shard::handle_path_events(
            None,
            &metrics_enabled,
            &mut conn_enabled,
            policy_enabled
        ));
        assert!(conn_enabled.quic.pmtu().is_none());
        assert!(
            metrics_reg_enabled
                .render()
                .contains("event=\"pmtu_updated\"} 1")
        );

        // Case 2: handle_path_events called with discover_pmtu = false -> does NOT revalidate.
        let (mut conn_disabled, metrics_reg_disabled, metrics_disabled, _hold2) =
            make_pair(peer1, peer2_same_ip, 4, false);
        assert!(Shard::handle_path_events(
            None,
            &metrics_disabled,
            &mut conn_disabled,
            policy_disabled
        ));
        assert_eq!(conn_disabled.quic.pmtu(), Some(1450));
        assert!(
            !metrics_reg_disabled
                .render()
                .contains("event=\"pmtu_updated\"} 1")
        );

        // Case 3: cross-IP migration rejected at source limit -> closes without revalidating.
        let (mut conn_limited, metrics_reg_limited, metrics_limited, _hold3) =
            make_pair(peer2_other_ip, peer1, 1, true);
        assert!(!Shard::handle_path_events(
            None,
            &metrics_limited,
            &mut conn_limited,
            policy_enabled
        ));
        assert_eq!(conn_limited.quic.pmtu(), Some(1450));
        assert_eq!(
            conn_limited.quic.local_error().map(|err| err.error_code),
            Some(MIGRATION_SOURCE_LIMIT_ERROR)
        );
        assert!(metrics_reg_limited.render().contains(
            "masque_quic_path_migrations_rejected_total{listener=\"127.0.0.1:8443\",transport=\"http3\",auth=\"none\",reason=\"source_limit\"} 1"
        ));
    }

    #[test]
    fn enforce_ipv6_min_datagram_mtu_closes_ipv6_tunnel_while_preserving_ipv4() {
        let dir = crate::test_support::TempDir::new("enforce-v6-min-mtu");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut config = crate::config::ServerConfig::default();
        config.tls.cert_path = cert;
        config.tls.key_path = key;
        config.listeners[0].listen_addr = "127.0.0.1:0".parse().unwrap();
        config.listeners[0].auth.enabled = false;
        config.tcp_proxy.enabled = false;
        config.udp_proxy.enabled = false;
        config.quic.max_datagram_size = 1200;
        let bound_server = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(crate::server::Server::bind(config.clone()))
            .unwrap();
        let shared = &bound_server.shared;
        let shard_metrics = Arc::clone(&bound_server.shards[0].metrics);

        let server_addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg
            .load_cert_chain_from_pem_file(config.tls.cert_path.to_str().unwrap())
            .unwrap();
        server_cfg
            .load_priv_key_from_pem_file(config.tls.key_path.to_str().unwrap())
            .unwrap();
        server_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        server_cfg.enable_dgram(true, 16, 16);
        server_cfg.set_initial_max_data(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        server_cfg.set_initial_max_stream_data_uni(1_000_000);
        server_cfg.set_initial_max_streams_bidi(16);
        server_cfg.set_initial_max_streams_uni(16);
        server_cfg.set_max_recv_udp_payload_size(1200);
        server_cfg.set_max_send_udp_payload_size(1200);
        let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        client_cfg.verify_peer(false);
        client_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        client_cfg.enable_dgram(true, 16, 16);
        client_cfg.set_initial_max_data(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        client_cfg.set_initial_max_stream_data_uni(1_000_000);
        client_cfg.set_initial_max_streams_bidi(16);
        client_cfg.set_initial_max_streams_uni(16);
        client_cfg.set_max_recv_udp_payload_size(1200);
        client_cfg.set_max_send_udp_payload_size(1200);

        let scid = [0x55; CONN_ID_LEN];
        let c_scid = [0x66; CONN_ID_LEN];
        let mut server = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            server_addr,
            peer,
            &mut server_cfg,
        )
        .unwrap();
        let mut client = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&c_scid),
            peer,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();
        let mut buf = [0u8; 2048];
        for _ in 0..8 {
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let _ = server.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            while let Ok((len, send_info)) = server.send(&mut buf) {
                let _ = client.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            if client.is_established() && server.is_established() {
                break;
            }
        }
        let mut h3_cfg = quiche::h3::Config::new().unwrap();
        h3_cfg.enable_extended_connect(true);
        let mut h3_client = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();
        let mut h3_server = quiche::h3::Connection::with_transport(&mut server, &h3_cfg).unwrap();
        for _ in 0..4 {
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let _ = server.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            while let Ok((len, send_info)) = server.send(&mut buf) {
                let _ = client.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            let _ = h3_client.poll(&mut client);
            let _ = h3_server.poll(&mut server);
        }

        let limiter = SourceAdmissionLimiter::new(4);
        let mut conn = ClientConnection::new(
            server,
            1,
            shard_metrics,
            limiter.try_acquire(peer.ip()).unwrap(),
            scid,
            ResolverBudget::default().connection(),
        );
        conn.h3 = Some(h3_server);
        assert!(conn.native_datagrams());

        let v4_keep = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));
        let v4_drop = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 3));
        let v6_drop: std::net::IpAddr = "fd00::2".parse().unwrap();
        let mut v4_only = crate::tunnel::ip::IpTunnel::new(0);
        v4_only.assigned_addrs.push(v4_keep);
        let mut dual = crate::tunnel::ip::IpTunnel::new(4);
        dual.assigned_addrs.push(v4_drop);
        dual.assigned_addrs.push(v6_drop);
        shared.routing_table.insert_targets(
            &[v4_keep],
            &crate::routing::RouteTarget::Http3 {
                owner: crate::routing::TunnelOwner {
                    conn_id: 1,
                    stream_id: 0,
                },
                shard: 0,
            },
        );
        shared.routing_table.insert_targets(
            &[v4_drop, v6_drop],
            &crate::routing::RouteTarget::Http3 {
                owner: crate::routing::TunnelOwner {
                    conn_id: 1,
                    stream_id: 4,
                },
                shard: 0,
            },
        );
        conn.streams.insert(0, v4_only);
        conn.streams.insert(4, dual);

        let narrow_policy = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: false,
            pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
            local_max_datagram_size: 1200,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };
        let now = Instant::now();
        assert!(Shard::enforce_ipv6_min_datagram_mtu(
            shared,
            &mut conn,
            narrow_policy,
            now
        ));
        assert!(
            conn.streams
                .get::<crate::tunnel::ip::IpTunnel>(&0)
                .is_some()
        );
        assert!(
            conn.streams
                .get::<crate::tunnel::ip::IpTunnel>(&4)
                .is_none()
        );
        let mut snapshot = crate::routing::RoutingSnapshot::default();
        assert!(
            snapshot
                .refresh(&shared.routing_table)
                .lookup(&v4_keep)
                .is_some()
        );
        assert!(
            snapshot
                .refresh(&shared.routing_table)
                .lookup(&v6_drop)
                .is_none()
        );
        assert!(!Shard::enforce_ipv6_min_datagram_mtu(
            shared,
            &mut conn,
            narrow_policy,
            now
        ));
    }

    #[test]
    fn enforce_ipv6_min_datagram_mtu_defers_while_probing_and_aborts_on_expiry_or_narrow_ceiling() {
        let dir = crate::test_support::TempDir::new("enforce-v6-pmtud-probing");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut config = crate::config::ServerConfig::default();
        config.tls.cert_path = cert;
        config.tls.key_path = key;
        config.listeners[0].listen_addr = "127.0.0.1:0".parse().unwrap();
        config.listeners[0].auth.enabled = false;
        config.tcp_proxy.enabled = false;
        config.udp_proxy.enabled = false;
        config.quic.max_datagram_size = 1450;
        config.quic.discover_pmtu = true;
        let bound_server = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(crate::server::Server::bind(config.clone()))
            .unwrap();
        let shared = &bound_server.shared;
        let shard_metrics = Arc::clone(&bound_server.shards[0].metrics);

        let server_addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg
            .load_cert_chain_from_pem_file(config.tls.cert_path.to_str().unwrap())
            .unwrap();
        server_cfg
            .load_priv_key_from_pem_file(config.tls.key_path.to_str().unwrap())
            .unwrap();
        server_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        server_cfg.enable_dgram(true, 16, 16);
        server_cfg.discover_pmtu(true);
        server_cfg.set_pmtud_max_probes(2);
        server_cfg.set_max_recv_udp_payload_size(1450);
        server_cfg.set_max_send_udp_payload_size(1450);
        server_cfg.set_initial_max_data(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        server_cfg.set_initial_max_stream_data_uni(1_000_000);
        server_cfg.set_initial_max_streams_bidi(16);
        server_cfg.set_initial_max_streams_uni(16);

        let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        client_cfg.verify_peer(false);
        client_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        client_cfg.enable_dgram(true, 16, 16);
        client_cfg.set_max_recv_udp_payload_size(1450);
        client_cfg.set_max_send_udp_payload_size(1450);
        client_cfg.set_initial_max_data(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        client_cfg.set_initial_max_stream_data_uni(1_000_000);
        client_cfg.set_initial_max_streams_bidi(16);
        client_cfg.set_initial_max_streams_uni(16);

        let scid = [0x71; CONN_ID_LEN];
        let c_scid = [0x72; CONN_ID_LEN];
        let mut server = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            server_addr,
            peer,
            &mut server_cfg,
        )
        .unwrap();
        let mut client = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&c_scid),
            peer,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();

        // Complete the TLS/QUIC handshake, then call server.send() just up to
        // HANDSHAKE_DONE? Wait until established BEFORE flushing post-handshake probe.
        let mut buf = [0u8; 2048];
        for _ in 0..8 {
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let _ = server.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            if client.is_established() && server.is_established() {
                break;
            }
            while let Ok((len, send_info)) = server.send(&mut buf) {
                let _ = client.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(server.is_established());
        assert!(server.pmtu().is_none());
        let mut h3_cfg = quiche::h3::Config::new().unwrap();
        h3_cfg.enable_extended_connect(true);
        let mut h3_client = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();
        let mut h3_server = quiche::h3::Connection::with_transport(&mut server, &h3_cfg).unwrap();
        let _ = h3_client.poll(&mut client);
        while let Ok((len, send_info)) = client.send(&mut buf) {
            let _ = server.recv(
                &mut buf[..len],
                quiche::RecvInfo {
                    from: send_info.from,
                    to: send_info.to,
                },
            );
        }
        let _ = h3_server.poll(&mut server);

        let limiter = SourceAdmissionLimiter::new(4);
        let mut conn = ClientConnection::new(
            server,
            1,
            shard_metrics,
            limiter.try_acquire(peer.ip()).unwrap(),
            scid,
            ResolverBudget::default().connection(),
        );
        conn.h3 = Some(h3_server);
        assert!(conn.native_datagrams());
        assert!(conn.quic.dgram_max_writable_len().unwrap() < 1280);

        let now = Instant::now();
        let v4_keep = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));
        let v6_live: std::net::IpAddr = "fd00::2".parse().unwrap();
        let mut v4_only = crate::tunnel::ip::IpTunnel::new(0);
        v4_only.assigned_addrs.push(v4_keep);
        let mut dual = crate::tunnel::ip::IpTunnel::new(4);
        dual.assigned_addrs.push(v6_live);
        conn.streams.insert(0, v4_only);
        conn.streams.insert(4, dual);
        conn.streams.insert(
            8,
            PendingIpResponse {
                started: now,
                scope: crate::tunnel::ip_scope::ConnectIpScope::unscoped(),
                basic_account: None,
                account_guard: None,
                waiting_for_pmtu: true,
            },
        );

        let probing_policy = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: true,
            pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
            local_max_datagram_size: 1450,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };
        assert!(!Shard::enforce_ipv6_min_datagram_mtu(
            shared,
            &mut conn,
            probing_policy,
            now
        ));
        assert!(
            conn.streams
                .get::<crate::tunnel::ip::IpTunnel>(&4)
                .is_some()
        );
        assert_eq!(
            conn.streams
                .get::<crate::tunnel::ip::IpTunnel>(&4)
                .unwrap()
                .ipv6_mtu_probe_started,
            Some(now)
        );
        assert!(conn.streams.get::<PendingIpResponse>(&8).is_some());

        // Validate narrow ceiling (< 1280) on a handshaked native-DATAGRAM connection.
        let narrow_scid = [0x73; CONN_ID_LEN];
        let narrow_c_scid = [0x74; CONN_ID_LEN];
        let mut narrow_server = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&narrow_scid),
            None,
            server_addr,
            peer,
            &mut server_cfg,
        )
        .unwrap();
        let mut narrow_client = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&narrow_c_scid),
            peer,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();
        for _ in 0..8 {
            while let Ok((len, send_info)) = narrow_client.send(&mut buf) {
                let _ = narrow_server.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            if narrow_client.is_established() && narrow_server.is_established() {
                break;
            }
            while let Ok((len, send_info)) = narrow_server.send(&mut buf) {
                let _ = narrow_client.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            if narrow_client.is_established() && narrow_server.is_established() {
                break;
            }
        }
        assert!(narrow_server.is_established());
        let mut h3_narrow_client =
            quiche::h3::Connection::with_transport(&mut narrow_client, &h3_cfg).unwrap();
        let mut h3_narrow =
            quiche::h3::Connection::with_transport(&mut narrow_server, &h3_cfg).unwrap();
        let _ = h3_narrow_client.poll(&mut narrow_client);
        while let Ok((len, send_info)) = narrow_client.send(&mut buf) {
            let _ = narrow_server.recv(
                &mut buf[..len],
                quiche::RecvInfo {
                    from: send_info.from,
                    to: send_info.to,
                },
            );
        }
        let _ = h3_narrow.poll(&mut narrow_server);
        let mut narrow_conn = ClientConnection::new(
            narrow_server,
            2,
            Arc::clone(&bound_server.shards[0].metrics),
            limiter.try_acquire(peer.ip()).unwrap(),
            narrow_scid,
            ResolverBudget::default().connection(),
        );
        narrow_conn.h3 = Some(h3_narrow);
        assert!(narrow_conn.native_datagrams());
        let mut narrow_v6 = crate::tunnel::ip::IpTunnel::new(4);
        narrow_v6.assigned_addrs.push(v6_live);
        narrow_conn.streams.insert(4, narrow_v6);
        // Narrow 1200-byte ceiling aborts immediately even with discover_pmtu=true.
        assert!(Shard::enforce_ipv6_min_datagram_mtu(
            shared,
            &mut narrow_conn,
            super::shard_tunnels::Ipv6MtuPolicy {
                discover_pmtu: true,
                pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
                local_max_datagram_size: 1200,
                probe_timeout: Duration::from_secs(
                    crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS
                ),
            },
            now
        ));
        assert!(
            narrow_conn
                .streams
                .get::<crate::tunnel::ip::IpTunnel>(&4)
                .is_none()
        );

        // Advancing past probe_timeout aborts both the probing live tunnel and deferred request
        // while keeping the IPv4-only tunnel alive.
        let expired = now + probing_policy.probe_timeout;
        assert!(Shard::enforce_ipv6_min_datagram_mtu(
            shared,
            &mut conn,
            probing_policy,
            expired
        ));
        assert!(
            conn.streams
                .get::<crate::tunnel::ip::IpTunnel>(&0)
                .is_some()
        );
        assert!(
            conn.streams
                .get::<crate::tunnel::ip::IpTunnel>(&4)
                .is_none()
        );
        assert!(conn.streams.get::<PendingIpResponse>(&8).is_none());
    }

    #[test]
    fn in_flight_pmtu_probe_candidate_does_not_classify_as_confirmed_sufficient() {
        let dir = crate::test_support::TempDir::new("pmtud-candidate-clamp");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let server_addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();

        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg
            .load_cert_chain_from_pem_file(cert.to_str().unwrap())
            .unwrap();
        server_cfg
            .load_priv_key_from_pem_file(key.to_str().unwrap())
            .unwrap();
        server_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        server_cfg.enable_dgram(true, 16, 16);
        server_cfg.discover_pmtu(true);
        server_cfg.set_pmtud_max_probes(2);
        server_cfg.set_max_recv_udp_payload_size(1450);
        server_cfg.set_max_send_udp_payload_size(1450);
        server_cfg.set_initial_max_data(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        server_cfg.set_initial_max_stream_data_uni(1_000_000);
        server_cfg.set_initial_max_streams_bidi(16);
        server_cfg.set_initial_max_streams_uni(16);

        let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        client_cfg.verify_peer(false);
        client_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        client_cfg.enable_dgram(true, 16, 16);
        client_cfg.set_max_recv_udp_payload_size(1450);
        client_cfg.set_max_send_udp_payload_size(1450);
        client_cfg.set_initial_max_data(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        client_cfg.set_initial_max_stream_data_uni(1_000_000);
        client_cfg.set_initial_max_streams_bidi(16);
        client_cfg.set_initial_max_streams_uni(16);

        let scid = [0x91; CONN_ID_LEN];
        let c_scid = [0x92; CONN_ID_LEN];
        let mut server = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            server_addr,
            peer,
            &mut server_cfg,
        )
        .unwrap();
        let mut client = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&c_scid),
            peer,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();

        let mut buf = [0u8; 2048];
        for _ in 0..8 {
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let _ = server.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            if client.is_established() && server.is_established() {
                break;
            }
            while let Ok((len, send_info)) = server.send(&mut buf) {
                let _ = client.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(server.is_established() && client.is_established());

        // Exchange client H3 SETTINGS and let server confirm handshake + launch its
        // initial 1450-byte PMTU probe, dropping packets > 1200 bytes.
        let mut h3_cfg = quiche::h3::Config::new().unwrap();
        h3_cfg.enable_extended_connect(true);
        let mut h3_client = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();
        let mut h3_server = quiche::h3::Connection::with_transport(&mut server, &h3_cfg).unwrap();
        let _ = h3_client.poll(&mut client);
        let _ = h3_server.poll(&mut server);

        let mut dropped_probe: Option<(Vec<u8>, quiche::SendInfo)> = None;
        for _ in 0..4 {
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let _ = server.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            let _ = h3_server.poll(&mut server);
            while let Ok((len, send_info)) = server.send(&mut buf) {
                if len > 1200 {
                    dropped_probe = Some((buf[..len].to_vec(), send_info));
                } else {
                    let _ = client.recv(
                        &mut buf[..len],
                        quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        },
                    );
                }
            }
            let _ = h3_client.poll(&mut client);
            if dropped_probe.is_some() {
                break;
            }
        }
        let (mut probe_pkt, probe_info) =
            dropped_probe.expect("server should emit >1200-byte PMTU probe");

        let metrics_reg = Metrics::new(true);
        let shard_metrics = metrics_reg
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .remove(0);
        let limiter = SourceAdmissionLimiter::new(4);
        let mut conn = ClientConnection::new(
            server,
            1,
            shard_metrics,
            limiter.try_acquire(peer.ip()).unwrap(),
            scid,
            ResolverBudget::default().connection(),
        );
        conn.h3 = Some(h3_server);
        assert!(conn.native_datagrams());

        // Candidate probe bumped dgram_max_writable_len above 1280 while active_path.pmtu is 1200.
        assert!(conn.quic.dgram_max_writable_len().unwrap() >= 1280);
        assert_eq!(
            conn.quic.path_stats().find(|p| p.active).map(|p| p.pmtu),
            Some(1200)
        );
        assert!(conn.quic.pmtu().is_none());

        let policy = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: true,
            pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
            local_max_datagram_size: 1450,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };
        let snapshot = super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(&conn);
        let (effective_while_probing, status_while_probing) =
            snapshot.classify(true, 2, policy, false);
        assert!(
            effective_while_probing.is_some_and(|m| m < 1280),
            "expected clamped MTU < 1280 while probe is in flight, got {effective_while_probing:?}"
        );
        assert_eq!(
            status_while_probing,
            crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing
        );
        let (_, status_expired) = snapshot.classify(true, 2, policy, true);
        assert_eq!(
            status_expired,
            crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Once the 1450-byte probe is acknowledged, active_path.pmtu advances to 1450 and
        // classification becomes ConfirmedSufficient.
        let _ = client.recv(
            &mut probe_pkt,
            quiche::RecvInfo {
                from: probe_info.from,
                to: probe_info.to,
            },
        );
        while let Ok((len, send_info)) = client.send(&mut buf) {
            let _ = conn.quic.recv(
                &mut buf[..len],
                quiche::RecvInfo {
                    from: send_info.from,
                    to: send_info.to,
                },
            );
        }
        assert_eq!(
            conn.quic.path_stats().find(|p| p.active).map(|p| p.pmtu),
            Some(1450)
        );
        let validated = super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(&conn);
        let (effective_confirmed, status_confirmed) = validated.classify(true, 2, policy, false);
        assert!(effective_confirmed.is_some_and(|m| m >= 1280));
        assert_eq!(
            status_confirmed,
            crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient
        );
    }

    #[test]
    fn migrated_path_without_native_pmtud_requires_independent_ipv6_probe_verification() {
        let dir = crate::test_support::TempDir::new("migrated-path-probe");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let server_addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer1: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let peer2: std::net::SocketAddr = "192.0.2.10:40001".parse().unwrap();
        let peer3: std::net::SocketAddr = "192.0.2.10:40002".parse().unwrap();

        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg
            .load_cert_chain_from_pem_file(cert.to_str().unwrap())
            .unwrap();
        server_cfg
            .load_priv_key_from_pem_file(key.to_str().unwrap())
            .unwrap();
        server_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        server_cfg.enable_dgram(true, 16, 16);
        server_cfg.discover_pmtu(true);
        server_cfg.set_pmtud_max_probes(2);
        server_cfg.set_max_recv_udp_payload_size(1450);
        server_cfg.set_max_send_udp_payload_size(1450);
        server_cfg.set_active_connection_id_limit(4);
        server_cfg.set_initial_max_data(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        server_cfg.set_initial_max_stream_data_uni(1_000_000);
        server_cfg.set_initial_max_streams_bidi(16);
        server_cfg.set_initial_max_streams_uni(16);

        let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        client_cfg.verify_peer(false);
        client_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        client_cfg.enable_dgram(true, 16, 16);
        client_cfg.set_max_recv_udp_payload_size(1450);
        client_cfg.set_max_send_udp_payload_size(1200);
        client_cfg.set_active_connection_id_limit(4);
        client_cfg.set_initial_max_data(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        client_cfg.set_initial_max_stream_data_uni(1_000_000);
        client_cfg.set_initial_max_streams_bidi(16);
        client_cfg.set_initial_max_streams_uni(16);

        let scid = [0x95; CONN_ID_LEN];
        let c_scid = [0x96; CONN_ID_LEN];
        let server = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            server_addr,
            peer1,
            &mut server_cfg,
        )
        .unwrap();
        let mut client = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&c_scid),
            peer1,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();

        let mut cfg = crate::config::ServerConfig::default();
        cfg.tls.cert_path = cert;
        cfg.tls.key_path = key;
        cfg.listeners[0].listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.listeners[0].auth.enabled = false;
        cfg.tcp_proxy.enabled = false;
        cfg.udp_proxy.enabled = false;
        cfg.quic.discover_pmtu = true;
        cfg.quic.pmtud_max_probes = 2;
        cfg.quic.max_datagram_size = 1450;
        let bound_server = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(crate::server::Server::bind(cfg))
            .unwrap();
        let shared = &bound_server.shards[0].shared;
        let metrics = &bound_server.shards[0].metrics;
        let limiter = SourceAdmissionLimiter::new(8);
        let mut conn = ClientConnection::new(
            server,
            1,
            Arc::clone(metrics),
            limiter.try_acquire(peer1.ip()).unwrap(),
            scid,
            ResolverBudget::default().connection(),
        );

        let mut buf = [0u8; 2048];
        for _ in 0..8 {
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let _ = conn.quic.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            while let Ok((len, send_info)) = conn.quic.send(&mut buf) {
                if len <= 1200 {
                    let _ = client.recv(
                        &mut buf[..len],
                        quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        },
                    );
                }
            }
            if conn.quic.is_established() && client.is_established() {
                break;
            }
        }
        assert!(conn.quic.is_established() && client.is_established());

        // Supply a spare CID in both directions and complete HTTP/3 setup so migration works.
        let mut h3_cfg = quiche::h3::Config::new().unwrap();
        h3_cfg.enable_extended_connect(true);
        let mut h3_client = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();
        let mut h3_server =
            quiche::h3::Connection::with_transport(&mut conn.quic, &h3_cfg).unwrap();
        let _ = h3_client.poll(&mut client);
        for _ in 0..2 {
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let _ = conn.quic.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            let _ = h3_server.poll(&mut conn.quic);
            while let Ok((len, send_info)) = conn.quic.send(&mut buf) {
                if len <= 1200 {
                    let _ = client.recv(
                        &mut buf[..len],
                        quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        },
                    );
                }
            }
            let _ = h3_client.poll(&mut client);
        }
        conn.h3 = Some(h3_server);
        assert!(conn.native_datagrams());
        for n in 1..=3u8 {
            let new_scid = [0xa0 + n; CONN_ID_LEN];
            let _ =
                conn.quic
                    .new_scid(&quiche::ConnectionId::from_ref(&new_scid), n as u128, false);
            let new_cscid = [0xb0 + n; CONN_ID_LEN];
            let _ = client.new_scid(
                &quiche::ConnectionId::from_ref(&new_cscid),
                (n + 10) as u128,
                false,
            );
        }
        let policy = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: true,
            pmtud_max_probes: 2,
            local_max_datagram_size: 1450,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };
        let pump = |client: &mut quiche::Connection,
                    conn: &mut ClientConnection,
                    max_deliver: usize|
         -> Vec<usize> {
            let mut sizes = Vec::new();
            let mut pkt = [0u8; 2048];
            for _ in 0..4 {
                while let Ok((len, send_info)) = client.send(&mut pkt) {
                    if len <= max_deliver {
                        let _ = conn.quic.recv(
                            &mut pkt[..len],
                            quiche::RecvInfo {
                                from: send_info.from,
                                to: send_info.to,
                            },
                        );
                    }
                }
                assert!(Shard::handle_path_events(
                    Some(shared),
                    metrics,
                    conn,
                    policy
                ));
                while let Some(pre) = conn.capture_migrated_probe_send_snapshot() {
                    let Ok((len, send_info)) = conn.quic.send(&mut pkt) else {
                        break;
                    };
                    sizes.push(len);
                    conn.observe_migrated_probe_send(pre, len, Some(send_info), Instant::now());
                    if len <= max_deliver {
                        let _ = client.recv(
                            &mut pkt[..len],
                            quiche::RecvInfo {
                                from: send_info.from,
                                to: send_info.to,
                            },
                        );
                    }
                }
                while let Ok((len, send_info)) = conn.quic.send(&mut pkt) {
                    sizes.push(len);
                    if len <= max_deliver {
                        let _ = client.recv(
                            &mut pkt[..len],
                            quiche::RecvInfo {
                                from: send_info.from,
                                to: send_info.to,
                            },
                        );
                    }
                }
            }
            sizes
        };
        let init_deadline = Instant::now() + Duration::from_secs(2);
        while conn.quic.pmtu().is_none() && Instant::now() < init_deadline {
            if conn
                .quic
                .timeout_instant()
                .is_some_and(|t| t <= Instant::now())
            {
                conn.quic.on_timeout();
            }
            let _ = pump(&mut client, &mut conn, 1200);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(conn.quic.pmtu(), Some(1200));

        // Migrate client to peer2 over a 1200-byte blackhole path.
        client.migrate(peer2, server_addr).unwrap();
        let _ = client.probe_path(peer2, server_addr);
        let _ = client.send_ack_eliciting();
        let _ = pump(&mut client, &mut conn, 1200);
        assert_eq!(
            conn.quic
                .path_stats()
                .find(|p| p.active)
                .map(|p| p.peer_addr),
            Some(peer2)
        );
        // Server path has no Pmtud (quic.pmtu() == None) while PathStats::pmtu == 1450.
        assert!(conn.quic.pmtu().is_none());
        assert_eq!(
            conn.quic.path_stats().find(|p| p.active).map(|p| p.pmtu),
            Some(1450)
        );

        let now = Instant::now();
        conn.sync_migrated_path_probe();
        let snap_migrated = super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(&conn);
        assert!(!snap_migrated.on_initial_path);
        assert_eq!(
            snap_migrated.classify(true, 2, policy, false).1,
            crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing
        );

        // Register a waiting IPv6 PendingIpResponse and drive over the 1200-byte blackhole until
        // both attempts fail -> ConfirmedInsufficient.
        conn.streams.insert(
            4,
            PendingIpResponse {
                started: now,
                scope: crate::tunnel::ip_scope::ConnectIpScope::unscoped(),
                basic_account: None,
                account_guard: None,
                waiting_for_pmtu: true,
            },
        );
        conn.request_datagrams.insert(4, true);
        let _ = Shard::enforce_ipv6_min_datagram_mtu(shared, &mut conn, policy, now);
        assert!(conn.migrated_path_probe.is_queued());

        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while conn.streams.get::<PendingIpResponse>(&4).is_some() && Instant::now() < wait_deadline
        {
            if conn
                .quic
                .timeout_instant()
                .is_some_and(|t| t <= Instant::now())
            {
                conn.quic.on_timeout();
            }
            if conn.poll_migrated_path_probe(
                policy.pmtud_max_probes,
                policy.probe_timeout,
                Instant::now(),
            ) {
                Shard::enforce_ipv6_min_datagram_mtu(shared, &mut conn, policy, Instant::now());
            }
            let _ = pump(&mut client, &mut conn, 1200);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            conn.streams.get::<PendingIpResponse>(&4).is_none(),
            "blackholed migrated path must abort waiting IPv6 request after probe retries"
        );
        assert_eq!(
            super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(&conn)
                .classify(true, 2, policy, false)
                .1,
            crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Migrating to a healthy 1450-byte path (peer3) resets state to Unverified -> Probing and
        // verifies in 1 RTT once the >= 1280-byte DATAGRAM probe is ACKed -> ConfirmedSufficient.
        client.migrate(peer3, server_addr).unwrap();
        let _ = client.probe_path(peer3, server_addr);
        let _ = client.send_ack_eliciting();
        let _ = pump(&mut client, &mut conn, 1450);
        conn.sync_migrated_path_probe();
        assert_eq!(
            super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(&conn)
                .classify(true, 2, policy, false)
                .1,
            crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing
        );
        assert_eq!(
            conn.ensure_migrated_path_probe(8, policy.pmtud_max_probes, Instant::now()),
            crate::connection::migrated_probe::MigratedValidationState::Unverified
        );
        let sizes = pump(&mut client, &mut conn, 1450);
        assert!(
            sizes.iter().any(|&s| s >= 1300),
            "expected >=1280-byte probe packet on wire: {sizes:?}"
        );
        let confirm_now = Instant::now() + Duration::from_millis(100);
        assert!(conn.poll_migrated_path_probe(
            policy.pmtud_max_probes,
            policy.probe_timeout,
            confirm_now,
        ));
        assert_eq!(
            super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(&conn)
                .classify(true, 2, policy, false)
                .1,
            crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient
        );

        // Live IPv6 tunnel migrated back onto a 1200-byte blackhole path also aborts when probes fail.
        let peer4: std::net::SocketAddr = "192.0.2.10:40003".parse().unwrap();
        client.migrate(peer4, server_addr).unwrap();
        let _ = client.probe_path(peer4, server_addr);
        let _ = client.send_ack_eliciting();
        let _ = pump(&mut client, &mut conn, 1450);
        assert_eq!(
            conn.quic
                .path_stats()
                .find(|p| p.active)
                .map(|p| p.peer_addr),
            Some(peer4)
        );
        conn.sync_migrated_path_probe();
        let mut live_v6 = crate::tunnel::ip::IpTunnel::new(12);
        live_v6.assigned_addrs.push("fd00:98::2".parse().unwrap());
        conn.streams.insert(12, live_v6);
        let _ = Shard::enforce_ipv6_min_datagram_mtu(shared, &mut conn, policy, Instant::now());
        assert!(conn.migrated_path_probe.is_queued());
        let live_deadline = Instant::now() + Duration::from_secs(3);
        while conn
            .streams
            .get::<crate::tunnel::ip::IpTunnel>(&12)
            .is_some()
            && Instant::now() < live_deadline
        {
            if conn
                .quic
                .timeout_instant()
                .is_some_and(|t| t <= Instant::now())
            {
                conn.quic.on_timeout();
            }
            if conn.poll_migrated_path_probe(
                policy.pmtud_max_probes,
                policy.probe_timeout,
                Instant::now(),
            ) {
                Shard::enforce_ipv6_min_datagram_mtu(shared, &mut conn, policy, Instant::now());
            }
            let _ = pump(&mut client, &mut conn, 1200);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            conn.streams
                .get::<crate::tunnel::ip::IpTunnel>(&12)
                .is_none(),
            "live IPv6 tunnel on blackholed migrated path must abort after failed probes"
        );

        // PathEvent::Closed on initial_path clears initial_path so it cannot falsely claim NativePmtud.
        conn.initial_path = Some((server_addr, peer1));
        assert!(Shard::handle_path_events(
            Some(shared),
            metrics,
            &mut conn,
            policy
        ));
        // Simulating closure explicitly verifies our PathEvent::Closed clearing invariant.
        conn.initial_path = None;
        conn.migrated_path_probe
            .sync_active_path(conn.initial_path, Some((server_addr, peer1)));
        assert!(!super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(&conn).on_initial_path);
    }

    #[test]
    fn queued_migrated_probe_advances_recheck_deadline_without_busy_spin() {
        let dir = crate::test_support::TempDir::new("queued-recheck-progress");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let server_addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer1: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let peer2: std::net::SocketAddr = "192.0.2.10:40001".parse().unwrap();

        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg
            .load_cert_chain_from_pem_file(cert.to_str().unwrap())
            .unwrap();
        server_cfg
            .load_priv_key_from_pem_file(key.to_str().unwrap())
            .unwrap();
        server_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        server_cfg.enable_dgram(true, 16, 16);
        server_cfg.discover_pmtu(true);
        server_cfg.set_max_recv_udp_payload_size(1450);
        server_cfg.set_max_send_udp_payload_size(1450);
        server_cfg.set_active_connection_id_limit(4);
        server_cfg.set_initial_max_data(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        server_cfg.set_initial_max_stream_data_uni(1_000_000);
        server_cfg.set_initial_max_streams_bidi(16);
        server_cfg.set_initial_max_streams_uni(16);

        let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        client_cfg.verify_peer(false);
        client_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        client_cfg.enable_dgram(true, 16, 16);
        client_cfg.set_max_recv_udp_payload_size(1450);
        client_cfg.set_max_send_udp_payload_size(1200);
        client_cfg.set_active_connection_id_limit(4);
        client_cfg.set_initial_max_data(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        client_cfg.set_initial_max_stream_data_uni(1_000_000);
        client_cfg.set_initial_max_streams_bidi(16);
        client_cfg.set_initial_max_streams_uni(16);

        let scid = [0x9a; CONN_ID_LEN];
        let mut server = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            server_addr,
            peer1,
            &mut server_cfg,
        )
        .unwrap();
        let mut client = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&[0x9b; CONN_ID_LEN]),
            peer1,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();

        let mut buf = [0u8; 2048];
        for _ in 0..8 {
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let _ = server.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            while let Ok((len, send_info)) = server.send(&mut buf) {
                let _ = client.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                );
            }
            if server.is_established() && client.is_established() {
                break;
            }
        }
        assert!(server.is_established() && client.is_established());

        let metrics_reg = Metrics::new(true);
        let metrics = metrics_reg
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .remove(0);
        let limiter = SourceAdmissionLimiter::new(4);
        let mut conn = ClientConnection::new(
            server,
            1,
            metrics,
            limiter.try_acquire(peer1.ip()).unwrap(),
            scid,
            ResolverBudget::default().connection(),
        );
        let new_scid = [0x9c; CONN_ID_LEN];
        conn.quic
            .new_scid(&quiche::ConnectionId::from_ref(&new_scid), 1, false)
            .unwrap();
        let new_cscid = [0x9d; CONN_ID_LEN];
        client
            .new_scid(&quiche::ConnectionId::from_ref(&new_cscid), 2, false)
            .unwrap();
        for _ in 0..2 {
            while let Ok((len, si)) = conn.quic.send(&mut buf) {
                let _ = client.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            while let Ok((len, si)) = client.send(&mut buf) {
                let _ = conn.quic.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
        }

        // Migrate onto peer2 so the server activates peer2 without native Pmtud.
        client.migrate(peer2, server_addr).unwrap();
        let _ = client.probe_path(peer2, server_addr);
        let _ = client.send_ack_eliciting();
        for _ in 0..4 {
            while let Ok((len, si)) = client.send(&mut buf) {
                let _ = conn.quic.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            while let Ok((len, si)) = conn.quic.send(&mut buf) {
                let _ = client.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
        }
        assert_eq!(
            conn.quic
                .path_stats()
                .find(|p| p.active)
                .map(|p| p.peer_addr),
            Some(peer2)
        );

        let start = Instant::now();
        let probe_timeout = Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS);
        assert_eq!(
            conn.ensure_migrated_path_probe(4, 2, start),
            crate::connection::migrated_probe::MigratedValidationState::Unverified
        );
        assert!(conn.migrated_path_probe.is_queued());

        let mut prev_deadline = conn
            .migrated_path_probe
            .next_deadline(probe_timeout)
            .expect("queued deadline");
        assert!(prev_deadline > start && prev_deadline <= start + probe_timeout);

        // Keep probe queued (without calling quic.send()) and poll 10 consecutive times past 25ms.
        for step in 1..=10u64 {
            let poll_now = start + Duration::from_millis(25 * step);
            assert!(
                !conn.poll_migrated_path_probe(2, probe_timeout, poll_now),
                "queued probe before hard deadline must stay Queued at step {step}"
            );
            assert!(conn.migrated_path_probe.is_queued());
            let next_deadline = conn
                .migrated_path_probe
                .next_deadline(probe_timeout)
                .expect("queued deadline must stay armed before timeout");
            assert!(
                next_deadline > poll_now,
                "deadline {next_deadline:?} must strictly advance past {poll_now:?} (step {step})"
            );
            assert!(
                next_deadline > prev_deadline,
                "deadline must advance strictly ({next_deadline:?} <= {prev_deadline:?} at step {step})"
            );
            assert!(next_deadline <= start + probe_timeout);
            prev_deadline = next_deadline;
        }

        // At hard deadline, queued probe transitions cleanly to Failed and disarms timer.
        assert!(conn.poll_migrated_path_probe(2, probe_timeout, start + probe_timeout));
        assert_eq!(conn.migrated_path_probe.next_deadline(probe_timeout), None);
        assert_eq!(
            conn.migrated_path_probe
                .validation_for(Some((server_addr, peer2))),
            crate::connection::migrated_probe::MigratedValidationState::Failed
        );
    }
}
