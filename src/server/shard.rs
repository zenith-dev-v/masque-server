//! Per-shard QUIC/HTTP3 event loop state and driver.

use super::*;
use crate::tunnel::ip::IpTunnel;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TokioWakeup {
    pub(super) deadline: Instant,
    pub(super) precise: bool,
    pub(super) is_pacing: bool,
}

/// One shard: an independent event loop over its own share of connections.
pub(super) struct Shard {
    pub(super) index: usize,
    /// Listener-local socket index encoded into server CIDs on a reuseport
    /// listener. `None` keeps all 128 CID bits random for a single shard.
    pub(super) reuseport_index: Option<u8>,
    pub(super) listener_shards: usize,
    pub(super) listener_cids: shard_packets::ListenerCids,
    pub(super) shared: Arc<Shared>,
    /// Counters owned by this shard and aggregated per listener while scraping.
    pub(super) metrics: Arc<ShardMetrics>,
    pub(super) socket: Option<QuicUdpSocket>,
    pub(super) quic_config: quiche::Config,
    pub(super) h3_config: quiche::h3::Config,
    pub(super) connections: FxHashMap<u64, ClientConnection>,
    /// Active server CIDs route directly to the shard's connection index.
    pub(super) local_cids: FxHashMap<ServerConnectionId, u64>,
    pub(super) auth: Option<Arc<SharedBasicAuthenticator>>,
    /// Set when clients authenticate with a certificate instead of credentials.
    pub(super) client_certs: Option<Arc<SharedRoster>>,
    pub(super) tcp_policy: TargetPolicy,
    pub(super) udp_policy: TargetPolicy,
    /// Effective QUIC packet ceiling for this listener. This is copied out of
    /// the resolved listener so the datagram hot path does not repeatedly
    /// consult an optional override.
    pub(super) max_datagram_size: usize,
    pub(super) config: Arc<ServerConfig>,
    pub(super) udp_response_tx: WakeSender<UdpResponse>,
    pub(super) udp_response_rx: mpsc::Receiver<UdpResponse>,
    pub(super) udp_setup_tx: WakeSender<UdpSetupResult>,
    pub(super) udp_setup_rx: mpsc::Receiver<UdpSetupResult>,
    pub(super) tcp_event_tx: WakeSender<TcpRelayEvent>,
    pub(super) tcp_event_rx: mpsc::Receiver<TcpRelayEvent>,
    pub(super) forward_rx: mpsc::Receiver<ForwardedPacketBatch>,
    pub(super) tun_rx: mpsc::Receiver<ForwardedTunBatch>,
    pub(super) auth_tx: WakeSender<AuthOutcome>,
    pub(super) auth_rx: mpsc::Receiver<AuthOutcome>,
    #[cfg(target_os = "linux")]
    pub(super) wake: Option<Arc<crate::net::quic_uring::ShardWake>>,
    #[cfg(target_os = "linux")]
    pub(super) force_io_uring_init_failure: bool,
    pub(super) force_coarse_timer: bool,
    /// Connections with work pending in the current event-loop round.
    pub(super) dirty: DirtySet,
    /// Connections ordered by their next QUIC or pacing deadline.
    pub(super) timers: TimerQueue,
    /// Reused snapshots of bounded, per-connection stream worklists.
    pub(super) stream_work: Vec<u64>,
    /// Reusable bounded pool for zero-copy HTTP/3 CONNECT TCP request body reads.
    pub(super) tcp_body_pool: shard_tunnels::TcpUploadPool,
    /// Local generation-tracked routing view used by shard 0 when reading TUN.
    pub(super) routing_snapshot: RoutingSnapshot,
}

impl Shard {
    /// Build one shard and bind its socket.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn bind(
        index: usize,
        listener_shard_index: usize,
        shared: Arc<Shared>,
        config: Arc<ServerConfig>,
        listener: ResolvedListener,
        auth: Option<Arc<SharedBasicAuthenticator>>,
        metrics: Arc<ShardMetrics>,
        forward_rx: mpsc::Receiver<ForwardedPacketBatch>,
        tun_rx: mpsc::Receiver<ForwardedTunBatch>,
        #[cfg(target_os = "linux")] wake: Option<Arc<crate::net::quic_uring::ShardWake>>,
    ) -> anyhow::Result<Self> {
        let max_datagram_size =
            listener.effective_quic_max_datagram_size(config.quic.max_datagram_size);
        let socket = open_quic_socket(
            &config,
            listener.listen_addr,
            listener.shards,
            max_datagram_size,
        )
        .await?;
        Self::from_socket(
            index,
            listener_shard_index,
            shared,
            config,
            listener,
            auth,
            socket,
            metrics,
            forward_rx,
            tun_rx,
            #[cfg(target_os = "linux")]
            wake,
        )
    }

    /// Build one shard around a socket that has already been bound.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_socket(
        index: usize,
        listener_shard_index: usize,
        shared: Arc<Shared>,
        config: Arc<ServerConfig>,
        listener: ResolvedListener,
        auth: Option<Arc<SharedBasicAuthenticator>>,
        socket: QuicUdpSocket,
        metrics: Arc<ShardMetrics>,
        forward_rx: mpsc::Receiver<ForwardedPacketBatch>,
        tun_rx: mpsc::Receiver<ForwardedTunBatch>,
        #[cfg(target_os = "linux")] wake: Option<Arc<crate::net::quic_uring::ShardWake>>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            listener_shard_index < listener.shards,
            "listener shard index {listener_shard_index} is outside {} shards",
            listener.shards
        );
        let reuseport_index = if listener.shards > 1 {
            Some(u8::try_from(listener_shard_index).context("listener shard index exceeds u8")?)
        } else {
            None
        };
        let bound_addr = socket.local_addr()?;
        let max_datagram_size =
            listener.effective_quic_max_datagram_size(config.quic.max_datagram_size);
        metrics.set_udp_offload_state(socket.udp_gso_enabled(), socket.udp_gro_enabled());
        let buffers = socket.buffers();
        metrics.set_udp_buffer_sizes(buffers.recv, buffers.send);
        info!(
            shard = index,
            listener_shard = listener_shard_index,
            addr = %bound_addr,
            udp_gso = socket.udp_gso_enabled(),
            udp_gro = socket.udp_gro_enabled(),
            udp_recv_buffer_bytes = buffers.recv,
            udp_send_buffer_bytes = buffers.send,
            max_datagram_size,
            reuseport_cid_steering = socket.reuseport_cid_steering_enabled(),
            "listening"
        );

        let client_certs = if listener.auth.client_cert_enabled() {
            Some(Arc::clone(&shared.clients))
        } else {
            None
        };

        let quic_config = build_quic_config(
            &config,
            max_datagram_size,
            client_certs.as_ref().map(Arc::clone),
            Arc::clone(&shared.tls),
        )?;
        let h3_config = build_h3_config()?;

        let tcp_policy = TargetPolicy::new(
            &config.tcp_proxy.allow_targets,
            &config.tcp_proxy.deny_targets,
        )
        .context("tcp_proxy")?
        .with_restrictions(listener.tcp_targets);

        let udp_policy = TargetPolicy::new(
            &config.udp_proxy.allow_targets,
            &config.udp_proxy.deny_targets,
        )
        .context("udp_proxy")?
        .with_restrictions(listener.udp_targets);

        let (udp_response_tx, udp_response_rx) = mpsc::channel(UDP_RESPONSE_QUEUE_CAPACITY);
        let (udp_setup_tx, udp_setup_rx) = mpsc::channel(UDP_SETUP_QUEUE_CAPACITY);
        let (tcp_event_tx, tcp_event_rx) = mpsc::channel(TCP_RELAY_QUEUE_CAPACITY);
        let (auth_tx, auth_rx) = mpsc::channel(AUTH_RESULT_QUEUE_CAPACITY);
        #[cfg(target_os = "linux")]
        let (udp_response_tx, udp_setup_tx, tcp_event_tx, auth_tx) = (
            WakeSender::with_wake(udp_response_tx, wake.clone()),
            WakeSender::with_wake(udp_setup_tx, wake.clone()),
            WakeSender::with_wake(tcp_event_tx, wake.clone()),
            WakeSender::with_wake(auth_tx, wake.clone()),
        );
        #[cfg(not(target_os = "linux"))]
        let (udp_response_tx, udp_setup_tx, tcp_event_tx, auth_tx) = (
            WakeSender::from(udp_response_tx),
            WakeSender::from(udp_setup_tx),
            WakeSender::from(tcp_event_tx),
            WakeSender::from(auth_tx),
        );

        Ok(Self {
            index,
            reuseport_index,
            listener_shards: listener.shards,
            listener_cids: shard_packets::ListenerCids::new(
                &shared.conn_id_key,
                index - listener_shard_index,
            ),
            shared,
            metrics,
            socket: Some(socket),
            quic_config,
            h3_config,
            connections: FxHashMap::default(),
            local_cids: FxHashMap::default(),
            auth,
            client_certs,
            tcp_policy,
            udp_policy,
            max_datagram_size,
            config,
            udp_response_tx,
            udp_response_rx,
            udp_setup_tx,
            udp_setup_rx,
            tcp_event_tx,
            tcp_event_rx,
            forward_rx,
            tun_rx,
            auth_tx,
            auth_rx,
            #[cfg(target_os = "linux")]
            wake,
            #[cfg(target_os = "linux")]
            force_io_uring_init_failure: false,
            force_coarse_timer: false,
            dirty: DirtySet::default(),
            timers: TimerQueue::default(),
            stream_work: Vec::new(),
            tcp_body_pool: shard_tunnels::TcpUploadPool::new(),
            routing_snapshot: RoutingSnapshot::default(),
        })
    }

    /// Run the server event loop.
    pub async fn run(self, shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        if self.config.quic.enable_io_uring
            && let Some(wake) = self.wake.clone()
        {
            return self.run_uring(shutdown, wake).await;
        }
        self.run_tokio(shutdown).await
    }

    /// Select the next wakeup deadline and whether it corresponds to a pending
    /// deferred-send pacing release.
    pub(super) fn select_tokio_wakeup(
        &self,
        next_idle_sweep: Instant,
        drain_deadline: Option<Instant>,
    ) -> TokioWakeup {
        let mut wakeup = TokioWakeup {
            deadline: next_idle_sweep,
            precise: false,
            is_pacing: false,
        };
        if let Some((index, deadline)) = self.timers.next_wakeup()
            && deadline <= wakeup.deadline
        {
            wakeup.deadline = deadline;
            if let Some(client) = self.connections.get(&index)
                && client.deferred_send.deadline() == Some(deadline)
            {
                wakeup.is_pacing = true;
                wakeup.precise = client.uses_precise_pacing();
            }
        }
        if let Some(deadline) = drain_deadline
            && deadline < wakeup.deadline
        {
            wakeup.deadline = deadline;
            wakeup.precise = false;
            wakeup.is_pacing = false;
        }
        wakeup
    }

    async fn run_tokio(mut self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let socket = self.socket.as_ref().expect("Tokio shard socket present");
        let udp_gro_enabled = socket.udp_gro_enabled();
        let local_addr = socket.local_addr()?;

        let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut tun_recv = TunRecvBatch::new(self.config.ip_proxy.tun_mtu);
        let mut tun_send = TunSendBatch::new();
        let mut recv_batch = RecvPacketBatch::for_socket(
            MAX_QUIC_RECV_BATCH,
            self.max_datagram_size,
            udp_gro_enabled,
        );
        let mut send_batch = SendPacketBatch::new();
        let mut stateless_out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut stateless_batch = SendPacketBatch::new();
        let mut forward_batches: Vec<PendingForwardBatch> = (0..self.shared.forward_tx.len())
            .map(|_| PendingForwardBatch::default())
            .collect();
        let tun_device = if self.index == 0 && !self.shared.dedicated_tun_dispatcher {
            self.shared.tun.as_ref().map(TunManager::device)
        } else {
            None
        };
        let _tun_reader = tun_device.as_ref().map(|_| self.shared.enter_tun_reader());

        let mut tun_batches = Vec::new();
        if tun_device.is_some() {
            tun_batches.resize_with(self.shared.tun_tx.len(), PendingTunBatch::default);
        }
        let mut tun_remainder = None;

        let mut shutting_down = false;
        let mut drain_deadline: Option<Instant> = None;
        const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
        let mut next_idle_sweep = Instant::now() + IDLE_SWEEP_INTERVAL;
        self.metrics
            .record_heartbeat(self.shared.metrics.elapsed_millis(), Duration::ZERO);
        let mut applied_roster_generation = self.shared.clients.generation();
        let mut serviced: Vec<u64> = Vec::new();
        let mut deadline_timer = if self.force_coarse_timer {
            DeadlineTimer::default()
        } else {
            DeadlineTimer::new()
        };
        self.shared.record_shard_started();

        loop {
            self.dirty.end_round();
            serviced.clear();
            stateless_batch.clear();
            for batch in &mut forward_batches {
                debug_assert!(batch.packets.is_empty());
                debug_assert_eq!(batch.bytes, 0);
            }
            let mut stateless_retries = 0usize;

            let wakeup = self.select_tokio_wakeup(next_idle_sweep, drain_deadline);
            let next_wakeup = wakeup.deadline;
            let precise_wakeup = wakeup.precise;
            let is_pacing_wakeup = wakeup.is_pacing;

            enum Event {
                PacketBatch(std::io::Result<usize>),
                TargetDatagram(Option<UdpResponse>),
                UdpSetup(Option<UdpSetupResult>),
                TcpRelay(Option<TcpRelayEvent>),
                TunPacket(std::io::Result<usize>),
                Forwarded(Option<ForwardedPacketBatch>),
                TunInbound(Option<ForwardedTunBatch>),
                AuthDone(Option<AuthOutcome>),
                Shutdown,
                Timeout,
            }

            let event = {
                let socket = self.socket.as_ref().expect("Tokio shard socket present");
                tokio::select! {
                    _ = shutdown.wait_for(|requested| *requested), if !shutting_down => {
                        Event::Shutdown
                    }
                    response = self.udp_response_rx.recv(), if !shutting_down => {
                        Event::TargetDatagram(response)
                    }
                    result = self.udp_setup_rx.recv(), if !shutting_down => {
                        Event::UdpSetup(result)
                    }
                    response = self.tcp_event_rx.recv(), if !shutting_down => {
                        Event::TcpRelay(response)
                    }
                    result = async {
                        let device = tun_device
                            .as_ref()
                            .expect("TUN select branch requires a device");
                        tun::recv_batch(device, &mut tun_recv).await
                    }, if tun_device.is_some() && !shutting_down => {
                        Event::TunPacket(result)
                    }
                    packet = self.forward_rx.recv(), if !shutting_down => {
                        Event::Forwarded(packet)
                    }
                    batch = async {
                        match tun_remainder.take() {
                            Some(batch) => Some(batch),
                            None => self.tun_rx.recv().await,
                        }
                    }, if self.shared.tun.is_some() && !shutting_down => {
                        Event::TunInbound(batch)
                    }
                    outcome = self.auth_rx.recv(), if !shutting_down => {
                        Event::AuthDone(outcome)
                    }
                    result = deadline_timer.timeout_at(
                        next_wakeup, precise_wakeup, socket.recv_batch(&mut recv_batch)
                    ) => match result {
                        Some(result) => Event::PacketBatch(result),
                        None => Event::Timeout,
                    },
                }
            };

            let udp_gso = self
                .socket
                .as_ref()
                .expect("Tokio shard socket present")
                .udp_gso_enabled();

            match event {
                Event::Shutdown => {
                    info!(
                        shard = self.index,
                        connections = self.connections.len(),
                        "shard draining connections"
                    );
                    shutting_down = true;
                    drain_deadline = Some(Instant::now() + DRAIN_TIMEOUT);

                    for client in self.connections.values_mut() {
                        if let Some(h3) = &mut client.h3 {
                            h3.send_goaway(&mut client.quic, 0).ok();
                        }
                        client.quic.close(true, 0x0, b"server shutting down").ok();
                        self.dirty.mark(client.index);
                    }
                }
                Event::PacketBatch(Ok(received)) => {
                    let mut packet_count = 0usize;
                    let mut byte_count = 0usize;
                    let mut packet_output = PacketOutput {
                        stateless: &mut stateless_out,
                        stateless_batch: &mut stateless_batch,
                        stateless_retries: &mut stateless_retries,
                        forward_batches: &mut forward_batches,
                        udp_gso,
                    };
                    recv_batch.for_each_packet_mut(received, |packet, from| {
                        packet_count += 1;
                        byte_count += packet.len();
                        self.handle_ingested_packet(
                            packet,
                            from,
                            local_addr,
                            shutting_down,
                            &mut packet_output,
                        );
                    });
                    self.metrics.record_receive_batch(packet_count, byte_count);
                }
                Event::PacketBatch(Err(e)) => {
                    error!(%e, "socket recv error");
                }
                Event::TargetDatagram(Some(response)) => {
                    self.relay_target_datagrams(response);
                }
                Event::TargetDatagram(None) => {}
                Event::UdpSetup(Some(result)) => {
                    self.handle_udp_setup_result(result);
                }
                Event::UdpSetup(None) => {}
                Event::TcpRelay(Some(event)) => {
                    self.handle_tcp_event_batch(event);
                }
                Event::TcpRelay(None) => {}
                Event::TunPacket(Ok(segments)) => {
                    self.dispatch_tun_batch(&tun_recv, segments, &mut tun_batches);
                }
                Event::TunPacket(Err(e)) => {
                    error!(%e, "TUN recv error");
                }
                Event::Forwarded(Some(mut batch)) => {
                    debug_assert_eq!(
                        batch.bytes,
                        batch
                            .packets
                            .iter()
                            .map(|packet| packet.data.len())
                            .sum::<usize>()
                    );
                    let mut packet_output = PacketOutput {
                        stateless: &mut stateless_out,
                        stateless_batch: &mut stateless_batch,
                        stateless_retries: &mut stateless_retries,
                        forward_batches: &mut forward_batches,
                        udp_gso,
                    };
                    for packet in &mut batch.packets {
                        self.handle_packet(
                            &mut packet.data,
                            packet.from,
                            local_addr,
                            &mut packet_output,
                        );
                    }
                }
                Event::Forwarded(None) => {}
                Event::TunInbound(Some(batch)) => {
                    tun_remainder = self.handle_forwarded_tun(batch);
                }
                Event::TunInbound(None) => {}
                Event::AuthDone(Some(outcome)) => {
                    self.handle_auth_result(outcome);
                }
                Event::AuthDone(None) => {}
                Event::Timeout => {
                    if is_pacing_wakeup {
                        let overshoot = Instant::now().saturating_duration_since(next_wakeup);
                        self.shared.record_pacing_sleep(
                            precise_wakeup && deadline_timer.has_precise_timer(),
                            overshoot,
                        );
                    }
                }
            }

            if self.shared.forward_tx.len() > 1 {
                self.flush_forward_batches(&mut forward_batches);
            }

            if !stateless_batch.is_empty() {
                let socket = self.socket.as_mut().expect("Tokio shard socket present");
                let udp_gso_before_send = socket.udp_gso_enabled();
                match socket.send_batch(&stateless_batch).await {
                    Ok(()) => {
                        self.metrics.record_send_batch(
                            stateless_batch.packet_count(),
                            stateless_batch.byte_count(),
                        );
                        self.metrics.record_quic_retries_sent(stateless_retries);
                    }
                    Err(error) => warn!(%error, "stateless QUIC response send failed"),
                }
                if udp_gso_before_send && !socket.udp_gso_enabled() {
                    self.metrics.disable_udp_gso();
                }
            }

            self.expire_connection_timers(Instant::now());
            self.dirty.take_into(&mut serviced);

            if !shutting_down {
                self.retry_tcp_connect_responses(&serviced);
                self.retry_tcp_request_bodies(&serviced);
                self.retry_udp_connect_responses(&serviced);
                self.retry_ip_connect_responses(&serviced);
                self.flush_tcp_responses(&serviced);
                self.read_capsule_bodies(&serviced);
                self.relay_client_datagrams(&serviced, &mut tun_send).await;
                self.finish_capsule_bodies(&serviced);
                if let Some(tun) = &self.shared.tun
                    && !tun_send.is_empty()
                    && let Err(e) = tun.send_batch(&mut tun_send).await
                {
                    debug!(%e, "TUN batch write failed");
                }
            }

            let now = Instant::now();
            if now >= next_idle_sweep {
                let event_loop_lag = now.saturating_duration_since(next_idle_sweep);
                self.metrics
                    .record_heartbeat(self.shared.metrics.elapsed_millis(), event_loop_lag);
                next_idle_sweep = now + IDLE_SWEEP_INTERVAL;
                if !shutting_down {
                    let generation = self.shared.clients.generation();
                    if generation != applied_roster_generation {
                        applied_roster_generation = generation;
                        self.enforce_roster();
                    }
                    self.cleanup_idle_tunnels();
                    self.dirty.take_into(&mut serviced);
                }
            }

            let pacing_timer = if deadline_timer.has_precise_timer() {
                crate::connection::PacingTimer::Precise
            } else {
                crate::connection::PacingTimer::Coarse
            };
            self.drive_connections(&serviced, &mut out, &mut send_batch, pacing_timer)
                .await;

            self.remove_closed_connections(&serviced);

            if shutting_down {
                if self.connections.is_empty() {
                    info!(shard = self.index, "all connections drained, exiting");
                    return Ok(());
                }
                if let Some(deadline) = drain_deadline
                    && Instant::now() >= deadline
                {
                    warn!(
                        remaining = self.connections.len(),
                        "drain timeout reached, forcing exit"
                    );
                    self.shared.metrics.record_forced_shutdown();
                    self.force_release_remaining_connections();
                    return Ok(());
                }
            }
        }
    }

    fn handle_ingested_packet(
        &mut self,
        packet: &mut [u8],
        from: SocketAddr,
        local_addr: SocketAddr,
        shutting_down: bool,
        output: &mut PacketOutput<'_>,
    ) {
        if !shutting_down {
            self.handle_packet(packet, from, local_addr, output);
            return;
        }
        if let Ok(hdr) = quiche::Header::from_slice(packet, CONN_ID_LEN) {
            let Some(index) = self.local_cids.get(hdr.dcid.as_ref()) else {
                return;
            };
            let Some(client) = self.connections.get_mut(index) else {
                return;
            };
            let recv_info = quiche::RecvInfo {
                from,
                to: local_addr,
            };
            client.quic.recv(packet, recv_info).ok();
            let index = client.index;
            self.dirty.mark(index);
        }
    }

    fn remove_closed_connections(&mut self, serviced: &[u64]) {
        for index in serviced {
            if !self
                .connections
                .get(index)
                .is_some_and(|c| c.quic.is_closed())
            {
                continue;
            }

            if let Some(client) = self.connections.remove(index) {
                self.timers.cancel(client.index);
                self.shared.record_closed_connection_stats(&client.quic);
                info!(connection_index = client.index, "connection closed");
                if !client.streams.rows::<IpTunnel>().is_empty() {
                    let mut pool = self
                        .shared
                        .address_pool
                        .lock()
                        .expect("address pool poisoned");
                    for tunnel in client.streams.values::<IpTunnel>() {
                        pool.release_all(&tunnel.assigned_addrs);
                    }
                    self.shared.routing_table.remove_owned_batch(
                        client.streams.values::<IpTunnel>().map(|tunnel| {
                            (
                                tunnel.assigned_addrs.as_slice(),
                                TunnelOwner {
                                    conn_id: client.index,
                                    stream_id: tunnel.stream_id,
                                },
                            )
                        }),
                    );
                }
                let mut cid_routes = self
                    .shared
                    .cid_shard
                    .write()
                    .expect("cid ownership poisoned");
                shard_packets::remove_connection_routes(
                    &mut cid_routes,
                    &mut self.local_cids,
                    &client.published_cids,
                );
            }
        }
    }

    fn force_release_remaining_connections(&mut self) {
        for client in self.connections.values() {
            for tunnel in client.streams.values::<IpTunnel>() {
                self.shared
                    .address_pool
                    .lock()
                    .expect("address pool poisoned")
                    .release_all(&tunnel.assigned_addrs);
            }
        }
        let mut cid_routes = self
            .shared
            .cid_shard
            .write()
            .expect("cid ownership poisoned");
        for client in self.connections.values() {
            shard_packets::remove_connection_routes(
                &mut cid_routes,
                &mut self.local_cids,
                &client.published_cids,
            );
        }
    }

    #[cfg(target_os = "linux")]
    async fn run_uring(
        mut self,
        mut shutdown: watch::Receiver<bool>,
        wake: Arc<crate::net::quic_uring::ShardWake>,
    ) -> anyhow::Result<()> {
        use std::os::fd::AsRawFd as _;
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::net::quic_uring::ShardUring;

        enum UringStartup {
            Ready,
            Fallback {
                shard: Box<Shard>,
                std_socket: std::net::UdpSocket,
                error: std::io::Error,
            },
        }

        struct UringThreadGuard {
            handle: Option<std::thread::JoinHandle<()>>,
            abort: Arc<AtomicBool>,
            wake: Arc<crate::net::quic_uring::ShardWake>,
            shutdown_watcher: Option<tokio::task::JoinHandle<()>>,
        }

        impl UringThreadGuard {
            fn join(&mut self) {
                if let Some(handle) = self.handle.take() {
                    let _ = handle.join();
                }
            }
        }

        impl Drop for UringThreadGuard {
            fn drop(&mut self) {
                if let Some(watcher) = self.shutdown_watcher.take() {
                    watcher.abort();
                }
                if self.handle.is_some() {
                    self.abort.store(true, Ordering::Release);
                    self.wake.wake_always();
                    self.join();
                }
            }
        }

        let (std_socket, buffers, udp_gso, udp_gro, reuseport_cid_steering) = self
            .socket
            .take()
            .expect("shard socket present")
            .into_std()?;

        let (startup_tx, startup_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let shutdown_flag = Arc::new(AtomicBool::new(*shutdown.borrow()));
        let abort_flag = Arc::new(AtomicBool::new(false));
        let rt = tokio::runtime::Handle::current();

        let thread_wake = Arc::clone(&wake);
        let thread_shutdown = Arc::clone(&shutdown_flag);
        let thread_abort = Arc::clone(&abort_flag);
        let shard_index = self.index;
        let handle = std::thread::Builder::new()
            .name(format!("masque-shard-{shard_index}"))
            .spawn(move || {
                // `IORING_SETUP_SINGLE_ISSUER` binds to the OS thread that creates
                // and submits on the ring, so `ShardUring::try_new` must run here.
                let uring_result = if self.force_io_uring_init_failure {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "forced io_uring startup failure for test",
                    ))
                } else {
                    ShardUring::try_new(
                        std_socket.as_raw_fd(),
                        Arc::clone(&thread_wake),
                        self.max_datagram_size,
                        udp_gro,
                        udp_gso,
                    )
                };
                let mut uring = match uring_result {
                    Ok(uring) => uring,
                    Err(error) => {
                        let _ = startup_tx.send(UringStartup::Fallback {
                            shard: Box::new(self),
                            std_socket,
                            error,
                        });
                        return;
                    }
                };
                if startup_tx.send(UringStartup::Ready).is_err() {
                    return;
                }
                let _rt_guard = rt.enter();
                // Keep the raw QUIC fd valid while the ring drains on drop.
                let outcome =
                    self.run_uring_loop(&mut uring, &std_socket, &thread_shutdown, &thread_abort);
                self.shared.record_uring_quic_send_sqe_stats(
                    uring.quic_send_sqes(),
                    uring.quic_send_sqe_segments(),
                    uring.quic_send_sqe_max_segments(),
                );
                drop(uring);
                let _ = done_tx.send(outcome);
            })
            .context("failed to spawn io_uring shard thread")?;
        // Own the thread before the first await so cancellation during startup
        // also stops and joins the dedicated shard.
        let mut guard = UringThreadGuard {
            handle: Some(handle),
            abort: abort_flag,
            wake,
            shutdown_watcher: None,
        };

        match startup_rx.await {
            Ok(UringStartup::Fallback {
                mut shard,
                std_socket,
                error,
            }) => {
                guard.join();
                warn!(
                    shard = shard.index,
                    %error,
                    "io_uring unavailable, falling back to Tokio shard loop"
                );
                let socket = QuicUdpSocket::from_std_parts(
                    std_socket,
                    buffers,
                    udp_gso,
                    udp_gro,
                    reuseport_cid_steering,
                )?;
                shard.socket = Some(socket);
                shard.metrics.set_io_uring_active(false);
                shard.run_tokio(shutdown).await
            }
            Ok(UringStartup::Ready) => {
                let watcher_flag = Arc::clone(&shutdown_flag);
                let watcher_wake = Arc::clone(&guard.wake);
                guard.shutdown_watcher = Some(tokio::spawn(async move {
                    if shutdown.wait_for(|requested| *requested).await.is_ok() {
                        watcher_flag.store(true, Ordering::Release);
                        watcher_wake.wake_always();
                    }
                }));
                let outcome = done_rx
                    .await
                    .map_err(|_| anyhow::anyhow!("io_uring shard thread exited unexpectedly"))?;
                guard.join();
                outcome
            }
            Err(_) => {
                guard.join();
                anyhow::bail!("io_uring shard thread exited during startup")
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn run_uring_loop(
        &mut self,
        uring: &mut crate::net::quic_uring::ShardUring,
        std_socket: &std::net::UdpSocket,
        shutdown_flag: &std::sync::atomic::AtomicBool,
        abort_flag: &std::sync::atomic::AtomicBool,
    ) -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;

        #[derive(Default)]
        struct PendingUringChannels {
            udp_response: Option<UdpResponse>,
            tcp_event: Option<TcpRelayEvent>,
            forwarded: Option<ForwardedPacketBatch>,
            tun_inbound: Option<ForwardedTunBatch>,
            udp_setup: Option<UdpSetupResult>,
            auth_outcome: Option<AuthOutcome>,
        }

        impl PendingUringChannels {
            fn has_any(&self) -> bool {
                self.udp_response.is_some()
                    || self.tcp_event.is_some()
                    || self.forwarded.is_some()
                    || self.tun_inbound.is_some()
                    || self.udp_setup.is_some()
                    || self.auth_outcome.is_some()
            }
        }

        let local_addr = std_socket.local_addr()?;
        info!(
            shard = self.index,
            udp_gso = uring.udp_gso_enabled(),
            tun = self.shared.tun.is_some(),
            "shard io_uring active"
        );
        let _io_uring_active = self.metrics.io_uring_active_guard();
        self.shared.record_shard_started();

        let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut tun_send = TunSendBatch::new();
        let mut tun_remainder: Option<ForwardedTunBatch> = None;
        let mut stateless_out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut stateless_batch = SendPacketBatch::new();
        let mut forward_batches: Vec<PendingForwardBatch> = (0..self.shared.forward_tx.len())
            .map(|_| PendingForwardBatch::default())
            .collect();
        let mut target_stage_buf = Vec::new();
        let mut target_gso_errors: Vec<(u64, u64)> = Vec::new();
        let mut target_encode_scratch = bytes::BytesMut::with_capacity(
            crate::net::target_udp::TARGET_BATCH_SIZE
                * (self.max_datagram_size.clamp(1, MAX_DATAGRAM_SIZE) + 16),
        );

        let mut shutting_down = false;
        let mut drain_deadline: Option<Instant> = None;
        const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
        let mut next_idle_sweep = Instant::now() + IDLE_SWEEP_INTERVAL;
        self.metrics
            .record_heartbeat(self.shared.metrics.elapsed_millis(), Duration::ZERO);
        let mut applied_roster_generation = self.shared.clients.generation();
        let mut serviced: Vec<u64> = Vec::new();

        let mut pending = PendingUringChannels::default();

        loop {
            if abort_flag.load(Ordering::Acquire) {
                return Ok(());
            }

            self.dirty.end_round();
            serviced.clear();
            stateless_batch.clear();
            for batch in &mut forward_batches {
                debug_assert!(batch.packets.is_empty());
                debug_assert_eq!(batch.bytes, 0);
            }
            let mut stateless_retries = 0usize;

            if !shutting_down && shutdown_flag.load(Ordering::Acquire) {
                info!(
                    shard = self.index,
                    connections = self.connections.len(),
                    "shard draining connections"
                );
                shutting_down = true;
                drain_deadline = Some(Instant::now() + DRAIN_TIMEOUT);
                pending = PendingUringChannels::default();
                tun_remainder = None;
                tun_send.clear();
                uring.cancel_all_target_recvs();
                for client in self.connections.values_mut() {
                    if let Some(h3) = &mut client.h3 {
                        h3.send_goaway(&mut client.quic, 0).ok();
                    }
                    client.quic.close(true, 0x0, b"server shutting down").ok();
                    self.dirty.mark(client.index);
                }
            }

            // Service both bounded QUIC receive completions and bounded
            // background channel work in the same round so ACKs and echoed
            // responses coalesce cleanly without bimodal two-round stalling.
            let metrics = Arc::clone(&self.metrics);
            let udp_gso = uring.udp_gso_enabled();
            let recv_now = Instant::now();
            let target_recv_budget = if shutting_down {
                crate::net::quic_uring::RecvBudget::Discard
            } else {
                crate::net::quic_uring::RecvBudget::Bounded(MAX_QUIC_RECV_BATCH * 2)
            };
            let mut packet_output = PacketOutput {
                stateless: &mut stateless_out,
                stateless_batch: &mut stateless_batch,
                stateless_retries: &mut stateless_retries,
                forward_batches: &mut forward_batches,
                udp_gso,
            };
            let recv_packets = uring.drain_completions(
                std_socket,
                &metrics,
                crate::net::quic_uring::RecvBudget::Bounded(MAX_QUIC_RECV_BATCH),
                target_recv_budget,
                |event| match event {
                    crate::net::quic_uring::ShardUringEvent::QuicRecv(pkt) => {
                        pkt.for_each_segment_mut(|packet, from| {
                            self.handle_ingested_packet(
                                packet,
                                from,
                                local_addr,
                                shutting_down,
                                &mut packet_output,
                            );
                        });
                    }
                    crate::net::quic_uring::ShardUringEvent::TargetRecv {
                        conn_index,
                        stream_id,
                        header,
                        event,
                    } => {
                        let Some(client) = self.connections.get_mut(&conn_index) else {
                            return;
                        };
                        match event {
                            crate::net::quic_uring::TargetRecvEvent::Payload(payload) => {
                                if let Some(tunnel) = client
                                    .streams
                                    .get_mut::<crate::tunnel::udp::UdpTunnel>(&stream_id)
                                {
                                    self.dirty.mark(conn_index);
                                    tunnel.last_activity = recv_now;
                                    if !client.native_datagrams() {
                                        if !client.queue_datagram_capsule(stream_id, payload) {
                                            metrics.record_datagram_queue_drop(1);
                                        }
                                        return;
                                    }
                                    if client.quic.is_dgram_send_queue_full() {
                                        metrics.record_datagram_queue_drop(1);
                                        return;
                                    }
                                    if target_encode_scratch.capacity()
                                        < header.len() + payload.len()
                                    {
                                        let min_slab =
                                            crate::net::target_udp::TARGET_BATCH_SIZE * 1_536;
                                        target_encode_scratch
                                            .reserve((header.len() + payload.len()).max(min_slab));
                                    }
                                    let wire = header
                                        .encode_into_bytes(payload, &mut target_encode_scratch);
                                    match client.quic.dgram_send_buf(wire) {
                                        Ok(()) => {}
                                        Err(quiche::Error::Done) => {
                                            metrics.record_datagram_queue_drop(1)
                                        }
                                        Err(quiche::Error::BufferTooShort) => {
                                            metrics.record_udp_quic_oversize(1)
                                        }
                                        Err(e) => {
                                            debug!(stream_id, %e, "dgram_send failed");
                                        }
                                    }
                                }
                            }
                            crate::net::quic_uring::TargetRecvEvent::Oversize => {
                                if let Some(tunnel) = client
                                    .streams
                                    .get_mut::<crate::tunnel::udp::UdpTunnel>(&stream_id)
                                {
                                    tunnel.last_activity = recv_now;
                                    metrics.record_udp_target_oversize(1);
                                }
                            }
                            crate::net::quic_uring::TargetRecvEvent::Error(error) => {
                                if client
                                    .streams
                                    .get::<crate::tunnel::udp::UdpTunnel>(&stream_id)
                                    .is_some()
                                {
                                    self.dirty.mark(conn_index);
                                    debug!(stream_id, %error, "target recv failed");
                                    Self::reset_udp_stream(client, stream_id);
                                }
                            }
                        }
                    }
                    crate::net::quic_uring::ShardUringEvent::TargetGsoDisable {
                        conn_index,
                        stream_id,
                    } => target_gso_errors.push((conn_index, stream_id)),
                },
            );

            if !shutting_down {
                let udp_budget = if recv_packets > 0 {
                    MAX_QUIC_RECV_BATCH * 2
                } else {
                    usize::MAX
                };
                if let Some(response) = pending
                    .udp_response
                    .take()
                    .or_else(|| self.udp_response_rx.try_recv().ok())
                {
                    self.relay_target_datagrams_bounded(response, udp_budget);
                }
                if let Some(event) = pending
                    .tcp_event
                    .take()
                    .or_else(|| self.tcp_event_rx.try_recv().ok())
                {
                    self.handle_tcp_event_batch(event);
                }
                for _ in 0..16 {
                    let Some(mut batch) = pending
                        .forwarded
                        .take()
                        .or_else(|| self.forward_rx.try_recv().ok())
                    else {
                        break;
                    };
                    debug_assert_eq!(
                        batch.bytes,
                        batch.packets.iter().map(|p| p.data.len()).sum::<usize>()
                    );
                    for packet in &mut batch.packets {
                        self.handle_packet(
                            &mut packet.data,
                            packet.from,
                            local_addr,
                            &mut packet_output,
                        );
                    }
                }
                if self.shared.tun.is_some()
                    && let Some(batch) = tun_remainder
                        .take()
                        .or_else(|| pending.tun_inbound.take())
                        .or_else(|| self.tun_rx.try_recv().ok())
                {
                    debug_assert!(pending.tun_inbound.is_none());
                    tun_remainder = self.handle_forwarded_tun(batch);
                }
                for _ in 0..16 {
                    let Some(result) = pending
                        .udp_setup
                        .take()
                        .or_else(|| self.udp_setup_rx.try_recv().ok())
                    else {
                        break;
                    };
                    self.handle_udp_setup_result_uring(result, uring);
                }
                for _ in 0..16 {
                    let Some(outcome) = pending
                        .auth_outcome
                        .take()
                        .or_else(|| self.auth_rx.try_recv().ok())
                    else {
                        break;
                    };
                    self.handle_auth_result(outcome);
                }
            }

            for (conn_idx, stream_id) in target_gso_errors.drain(..) {
                if let Some(client) = self.connections.get_mut(&conn_idx)
                    && let Some(tunnel) = client
                        .streams
                        .get_mut::<crate::tunnel::udp::UdpTunnel>(&stream_id)
                {
                    tunnel.disable_udp_gso();
                }
            }

            if self.shared.forward_tx.len() > 1 {
                self.flush_forward_batches(&mut forward_batches);
            }

            let mut has_unsubmitted_quic_sends = false;
            if !stateless_batch.is_empty() {
                uring.start_quic_group(std_socket, &metrics);
                stateless_batch.for_each_packet(|packet, from, to| {
                    let info = quiche::SendInfo {
                        from,
                        to,
                        at: Instant::now(),
                    };
                    uring.push_quic_packet(
                        packet,
                        info,
                        MAX_DATAGRAM_SIZE,
                        true,
                        std_socket,
                        &metrics,
                    );
                });
                uring.finish_quic_group(std_socket, &metrics);
                has_unsubmitted_quic_sends = true;
                self.metrics.record_quic_retries_sent(stateless_retries);
            }

            self.expire_connection_timers(Instant::now());
            self.dirty.take_into(&mut serviced);

            if !shutting_down {
                self.retry_tcp_connect_responses(&serviced);
                self.retry_tcp_request_bodies(&serviced);
                self.retry_udp_connect_responses_uring(&serviced, uring);
                self.retry_ip_connect_responses(&serviced);
                self.flush_tcp_responses(&serviced);
                self.read_capsule_bodies(&serviced);
                let target_sqes_before = uring.pending_sqes();
                self.relay_client_datagrams_uring(
                    &serviced,
                    uring,
                    std_socket,
                    &mut target_stage_buf,
                    &mut tun_send,
                );
                if uring.pending_sqes() > target_sqes_before {
                    let _ = uring.submit();
                }
                self.finish_capsule_bodies(&serviced);
                if let Some(tun) = &self.shared.tun
                    && !tun_send.is_empty()
                {
                    shard_datagrams::flush_tun_send_nonblocking(tun, &mut tun_send, &self.metrics);
                }
            }

            let now = Instant::now();
            if now >= next_idle_sweep {
                let event_loop_lag = now.saturating_duration_since(next_idle_sweep);
                self.metrics
                    .record_heartbeat(self.shared.metrics.elapsed_millis(), event_loop_lag);
                next_idle_sweep = now + IDLE_SWEEP_INTERVAL;
                if !shutting_down {
                    let generation = self.shared.clients.generation();
                    if generation != applied_roster_generation {
                        applied_roster_generation = generation;
                        self.enforce_roster();
                    }
                    self.cleanup_idle_tunnels();
                    self.dirty.take_into(&mut serviced);
                }
            }

            has_unsubmitted_quic_sends |=
                self.drive_connections_uring(&serviced, &mut out, uring, std_socket);
            self.remove_closed_connections(&serviced);

            if shutting_down {
                if self.connections.is_empty() {
                    uring.process_target_recv_cancels();
                    let _ = uring.submit();
                    let flush_deadline = Instant::now() + Duration::from_millis(50);
                    while uring.has_in_flight_quic_sends() && Instant::now() < flush_deadline {
                        let _ = uring.submit_and_wait(Duration::from_millis(5));
                        uring.drain_completions(
                            std_socket,
                            &metrics,
                            crate::net::quic_uring::RecvBudget::Discard,
                            crate::net::quic_uring::RecvBudget::Discard,
                            |_| {},
                        );
                    }
                    info!(shard = self.index, "all connections drained, exiting");
                    return Ok(());
                }
                if let Some(deadline) = drain_deadline
                    && Instant::now() >= deadline
                {
                    warn!(
                        remaining = self.connections.len(),
                        "drain timeout reached, forcing exit"
                    );
                    self.shared.metrics.record_forced_shutdown();
                    self.force_release_remaining_connections();
                    let _ = uring.submit();
                    return Ok(());
                }
            }

            uring.process_target_recv_cancels();
            uring.ensure_armed();
            if abort_flag.load(Ordering::Acquire) {
                return Ok(());
            }

            let mut next_wakeup = next_idle_sweep;
            if let Some((_, deadline)) = self.timers.next_wakeup()
                && deadline <= next_wakeup
            {
                next_wakeup = deadline;
            }
            if let Some(deadline) = drain_deadline
                && deadline < next_wakeup
            {
                next_wakeup = deadline;
            }

            let now = Instant::now();
            if (!shutting_down && shutdown_flag.load(Ordering::Acquire))
                || uring.has_completions()
                || pending.has_any()
                || tun_remainder.is_some()
                || next_wakeup <= now
            {
                let _ = uring.submit();
                if has_unsubmitted_quic_sends {
                    self.shared.record_uring_quic_send_submit();
                }
                continue;
            }

            // Dekker pre-sleep handshake: advertise `sleeping` before re-checking
            // cross-thread channels and pending CQEs so no producer wakeup is lost.
            uring.wake().enter_sleep();
            if !shutting_down {
                if pending.udp_response.is_none()
                    && let Ok(v) = self.udp_response_rx.try_recv()
                {
                    pending.udp_response = Some(v);
                }
                if pending.tcp_event.is_none()
                    && let Ok(v) = self.tcp_event_rx.try_recv()
                {
                    pending.tcp_event = Some(v);
                }
                if pending.forwarded.is_none()
                    && let Ok(v) = self.forward_rx.try_recv()
                {
                    pending.forwarded = Some(v);
                }
                if self.shared.tun.is_some()
                    && pending.tun_inbound.is_none()
                    && let Ok(v) = self.tun_rx.try_recv()
                {
                    pending.tun_inbound = Some(v);
                }
                if pending.udp_setup.is_none()
                    && let Ok(v) = self.udp_setup_rx.try_recv()
                {
                    pending.udp_setup = Some(v);
                }
                if pending.auth_outcome.is_none()
                    && let Ok(v) = self.auth_rx.try_recv()
                {
                    pending.auth_outcome = Some(v);
                }
            }

            let wake_now = abort_flag.load(Ordering::Acquire)
                || (!shutting_down && shutdown_flag.load(Ordering::Acquire))
                || uring.has_completions()
                || pending.has_any();
            if wake_now {
                uring.wake().leave_sleep();
                let _ = uring.submit();
                if has_unsubmitted_quic_sends {
                    self.shared.record_uring_quic_send_submit();
                }
                continue;
            }

            let wait = next_wakeup.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                uring.wake().leave_sleep();
                let _ = uring.submit();
                if has_unsubmitted_quic_sends {
                    self.shared.record_uring_quic_send_submit();
                }
                continue;
            }

            if let Err(err) = uring.submit_and_wait(wait) {
                error!(shard = self.index, %err, "io_uring submit_and_wait error");
            }
            if has_unsubmitted_quic_sends {
                self.shared.record_uring_quic_send_submit();
            }
            uring.wake().leave_sleep();
        }
    }
}

impl Drop for Shard {
    fn drop(&mut self) {
        for (_, client) in self.connections.drain() {
            self.shared.record_closed_connection_stats(&client.quic);
        }
    }
}
