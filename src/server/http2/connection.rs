//! TLS/H2 connection lifecycle and request dispatch.

use std::future::{Future as _, poll_fn};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use h2::Reason;
use h2::server::SendResponse;
use http::{Request, StatusCode};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use super::super::MAX_PENDING_AUTH_PER_CONNECTION;
use super::auth::{self, Authorization};
use super::request::{self as request_handling, RequestKind};
use super::support::{ConnectionMetricsGuard, send_error};
use super::{ConnectionContext, DRAIN_TIMEOUT, HANDSHAKE_TIMEOUT, ip, tcp, udp, udp_bind};
use crate::account::{AccountKey, AccountPolicy};
use crate::admission::SourceAdmission;
use crate::auth::{BasicAccount, SharedBasicAuthenticator};
use crate::client_identity::ClientIdentity;

pub(super) async fn serve(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    context: ConnectionContext,
    mut shutdown: watch::Receiver<bool>,
    _connection_slot: OwnedSemaphorePermit,
    _source_admission: SourceAdmission,
) {
    let _connection_metrics = ConnectionMetricsGuard::new(Arc::clone(&context.metrics));
    // H2 flow-control updates and small DATAGRAM capsules should not wait
    // behind an unacknowledged TCP segment.
    if let Err(error) = stream.set_nodelay(true) {
        debug!(%peer, %error, "failed to disable Nagle on HTTP/2 connection");
    }
    let buffered = crate::net::buf_tcp::BufWriteTcpStream::new(stream);
    let tls = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_boring::accept(&context.acceptor, buffered),
    )
    .await
    {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => {
            debug!(%peer, %error, "HTTP/2 TLS handshake failed");
            return;
        }
        Err(_) => {
            debug!(%peer, "HTTP/2 TLS handshake timed out");
            return;
        }
    };

    if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
        warn!(%peer, "HTTP/2 TLS connection negotiated no h2 ALPN");
        return;
    }

    let mut roster_changes = context
        .client_certs
        .as_ref()
        .map(|roster| roster.subscribe());
    let (authenticated_identity, mut applied_roster_generation) =
        if let Some(roster) = &context.client_certs {
            let identity = roster.handshake_identity(tls.ssl());
            let Some((identity, generation)) = identity else {
                context.metrics.record_auth_failure();
                warn!(%peer, "closing HTTP/2 connection with no current client identity");
                return;
            };
            context.metrics.record_auth_success();
            info!(%peer, client = %identity.name, "HTTP/2 client authenticated by certificate");
            (Some(identity), generation)
        } else {
            (None, 0)
        };

    let h2 = &context.config.http2;
    let mut builder = h2::server::Builder::new();
    builder
        .enable_connect_protocol()
        .initial_window_size(h2.initial_stream_window)
        .initial_connection_window_size(h2.initial_connection_window)
        .max_concurrent_streams(h2.max_concurrent_streams)
        .max_frame_size(65_536)
        .max_header_list_size(h2.max_header_list_size)
        .max_send_buffer_size(h2.max_send_buffer_size)
        .data_frame_budget(h2.data_frame_budget);

    let mut connection = match tokio::time::timeout(HANDSHAKE_TIMEOUT, builder.handshake(tls)).await
    {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) => {
            debug!(%peer, %error, "HTTP/2 handshake failed");
            return;
        }
        Err(_) => {
            debug!(%peer, "HTTP/2 handshake timed out");
            return;
        }
    };
    info!(%peer, "HTTP/2 connection established");
    let connection_index = context
        .shared
        .next_conn_index
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let tunnel_slots = Arc::new(Semaphore::new(
        context.config.server.max_tunnels_per_connection,
    ));
    let auth_slots = Arc::new(Semaphore::new(MAX_PENDING_AUTH_PER_CONNECTION));
    let mut requests = JoinSet::new();
    let mut draining = false;
    let mut drain_deadline = None;
    let idle_timeout = context.config.server.http2_connection_idle_timeout();
    // Only a connection without request tasks is idle. Tunnel tasks enforce
    // their own protocol-specific inactivity rules; a connection-age timer
    // would cut off healthy long-lived tunnels (including quiet UDP tunnels).
    // An unrepresentably distant deadline is effectively disabled, rather
    // than panicking on a very large configured duration.
    let established = tokio::time::Instant::now();
    let mut idle_deadline = established.checked_add(idle_timeout);
    let first_auth = context
        .auth
        .as_ref()
        .and_then(|_| {
            established.checked_add(Duration::from_secs(
                context.config.server.idle_timeout_secs.max(1),
            ))
        })
        .map(|deadline| {
            Arc::new(FirstAuth {
                deadline,
                verified: AtomicBool::new(false),
            })
        });
    let mut first_auth_sleep = first_auth
        .as_ref()
        .map(|auth| Box::pin(tokio::time::sleep_until(auth.deadline)));
    loop {
        if first_auth_sleep.is_some()
            && (draining
                || first_auth
                    .as_deref()
                    .is_some_and(|auth| auth.verified.load(Ordering::Acquire)))
        {
            first_auth_sleep = None;
        }
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|requested| *requested), if !draining => {
                draining = true;
                drain_deadline = Some(tokio::time::Instant::now() + DRAIN_TIMEOUT);
                connection.graceful_shutdown();
            }
            _ = async {
                let _ = roster_changes
                    .as_mut()
                    .expect("guarded by roster_changes.is_some()")
                    .changed()
                    .await;
            }, if roster_changes.is_some() => {
                let roster = context
                    .client_certs
                    .as_ref()
                    .expect("an authenticated identity has a roster");
                let generation = roster.generation();
                if generation != applied_roster_generation {
                    applied_roster_generation = generation;
                    let identity = authenticated_identity
                        .as_deref()
                        .expect("guarded by authenticated_identity.is_some()");
                    if !roster.load().still_authorizes(identity) {
                        info!(%peer, client = %identity.name, "disconnecting HTTP/2 client removed from the roster");
                        connection.abrupt_shutdown(Reason::NO_ERROR);
                        requests.abort_all();
                        break;
                    }
                }
            }
            _ = async {
                tokio::time::sleep_until(
                    drain_deadline.expect("guarded by drain_deadline.is_some()"),
                )
                .await;
            }, if drain_deadline.is_some() => {
                connection.abrupt_shutdown(Reason::NO_ERROR);
                requests.abort_all();
                break;
            }
            _ = async {
                tokio::time::sleep_until(
                    idle_deadline.expect("guarded by idle_deadline.is_some()"),
                )
                .await;
            }, if !draining && requests.is_empty() && idle_deadline.is_some() => {
                debug!(%peer, "idle HTTP/2 connection timed out");
                draining = true;
                drain_deadline = Some(tokio::time::Instant::now() + DRAIN_TIMEOUT);
                // No application tasks remain. Flush a final GOAWAY without
                // needing a PING acknowledgement from an idle or hostile peer.
                // Keep polling below, but bound even a blocked transport flush.
                connection.abrupt_shutdown(Reason::NO_ERROR);
            }
            _ = poll_fn(|cx| poll_first_auth(first_auth.as_deref(), &mut first_auth_sleep, cx)), if !draining && first_auth_sleep.is_some() => {
                first_auth_sleep = None;
                // A request task may have authenticated since the timer was armed.
                if first_auth.as_deref().is_some_and(|auth| !auth.verified.load(Ordering::Acquire)) {
                    debug!(%peer, "HTTP/2 first authentication timed out");
                    draining = true;
                    drain_deadline = Some(tokio::time::Instant::now() + DRAIN_TIMEOUT);
                    connection.abrupt_shutdown(Reason::NO_ERROR);
                    requests.abort_all();
                }
            }
            joined = requests.join_next(), if !requests.is_empty() => {
                if let Some(Err(error)) = joined {
                    warn!(%peer, %error, "HTTP/2 request task panicked");
                }
                if requests.is_empty() {
                    idle_deadline = tokio::time::Instant::now().checked_add(idle_timeout);
                }
            }
            accepted = connection.accept() => {
                match accepted {
                    Some(Ok((request, respond))) if !draining => {
                        idle_deadline = None;
                        requests.spawn(handle_request(
                            request,
                            respond,
                            context.clone(),
                            connection_index,
                            authenticated_identity.as_ref().map(Arc::clone),
                            RequestAdmission {
                                tunnel_slots: Arc::clone(&tunnel_slots),
                                auth_slots: Arc::clone(&auth_slots),
                                source_ip: peer.ip(),
                                first_auth: first_auth.clone(),
                            },
                        ));
                    }
                    Some(Ok((_request, mut respond))) => {
                        let _ = send_error(&mut respond, StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Some(Err(error)) => {
                        debug!(%peer, %error, "HTTP/2 connection error");
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    requests.abort_all();
    while requests.join_next().await.is_some() {}
    debug!(%peer, "HTTP/2 connection closed");
}

/// A fixed deadline shared by the connection and its request tasks.
struct FirstAuth {
    deadline: tokio::time::Instant,
    verified: AtomicBool,
}

fn poll_first_auth(
    auth: Option<&FirstAuth>,
    sleep: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    cx: &mut std::task::Context<'_>,
) -> Poll<()> {
    if auth.is_none_or(|auth| auth.verified.load(Ordering::Acquire)) {
        *sleep = None;
        return Poll::Pending;
    }
    sleep
        .as_mut()
        .expect("enabled first-auth timer")
        .as_mut()
        .poll(cx)
}

struct RequestAdmission {
    tunnel_slots: Arc<Semaphore>,
    auth_slots: Arc<Semaphore>,
    source_ip: std::net::IpAddr,
    first_auth: Option<Arc<FirstAuth>>,
}

async fn wait_for_basic_revocation(auth: &SharedBasicAuthenticator, account: &BasicAccount) {
    let mut changes = auth.subscribe();
    loop {
        if !auth.still_authorizes(account) {
            return;
        }
        if changes.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn handle_request(
    request: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
    context: ConnectionContext,
    connection_index: u64,
    authenticated_identity: Option<Arc<ClientIdentity>>,
    admission: RequestAdmission,
) {
    let stream_id = respond.stream_id().as_u32();
    let Some(recognized) = request_handling::recognize(&request, &context.config) else {
        let _ = send_error(&mut respond, StatusCode::NOT_FOUND);
        return;
    };

    let basic_account = match auth::authorize_request(
        request.headers(),
        recognized.accepts_authorization(),
        &mut respond,
        &context,
        admission.auth_slots,
        admission.source_ip,
    )
    .await
    {
        Authorization::Granted(account) => account,
        Authorization::ResponseSent => return,
    };

    if let Some(auth) = &admission.first_auth
        && !auth.verified.load(Ordering::Acquire)
    {
        if tokio::time::Instant::now() >= auth.deadline {
            return;
        }
        auth.verified.store(true, Ordering::Release);
    }

    let account: Option<(AccountKey, AccountPolicy)> = if let Some(account) = &basic_account {
        Some((account.account_key(), account.policy.clone()))
    } else {
        authenticated_identity
            .as_deref()
            .map(|identity| (identity.account_key(), identity.policy.clone()))
    };
    if let Some((_, policy)) = &account
        && !policy.allows_protocol(true, recognized.protocol())
    {
        let _ = send_error(&mut respond, StatusCode::FORBIDDEN);
        return;
    }

    let effective_ip_policy = match (&recognized.protocol(), &account) {
        (crate::account::ProxyProtocol::Ip, Some((_, policy))) => {
            policy.effective_ip_policy(&context.shared.ip_policy)
        }
        _ => context.shared.ip_policy.clone(),
    };

    // Match HTTP/3's ordering: a recognized proxy request authenticates before
    // target parsing or transport-specific validation. This keeps malformed
    // requests from using status differences to bypass the authentication boundary.
    let kind = match request_handling::prepare(
        &request,
        recognized,
        &context.shared,
        &effective_ip_policy,
    ) {
        Ok(kind) => kind,
        Err(status) => {
            let _ = send_error(&mut respond, status);
            return;
        }
    };

    let tunnel_slot = match admission.tunnel_slots.try_acquire_owned() {
        Ok(slot) => slot,
        Err(_) => {
            let _ = send_error(&mut respond, StatusCode::SERVICE_UNAVAILABLE);
            return;
        }
    };
    let _account_guard = match &account {
        Some((key, policy)) => match context
            .shared
            .account_tunnels
            .try_acquire(key.clone(), policy.max_tunnels)
        {
            Some(guard) => Some(guard),
            None => {
                let _ = send_error(&mut respond, StatusCode::SERVICE_UNAVAILABLE);
                return;
            }
        },
        None => None,
    };
    let (_parts, body) = request.into_parts();

    let effective_tcp_policy = match &account {
        Some((_, policy)) => policy.effective_tcp_policy(&context.tcp_policy),
        None => context.tcp_policy.clone(),
    };
    let effective_udp_policy = match &account {
        Some((_, policy)) => policy.effective_udp_policy(&context.udp_policy),
        None => context.udp_policy.clone(),
    };

    let serve_future = async {
        match kind {
            RequestKind::Tcp(target) => {
                tcp::serve(
                    stream_id,
                    target,
                    body,
                    respond,
                    context.clone(),
                    effective_tcp_policy,
                    tunnel_slot,
                )
                .await
            }
            RequestKind::Udp(target) => {
                udp::serve(
                    stream_id,
                    target,
                    body,
                    respond,
                    context.clone(),
                    effective_udp_policy,
                    tunnel_slot,
                )
                .await
            }
            RequestKind::UdpBind(mode) => {
                udp_bind::serve(
                    stream_id,
                    mode,
                    body,
                    respond,
                    context.clone(),
                    effective_udp_policy,
                    tunnel_slot,
                )
                .await
            }
            RequestKind::Ip(capsule_mode, scope) => {
                ip::serve(
                    connection_index,
                    stream_id,
                    body,
                    respond,
                    context.clone(),
                    authenticated_identity,
                    effective_ip_policy,
                    capsule_mode,
                    scope,
                    tunnel_slot,
                )
                .await
            }
        }
    };

    let result = if let (Some(auth), Some(account)) =
        (context.auth.as_ref(), basic_account.as_ref())
    {
        tokio::select! {
            biased;
            _ = wait_for_basic_revocation(auth, account) => {
                info!(%stream_id, user = %account.username, "closing HTTP/2 tunnel for revoked or updated Basic user");
                Ok(())
            }
            result = serve_future => result,
        }
    } else {
        serve_future.await
    };
    if let Err(error) = result {
        debug!(stream_id, %error, "HTTP/2 tunnel closed with an error");
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Wake, Waker};

    #[derive(Default)]
    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_auth_decision_observes_completion_between_wakeup_and_poll() {
        for authenticated in [false, true] {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let auth = FirstAuth {
                deadline,
                verified: AtomicBool::new(false),
            };
            let mut sleep = Some(Box::pin(tokio::time::sleep_until(deadline)));
            let count = Arc::new(CountingWaker::default());
            let waker = Waker::from(Arc::clone(&count));
            let poll = |sleep: &mut _| {
                poll_first_auth(Some(&auth), sleep, &mut Context::from_waker(&waker))
            };
            assert!(poll(&mut sleep).is_pending());
            tokio::time::advance(Duration::from_secs(4)).await;
            assert!(poll(&mut sleep).is_pending());
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert!(count.0.load(Ordering::Relaxed) > 0);
            auth.verified.store(authenticated, Ordering::Release);
            assert_eq!(poll(&mut sleep).is_pending(), authenticated);
            assert_eq!(sleep.is_none(), authenticated);
        }
    }

    #[tokio::test]
    async fn wait_for_basic_revocation_detects_coalesced_disable_or_remove_and_restore() {
        use crate::auth::{AuthPrecheck, BasicAuthenticator, hash_password};
        use crate::config::{AuthMode, AuthSection, BasicUser};
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let alice_hash = hash_password(b"alice-pw").unwrap();
        let bob_hash = hash_password(b"bob-pw").unwrap();
        let make_auth = |users: Vec<BasicUser>| {
            BasicAuthenticator::from_section_for_listener(
                &AuthSection {
                    enabled: true,
                    mode: AuthMode::Basic,
                    stealth: true,
                    username: String::new(),
                    password_hash: String::new(),
                    users,
                },
                0,
            )
            .unwrap()
        };
        let alice = BasicUser {
            username: "alice".into(),
            password_hash: alice_hash,
            ..BasicUser::default()
        };
        let bob = BasicUser {
            username: "bob".into(),
            password_hash: bob_hash,
            ..BasicUser::default()
        };

        let shared = Arc::new(SharedBasicAuthenticator::new(make_auth(vec![
            alice.clone(),
            bob.clone(),
        ])));
        let creds = |user: &str, pw: &str| {
            format!("Basic {}", STANDARD.encode(format!("{user}:{pw}"))).into_bytes()
        };
        let AuthPrecheck::NeedsVerify {
            credential: c_alice,
            ..
        } = shared.precheck(Some(&creds("alice", "alice-pw")))
        else {
            panic!("expected alice credential");
        };
        let alice_snap = c_alice.account();
        let AuthPrecheck::NeedsVerify {
            credential: c_bob, ..
        } = shared.precheck(Some(&creds("bob", "bob-pw")))
        else {
            panic!("expected bob credential");
        };
        let bob_snap = c_bob.account();

        let shared_a = Arc::clone(&shared);
        let acct_a = Arc::clone(&alice_snap);
        let mut alice_waiter =
            tokio::spawn(async move { wait_for_basic_revocation(&shared_a, &acct_a).await });

        let shared_b = Arc::clone(&shared);
        let acct_b = Arc::clone(&bob_snap);
        let bob_waiter =
            tokio::spawn(async move { wait_for_basic_revocation(&shared_b, &acct_b).await });

        tokio::task::yield_now().await;

        // Back-to-back disable + restore without yielding between replaces coalesces watch.
        shared.replace(make_auth(vec![
            BasicUser {
                enabled: false,
                ..alice.clone()
            },
            bob.clone(),
        ]));
        shared.replace(make_auth(vec![alice.clone(), bob.clone()]));

        tokio::time::timeout(Duration::from_secs(2), &mut alice_waiter)
            .await
            .expect("coalesced disable+restore must revoke alice")
            .unwrap();
        assert!(!bob_waiter.is_finished());

        // Repeat with remove + restore for a freshly re-authenticated alice session.
        let AuthPrecheck::NeedsVerify {
            credential: c_alice_2,
            ..
        } = shared.precheck(Some(&creds("alice", "alice-pw")))
        else {
            panic!("expected fresh alice credential");
        };
        let alice_snap_2 = c_alice_2.account();
        let shared_a2 = Arc::clone(&shared);
        let mut alice_waiter_2 =
            tokio::spawn(async move { wait_for_basic_revocation(&shared_a2, &alice_snap_2).await });
        tokio::task::yield_now().await;

        shared.replace(make_auth(vec![bob.clone()]));
        shared.replace(make_auth(vec![alice, bob]));

        tokio::time::timeout(Duration::from_secs(2), &mut alice_waiter_2)
            .await
            .expect("coalesced remove+restore must revoke alice")
            .unwrap();
        assert!(!bob_waiter.is_finished());
        bob_waiter.abort();
    }
}
