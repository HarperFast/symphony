use crate::balancer::SlotHealth;
use crate::failover::Failover;
use crate::ingress::IngressState;
use crate::liveness::{HalfCloseWatch, KeepaliveConfig, Watched};
use crate::metrics::{
	inc_route_blocked, inc_route_error, BlockKind, CountingStream, ErrorKind, GlobalMetrics,
	ListenerMetrics, RouteActiveGuard,
};
use crate::protection::{IpState, ProtectionState};
use crate::router::{
	Destination, ForwardFingerprint, LiveRouteTable, RouteMetricIdentity, RouteProtocol,
	SourceAddressMode,
};
use crate::sni::{self, PeekInfo};
use crate::suspended::SuspendedRegistry;
use crate::tls::TlsTermination;
use crate::upstream::{self, UpstreamStream};
use napi::threadsafe_function::ThreadsafeFunction;
use std::marker::Unpin;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::copy_bidirectional_with_sizes;
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsAcceptor;

/// Default per-direction copy buffer. Matches what `tokio::io::copy_bidirectional` uses
/// internally, so wiring the previously-inert `readBufferSize` through leaves any config that
/// does not set it on exactly the footprint it already had. Do not raise this default: both
/// buffers are held for the whole life of every connection whether or not it is transferring, so
/// the number multiplies straight into per-connection memory (`(client + upstream) × connections`)
/// — across a million mostly-idle MQTT subscribers, 64 KiB per direction instead of 8 KiB is
/// ~107 GiB of buffers that are never read.
///
/// Applies to the plain proxying path. A route that injects HTTP headers takes
/// `http_proxy::proxy_http1_rewriting` instead, which frames with its own fixed buffers.
pub const DEFAULT_COPY_BUFFER_SIZE: usize = 8 * 1024;
/// A zero-length buffer would make the copy loop read into an empty slice, and `Ok(0)` there is
/// indistinguishable from EOF — the connection would close instead of proxying. 512 also keeps a
/// pathological config from turning every byte into its own syscall.
pub const MIN_COPY_BUFFER_SIZE: usize = 512;
/// 1 MiB per direction is already 2 MiB per connection; beyond this a config value is far more
/// likely to be a units mistake than an intent.
pub const MAX_COPY_BUFFER_SIZE: usize = 1024 * 1024;

/// JS event types emitted from connection tasks back to Node.
#[derive(Debug)]
pub enum JsEvent {
	Blocked {
		ip: String,
		reason: String,
		listener: String,
		/// JA3 fingerprint (32-char hex) if parsed; empty string otherwise.
		ja3: String,
		/// JA4 fingerprint if parsed; empty string otherwise.
		ja4: String,
	},
	Suspended {
		id: String,
		sni: String,
		peer_ip: String,
		peer_port: u16,
		listener: String,
	},
	Error {
		message: String,
		listener: String,
	},
	/// A failover route's local upstream went down or came back.
	RouteHealth {
		route: String,
		metrics_group: String,
		up: bool,
	},
}

pub struct ConnContext {
	pub route_table: Arc<LiveRouteTable>,
	pub protection: Option<Arc<ProtectionState>>,
	pub suspended_registry: Arc<SuspendedRegistry>,
	pub global_metrics: Arc<GlobalMetrics>,
	pub listener_metrics: Arc<ListenerMetrics>,
	pub listener_addr: String,
	/// Idle timeout for the bidirectional copy phase. Zero means no timeout.
	pub idle_timeout: Duration,
	/// How long a half-closed connection may carry nothing before it is reclaimed. Zero disables.
	pub half_close_timeout: Duration,
	/// Keepalive schedule armed on this listener's sockets. `None` leaves dead peers undetected.
	pub keepalive: Option<KeepaliveConfig>,
	/// Timeout for establishing upstream connections (TCP connect / UDS connect).
	pub upstream_connect_timeout: Duration,
	/// Copy buffer for the client→upstream direction. See `DEFAULT_COPY_BUFFER_SIZE`.
	pub client_read_buffer_size: usize,
	/// Copy buffer for the upstream→client direction. Split from the client direction because
	/// MQTT is strongly asymmetric: after SUBSCRIBE a client sends almost nothing but PINGREQ,
	/// while the broker carries the whole fan-out.
	pub upstream_read_buffer_size: usize,
	/// `SYMPHONY_TLS_BUFFER_LIMIT` benchmark hook; `None` keeps rustls' default.
	pub tls_buffer_limit: Option<usize>,
	/// `Some` on a failover ingress listener.
	pub ingress: Option<Arc<IngressState>>,
	pub default_max_held: u32,
	/// Closed by `stop()`, which ends every hold.
	pub holds_released: tokio::sync::watch::Receiver<()>,
	pub js_emit: Arc<ThreadsafeFunction<JsEvent>>,
}

impl ConnContext {
	pub(crate) fn handshake_timeout(&self) -> Duration {
		self.protection
			.as_ref()
			.map(|p| p.config.load().tls_handshake_timeout())
			.unwrap_or(Duration::from_secs(10))
	}

	fn max_held_connections(&self) -> u32 {
		self.protection
			.as_ref()
			.and_then(|p| p.config.load().max_held_connections)
			.unwrap_or(self.default_max_held)
	}
}

pub async fn handle(mut stream: TcpStream, mut peer_addr: SocketAddr, ctx: Arc<ConnContext>) {
	// The address the client connected to — the PROXY v2 destination. Captured before the
	// stream is consumed by the TLS handshake.
	let local_addr = stream.local_addr().ok();

	// ── 0. Admission: count this connection from acceptance, for its whole lifetime ────
	// `maxConnections` is enforced at accept() against this same global counter (listener.rs).
	// If we only counted a connection as active *after* peek()/protection::check() returned,
	// the up-to-`REASSEMBLY_TIMEOUT` (5s) peek phase would run uncounted — a flood of slow or
	// invalid (non-TLS, stalled) ClientHellos could hold open far more than maxConnections
	// pending tasks/fds at once. Guard from the top so peek is admission-controlled too.
	ctx.listener_metrics.inc_active();
	ctx.global_metrics.inc_active();
	let mut active_guard = ActiveGuard {
		global: ctx.global_metrics.clone(),
		listener: ctx.listener_metrics.clone(),
		ip_state: None,
	};
	let mut hs_timeout = ctx.handshake_timeout();

	// ── 0b. Failover ingress: the real TCP peer must be trusted before any byte is read, and
	// the client address it asserts replaces it for everything that follows.
	if let Some(ingress) = &ctx.ingress {
		if !ingress.trusts(peer_addr.ip()) {
			ctx.listener_metrics.inc_blocked(BlockKind::UntrustedSource);
			return;
		}
		match crate::ingress::read_proxy_v2(&mut stream, hs_timeout).await {
			Ok(crate::ingress::Header::Proxy(source)) => peer_addr = source,
			Ok(crate::ingress::Header::LoadQuery(names)) => {
				// Boxed: its state would otherwise sit in every connection's future.
				Box::pin(answer_load_query(stream, names, &ctx, hs_timeout)).await;
				return;
			}
			Err(reject) => {
				ctx.listener_metrics.inc_blocked(reject.into());
				return;
			}
		}
	}
	let peer_ip = peer_addr.ip();

	// ── 1. Peek: extract SNI + JA3 ───────────────────────────────────────────
	let peek_info = sni::peek(&stream).await;

	// ── 2. Protection checks ─────────────────────────────────────────────────
	// On Allow, check() returns the Arc<IpState> that incremented the active counter.
	// We hold it on active_guard so it decrements the SAME entry even if eviction removes
	// it from the map between admission and connection close (fix 6).
	if let Some(protection) = &ctx.protection {
		match protection.check(peer_ip, &peek_info) {
			crate::protection::Decision::Block(reason) => {
				ctx.listener_metrics.inc_blocked(BlockKind::from(&reason));
				emit(
					&ctx.js_emit,
					JsEvent::Blocked {
						ip: peer_ip.to_string(),
						reason: reason.as_str().to_string(),
						listener: ctx.listener_addr.clone(),
						ja3: peek_info.ja3.clone(),
						ja4: peek_info.ja4.clone(),
					},
				);
				return; // active_guard drop decrements the active counters it already bumped
			}
			// Allowlisted: active counter was not incremented.
			crate::protection::Decision::AllowBypassed => {}
			crate::protection::Decision::Allow(state) => active_guard.ip_state = Some(state),
		}
	}

	// RAII: decrement counts on scope exit.
	let _active_guard = active_guard;

	// ── 3. Route lookup ───────────────────────────────────────────────────────
	let table = ctx.route_table.0.load();
	let sni_str = peek_info.sni.as_deref();
	let route = match table.resolve_with(sni_str, ctx.ingress.is_none()) {
		Some(r) => r.clone(),
		None => {
			ctx.listener_metrics.inc_error(ErrorKind::NoRoute);
			return; // No route and no default — drop
		}
	};
	let _route_active_guard = RouteActiveGuard::new(route.metric_identity.counters.clone());

	// ── 3b. Source allowlist ──────────────────────────────────────────────────
	// Before the rate limiter, so a refused peer spends none of the route's tokens, and before
	// suspension, so JS never hears of it.
	if route
		.allowed_sources
		.as_ref()
		.is_some_and(|allowed| !allowed.permits(peer_ip))
	{
		inc_route_blocked(
			&ctx.listener_metrics,
			&route.metric_identity.counters,
			BlockKind::SourceNotAllowed,
		);
		return;
	}

	// ── 3c. Per-route rate limit ──────────────────────────────────────────────
	if let Some(rl) = &route.rate_limiter {
		if !rl.try_acquire() {
			inc_route_error(
				&ctx.listener_metrics,
				&route.metric_identity.counters,
				ErrorKind::RouteRateLimited,
			);
			return;
		}
	}

	// ── 3d. Failover, decided before the handshake so the connection can still go to a peer as
	// raw TLS. An ingress connection is never forwarded again: if this node cannot serve it, a
	// close with no bytes sends the forwarding node on to its next peer.
	if let Some(failover) = &route.failover {
		let decision = crate::failover::decide(
			ctx.ingress.is_some(),
			route.suspended,
			failover.locally_down(&route.destination, route.destination_h2.as_ref()),
			failover.drain,
			|| {
				let spill = failover.spill.as_ref()?;
				failover.spill_target(spill, peer_addr)
			},
		);
		match decision {
			crate::failover::Decision::Refuse => {
				inc_route_error(
					&ctx.listener_metrics,
					&route.metric_identity.counters,
					ErrorKind::LocallyDown,
				);
				return;
			}
			crate::failover::Decision::Forward(mode) => {
				// Boxed: its state would otherwise sit in every connection's future.
				let forwarded = Box::pin(crate::failover::forward_to_peers(
					&mut stream,
					&peek_info,
					failover,
					mode,
					hs_timeout,
					peer_addr,
					local_addr,
					&ctx,
					&route.metric_identity,
				))
				.await;
				match forwarded {
					crate::failover::Forwarded::Done(Ok(())) => return,
					crate::failover::Forwarded::Done(Err(kind)) => {
						inc_route_error(
							&ctx.listener_metrics,
							&route.metric_identity.counters,
							kind,
						);
						return;
					}
					crate::failover::Forwarded::ServeLocally(left) => hs_timeout = left,
				}
			}
			crate::failover::Decision::Local => {}
		}
	}
	// A suspended route's destination is whatever `resolveConnection()` returns, not the one this
	// health describes. An ingress connection tracks health but never goes on to a peer.
	let (tcp_health, peers) = match route.failover.as_deref().filter(|_| !route.suspended) {
		Some(failover) => (
			failover.tcp_health.as_deref(),
			ctx.ingress.is_none().then_some(failover),
		),
		None => (None, None),
	};

	// ── 4. Suspended route handling ───────────────────────────────────────────
	let mut effective_route: EffectiveRoute = if route.suspended {
		ctx.global_metrics.inc_suspended();
		let (id, rx) = ctx.suspended_registry.register();

		emit(
			&ctx.js_emit,
			JsEvent::Suspended {
				id: id.to_string(),
				sni: sni_str.unwrap_or("").to_string(),
				peer_ip: peer_ip.to_string(),
				peer_port: peer_addr.port(),
				listener: ctx.listener_addr.clone(),
			},
		);

		let resolved = match timeout(route.suspend_timeout, rx).await {
			Ok(Ok(Some(r))) => r,
			_ => {
				ctx.suspended_registry.remove(id);
				ctx.global_metrics.dec_suspended(false);
				inc_route_error(
					&ctx.listener_metrics,
					&route.metric_identity.counters,
					ErrorKind::SuspendUnresolved,
				);
				return; // Timed out or rejected
			}
		};

		ctx.global_metrics.dec_suspended(true);

		if resolved
			.allowed_sources
			.as_ref()
			.is_some_and(|allowed| !allowed.permits(peer_ip))
		{
			inc_route_blocked(
				&ctx.listener_metrics,
				&route.metric_identity.counters,
				BlockKind::SourceNotAllowed,
			);
			return;
		}

		EffectiveRoute {
			destination: resolved.destination,
			// resolveConnection() supplies a single destination; no h2 split.
			destination_h2: None,
			tls_config: resolved.tls_config,
			terminate_tls: resolved.terminate_tls,
			source_address_mode: resolved.source_address_mode,
			forward_fingerprint: resolved.forward_fingerprint,
			protocol: resolved.protocol,
		}
	} else {
		EffectiveRoute {
			destination: route.destination.clone(),
			destination_h2: route.destination_h2.clone(),
			tls_config: route.tls_config.clone(),
			terminate_tls: route.terminate_tls,
			source_address_mode: route.source_address_mode,
			forward_fingerprint: route.forward_fingerprint,
			protocol: route.protocol,
		}
	};

	// ── 5. TLS handshake ──────────────────────────────────────────────────────
	let sf = SourceForwarding {
		mode: effective_route.source_address_mode,
		fingerprint: effective_route.forward_fingerprint,
		protocol: effective_route.protocol,
		ja3: &peek_info.ja3,
		ja4: &peek_info.ja4,
		sni: sni_str,
		tls: None,
		peer_addr,
		local_addr,
	};
	// One handshake timeout covers the local connect and whatever follows it. The connect timeout
	// is at least the handshake timeout unless a reload raised that, so a connect left to run it out
	// would leave nothing.
	let peers = peers.map(move |failover| (failover, Instant::now() + hs_timeout));
	let upstream_result = if effective_route.terminate_tls {
		if let Some(TlsTermination {
			config: tls_cfg,
			deferred,
		}) = effective_route.tls_config.take()
		{
			let predicted_h2 = predicts_h2(&tls_cfg, peek_info.offers_h2);
			let mut upstream: Option<UpstreamStream> = None;
			// Connected while the hello is unread, so a peer can still take the connection. An
			// incomplete hello can't be forwarded, so connecting early could only lose a connection
			// the handshake-first path would serve. A route requiring a client certificate, or
			// checking it only after the handshake, lets no client reach its upstream before the
			// certificate is verified.
			if let Some(peers) = peers
				.filter(|_| peek_info.complete && !route.requires_client_cert && deferred.is_none())
			{
				upstream = connect_or_forward(
					&mut stream,
					effective_route.destination_for(predicted_h2),
					tcp_health,
					Some(peers),
					hs_timeout,
					&peek_info,
					&sf,
					&ctx,
					&route.metric_identity,
				)
				.await;
				if upstream.is_none() {
					return;
				}
				hs_timeout = peers.1.saturating_duration_since(Instant::now());
			}
			let acceptor = TlsAcceptor::from(tls_cfg);
			let mut accepted = timeout(
				hs_timeout,
				tls_accept(&acceptor, stream, ctx.tls_buffer_limit),
			)
			.await;
			// Before anything else reads the accepted stream: under a deferring verifier this is
			// the client certificate's only verification, resumed sessions included.
			let rejected = match (&accepted, &deferred) {
				(Ok(Ok(tls_stream)), Some(deferred)) => deferred
					.verifier
					.verify_presented(
						tls_stream.get_ref().1.peer_certificates(),
						rustls_pki_types::UnixTime::now(),
					)
					.err()
					.map(|e| {
						tracing::debug!("client certificate rejected for {peer_ip}: {e}");
						let kind = crate::mtls::client_cert_rejection(&e)
							.unwrap_or(ErrorKind::ClientCertUntrusted);
						(kind, deferred.hold)
					}),
				_ => None,
			};
			if let Some((kind, hold)) = rejected {
				inc_route_error(&ctx.listener_metrics, &route.metric_identity.counters, kind);
				// Past the handshake there is no alert left to send. Scanners present no certificate,
				// so a missing one is never held, and neither is anything once the proxy has stopped.
				let holdable = kind != ErrorKind::ClientCertMissing
					&& ctx.holds_released.has_changed().is_ok();
				let slot = holdable
					.then(|| {
						crate::tarpit::HeldSlot::acquire(
							&ctx.global_metrics,
							&ctx.listener_metrics,
							|| ctx.max_held_connections(),
						)
					})
					.flatten();
				if let (Ok(Ok(tls_stream)), Some(slot)) = (accepted, slot) {
					let client = tls_stream.into_inner().0;
					let deadline = Instant::now() + hold.draw();
					let released = ctx.holds_released.clone();
					// A task of its own keeps only what still counts the socket, not this
					// connection's state (its route-table snapshot included).
					let counted = (_active_guard, _route_active_guard, slot);
					tokio::spawn(async move {
						let _counted = counted;
						crate::tarpit::hold_silently(client, deadline, released).await
					});
				}
				return;
			}
			// By reference: binding or passing the stream by value would leave a dead copy of it
			// in the connection's future.
			match &mut accepted {
				Ok(Ok(tls_stream)) => {
					// Route by negotiated protocol: h2 connections go to the route's
					// h2-marked upstreams (e.g. Harper's `-h2.sock` mirror) when present.
					let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
					let destination = effective_route.destination_for(negotiated_h2);
					// Dropped before connecting, so its balancer guard does not weigh on the pick.
					if upstream.as_ref().is_some_and(|connected| {
						!std::ptr::eq(effective_route.destination_for(predicted_h2), destination)
							|| connected.closed()
					}) {
						upstream = None;
					}
					if upstream.is_none() {
						upstream = upstream::connect(
							destination,
							Some(peer_ip),
							ctx.upstream_connect_timeout,
							tcp_health,
						)
						.await
						.map_err(|e| tracing::debug!("upstream connect failed for {peer_ip}: {e}"))
						.ok();
					}
					// Header injection (XFF / X-JA3) never touches an h2 stream: forward()
					// gates it on the route's declared protocol (RouteProtocol::Http) plus
					// the negotiated ALPN, covering static and suspended-route configs alike.
					match &mut upstream {
						Some(upstream) => {
							proxy_via_tls(tls_stream, upstream, sf, &ctx, &route.metric_identity)
								.await
						}
						None => Err(ErrorKind::UpstreamConnect),
					}
				}
				Ok(Err(e)) => {
					tracing::debug!("TLS handshake error from {peer_ip}: {e}");
					inc_route_error(
						&ctx.listener_metrics,
						&route.metric_identity.counters,
						handshake_error_kind(e),
					);
					return;
				}
				Err(_) => {
					tracing::debug!("TLS handshake timeout from {peer_ip}");
					inc_route_error(
						&ctx.listener_metrics,
						&route.metric_identity.counters,
						ErrorKind::TlsHandshake,
					);
					return;
				}
			}
		} else {
			inc_route_error(
				&ctx.listener_metrics,
				&route.metric_identity.counters,
				ErrorKind::TlsMissingCert,
			);
			return;
		}
	} else {
		// Passthrough — proxy raw TCP.
		let Some(mut upstream) = connect_or_forward(
			&mut stream,
			&effective_route.destination,
			tcp_health,
			peers,
			hs_timeout,
			&peek_info,
			&sf,
			&ctx,
			&route.metric_identity,
		)
		.await
		else {
			return;
		};
		proxy_raw(stream, &mut upstream, sf, &ctx, &route.metric_identity).await
	};

	if let Err(kind) = upstream_result {
		inc_route_error(&ctx.listener_metrics, &route.metric_identity.counters, kind);
	}
}

// ── Proxy helpers ─────────────────────────────────────────────────────────────

/// rustls negotiates the first of the server's protocols that the client offered, so h2 when it
/// leads the server's list and is offered. With no server list it negotiates nothing.
fn predicts_h2(config: &rustls::ServerConfig, offers_h2: bool) -> bool {
	offers_h2 && config.alpn_protocols.first().is_some_and(|p| p == b"h2")
}

/// Connect to the local upstream of a connection whose hello is still unread. `None` means the
/// connection is finished and any failure counted: with `peers`, a failed connect sends it to them.
/// `peers` carries the deadline shared with `hs_timeout`, what is left of the handshake timeout.
#[allow(clippy::too_many_arguments)]
async fn connect_or_forward(
	client: &mut TcpStream,
	destination: &Destination,
	tcp_health: Option<&SlotHealth>,
	peers: Option<(&Failover, Instant)>,
	hs_timeout: Duration,
	peek: &PeekInfo,
	sf: &SourceForwarding<'_>,
	ctx: &ConnContext,
	route_metrics: &RouteMetricIdentity,
) -> Option<UpstreamStream> {
	let peer_ip = sf.peer_addr.ip();
	let connect_timeout = match peers {
		Some(_) => ctx.upstream_connect_timeout.min(hs_timeout / 2),
		None => ctx.upstream_connect_timeout,
	};
	match upstream::connect(destination, Some(peer_ip), connect_timeout, tcp_health).await {
		Ok(upstream) => return Some(upstream),
		Err(e) => tracing::debug!("upstream connect failed for {peer_ip}: {e}"),
	}
	// Counted now: a forwarded tunnel can outlast many scrapes.
	inc_route_error(
		&ctx.listener_metrics,
		&route_metrics.counters,
		ErrorKind::UpstreamConnect,
	);
	let (failover, deadline) = peers?;
	// Boxed: its state would otherwise sit in every connection's future.
	let forwarded = Box::pin(crate::failover::forward_to_peers(
		client,
		peek,
		failover,
		crate::failover::ForwardMode::Down,
		deadline.saturating_duration_since(Instant::now()),
		sf.peer_addr,
		sf.local_addr,
		ctx,
		route_metrics,
	))
	.await;
	match forwarded {
		// An exhausted forward is the failure just counted, not a second one.
		crate::failover::Forwarded::Done(Err(ErrorKind::UpstreamConnect))
		| crate::failover::Forwarded::Done(Ok(()))
		| crate::failover::Forwarded::ServeLocally(_) => {}
		crate::failover::Forwarded::Done(Err(kind)) => {
			inc_route_error(&ctx.listener_metrics, &route_metrics.counters, kind)
		}
	}
	None
}

/// tokio-rustls returns the rustls error behind a failed handshake wrapped as `InvalidData`.
fn handshake_error_kind(e: &std::io::Error) -> ErrorKind {
	e.get_ref()
		.and_then(|inner| inner.downcast_ref::<rustls::Error>())
		.and_then(crate::mtls::client_cert_rejection)
		.unwrap_or(ErrorKind::TlsHandshake)
}

fn tls_accept<IO>(
	acceptor: &TlsAcceptor,
	stream: IO,
	buffer_limit: Option<usize>,
) -> tokio_rustls::Accept<IO>
where
	IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
	match buffer_limit {
		Some(limit) => acceptor.accept_with(stream, |conn| conn.set_buffer_limit(Some(limit))),
		None => acceptor.accept(stream),
	}
}

async fn proxy_via_tls(
	client: &mut tokio_rustls::server::TlsStream<TcpStream>,
	upstream: &mut UpstreamStream,
	sf: SourceForwarding<'_>,
	ctx: &ConnContext,
	route_metrics: &RouteMetricIdentity,
) -> std::result::Result<(), ErrorKind> {
	// TLS facts (incl. the verified mTLS client cert chain) forwarded via PROXY v2
	// TLVs; only collected on routes that can carry them.
	let tls_forward = matches!(sf.mode, SourceAddressMode::ProxyProtocolV2)
		.then(|| collect_tls_forward(client.get_ref().1));
	let sf = SourceForwarding {
		tls: tls_forward.as_ref(),
		..sf
	};

	// HTTP-header injection is only valid for a plaintext HTTP/1 upstream: the route must have
	// explicitly declared protocol: 'http' (issue #38 — ALPN alone can't tell a native
	// non-HTTP protocol, which negotiates no ALPN, from an HTTPS client that simply offered
	// none), and the connection must not have negotiated h2 (an h2-negotiated upstream
	// receives binary frames, so text header insertion would corrupt them; this exclusion
	// applies even on a protocol: 'http' route). Read before wrapping — the counter has no
	// view of the TLS session.
	let negotiated_h2 = client.get_ref().1.alpn_protocol() == Some(b"h2".as_ref());
	let l7_http1 = eligible_for_header_rewriting(sf.protocol, negotiated_h2);

	let mut client =
		CountingStream::new(client, &ctx.listener_metrics, Some(&route_metrics.counters));

	match upstream {
		UpstreamStream::Tcp(ref mut up) => forward(&mut client, up, &sf, l7_http1, ctx).await,
		UpstreamStream::Uds { ref mut stream, .. } => {
			forward(&mut client, stream, &sf, l7_http1, ctx).await
		}
	}
}

async fn proxy_raw(
	client: TcpStream,
	upstream: &mut UpstreamStream,
	sf: SourceForwarding<'_>,
	ctx: &ConnContext,
	route_metrics: &RouteMetricIdentity,
) -> std::result::Result<(), ErrorKind> {
	let mut client =
		CountingStream::new(client, &ctx.listener_metrics, Some(&route_metrics.counters));

	// Passthrough forwards raw TLS bytes — never a plaintext HTTP/1 stream, so header injection
	// is disabled (only PROXY protocol carriers apply here).
	match upstream {
		UpstreamStream::Tcp(ref mut up) => forward(&mut client, up, &sf, false, ctx).await,
		UpstreamStream::Uds { ref mut stream, .. } => {
			forward(&mut client, stream, &sf, false, ctx).await
		}
	}
}

/// Write the configured source-address prefix (PROXY v1/v2 header) to the upstream, then copy
/// bidirectionally under the idle timeout. On an HTTP/1 injection route the client→upstream half
/// is the per-request header rewriter (finding fixes: the header read now lives inside the idle
/// timeout, and every request — fragmented, pipelined, or keep-alive — is stripped and rewritten,
/// not just the first read).
///
/// Both halves are wrapped in [`Watched`] so the copy — which returns only once *both* directions
/// have finished — cannot outlive an upstream that has closed. [`crate::liveness`] has which EOF
/// arms that bound and why the other one does not.
async fn forward<C, U>(
	client: &mut C,
	upstream: &mut U,
	sf: &SourceForwarding<'_>,
	l7_http1: bool,
	ctx: &ConnContext,
) -> std::result::Result<(), ErrorKind>
where
	C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
	U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
	// Wrapped even when the bound is disabled, so the half-closed gauge still reports for an
	// operator who turned the reaping off but wants to see the pile. The cost is one relaxed load
	// of a per-connection cache line per read chunk; do not "optimise" it away without also
	// deciding to lose that metric.
	let watch = HalfCloseWatch::new(&ctx.listener_metrics);
	// Pinned here, not inside `body`: moving it into `body` first would store it twice.
	let copy = std::pin::pin!(async {
		write_connection_prefix(upstream, sf).await?;
		let mut client = Watched::client(client, &watch);
		let mut upstream = Watched::upstream(upstream, &watch);
		let rewrites = header_rewrites(sf, l7_http1);
		if rewrites.is_empty() {
			copy_both_ways(
				&mut client,
				&mut upstream,
				ctx.client_read_buffer_size,
				ctx.upstream_read_buffer_size,
			)
			.await
		} else {
			// Boxed: its state would otherwise sit in every connection's future.
			Box::pin(crate::http_proxy::proxy_http1_rewriting(
				&mut client,
				&mut upstream,
				&rewrites,
			))
			.await
		}
	});

	let body = async {
		if ctx.half_close_timeout.is_zero() {
			copy.await.map_err(classify_copy_failure)
		} else {
			tokio::select! {
				result = copy => result.map_err(classify_copy_failure),
				_ = watch.expired(ctx.half_close_timeout) => Err(ErrorKind::HalfClosed),
			}
		}
	};

	// The idle timeout is reported as its own kind rather than inferred from an
	// `io::ErrorKind::TimedOut`, which a peer's kernel-level ETIMEDOUT would also produce.
	if ctx.idle_timeout.is_zero() {
		body.await
	} else {
		match timeout(ctx.idle_timeout, body).await {
			Ok(result) => result,
			Err(_) => Err(ErrorKind::IdleTimeout),
		}
	}
}

async fn answer_load_query(
	mut stream: TcpStream,
	names: Vec<Option<String>>,
	ctx: &ConnContext,
	limit: Duration,
) {
	use tokio::io::AsyncWriteExt;
	ctx.listener_metrics.inc_load_query();
	let answer = {
		let table = ctx.route_table.0.load();
		let now = crate::protection::now_ns();
		let loads: Vec<Option<u32>> = names
			.iter()
			.map(|name| {
				name.as_deref()
					.and_then(|name| table.load_answer(name, now))
			})
			.collect();
		crate::ingress::encode_load_answer(&loads)
	};
	let _ = timeout(limit, async {
		stream.write_all(&answer).await?;
		stream.shutdown().await
	})
	.await;
}

/// Proxy a connection already set up end to end (a failover peer that has answered): no
/// connection prefix, no header rewriting, the same timeouts and liveness bound as any route.
pub(crate) async fn forward_opaque<C, U>(
	client: &mut C,
	upstream: &mut U,
	peer_addr: SocketAddr,
	ctx: &ConnContext,
) -> std::result::Result<(), ErrorKind>
where
	C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
	U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
	let sf = SourceForwarding {
		mode: SourceAddressMode::None,
		fingerprint: ForwardFingerprint::NONE,
		protocol: RouteProtocol::Opaque,
		ja3: "",
		ja4: "",
		sni: None,
		tls: None,
		peer_addr,
		local_addr: None,
	};
	forward(client, upstream, &sf, false, ctx).await
}

/// `TimedOut` here is the kernel of either peer abandoning an unreachable host — keepalive probes
/// or retransmissions exhausted — which is the reap this feature exists to cause, so it gets its
/// own reason instead of disappearing into the general stream-error bucket.
fn classify_copy_failure(e: std::io::Error) -> ErrorKind {
	match e.kind() {
		std::io::ErrorKind::TimedOut => ErrorKind::PeerTimeout,
		_ => ErrorKind::Stream,
	}
}

/// The plain proxying copy. Split out from `forward` so a test can hand it instrumented streams
/// and observe which configured size reached which direction — a swapped mapping here is invisible
/// to a round-trip test, since both directions still deliver every byte.
///
/// `copy_bidirectional_with_sizes` takes `(a, b, a_to_b, b_to_a)`, so with `a` = the client the
/// client buffer sizes reads *from* the client and the upstream buffer sizes the fan-out half.
async fn copy_both_ways<C, U>(
	client: &mut C,
	upstream: &mut U,
	client_read_buffer_size: usize,
	upstream_read_buffer_size: usize,
) -> std::io::Result<()>
where
	C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
	U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
	copy_bidirectional_with_sizes(
		client,
		upstream,
		client_read_buffer_size,
		upstream_read_buffer_size,
	)
	.await
	.map(|_| ())
}

/// Per-connection source-address + fingerprint forwarding parameters. All fields are `Copy`
/// (`ja3`/`ja4` borrow the connection's `PeekInfo`), so the struct is passed by value.
#[derive(Clone, Copy)]
struct SourceForwarding<'a> {
	mode: SourceAddressMode,
	fingerprint: ForwardFingerprint,
	/// The route's declared application protocol — gates HTTP/1 header rewriting.
	protocol: RouteProtocol,
	ja3: &'a str,
	ja4: &'a str,
	/// SNI from the ClientHello, forwarded as PP2_TYPE_AUTHORITY.
	sni: Option<&'a str>,
	/// TLS facts from termination (set by proxy_via_tls on PROXY v2 routes).
	tls: Option<&'a TlsForward>,
	peer_addr: SocketAddr,
	local_addr: Option<SocketAddr>,
}

/// TLS facts captured after termination, forwarded via PROXY v2 TLVs.
struct TlsForward {
	version: Option<&'static str>,
	cipher: Option<String>,
	alpn: Option<Vec<u8>>,
	/// Client certificate chain (DER, leaf first). Non-empty only when the client
	/// presented a certificate that passed verification — in the handshake, or on a route
	/// with `failureHoldMs` in the check `handle` runs before any upstream use — so
	/// presence implies verification.
	client_cert_chain: Vec<Vec<u8>>,
}

/// PP2_TYPE_SSL value: client(1) verify(4 BE) sub-TLVs (version, cipher).
/// Per spec, verify is zero only when the client presented a certificate AND it
/// was successfully verified — cert presence implies verified (see `TlsForward`).
fn build_ssl_tlv(tls: &TlsForward) -> Vec<u8> {
	let has_cert = !tls.client_cert_chain.is_empty();
	let mut ssl: Vec<u8> = Vec::with_capacity(32);
	ssl.push(
		upstream::PP2_CLIENT_SSL
			| if has_cert {
				upstream::PP2_CLIENT_CERT_CONN
			} else {
				0
			},
	);
	ssl.extend_from_slice(&if has_cert { 0u32 } else { 1u32 }.to_be_bytes());
	if let Some(version) = tls.version {
		push_sub_tlv(
			&mut ssl,
			upstream::PP2_SUBTYPE_SSL_VERSION,
			version.as_bytes(),
		);
	}
	if let Some(cipher) = &tls.cipher {
		push_sub_tlv(
			&mut ssl,
			upstream::PP2_SUBTYPE_SSL_CIPHER,
			cipher.as_bytes(),
		);
	}
	ssl
}

fn push_sub_tlv(buf: &mut Vec<u8>, ty: u8, value: &[u8]) {
	buf.push(ty);
	buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
	buf.extend_from_slice(value);
}

fn collect_tls_forward(conn: &rustls::ServerConnection) -> TlsForward {
	TlsForward {
		version: match conn.protocol_version() {
			Some(rustls::ProtocolVersion::TLSv1_3) => Some("TLSv1.3"),
			Some(rustls::ProtocolVersion::TLSv1_2) => Some("TLSv1.2"),
			_ => None,
		},
		cipher: conn
			.negotiated_cipher_suite()
			.map(|s| format!("{:?}", s.suite())),
		alpn: conn.alpn_protocol().map(|p| p.to_vec()),
		client_cert_chain: conn
			.peer_certificates()
			.map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
			.unwrap_or_default(),
	}
}

struct ForwardedFingerprint<'a> {
	pp2_type: u8,
	header_name: &'static str,
	/// "" when the ClientHello wasn't parsed.
	value: &'a str,
}

impl SourceForwarding<'_> {
	/// The selected fingerprints, JA3 before JA4 regardless of configuration order.
	fn forwarded_fingerprints(&self) -> impl Iterator<Item = ForwardedFingerprint<'_>> {
		let ForwardFingerprint { ja3, ja4 } = self.fingerprint;
		[
			ja3.then_some(ForwardedFingerprint {
				pp2_type: upstream::PP2_TYPE_JA3,
				header_name: "X-JA3",
				value: self.ja3,
			}),
			ja4.then_some(ForwardedFingerprint {
				pp2_type: upstream::PP2_TYPE_JA4,
				header_name: "X-JA4",
				value: self.ja4,
			}),
		]
		.into_iter()
		.flatten()
	}
}

/// Write the one-shot connection prefix (PROXY v1/v2 header) the mode calls for. HTTP-header
/// carriers have no prefix — they rewrite the request stream instead (see `header_rewrites`).
async fn write_connection_prefix<U>(
	upstream: &mut U,
	sf: &SourceForwarding<'_>,
) -> std::io::Result<()>
where
	U: tokio::io::AsyncWrite + Unpin,
{
	match sf.mode {
		SourceAddressMode::None | SourceAddressMode::XForwardedFor => Ok(()),
		SourceAddressMode::ProxyProtocol => {
			upstream::write_proxy_v1_header(upstream, sf.peer_addr).await
		}
		SourceAddressMode::ProxyProtocolV2 => {
			let mut tlvs: Vec<(u8, &[u8])> = sf
				.forwarded_fingerprints()
				.map(|fp| (fp.pp2_type, fp.value.as_bytes()))
				.collect();
			if let Some(sni) = sf.sni {
				tlvs.push((upstream::PP2_TYPE_AUTHORITY, sni.as_bytes()));
			}
			// Built outside the branch so the borrow in `tlvs` outlives the write call.
			let ssl_tlv;
			if let Some(tls) = sf.tls {
				if let Some(alpn) = &tls.alpn {
					tlvs.push((upstream::PP2_TYPE_ALPN, alpn));
				}
				ssl_tlv = build_ssl_tlv(tls);
				tlvs.push((upstream::PP2_TYPE_SSL, &ssl_tlv));
				// The v2 header length field is u16: a pathological chain that can't fit
				// is dropped (the SSL TLV still signals a verified cert was presented)
				// rather than failing the connection.
				let chain_len: usize = tls.client_cert_chain.iter().map(|c| 3 + c.len()).sum();
				let tlv_len: usize = tlvs.iter().map(|(_, v)| 3 + v.len()).sum();
				if tlv_len + chain_len + 36 <= u16::MAX as usize
					&& tls
						.client_cert_chain
						.iter()
						.all(|c| c.len() <= u16::MAX as usize)
				{
					for cert in &tls.client_cert_chain {
						tlvs.push((upstream::PP2_TYPE_CLIENT_CERT, cert));
					}
				} else if chain_len > 0 {
					tracing::warn!(
						"client cert chain too large for PROXY v2 header ({chain_len} bytes); omitting chain TLVs"
					);
				}
			}
			upstream::write_proxy_v2_header(upstream, sf.peer_addr, sf.local_addr, &tlvs).await
		}
	}
}

/// Whether header-based forwarding (XFF / X-JA3 / X-JA4) is eligible for this connection: the
/// route must declare `protocol: 'http'` (issue #38 — ALPN alone can't tell a native non-HTTP
/// protocol from an HTTPS client that simply negotiated no ALPN) and the connection must not
/// have negotiated h2 (an h2 stream is binary-framed; text header insertion would corrupt it,
/// so this exclusion applies even on a `protocol: 'http'` route).
fn eligible_for_header_rewriting(protocol: RouteProtocol, negotiated_h2: bool) -> bool {
	protocol == RouteProtocol::Http && !negotiated_h2
}

/// The set of headers symphony owns end-to-end on the client→upstream request stream, applied to
/// every HTTP/1 request. Empty (→ a plain copy, no rewriting) unless the upstream is a plaintext
/// HTTP/1 stream and the mode injects HTTP headers.
///
/// A configured header is *always* stripped from the client's request, even when symphony has no
/// authoritative value to substitute (`value: None`) — a client must never smuggle its own
/// `X-JA3`/`X-JA4`/`X-Forwarded-For` through precisely when we can't replace it. PROXY v2 carries
/// the fingerprint in a TLV, so it adds no header rewrite.
fn header_rewrites(
	sf: &SourceForwarding<'_>,
	l7_http1: bool,
) -> Vec<crate::http_proxy::HeaderRewrite> {
	use crate::http_proxy::HeaderRewrite;
	if !l7_http1 {
		return Vec::new();
	}
	let mut rewrites: Vec<HeaderRewrite> = Vec::new();
	if matches!(sf.mode, SourceAddressMode::XForwardedFor) {
		rewrites.push(HeaderRewrite {
			name: "X-Forwarded-For",
			value: Some(sf.peer_addr.ip().to_string()),
		});
	}
	// Fingerprint headers ride every HTTP-header mode (None/v1/XFF); v2 uses TLVs instead.
	if !matches!(sf.mode, SourceAddressMode::ProxyProtocolV2) {
		rewrites.extend(sf.forwarded_fingerprints().map(|fp| HeaderRewrite {
			name: fp.header_name,
			value: (!fp.value.is_empty()).then(|| fp.value.to_string()),
		}));
	}
	rewrites
}

// ── Helpers ───────────────────────────────────────────────────────────────────

struct EffectiveRoute {
	destination: Destination,
	/// Destination for ALPN-h2 connections, when the route has h2-marked upstreams.
	destination_h2: Option<Destination>,
	tls_config: Option<TlsTermination>,
	terminate_tls: bool,
	source_address_mode: SourceAddressMode,
	forward_fingerprint: ForwardFingerprint,
	protocol: RouteProtocol,
}

impl EffectiveRoute {
	fn destination_for(&self, h2: bool) -> &Destination {
		match &self.destination_h2 {
			Some(dest) if h2 => dest,
			_ => &self.destination,
		}
	}
}

struct ActiveGuard {
	global: Arc<GlobalMetrics>,
	listener: Arc<ListenerMetrics>,
	/// Held Arc<IpState> from check() — decrement always hits the same entry, even if
	/// eviction removed it from the map between admission and connection close.
	/// None for allowlisted connections (active counter was not incremented).
	ip_state: Option<Arc<IpState>>,
}

impl Drop for ActiveGuard {
	fn drop(&mut self) {
		self.global.dec_active();
		self.listener.dec_active();
		if let Some(s) = &self.ip_state {
			s.release();
		}
	}
}

/// Non-blocking: the event is dropped when the JS queue is full, and `false` says so.
pub(crate) fn emit(tsf: &ThreadsafeFunction<JsEvent>, event: JsEvent) -> bool {
	tsf.call(
		Ok(event),
		napi::threadsafe_function::ThreadsafeFunctionCallMode::NonBlocking,
	) == napi::Status::Ok
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use std::io;
	use std::pin::Pin;
	use std::sync::Mutex;
	use std::task::{Context, Poll};
	use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

	/// A stream that records the capacity of every `ReadBuf` the copy loop hands it. The recorded
	/// capacity IS the configured buffer size for that direction, so it distinguishes "the size
	/// reached this half" from "the size was accepted and dropped" — and would catch the two
	/// directions being swapped, which a byte-for-byte round-trip cannot.
	struct CapacityRecorder {
		remaining: usize,
		observed: Arc<Mutex<Vec<usize>>>,
	}

	impl CapacityRecorder {
		fn new(bytes: usize, observed: Arc<Mutex<Vec<usize>>>) -> Self {
			Self {
				remaining: bytes,
				observed,
			}
		}
	}

	impl AsyncRead for CapacityRecorder {
		fn poll_read(
			mut self: Pin<&mut Self>,
			_cx: &mut Context<'_>,
			buf: &mut ReadBuf<'_>,
		) -> Poll<io::Result<()>> {
			self.observed.lock().unwrap().push(buf.remaining());
			let n = self.remaining.min(buf.remaining());
			if n > 0 {
				buf.initialize_unfilled_to(n);
				buf.advance(n);
				self.remaining -= n;
			}
			Poll::Ready(Ok(())) // n == 0 is EOF, which ends this half of the copy
		}
	}

	impl AsyncWrite for CapacityRecorder {
		fn poll_write(
			self: Pin<&mut Self>,
			_cx: &mut Context<'_>,
			buf: &[u8],
		) -> Poll<io::Result<usize>> {
			Poll::Ready(Ok(buf.len()))
		}
		fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			Poll::Ready(Ok(()))
		}
		fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			Poll::Ready(Ok(()))
		}
	}

	async fn observed_read_sizes(client_size: usize, upstream_size: usize) -> (usize, usize) {
		let from_client = Arc::new(Mutex::new(Vec::new()));
		let from_upstream = Arc::new(Mutex::new(Vec::new()));
		let mut client = CapacityRecorder::new(64 * 1024, from_client.clone());
		let mut upstream = CapacityRecorder::new(64 * 1024, from_upstream.clone());
		copy_both_ways(&mut client, &mut upstream, client_size, upstream_size)
			.await
			.unwrap();
		let max_of = |v: &Arc<Mutex<Vec<usize>>>| *v.lock().unwrap().iter().max().unwrap();
		(max_of(&from_client), max_of(&from_upstream))
	}

	fn future_size<A, B, C, F: std::future::Future>(_: &impl FnOnce(A, B, C) -> F) -> usize {
		std::mem::size_of::<F>()
	}

	/// `handle`'s future is held for each connection's whole life. The budget fails if a large,
	/// rarely-taken future is held inline or the TLS stream is stored by value again, and leaves
	/// room for new fields; a small future stored twice can still fit.
	#[test]
	fn the_per_connection_future_stays_within_budget() {
		const BUDGET: usize = 4 * 1024;
		let size = future_size(&handle);
		assert!(
			size <= BUDGET,
			"handle's future is {size} bytes, over the {BUDGET}-byte budget: look for a large \
			 future held inline or a value stored twice (RUSTC_BOOTSTRAP=1 RUSTFLAGS=-Zprint-type-sizes)"
		);
	}

	#[tokio::test]
	async fn each_configured_size_reaches_its_own_direction() {
		// Deliberately asymmetric, and not the default, so a config that is accepted-then-ignored
		// (the regression this PR exists to prevent) fails here rather than passing a round-trip.
		let (from_client, from_upstream) = observed_read_sizes(1024, 4096).await;
		assert_eq!(
			from_client, 1024,
			"client buffer must size reads from the client"
		);
		assert_eq!(
			from_upstream, 4096,
			"upstream buffer must size reads from the upstream"
		);
	}

	#[tokio::test]
	async fn the_directions_are_not_swapped() {
		// Same two values, exchanged: an implementation that transposed them would satisfy the
		// test above's value set while failing here.
		let (from_client, from_upstream) = observed_read_sizes(4096, 1024).await;
		assert_eq!(from_client, 4096);
		assert_eq!(from_upstream, 1024);
	}

	#[derive(Debug)]
	struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

	impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
		fn verify_server_cert(
			&self,
			_: &rustls::pki_types::CertificateDer<'_>,
			_: &[rustls::pki_types::CertificateDer<'_>],
			_: &rustls::pki_types::ServerName<'_>,
			_: &[u8],
			_: rustls::pki_types::UnixTime,
		) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
			Ok(rustls::client::danger::ServerCertVerified::assertion())
		}

		fn verify_tls12_signature(
			&self,
			message: &[u8],
			cert: &rustls::pki_types::CertificateDer<'_>,
			dss: &rustls::DigitallySignedStruct,
		) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
			rustls::crypto::verify_tls12_signature(
				message,
				cert,
				dss,
				&self.0.signature_verification_algorithms,
			)
		}

		fn verify_tls13_signature(
			&self,
			message: &[u8],
			cert: &rustls::pki_types::CertificateDer<'_>,
			dss: &rustls::DigitallySignedStruct,
		) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
			rustls::crypto::verify_tls13_signature(
				message,
				cert,
				dss,
				&self.0.signature_verification_algorithms,
			)
		}

		fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
			self.0.signature_verification_algorithms.supported_schemes()
		}
	}

	/// What a real `Accept` failure is counted as, so a change in how tokio-rustls reports it fails
	/// here rather than quietly moving certificate rejections back into `tls_handshake`.
	async fn handshake_failure_kind(
		client: impl FnOnce(tokio::io::DuplexStream) -> tokio::task::JoinHandle<()>,
	) -> ErrorKind {
		use crate::router::tests::{CERT_A, KEY_A};
		use crate::tls::{CertSpec, MtlsSpec, TlsConfigCache};

		let server_cfg = TlsConfigCache::new()
			.get_or_build(
				&CertSpec {
					cert_chain_pem: CERT_A.to_vec(),
					private_key_pem: zeroize::Zeroizing::new(KEY_A.to_vec()),
				},
				Some(&MtlsSpec {
					client_ca_pem: CERT_A.to_vec(),
					require_client_cert: true,
					failure_hold: crate::tarpit::FailureHold::OFF,
				}),
				false,
			)
			.unwrap()
			.config;
		let (client_io, server_io) = tokio::io::duplex(16 * 1024);
		let client = client(client_io);
		let error = tls_accept(&TlsAcceptor::from(server_cfg), server_io, None)
			.await
			.expect_err("the handshake must fail");
		client.abort();
		handshake_error_kind(&error)
	}

	#[tokio::test]
	async fn a_required_certificate_that_is_missing_is_counted_as_one() {
		let kind = handshake_failure_kind(|io| {
			tokio::spawn(async move {
				let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
				let config = rustls::ClientConfig::builder_with_provider(provider.clone())
					.with_safe_default_protocol_versions()
					.unwrap()
					.dangerous()
					.with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
					.with_no_client_auth();
				let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
				if let Ok(mut tls) = tokio_rustls::TlsConnector::from(Arc::new(config))
					.connect(name, io)
					.await
				{
					let _ = tls.read(&mut [0u8; 64]).await;
				}
			})
		})
		.await;
		assert_eq!(kind, ErrorKind::ClientCertMissing);
	}

	#[tokio::test]
	async fn a_presented_certificate_that_fails_verification_is_counted_as_untrusted() {
		use crate::router::tests::{CERT_A, KEY_A};
		let kind = handshake_failure_kind(|io| {
			tokio::spawn(async move {
				// The trust anchor itself, presented as a client certificate: webpki refuses it.
				let chain = rustls_pemfile::certs(&mut &CERT_A[..])
					.collect::<Result<Vec<_>, _>>()
					.unwrap();
				let key = rustls_pemfile::private_key(&mut &KEY_A[..])
					.unwrap()
					.unwrap();
				let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
				let config = rustls::ClientConfig::builder_with_provider(provider.clone())
					.with_safe_default_protocol_versions()
					.unwrap()
					.dangerous()
					.with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
					.with_client_auth_cert(chain, key)
					.unwrap();
				let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
				if let Ok(mut tls) = tokio_rustls::TlsConnector::from(Arc::new(config))
					.connect(name, io)
					.await
				{
					let _ = tls.read(&mut [0u8; 64]).await;
				}
			})
		})
		.await;
		assert_eq!(kind, ErrorKind::ClientCertUntrusted);
	}

	#[tokio::test]
	async fn any_other_handshake_failure_stays_a_handshake_error() {
		let kind = handshake_failure_kind(|mut io| {
			tokio::spawn(async move {
				let _ = io.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
				let _ = io.read(&mut [0u8; 64]).await;
			})
		})
		.await;
		assert_eq!(kind, ErrorKind::TlsHandshake);
	}

	/// Plaintext the server accepts from one write loop before `Pending`, against a client that
	/// completed the handshake and then never reads: rustls' queue plus the 4 KiB transport.
	async fn accepted_while_client_stalls(buffer_limit: Option<usize>) -> usize {
		use crate::router::tests::{CERT_A, KEY_A};
		use crate::tls::{CertSpec, TlsConfigCache};

		let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
		let cert = CertSpec {
			cert_chain_pem: CERT_A.to_vec(),
			private_key_pem: zeroize::Zeroizing::new(KEY_A.to_vec()),
		};
		let server_cfg = TlsConfigCache::new()
			.get_or_build(&cert, None, false)
			.unwrap()
			.config;
		let client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
			.with_safe_default_protocol_versions()
			.unwrap()
			.dangerous()
			.with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
			.with_no_client_auth();
		let (client_io, server_io) = tokio::io::duplex(4096);
		let acceptor = TlsAcceptor::from(server_cfg);
		let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
		let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
		let (server, client) = tokio::join!(
			tls_accept(&acceptor, server_io, buffer_limit),
			connector.connect(name, client_io),
		);
		let mut server = server.unwrap();
		let _client = client.unwrap();
		let chunk = [0u8; 1024];
		std::future::poll_fn(|cx| {
			let mut accepted = 0;
			loop {
				match Pin::new(&mut server).poll_write(cx, &chunk) {
					Poll::Ready(Ok(n)) => accepted += n,
					Poll::Pending => return Poll::Ready(accepted),
					Poll::Ready(Err(e)) => panic!("write failed: {e}"),
				}
			}
		})
		.await
	}

	#[tokio::test]
	async fn the_tls_buffer_limit_bounds_what_a_stalled_reader_can_queue() {
		let capped = accepted_while_client_stalls(Some(4096)).await;
		let default = accepted_while_client_stalls(None).await;
		assert!(
			capped < 16 * 1024,
			"a 4 KiB limit still accepted {capped} bytes"
		);
		assert!(
			default > 48 * 1024,
			"rustls' 64 KiB default accepted only {default} bytes"
		);
	}

	const H2: &[u8] = b"h2";
	const H1: &[u8] = b"http/1.1";

	fn cert_spec() -> crate::tls::CertSpec {
		use crate::router::tests::{CERT_A, KEY_A};
		crate::tls::CertSpec {
			cert_chain_pem: CERT_A.to_vec(),
			private_key_pem: zeroize::Zeroizing::new(KEY_A.to_vec()),
		}
	}

	pub(crate) fn client_config(
		versions: &[&'static rustls::SupportedProtocolVersion],
		kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
		offer: &[&[u8]],
	) -> Arc<rustls::ClientConfig> {
		let provider = Arc::new(rustls::crypto::CryptoProvider {
			kx_groups,
			..rustls::crypto::aws_lc_rs::default_provider()
		});
		let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
			.with_protocol_versions(versions)
			.unwrap()
			.dangerous()
			.with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
			.with_no_client_auth();
		config.alpn_protocols = offer.iter().map(|p| p.to_vec()).collect();
		Arc::new(config)
	}

	async fn predict_and_negotiate(
		server: Arc<rustls::ServerConfig>,
		client: Arc<rustls::ClientConfig>,
	) -> (bool, bool, rustls::HandshakeKind) {
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let client_io = TcpStream::connect(listener.local_addr().unwrap())
			.await
			.unwrap();
		let (server_io, _) = listener.accept().await.unwrap();
		let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
		let connector = tokio_rustls::TlsConnector::from(client);
		let accepting = async {
			let peek = sni::peek(&server_io).await;
			assert!(peek.complete);
			let predicted = predicts_h2(&server, peek.offers_h2);
			let tls = TlsAcceptor::from(server.clone())
				.accept(server_io)
				.await
				.unwrap();
			(predicted, tls)
		};
		let (client, (predicted, mut tls)) =
			tokio::join!(connector.connect(name, client_io), accepting);
		// A client stores a TLS 1.3 ticket only when it reads what follows the handshake.
		tls.write_all(b"x").await.unwrap();
		tls.flush().await.unwrap();
		client.unwrap().read_exact(&mut [0u8; 1]).await.unwrap();
		let connection = tls.get_ref().1;
		(
			predicted,
			connection.alpn_protocol() == Some(H2),
			connection.handshake_kind().unwrap(),
		)
	}

	fn default_kx() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
		rustls::crypto::aws_lc_rs::default_provider().kx_groups
	}

	#[tokio::test]
	async fn the_prediction_matches_what_rustls_negotiates() {
		use rustls::version::{TLS12, TLS13};
		let offers: [&[&[u8]]; 5] = [&[], &[H2], &[H1], &[H2, H1], &[H1, H2]];
		for http2 in [false, true] {
			let server = crate::tls::TlsConfigCache::new()
				.get_or_build(&cert_spec(), None, http2)
				.unwrap()
				.config;
			for version in [&TLS12, &TLS13] {
				for offer in offers {
					let client = client_config(&[version], default_kx(), offer);
					let (predicted, negotiated, _) =
						predict_and_negotiate(server.clone(), client).await;
					assert_eq!(
						negotiated,
						http2 && offer.contains(&H2),
						"the case itself: http2={http2} offer={offer:?}"
					);
					assert_eq!(
						predicted, negotiated,
						"http2={http2} {version:?} offer={offer:?}"
					);
				}
			}
		}
	}

	#[tokio::test]
	async fn the_prediction_holds_on_a_resumed_session() {
		use rustls::version::{TLS12, TLS13};
		let server = crate::tls::TlsConfigCache::new()
			.get_or_build(&cert_spec(), None, true)
			.unwrap()
			.config;
		for version in [&TLS12, &TLS13] {
			let client = client_config(&[version], default_kx(), &[H1, H2]);
			predict_and_negotiate(server.clone(), client.clone()).await;
			let (predicted, negotiated, kind) = predict_and_negotiate(server.clone(), client).await;
			assert_eq!(kind, rustls::HandshakeKind::Resumed, "{version:?}");
			assert!(predicted && negotiated, "{version:?}");
		}
	}

	/// The hello after a retry repeats the offer. The first hello is the one peeked; rustls reads
	/// ALPN from the second.
	#[tokio::test]
	async fn the_prediction_holds_across_a_hello_retry() {
		use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519};
		let (certs, key) = {
			let spec = cert_spec();
			(
				rustls_pemfile::certs(&mut spec.cert_chain_pem.as_slice())
					.collect::<Result<Vec<_>, _>>()
					.unwrap(),
				rustls_pemfile::private_key(&mut spec.private_key_pem.as_slice())
					.unwrap()
					.unwrap(),
			)
		};
		let mut server =
			rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::CryptoProvider {
				kx_groups: vec![X25519],
				..rustls::crypto::aws_lc_rs::default_provider()
			}))
			.with_safe_default_protocol_versions()
			.unwrap()
			.with_no_client_auth()
			.with_single_cert(certs, key)
			.unwrap();
		server.alpn_protocols = vec![H2.to_vec(), H1.to_vec()];
		// The client's first key share is a group this server lacks, which forces the retry.
		let client = client_config(
			&[&rustls::version::TLS13],
			vec![SECP256R1, X25519],
			&[H1, H2],
		);
		let (predicted, negotiated, kind) = predict_and_negotiate(Arc::new(server), client).await;
		assert_eq!(kind, rustls::HandshakeKind::FullWithHelloRetryRequest);
		assert!(predicted && negotiated);
	}

	// Direct coverage of the runtime gate itself, independent of the construction-time
	// `requires_http_protocol` guard in `proxy.rs` — this is the predicate `proxy_via_tls`
	// evaluates per connection to decide whether the HTTP/1 header rewriter runs at all.

	#[test]
	fn http_protocol_without_h2_is_eligible() {
		assert!(eligible_for_header_rewriting(RouteProtocol::Http, false));
	}

	#[test]
	fn http_protocol_with_negotiated_h2_is_not_eligible() {
		assert!(!eligible_for_header_rewriting(RouteProtocol::Http, true));
	}

	#[test]
	fn opaque_protocol_is_never_eligible_regardless_of_alpn() {
		assert!(!eligible_for_header_rewriting(RouteProtocol::Opaque, false));
		assert!(!eligible_for_header_rewriting(RouteProtocol::Opaque, true));
	}

	const JA3: &str = "0123456789abcdef0123456789abcdef";
	const JA4: &str = "t13d1516h2_8daaf6152771_b186095e22b6";
	const BOTH: ForwardFingerprint = ForwardFingerprint {
		ja3: true,
		ja4: true,
	};

	fn forwarding(
		mode: SourceAddressMode,
		fingerprint: ForwardFingerprint,
		ja3: &'static str,
	) -> SourceForwarding<'static> {
		SourceForwarding {
			mode,
			fingerprint,
			protocol: RouteProtocol::Http,
			ja3,
			ja4: JA4,
			sni: None,
			tls: None,
			peer_addr: "192.0.2.1:4000".parse().unwrap(),
			local_addr: Some("192.0.2.2:443".parse().unwrap()),
		}
	}

	fn rewrite_pairs(sf: &SourceForwarding<'_>) -> Vec<(&'static str, Option<String>)> {
		header_rewrites(sf, true)
			.into_iter()
			.map(|r| (r.name, r.value))
			.collect()
	}

	#[test]
	fn both_fingerprints_become_headers_in_fixed_order() {
		let sf = forwarding(SourceAddressMode::XForwardedFor, BOTH, JA3);
		assert_eq!(
			rewrite_pairs(&sf),
			vec![
				("X-Forwarded-For", Some("192.0.2.1".to_string())),
				("X-JA3", Some(JA3.to_string())),
				("X-JA4", Some(JA4.to_string())),
			]
		);
	}

	#[test]
	fn an_unparsed_fingerprint_still_strips_its_header() {
		// value None = strip the client's copy with nothing to substitute; skipping the entry
		// instead would let a client-supplied X-JA3 through as if symphony had set it.
		let sf = forwarding(SourceAddressMode::None, BOTH, "");
		assert_eq!(
			rewrite_pairs(&sf),
			vec![("X-JA3", None), ("X-JA4", Some(JA4.to_string()))]
		);
	}

	#[test]
	fn proxy_protocol_v2_carries_fingerprints_as_tlvs_not_headers() {
		let sf = forwarding(SourceAddressMode::ProxyProtocolV2, BOTH, JA3);
		assert!(header_rewrites(&sf, true).is_empty());
	}

	#[tokio::test]
	async fn proxy_protocol_v2_emits_one_tlv_per_fingerprint_in_fixed_order() {
		let sf = forwarding(SourceAddressMode::ProxyProtocolV2, BOTH, JA3);
		let mut out: Vec<u8> = Vec::new();
		write_connection_prefix(&mut out, &sf).await.unwrap();
		// 16-byte fixed header + 12-byte IPv4 address block, then TLVs.
		let mut tlvs = Vec::new();
		let mut off = 28;
		while off < out.len() {
			let len = u16::from_be_bytes([out[off + 1], out[off + 2]]) as usize;
			tlvs.push((out[off], out[off + 3..off + 3 + len].to_vec()));
			off += 3 + len;
		}
		assert_eq!(
			tlvs,
			vec![
				(upstream::PP2_TYPE_JA3, JA3.as_bytes().to_vec()),
				(upstream::PP2_TYPE_JA4, JA4.as_bytes().to_vec()),
			]
		);
	}
}
