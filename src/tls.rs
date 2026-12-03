use crate::error::{Result, SymphonyError};
use crate::mtls::SymphonyClientVerifier;
use crate::tarpit::FailureHold;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::ServerConfig;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

/// Key exchange groups for every connection symphony terminates. rustls 0.23 takes the first group in
/// the client's order that appears here: the list decides which groups can be negotiated, not which
/// one wins. X25519MLKEM768 is TLS 1.3 only; P-384 serves clients that offer nothing else.
static KX_GROUPS: &[&dyn SupportedKxGroup] = &[
	kx_group::X25519MLKEM768,
	kx_group::X25519,
	kx_group::SECP256R1,
	kx_group::SECP384R1,
];

/// Every config and verifier names this provider rather than the process default, so tests
/// negotiate what production does.
pub(crate) fn crypto_provider() -> &'static Arc<CryptoProvider> {
	static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
	PROVIDER.get_or_init(|| {
		Arc::new(CryptoProvider {
			kx_groups: KX_GROUPS.to_vec(),
			..aws_lc_rs::default_provider()
		})
	})
}

/// Inputs for building a ServerConfig, used as a deduplication key.
#[derive(Debug)]
pub struct CertSpec {
	pub cert_chain_pem: Vec<u8>,
	/// Automatically zeroed on drop via `Zeroizing`.
	pub private_key_pem: Zeroizing<Vec<u8>>,
}

#[derive(Debug)]
pub struct MtlsSpec {
	pub client_ca_pem: Vec<u8>,
	pub require_client_cert: bool,
	/// How long a client whose certificate fails verification is held instead of alerted. Any hold
	/// moves the chain check out of the handshake (`TlsTermination::deferred`).
	pub failure_hold: FailureHold,
}

impl MtlsSpec {
	fn defers_chain_check(&self) -> bool {
		!self.failure_hold.is_off()
	}
}

/// A route's TLS termination. The config and its deferred check are one value so that nothing can
/// hold a deferring config without the check every connection accepted through it must pass.
#[derive(Clone)]
pub struct TlsTermination {
	pub config: Arc<ServerConfig>,
	/// `Some` exactly when `config`'s verifier defers the chain check.
	pub deferred: Option<Arc<DeferredClientAuth>>,
}

pub struct DeferredClientAuth {
	/// The verifier inside `config`, so the check runs against the roots the handshake used.
	pub verifier: Arc<SymphonyClientVerifier>,
	pub hold: FailureHold,
}

struct CachedConfig {
	config: Arc<ServerConfig>,
	deferring_verifier: Option<Arc<SymphonyClientVerifier>>,
}

/// key: (cert_sha256, mtls_sha256_or_zeros, http2). The mTLS hash covers whether the chain check is
/// deferred, so a session issued without that check can never resume on a config that relies on it.
type CacheKey = ([u8; 32], [u8; 32], bool);

/// Builds and deduplicates Arc<ServerConfig> instances.
/// Routes sharing identical cert + mTLS config share one allocation.
///
/// The cache **outlives a single route-table build** — it is owned by the proxy and threaded
/// through every `build_route_table`. That is load-bearing for TLS session resumption, not just
/// an allocation saving: each `ServerConfig` owns its own session store and ticket keys (see
/// `build_server_config`), so minting a new one for an unchanged cert silently invalidates every
/// outstanding client ticket. Reloads are frequent — a route add/remove or an on-disk cert
/// renewal rebuilds the whole table — so a per-build cache means clients almost never get to
/// resume. Keying on the cert bytes gives exactly the right lifetime: session state survives as
/// long as the cert it was issued under, and rotating a cert retires it.
///
/// `resolveConnection` draws from the same cache. No route table holds those configs, so they
/// live by refcount alone: kept while a connection holds one, dropped by the next build's
/// `clear_used` or by an insert past `evict_at` — whichever comes first.
pub struct TlsConfigCache {
	cache: HashMap<CacheKey, CachedConfig>,
	/// Keys touched since the last `retain_used()` — the mark half of mark-and-sweep.
	used: HashSet<CacheKey>,
	evict_at: usize,
}

/// Floor for `evict_at`: how many configs nothing references (idle resolved-route certs) a proxy
/// that never reloads its route table keeps for resumption. Each one carries a session store
/// preallocated for 1024 entries, so without a bound they accumulate with every distinct cert
/// ever resolved.
const MIN_EVICT_AT: usize = 256;

impl TlsConfigCache {
	pub fn new() -> Self {
		Self {
			cache: HashMap::new(),
			used: HashSet::new(),
			evict_at: MIN_EVICT_AT,
		}
	}

	/// Drop every entry not requested since the previous sweep, retiring rotated-out certs.
	/// Callers run this once they *commit* the table they just built — see `build_route_table`.
	///
	/// `strong_count` is load-bearing, not defensive: the carry-forward branch in
	/// `build_route_table` reuses the previous table's `Arc` without going through `get_or_build`,
	/// so a mid-rotation route is live but unmarked. Because `swap()` precedes the sweep, a
	/// committed table's configs always have `strong_count >= 2` — the refcount, not the mark
	/// set, is what makes this correct.
	pub fn retain_used(&mut self) {
		let used = std::mem::take(&mut self.used);
		self.cache
			.retain(|k, cached| used.contains(k) || Arc::strong_count(&cached.config) > 1);
	}

	/// Discard marks and cache-only configs from a route table that was never committed.
	/// `strong_count == 1` means only the cache holds it, so no live table can lose one here;
	/// without the retain, repeatedly-failing reloads accumulate a config per attempt.
	pub(crate) fn clear_used(&mut self) {
		self.used.clear();
		self.evict_unreferenced();
	}

	/// Drop every config only the cache holds. A route table or a live connection holding one
	/// keeps it, so the cost is one full handshake per returning client of an idle resolved route.
	fn evict_unreferenced(&mut self) {
		self.cache
			.retain(|_, cached| Arc::strong_count(&cached.config) > 1);
		// Doubling keeps the scan amortised O(1) per insert even when referenced configs alone
		// exceed the floor; shrinking keeps it so after a large referenced set drains, since
		// `retain` walks the allocation, not just the live entries.
		self.evict_at = MIN_EVICT_AT.max(self.cache.len() * 2);
		self.cache.shrink_to(self.evict_at);
	}

	#[cfg(test)]
	pub(crate) fn len(&self) -> usize {
		self.cache.len()
	}

	#[cfg(test)]
	pub(crate) fn is_empty(&self) -> bool {
		self.cache.is_empty()
	}

	/// For a route-table build: also marks the key as requested by the table being built.
	pub fn get_or_build(
		&mut self,
		cert: &CertSpec,
		mtls: Option<&MtlsSpec>,
		http2: bool,
	) -> Result<TlsTermination> {
		let (cache_key, termination) = self.lookup_or_build(cert, mtls, http2)?;
		// A hit is exactly as much "still in use" as a miss.
		self.used.insert(cache_key);
		Ok(termination)
	}

	/// For `resolveConnection`: no table will hold the result, so marking it would only add a key
	/// nothing reads before the next build clears it.
	pub fn get_or_build_unmarked(
		&mut self,
		cert: &CertSpec,
		mtls: Option<&MtlsSpec>,
		http2: bool,
	) -> Result<TlsTermination> {
		self.lookup_or_build(cert, mtls, http2)
			.map(|(_, termination)| termination)
	}

	fn lookup_or_build(
		&mut self,
		cert: &CertSpec,
		mtls: Option<&MtlsSpec>,
		http2: bool,
	) -> Result<(CacheKey, TlsTermination)> {
		// Hash both chain and private key so routes sharing a cert but using different
		// keys (e.g. mid-rotation) get distinct ServerConfig allocations.
		let cert_key = sha256(
			&[
				cert.cert_chain_pem.as_slice(),
				cert.private_key_pem.as_slice(),
			]
			.concat(),
		);
		let mtls_key = mtls
			.map(|m| {
				let mut buf = m.client_ca_pem.clone();
				buf.push(m.require_client_cert as u8);
				buf.push(m.defers_chain_check() as u8);
				sha256(&buf)
			})
			.unwrap_or([0u8; 32]);

		let cache_key = (cert_key, mtls_key, http2);
		let termination = |cached: &CachedConfig| TlsTermination {
			config: cached.config.clone(),
			deferred: cached.deferring_verifier.as_ref().map(|verifier| {
				Arc::new(DeferredClientAuth {
					verifier: verifier.clone(),
					hold: mtls.map_or(FailureHold::OFF, |m| m.failure_hold),
				})
			}),
		};
		if let Some(cached) = self.cache.get(&cache_key) {
			return Ok((cache_key, termination(cached)));
		}

		let cached = build_server_config(cert, mtls, http2)?;
		let built = termination(&cached);
		self.cache.insert(cache_key, cached);
		if self.cache.len() > self.evict_at {
			self.evict_unreferenced();
		}
		Ok((cache_key, built))
	}
}

fn build_server_config(
	cert: &CertSpec,
	mtls: Option<&MtlsSpec>,
	http2: bool,
) -> Result<CachedConfig> {
	// Parse certificate chain
	let certs: Vec<_> = {
		let mut reader = std::io::BufReader::new(cert.cert_chain_pem.as_slice());
		rustls_pemfile::certs(&mut reader)
			.collect::<std::result::Result<Vec<_>, _>>()
			.map_err(|e| SymphonyError::Config(format!("invalid cert chain PEM: {e}")))?
	};
	if certs.is_empty() {
		return Err(SymphonyError::Config(
			"cert chain PEM contains no certificates".into(),
		));
	}

	// Parse private key
	let key = {
		let mut reader = std::io::BufReader::new(cert.private_key_pem.as_slice());
		rustls_pemfile::private_key(&mut reader)
			.map_err(|e| SymphonyError::Config(format!("invalid private key PEM: {e}")))?
			.ok_or_else(|| SymphonyError::Config("private key PEM contains no key".into()))?
	};

	let builder = ServerConfig::builder_with_provider(crypto_provider().clone())
		.with_safe_default_protocol_versions()?;
	let mut deferring_verifier = None;
	let mut cfg = if let Some(m) = mtls {
		let verifier = SymphonyClientVerifier::build(
			&m.client_ca_pem,
			m.require_client_cert,
			m.defers_chain_check(),
		)?;
		if m.defers_chain_check() {
			deferring_verifier = Some(verifier.clone());
		}
		builder
			.with_client_cert_verifier(verifier)
			.with_single_cert(certs, key)
			.map_err(SymphonyError::Tls)?
	} else {
		builder
			.with_no_client_auth()
			.with_single_cert(certs, key)
			.map_err(SymphonyError::Tls)?
	};

	// Enable TLS session resumption.
	//
	// rustls defaults to NeverProducesTickets (no TLS 1.3 tickets) and
	// NoServerSessionStorage (no TLS 1.2 session IDs). Without session
	// resumption, every new connection requires a full TLS handshake (~2ms).
	// Clients like Node.js cache session tickets and reuse them, cutting
	// handshake cost to ~0.1ms for resumed sessions.
	//
	// - session_storage: handles TLS 1.2 session ID resumption.
	// - ticketer: handles TLS 1.3 PSK-based session ticket resumption (primary
	//   path for modern clients).
	//
	// Both live *on this ServerConfig*: the cache entries and the ticketer's random keys die
	// with it. Rebuilding a config for an unchanged cert therefore looks like a no-op but
	// invalidates every ticket already handed out — which is why TlsConfigCache is owned by the
	// proxy and survives route-table rebuilds instead of being created per build. Keep them
	// per-config rather than process-global: a ticket minted under one tenant's cert should not
	// be resumable against another tenant's route.
	if http2 {
		cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
	}

	cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(1024);
	cfg.ticketer = aws_lc_rs::Ticketer::new().map_err(SymphonyError::Tls)?;

	Ok(CachedConfig {
		config: Arc::new(cfg),
		deferring_verifier,
	})
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
	use sha2::{Digest, Sha256};
	Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::router::tests::{CERT_A, KEY_A};

	/// The same cert with a distinct comment line: PEM parsing ignores it, the cache key doesn't.
	fn distinct_cert(n: usize) -> CertSpec {
		let mut chain = CERT_A.to_vec();
		chain.extend_from_slice(format!("# {n}\n").as_bytes());
		CertSpec {
			cert_chain_pem: chain,
			private_key_pem: KEY_A.to_vec().into(),
		}
	}

	// Without a reload nothing else evicts, so every distinct cert ever resolved would stay.
	#[test]
	fn unreferenced_configs_are_bounded_without_a_reload() {
		let mut cache = TlsConfigCache::new();
		let held: Vec<_> = (0..4)
			.map(|n| {
				cache
					.get_or_build_unmarked(&distinct_cert(n), None, false)
					.unwrap()
					.config
			})
			.collect();

		for n in 4..MIN_EVICT_AT * 3 {
			drop(
				cache
					.get_or_build_unmarked(&distinct_cert(n), None, false)
					.unwrap(),
			);
			assert!(cache.len() <= MIN_EVICT_AT + 1);
		}
		assert!(
			cache.used.is_empty(),
			"resolutions must not leave marks behind"
		);

		for (n, config) in held.iter().enumerate() {
			assert!(
				Arc::ptr_eq(
					config,
					&cache
						.get_or_build_unmarked(&distinct_cert(n), None, false)
						.unwrap()
						.config
				),
				"a referenced config must survive pressure eviction"
			);
		}
	}

	/// The group a client offering `groups` negotiates with a cached config, as both ends see it.
	async fn negotiated_group(
		version: &'static rustls::SupportedProtocolVersion,
		groups: &[&'static dyn SupportedKxGroup],
	) -> (rustls::NamedGroup, rustls::HandshakeKind) {
		let server = TlsConfigCache::new()
			.get_or_build(
				&CertSpec {
					cert_chain_pem: CERT_A.to_vec(),
					private_key_pem: KEY_A.to_vec().into(),
				},
				None,
				false,
			)
			.unwrap()
			.config;
		let client = crate::proxy_conn::tests::client_config(&[version], groups.to_vec(), &[]);
		let (client_io, server_io) = tokio::io::duplex(64 * 1024);
		let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
		let (server, client) = tokio::join!(
			tokio_rustls::TlsAcceptor::from(server).accept(server_io),
			tokio_rustls::TlsConnector::from(client).connect(name, client_io),
		);
		let (server, client) = (server.unwrap(), client.unwrap());
		let server = server.get_ref().1;
		let group = server.negotiated_key_exchange_group().unwrap().name();
		assert_eq!(
			client
				.get_ref()
				.1
				.negotiated_key_exchange_group()
				.map(|g| g.name()),
			Some(group)
		);
		(group, server.handshake_kind().unwrap())
	}

	#[tokio::test]
	async fn a_client_offering_the_hybrid_group_negotiates_it() {
		use rustls::version::TLS13;
		use rustls::{HandshakeKind, NamedGroup};
		let offers: [&[&dyn SupportedKxGroup]; 2] = [
			&[kx_group::X25519MLKEM768, kx_group::X25519],
			aws_lc_rs::DEFAULT_KX_GROUPS,
		];
		for offer in offers {
			assert_eq!(
				negotiated_group(&TLS13, offer).await,
				(NamedGroup::X25519MLKEM768, HandshakeKind::Full),
				"{offer:?}"
			);
		}
	}

	#[tokio::test]
	async fn a_classical_client_negotiates_its_group() {
		use rustls::version::{TLS12, TLS13};
		use rustls::NamedGroup;
		for version in [&TLS12, &TLS13] {
			for (group, name) in [
				(kx_group::X25519, NamedGroup::X25519),
				(kx_group::SECP256R1, NamedGroup::secp256r1),
				(kx_group::SECP384R1, NamedGroup::secp384r1),
			] {
				assert_eq!(
					negotiated_group(version, &[group]).await,
					(name, rustls::HandshakeKind::Full),
					"{version:?}"
				);
			}
		}
	}

	#[tokio::test]
	async fn tls12_negotiates_the_first_classical_group_offered() {
		assert_eq!(
			negotiated_group(&rustls::version::TLS12, KX_GROUPS).await.0,
			rustls::NamedGroup::X25519
		);
	}

	/// The server list decides membership only: a client that ranks X25519 first gets it.
	#[tokio::test]
	async fn the_client_order_decides_among_shared_groups() {
		assert_eq!(
			negotiated_group(
				&rustls::version::TLS13,
				&[kx_group::X25519, kx_group::X25519MLKEM768]
			)
			.await
			.0,
			rustls::NamedGroup::X25519
		);
	}
}
