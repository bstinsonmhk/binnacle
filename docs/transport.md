# Encrypted transport (milestone 5) — design note (DRAFT)

Status: draft for maintainer review. Decisions 76 and the M5 Q&A fix the shape:
**DNS-over-TLS (DoT) is served natively on TCP 853, terminated by Binnacle itself;
DNS-over-HTTPS (DoH) is terminated at Traefik and reaches Binnacle as cleartext
HTTP.** Plain UDP/TCP 53 are unchanged.

## 1. Principle: one pipeline, four doors

The whole point is that encryption is a *door*, not a code path. A request that
arrives over DoT or DoH must go through the exact same `Edge`/`Pipeline` (local
zone → allowlist → blocklist → cache → resolver), the same per-client accounting
(`ClientGroup`, the connection/query slot tables in `src/server/limits.rs`), and
produce the same query-log record as a plain-53 request. The transport layer's
only job is to hand the pipeline **(a) the decoded DNS message and (b) the real
client `IpAddr`**, then write the reply back.

Two facts in the tree already support this:

- `tokio_rustls::TlsAcceptor` + `rustls::ServerConfig` are already pulled in
  (rustls 0.23, ring provider — see `src/block/fetch.rs` and `block/testing.rs`).
  **DoT needs no new dependency and no new crypto library.** The server side is
  rustls, same as our DoT *client* to upstreams.
- `QueryContext` already splits `peer` (socket far end) from `client` (who we
  account and log). Today they are equal; DoH behind Traefik is exactly the case
  the split was built for.

### DoT (native, port 853)
A DoT connection is a TCP connection with a TLS handshake wrapped around it. So
DoT reuses the existing `src/server/tcp.rs` `converse()` loop almost verbatim:
accept → `acceptor.accept(stream)` → run `converse` over the `TlsStream`. The
client address is the TCP peer (real, no proxy in front on 853), so the query log
is correct for free. RFC 7858 / 8310: length-prefixed messages, pipelining and
idle persistence are identical to TCP, which `converse` already does.

### DoH (cleartext, behind Traefik)
Binnacle serves **cleartext** `POST/GET /dns-query` (RFC 8484) on an HTTP port
reachable **only from the configured trusted-proxy range**. TLS is Traefik's.
The real client comes from a forwarded header (`X-Forwarded-For`, last hop =
Traefik). Binnacle must (1) accept the connection only from the trusted range and
(2) trust the header *only* from that range — otherwise any client spoofs its
address and defeats the allowlist and the log. This is the one genuinely
security-sensitive parsing step on the DoH side.

> Note: this is *not* the `/metrics` HTTP listener (loopback, 8080). DoH is a
> separate listener bound to the pod network, so the two are configured and
> firewalled independently.

## 2. Open choices and recommendations

### Certificate delivery & reload
- **Recommend: cert-manager issues a Secret, mounted into the pod** — documented
  prerequisite, same shape as MetalLB. Chart gets `dot.tls.secretName`. Operator-
  provided Secret is the same mount with the issuance left to the operator; we
  support both by just taking a Secret name. Self-signed-at-start is a fallback
  for bench/testing only (clients must pin/ignore), not the default.
- **Reload without restart: match the seed philosophy.** Watch the cert and key
  files (they are projected from the Secret) and swap live. rustls supports this
  cleanly: hold the cert in an `Arc`-swappable resolver
  (`ResolvesServerCert`/`Arc<ArcSwap<CertifiedKey>>`) so in-flight handshakes are
  unaffected and new handshakes pick up the new cert. kubelet updates a projected
  Secret within ~1 min; we debounce and reload like the seed (1–2 min).
- **Maintainer decision flagged:** is cert-manager an acceptable hard prerequisite
  (like MetalLB), or must a bare Secret path be first-class? Recommendation above
  supports both; default docs assume cert-manager.

### TLS policy
- **Recommend TLS 1.3 + 1.2** (1.2 floor). 1.3-only is cleaner but some embedded
  stub resolvers are 1.2-only; `tls12` is already a feature we compile. Revisit as
  1.3-only in a later milestone.
- **Library: rustls (already present). No OpenSSL, no native-tls.**
- **ALPN:** advertise `"dot"` (RFC 7858 §3.2) on 853.
- **Session resumption:** enable (tickets + 1.3 resumption) — real win for stub
  resolvers that reconnect constantly; bounded ticket lifetime. Flag: confirm
  acceptable given the privacy posture (resumption is per-client, not a tracking
  vector across clients).

### Limits for 853 (DoS surface — size against the 256-slot table)
Separate DoT connection budget, **not** shared with the TCP-53 table, so a DoT
flood cannot starve plain TCP and vice-versa. Proposed constants:
- `DOT_CONNECTIONS` ≈ 128 total, `DOT_CONNECTIONS_PER_CLIENT` ≈ 8.
- **Handshake timeout** (new, the key slow-loris defence): ~5 s wall from accept to
  finished handshake; a half-open TLS handshake must hold a slot for no longer.
- **Idle timeout** ~10 s (as TCP today); **per-connection query cap** ~1000 then
  close, to bound work per handshake.
- Count the slot from *accept*, before the handshake, so handshake-floods are
  capped by the same table.

### Metrics & readiness
- `binnacle_dot_handshakes_total{result="ok|failed"}`, `binnacle_dot_connections`
  (gauge), `binnacle_tls_cert_expiry_seconds` (gauge, from the loaded leaf).
- **Readiness:** `/readyz` fails if 853 is enabled but no usable cert is loaded or
  the leaf is expired. A missing/expired cert should take the pod out of rotation,
  not serve handshake errors.

### Chart & acceptance
- DaemonSet: add `containerPort: 853` (TCP), mount the cert Secret, env for the
  cert/key paths and DoH trusted-proxy range. **Add a new 853 entry to the
  Service — do not touch existing 53 entries** (service.yaml's warning: Helm 3
  tells ports apart by number; reusing/renaming drops protocols).
- k8s acceptance: resolve a name over DoT end-to-end against the MetalLB address
  (`kdig +tls` / `getdns`), assert the query log shows the real client address,
  and assert `/readyz` goes NotReady when the cert Secret is removed.

### mTLS / client certificates
**Out of scope for M5.** Note as a future option: a homelab rarely provisions
client certs to every device, and it collides with the allowlist model. Record as
a possible M7+ item (`require client cert` on 853 for a hardened deployment).

## 3. New-development risk

The native TLS listener and its DoS surface are the highest-risk new code in M5
and need a dedicated security review before merge: the handshake-flood path, the
forwarded-header trust boundary on DoH (address spoofing → allowlist/log bypass),
cert hot-reload races, and resumption/ticket handling. Everything downstream of
"decoded message + client IP" is already-reviewed pipeline code and is not
re-litigated here.
