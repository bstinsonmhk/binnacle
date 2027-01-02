# Milestone 6 — Runtime layer and JSON API (DESIGN DRAFT)

Status: **draft, not implemented.** This note proposes the design that the M6 issues
build. It binds to maintainer decisions 77 (static bearer token, one shared access
check, OIDC-ready) and 78 (read status/metrics **and** apply live runtime settings;
Git/seed stays the source of truth; divergence is reported as drift). It reconciles
with the "Planned" entry in [decisions.md](decisions.md): *a change made while running
wins over the seed file even if Git later changes the same record; the difference is
drift.*

Everything here is additive to the M3+M4 base. The real modules it touches are named
inline so the issues are concrete.

---

## 1. The runtime layer

### 1.1 What can change live vs only at restart

The base already swaps the query path atomically: `Pipeline` holds
`arc_swap::ArcSwap<Stages>` and `Pipeline::replace(Stages)` (`src/pipeline/mod.rs`)
installs a new local zone / allowlist / blocklist / private-answers set so that every
query sees either the whole old set or the whole new set. Blocklist content swaps the
same way through `LiveLists`/`Blocklists` (`src/block/live.rs`, `src/block/store.rs`).
`Reloader::apply` (`src/reload.rs`) already rebuilds `Effective` + `Stages` from the
seed and calls `pipeline.replace`. **The runtime layer reuses exactly this seam** — it
is a new, higher-precedence input to the same rebuild, not a new mutation path.

Today only these are hot (seed reload → `pipeline.replace`): blocking response form &
TTL, allow rules, blocklist sources/content, private-answer exceptions, local-zone
records. The cache settings (`CacheConfig`) and resolver toggles (`serve_stale`,
`prefetch`) are **restart-only**: they are baked into `CachingResolver` at build time
(`src/cache/resolver.rs`, `Shared.policy`), and `Reloader::apply` deliberately only
raises `seed_metrics.needs_restart` when they change. The per-client resolution shares
(`MAX_RESOLUTIONS`, `MAX_RESOLUTIONS_PER_CLIENT` in `src/cache/mod.rs`) are compile-time
`const`.

Decision 78 requires cache parameters, per-client shares, and resolver toggles to apply
live. So M6 must make `CachingResolver` carry its policy and resolution limits behind an
`ArcSwap`/atomics and expose a `reconfigure(CacheConfig, Shares)` method that the runtime
layer calls. In-flight resolutions keep the limits they started under; new work sees the
new values. This **supersedes decisions.md's "a change under `resolver` needs a restart
for now"** — that line must be updated when the issue lands (flagged to the coordinator).

| Setting | M6 behaviour | Mechanism |
| --- | --- | --- |
| blocking response form / TTL | live | `pipeline.replace` |
| blocklist enable/disable, allowlist toggle & rules | live | `pipeline.replace` |
| private-answer exceptions | live | `pipeline.replace` |
| cache min/max/negative/failure TTL, max MiB, serve-stale, prefetch | **live (new)** | `CachingResolver::reconfigure` |
| per-client resolution shares | **live (new)** | atomics in `Shared` |
| local-zone records | live via seed only in M6 | `pipeline.replace`; runtime record edits deferred to M7 (see open questions) |
| listen addresses & ports, worker threads, state dir, query-log on/off, instance name, recursion overrides (root hints / trust anchor / upstream port) | restart only | structural; API returns 409 if asked to change |

### 1.2 Applying a change safely while queries are in flight

Every live apply is a rebuild-then-swap, never an in-place edit:

1. The API handler validates the requested override and records it in the `Runtime`
   (see below).
2. `Runtime` recomputes `Effective` with overrides as the top precedence layer, builds a
   fresh `Stages` (via the existing `reload::stages`) and/or a fresh `CacheConfig`+shares.
3. It calls `pipeline.replace(stages)` and/or `caching_resolver.reconfigure(...)`.

No lock is held across a query. The swap is a single atomic pointer store, identical to
the seed-reload path, which is already proven under the stress tests.

### 1.3 The `Runtime` type and precedence

Add `src/runtime/mod.rs` with:

```rust
pub struct Runtime {
    overrides: ArcSwap<Overrides>,   // the active set, highest precedence
    base: ArcSwap<Effective>,        // last seed+flags result, for drift + clear
    pipeline: Arc<Pipeline>,
    answers: CachingResolver,
    metrics: Arc<Metrics>,
    audit: AuditSink,
}
```

`Overrides` is a struct of `Option<T>` per live-changeable setting, plus provenance
(who/when, for audit and status). Precedence becomes **override > flag > variable > seed
> default** — the override layer sits on top of the existing `Effective::new` precedence
(`src/config/effective.rs`), extending the `GivenBy`/`From` enums with an `Override`
variant so the "where did this come from" reporting keeps working.

`Reloader` (`src/reload.rs`) gains a reference to `Runtime`: when the seed changes it
rebuilds the base `Effective`, then **re-applies the active overrides on top** before
`pipeline.replace`. This is what makes a runtime change win over a later Git change to
the same setting (the Planned drift decision), rather than being silently overwritten.

**As built in #98** (`src/runtime/`), where it differs from the sketch above:

- `Runtime` keeps the base configuration, the overrides and the blocklists under one mutex,
  not in an `ArcSwap` each. An override and a seed reload both build all stages under that
  lock and swap them in once, so neither can undo the other. Queries never take the lock.
- An override says what the setting is, and who set it when. There are at most 1,000.
- What can be overridden: the response form and the TTL of blocked names, one allow rule on or
  off, one `private_answers` rule on or off, one configured blocklist on or off (by its label).
  A list that is off is still refreshed, so turning it on again has an effect at once. New
  blocklists cannot be added. Cache settings and shares follow in #100 and #101.
- **An override ends by itself once flags, variables and the seed file say the same without
  it** (issue #98), in the same swap that brings that file into use. The log says so. Setting
  a value that they say already creates no override. So every override is drift.
- If a flag hides the value in the seed file, the override stays, because the setting would
  jump back to the flag otherwise.
- After each new seed file, the log warns about the overrides that still win over it.

### 1.4 Drift model (recommended)

**Recommendation: an override persists and wins over seed reloads until it is explicitly
cleared through the API, or the seed says the same** (not "until the next seed reload"). This matches the Planned
decision verbatim and avoids the trap where a reconcile loop (Flux) silently reverts an
operator's live fix within a minute.

- Drift = the set of settings where the active override differs from what seed+flags
  alone would produce (recomputed on every seed reload and every apply/clear).
- Exposed three ways: the `GET /drift` endpoint (per-setting: name, seed value, active
  value, who/when), a `binnacle_runtime_drift` gauge (count of drifting settings), and a
  `drift` block in `/readyz`-adjacent status. Drift is loud on purpose.
- Overrides are **in-memory only** in M6 (lost on pod restart/reschedule → the pod comes
  back matching seed). This keeps Git/seed authoritative and makes drift self-healing on
  restart; documented as a known limitation (see open questions for persistence).

---

## 2. The JSON API surface

A **separate axum listener on its own port** (proposed `api`, container 8081), bound to
`127.0.0.1` by default like the metrics listener, and in-cluster only. It is **not** the
metrics port and **not** a DNS port. It reuses the hardened listener wrapper
(`LimitedListener`/`LimitedStream` in `src/server/http.rs`) for connection caps and idle
timeouts. All routes under `/api/v1`. All responses `application/json`.

Reads (GET):

| Path | Returns |
| --- | --- |
| `/api/v1/health` | `{status, ready}` (mirrors `/readyz`) |
| `/api/v1/version` | `{version, git_sha, build}` |
| `/api/v1/metrics/summary` | curated JSON (queries by outcome, cache hit rate, in-flight, blocklist sizes) — **not** the Prometheus text; that stays on `/metrics` |
| `/api/v1/config/effective` | the active `Effective`, each setting with value + source |
| `/api/v1/overrides` | active runtime overrides with who/when |
| `/api/v1/drift` | per-setting drift as in §1.4 |

Writes:

| Method + Path | Action |
| --- | --- |
| `PUT /api/v1/overrides/{setting}` | apply/replace one override; body `{value}` |
| `DELETE /api/v1/overrides/{setting}` | clear one override (revert to seed) |
| `DELETE /api/v1/overrides` | clear all overrides |

Conventions: GET is read-only and never changes state; `PUT` is idempotent set; `DELETE`
clears. A request to change a restart-only setting returns **409 Conflict** (not 400): the
field is real but not live-changeable. Validation failures return **422**. Error body is
RFC 9457 problem+json: `{type, title, status, detail, instance}`. No partial applies —
a rejected override changes nothing (same guarantee as a bad seed file).

---

## 3. The access check

### 3.1 Trait (the long-lived contract — M7 web and M8 MCP depend on it)

Add `src/access/mod.rs` (distinct from `src/server/access.rs`, which is the DNS **client
IP** list and is unrelated):

```rust
pub struct Credentials<'a> { pub bearer: Option<&'a str> /* room for cookie/JWT later */ }

pub struct Identity { pub subject: String, pub scopes: Scopes, pub kind: IdentityKind }

#[derive(Clone, Copy)]
pub enum Scope { Read, Write }

pub enum Denied { Unauthenticated, Forbidden }

#[async_trait]
pub trait AccessCheck: Send + Sync + 'static {
    async fn authorize(&self, creds: &Credentials<'_>, needed: Scope)
        -> Result<Identity, Denied>;
}
```

Handlers depend only on `authorize(creds, scope) -> Identity`. They never see how a token
is validated. That is the OIDC seam (§3.4). An axum extractor wraps the trait so each
route declares the scope it needs.

### 3.2 Bearer token from the mounted Secret

`StaticBearer` implements `AccessCheck`. The token is read from a file path (a key from a
mounted Kubernetes Secret, e.g. `/etc/binnacle/api-token/token`), never from an env var
or a flag (flags/env are visible in the pod spec and process list — same reasoning as the
existing recursion flags). Comparison is **constant-time**: `ring::hmac::verify` under a
random key made at each load, so both sides have a fixed length and length is not a side
channel. (`ring::constant_time` is deprecated and promises nothing about side channels.)
The rules for the file are in [reference.md](reference.md#token-for-the-api). Its group may
read it, because Kubernetes gives a Secret to a user other than root only through `fsGroup`,
which adds that permission: `defaultMode: 0400` arrives as `0440`. A loader error means that
the API is not served. A present-but-wrong or absent token → `Unauthenticated`;
a valid token asked for a scope it lacks → `Forbidden`. In M6 one token grants Read+Write
(single `Identity` with a stable `subject` like `static-token` for the audit log).

### 3.3 Reload when the Secret changes

Kubernetes updates a mounted Secret on disk within ~1 minute. `StaticBearer` watches the
token file and reloads it atomically into an `ArcSwap<Hash>`, reusing the seed-file watch
machinery (`src/seed/watch.rs`: read → confirm-stable → swap), so a mid-write file is
never adopted. Token rotation is therefore: update the Secret, no restart. A failed read
keeps the last good token and logs (never logs the value).

### 3.4 HTTP answers and the OIDC seam

`Unauthenticated` → **401** with `WWW-Authenticate: Bearer`. `Forbidden` → **403**. Both
as problem+json. No body distinguishes "no token" from "bad token" beyond the status.

OIDC (decision 77, later milestone) slots in as a second `AccessCheck` impl that validates
a JWT (generic OIDC discovery) and maps claims → `Identity`/`Scopes`. A `Layered` impl can
try bearer then OIDC. Callers do not change: they still call `authorize`. The MCP server
(M8) will refuse the static token from outside the home network (Planned decision); that
is a property of which `AccessCheck` M8 mounts, not of this trait.

---

## 4. Security surface (this is a write API that changes resolver behaviour)

- **Token handling.** From a mounted Secret file only; constant-time compare; never
  logged, never in metrics labels, never in error bodies; redacted in any debug output.
- **Transport.** In-cluster only (§6). TLS is M5's concern (DoT native / DoH via Traefik);
  the API in M6 is plain HTTP reachable only from inside the cluster, gated by
  NetworkPolicy. The API must **never** share a listener or port with DNS or with the
  public metrics scrape.
- **Rate limiting / lockout.** Per-source-IP token bucket on **auth failures** plus a
  global cap, with exponential backoff and a temporary lockout after N consecutive
  failures, so a leaked-token guesser or a confused client cannot hammer. Counts exported.
- **Audit log of every write.** Each apply/clear writes one record: subject (from
  `Identity`), action, setting, old→new value, source IP, timestamp, result. Recommended
  home: a dedicated `audit` table in the existing query-log SQLite DB (`src/querylog/`),
  or a separate audit sink when the query log is off — audit must work even when the query
  log is disabled, and must never contain the token.
- **CSRF / confused deputy (for M7 browser use).** Credentials go in the `Authorization`
  header, never a cookie, so there is no ambient authority to ride. Require
  `Content-Type: application/json` and reject `application/x-www-form-urlencoded` /
  `multipart` on writes, so a cross-site form cannot drive the API. Documented now so M7
  does not retrofit it.
- **What a leaked token lets an attacker do.** Change resolver behaviour: disable
  blocking, add allow rules, widen serve-stale, shrink per-client shares (a DoS lever),
  and read effective config + metrics summary. It does **not** expose the query log, zone
  contents beyond effective config, or any path to DNS clients. Blast radius is "resolver
  policy", which is why writes are audited and the token is rotatable without restart.
- **Why never exposed to DNS clients.** DNS is open to the whole home by IP
  (`src/server/access.rs`); the API changes what DNS does. Putting them on the same
  reachability would let any device on the LAN reconfigure the resolver. The API stays on
  a separate in-cluster port behind NetworkPolicy and bearer auth.

---

## 5. Metrics and observability

Registered through `Metrics::registry_mut()` (same pattern as `SeedMetrics`):

- `binnacle_api_requests_total{route, method, status}`
- `binnacle_api_request_duration_seconds` (histogram, reuse `LATENCY_BUCKETS`)
- `binnacle_api_auth_failures_total{reason}` (`unauthenticated`, `forbidden`, `rate_limited`)
- `binnacle_runtime_override_changes_total{setting, action}` (`apply`/`clear`)
- `binnacle_runtime_overrides` (gauge: active override count)
- `binnacle_runtime_drift` (gauge: drifting setting count)
- `binnacle_api_token_reloads_total{result}`

No label carries the token, the subject, the client IP, or a DNS name (same rule as the
existing metrics module). Every write is also audit-logged (§4) and `tracing`-logged at
info.

---

## 6. Chart wiring (`charts/binnacle-dns`)

The chart deliberately deferred the runtime ConfigMap to M6; the base chart templates the
seed ConfigMap, a headless Service exposing `http:8080`, and a NetworkPolicy that gates
the metrics port by `networkPolicy.metricsFrom`.

- **Runtime ConfigMap** (`templates/runtime.yaml`, new): non-secret API/runtime settings
  (enable switch, bind address, port, rate-limit params). Mounted or passed as env/args
  like the existing config.
- **Token Secret** (`templates/api-secret.yaml`, new, or `existingSecret`): mounted
  read-only at a fixed path; projected volume; `defaultMode: 0400`. Values support
  `api.existingSecret` so operators can manage it with their own tooling (as seed already
  supports `existingConfigMap`).
- **API port & Service.** Add container port `api: 8081` and an `api` port on the headless
  Service. **Never** on the LoadBalancer Service (that is DNS only). Reuse the service's
  "never renumber a port" warning.
- **NetworkPolicy.** Add an `api` ingress rule gated by `networkPolicy.apiFrom` (same
  shape as `metricsFrom`), default empty = nothing reaches the API. DNS stays open; nodes
  still reach `http` for health probes.
- **securityContext.** Keep the base pod/container context (non-root, read-only rootfs,
  dropped caps); the token mount is read-only and owned by the runtime UID.

---

## 7. Proposed issue breakdown (for the coordinator to file)

Dependency-ordered. The shared access check is first because M7 and M8 depend on it.
**[SEC]** marks the issues that most need a security review.

1. **Access-check trait + static bearer loader** **[SEC]** — *done when `AccessCheck`,
   `Credentials`, `Identity`, `Scope`, `Denied` exist, `StaticBearer` loads the token from
   a mounted Secret file, compares it in constant time, and an axum extractor enforces a
   per-route scope.*
2. **Token hot-reload from the Secret** **[SEC]** — *done when rotating the Secret file
   swaps the token with no restart, a half-written file is never adopted, and the value is
   never logged.*
3. **Runtime overrides layer** — *done when a `Runtime` holds an override set, recomputes
   `Effective` with override-top precedence, and drives `pipeline.replace`, with the
   seed `Reloader` re-applying active overrides after a reload.*
4. **Make cache params + resolver toggles live** — *done when `CachingResolver` reconfigures
   cache TTLs/size/serve-stale/prefetch at runtime without a restart and in-flight work is
   unaffected; decisions.md's "resolver needs a restart" line updated.*
5. **Make per-client resolution shares live** — *done when the resolution limits are
   swappable at runtime and the stress tests still pass.*
6. **Drift model + status/metric** — *done when drift is computed on every apply/clear and
   seed reload, persists until cleared, and shows in `/drift`, a gauge, and status.*
7. **JSON API skeleton on its own in-cluster port** **[SEC]** — *done when a separate axum
   listener serves `/api/v1/health` and `/version` with problem+json errors, behind the
   access check, bound in-cluster, not sharing the DNS or metrics port.*
8. **Read endpoints** — *done when `/config/effective`, `/overrides`, `/drift`,
   `/metrics/summary` return the live state.*
9. **Write endpoints wired to the runtime layer** **[SEC]** — *done when PUT/DELETE
   overrides apply/clear live, reject restart-only settings with 409, and never partially
   apply.*
10. **Audit log of every write** **[SEC]** — *done when each apply/clear records
    subject/action/old→new/source/time/result, works with the query log off, and omits the
    token.*
11. **Rate limiting / auth lockout** **[SEC]** — *done when repeated auth failures are
    throttled and locked out per IP with a global cap, and the counts are exported.*
12. **Chart wiring** **[SEC]** — *done when the runtime ConfigMap, token Secret (0400),
    `api` port on the headless Service, `apiFrom` NetworkPolicy (default-deny), and
    securityContext template and `helm lint`/`ci/k8s` pass.*

---

## 8. Open questions for the maintainer (single decisions, with a recommendation)

1. **Override persistence across restart.** In-memory only (restart reverts to seed,
   drift self-heals) vs persisted to the state dir (survives restart). **Recommend
   in-memory only for M6** — keeps Git/seed authoritative and makes restart a clean
   escape hatch.
2. **Live record/zone edits in M6 or deferred to M7.** Decision 78 lists settings and
   toggles; it does not clearly include editing individual local-zone records.
   **Recommend deferring live record edits to M7** (they need per-record drift and more
   validation); M6 does settings + blocking/allow toggles + shares + resolver toggles.
3. **Token model.** Single read+write token now vs multiple named tokens with per-token
   scopes. **Recommend single token for M6**, but keep `Identity.subject`/`Scopes` so
   multi-token is purely additive and the audit log is already meaningful.
4. **API port number & exposure.** **Recommend container `8081` named `api`, on the
   headless Service only, never the LoadBalancer**, default-deny NetworkPolicy — confirm
   the number before the chart's "never renumber a port" rule locks it in.
5. **Drift reporting destination.** `/drift` + metric + status now; the web interface
   (M7) will also show it (Planned decision). **Recommend confirming the metric name
   `binnacle_runtime_drift`** since dashboards will be written against it and the metrics
   module treats label/name changes as decisions, not refactors.
