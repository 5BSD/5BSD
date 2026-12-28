# Agent identity platform: design for AI1-AI4 (DRAFT, revision 2, for the owner)

2026-12-26. Read-only research: nothing here has been built or run. Every claim cites a file:line in a source tree we have, or a URL read today.
"Not checked" means not checked.
Revision 2 adds the owner's direction of 12-26: kernel crypto descriptors for every key we own; a protocol-neutral grant record with
adapters; timed access everywhere; Cedar plus OpenFGA for the whole actor chain; a "Requirements check" section.

---

## One-page summary

**The shape.** There is one **grant record**: subject, actor chain, resource, actions, constraints, not-before/not-after, state, key
reference. It is stored and enforced by our daemons. RFC 8693, Transaction Tokens, SSF/CAEP and any later protocol are **adapters**
that translate to and from it. The core checks the invariants itself (a grant can only be narrowed, depth is limited, revocation
cascades, it cannot outlive its parent), so no adapter can break them. A new standard is a new adapter package, and the core does not change.

**Three of our daemons, and what each holds**
| Daemon | Cell | Core role | Adapters | Signing key (kernel descriptor, Ed25519) |
|---|---|---|---|---|
| **agentidpd** (exists; extended) | identity | **authoritative grant store** (PostgreSQL now; FoundationDB `grant/…` later, per the platform plan) | RFC 8693 token endpoint; SSF receiver (Keycloak, poll); SSF transmitter (poll); the existing provider connector | access tokens and SETs, `alg: EdDSA` |
| **agent-pep** (new; Rust, `cedar-policy` 4.16 crate = the port's version) | gateway | decides each request: Cedar over the whole chain, OpenFGA for each hop, revocation from fleet-revocationd | Envoy/agentgateway ext_authz in; **Txn-Token out** (this replaces the separate `txntokend` of revision 1) | Txn-Tokens, `alg: EdDSA` |
| **credbrokerd** (new; Go) | gateway | credential use is a grant on a third-party resource | RFC 8693 (the gateway half is agentgateway's `oauthTokenExchange`, unchanged) → OpenBao | no tokens; signs its records only |

**Keys** (decision D2, revised). Every key we own is an Ed25519 **crypto descriptor**. The key is made in the kernel by BSDCrypto
(`system.Crypto`, GENERATE_KEY) and is never readable. The worker gets rights SIGN only, with a time-to-live: rotation is by expiry.
Revocation reaches every copy (`cryptodesc_revoke`), and the kernel reports EXPIRE and REVOKE through kqueue (`EVFILT_CRYPTODESC`).
Every verifier of **our** tokens in the platform accepts EdDSA: agentgateway (jwt.rs:402-443), Envoy jwt_authn and so Agent Router
(envoyproxy.io docs), OPA (topdown/tokens.go:277,791), go-jose in our Go daemons, and Keycloak (EdDSA verifier in services/.../crypto).
**ES256/RS256 is needed only where outside systems verify**:
- Entra: RS256 only.
- AWS: RS/ES only.
- The CAEP interoperability profile: RS256 with at least 2048 bits.
- OpenFGA's own OIDC login: RS256 only (internal/authn/oidc/oidc.go:99).

None of those verify tokens we sign today. Entra and AWS see only **SPIRE's** JWT-SVIDs, whose key stays with SPIRE until P-256
descriptors land; Entra needs RSA, which comes last in the kernel plan. OpenFGA is reached without our tokens.
External CAEP-profile receivers are not offered until then. If one is required, it is signed through OpenBao transit RS256 as a
named, configured exception. Never a key file.

**Timed access.** The grant record's `not_before`, `not_after` and time windows are **authoritative**. agent-pep checks them at
decision time in Cedar (`context.now`, datetime/duration extension, on by default in 4.16), and OpenFGA's conditional tuples (CEL
`timestamp`/`duration`) carry the same bounds. Both must allow. Token `exp`, Txn-Token `exp` and `tctx.deadline`, SVID TTL and the
descriptor TTL are **caps that only shorten**. Active revocation (the feed, about 7 s) overrides everything.

**Policy over the chain.** OpenFGA answers "may this hop use this resource now" for **each** hop. Cedar sees the whole chain and the
grant: every hop permitted, every hop live, depth ≤ 4, child within parent, inside the time bounds. `forbid` wins. Cedar is chosen
because the policies can be validated and analysed (`cedar symcc`, the EXPERIMENTAL option of security/cedar, uses cvc5).

**Standards status** (unchanged from revision 1):
- RFC 8693.
- RFC 10092, identity chaining (2026-12).
- draft-ietf-oauth-actor-profile-00 (WG document, 2026-12-18).
- draft-ietf-oauth-transaction-tokens-11 (WG consensus, write-up).
- SSF, CAEP and RISC 1.0 are Final (Sept 2025).
- RFC 9864 (Oct 2025) deprecates the alg name `EdDSA` in favour of `Ed25519`: we emit `EdDSA` until our verifiers accept `Ed25519`, and accept both.

**Order**
0. K0: a small Go and Rust binding for crypto descriptors (none exists; /usr/src has no Go user), plus the grant schema. Both are needed by everything after them.
1. AI4 configuration: OpenBao with JWT auth against SPIRE, the AWS engine, the GitHub plugin (no code).
2. AI1: core plus RFC 8693 adapter in agentidpd.
3. agent-pep with Cedar plus OpenFGA (the decision half of AI2).
4. AI4 credbrokerd.
5. AI2 Txn-Token adapter in agent-pep (after fleet's two-machine test has run once with the OPA version, as a baseline).
6. AI3 SSF adapters.

**Owner decisions**
- **D1.** Accept Keycloak's preview delegation for the first hop (keycloak/REPORT.md, question 1).
- **D2 (revised).** Ed25519 descriptors for all our keys; `EdDSA` JWS; no ES256 or RS256 of ours until P-256 descriptors (and RSA, for the CAEP profile) exist; the OpenBao transit exception only by explicit configuration.
- **D3 (revised).** Txn-Tokens are minted by agent-pep after its Cedar decision; OPA stops signing (it cannot use a descriptor: `io.jwt.encode_sign` takes a private JWK, tokens.go:936).
- **D4.** `act` per actor-profile-00, plus our signed grant claim `gnt` (section 1.3).
- **D5.** No public SSF receiver for Okta.
- **D6.** Use OpenBao, not security/vault (that port's licence is not checked).
- **D7 (new).** Cedar for delegation and chain rules, OpenFGA for relationships; fleet's Rego checks stay for transport and tenant until a later decision.
- **D8 (new).** The feed (CONTRACTS.md 5) gains two item kinds, `grant` and `key`. This changes the contract and needs the coordinator's agreement.

---

## 1. The core: one grant record, adapters around it

### 1.1 Record schema (version 1; JSON Schema shipped in both the Go and the Rust port)
```json
{
  "schema": "5bsd.grant/1",
  "id": "g_01JH…",                       // ULID, made by the core
  "tenant": "acme",
  "parent": "g_01JG…",                   // null for a first-hop grant
  "subject":  {"iss": "https://kc.acme/realms/acme", "sub": "8f1c…", "kind": "person"},
  "actors": [                            // [0] = first actor after the subject … [n-1] = current actor
    {"iss": "spiffe://acme", "sub": "spiffe://acme/agent/planner/session/s-7f3a…", "profile": "ai_agent"},
    {"iss": "spiffe://acme", "sub": "spiffe://acme/agent/coder/session/s-91b2…",   "profile": "ai_agent"}
  ],
  "resource": {"type": "service", "id": "tickets", "audience": ["https://tickets.acme"]},
  "actions":  ["tickets:read", "tickets:comment"],
  "constraints": {                       // only added on derivation, never removed
    "max_depth": 4,
    "windows": [{"days": "mon-fri", "from": "08:00", "to": "18:00", "tz": "Europe/Berlin"}],
    "max_duration_s": 3600,
    "uses": null
  },
  "not_before": "2026-12-26T09:00:00Z",
  "not_after":  "2026-12-26T17:00:00Z",
  "state": "active",                     // active | revoked | expired
  "revoked": null,                       // {"at": "...", "by": "...", "reason": "...", "cause": "g_…|key:…|subject"}
  "key_ref": {"issuer": "https://idp.acme/t/acme", "kid": "<RFC 7638 thumbprint>", "alg": "EdDSA"},
  "cnf": {"spiffe": "spiffe://acme/agent/coder/session/s-91b2…"},   // who may present artefacts of this grant
  "provenance": {"adapter": "rfc8693", "source_jti": "…", "consent": "kc-event:…"},
  "seq": 18233                           // feed number of the last change
}
```
**Invariants, checked only in the core** (Go, agentidpd `internal/grant`):
1. A child has the parent's subject, tenant and resource (or a narrower audience).
2. Its actions are a subset of the parent's. Its constraints are a superset. `not_before` ≥ the parent's, `not_after` ≤ the parent's. `actors` is the parent's plus exactly one.
3. `len(actors)` ≤ the smallest `max_depth` anywhere in the ancestry (default 4). Over the limit is refused, never cut short.
4. A grant whose constraints contain a kind this core does not know is **unusable** (fail closed). Schema versions only add fields.
5. Revocation of a grant, a subject, an actor session or a key revokes every descendant, in one transaction with feed entries.
6. Expiry is a state change, written by the core, with a feed entry, as session ends are today.

### 1.2 Core interface and the adapter boundary
```go
// internal/grant: the only code that writes grants.
type Core interface {
    Create(ctx, Draft) (Grant, error)                  // first hop; Draft carries provenance
    Derive(ctx, parentID string, Narrowing) (Grant, error)
    Check(ctx, Query) (Decision, error)                // used by adapters that answer yes/no (e.g. AuthZEN later)
    Revoke(ctx, Target, Reason) ([]Grant, error)       // Target: grant | subject | actor | key
    Watch(ctx, afterSeq uint64) (<-chan Change, error) // feeds, SSF out
}
type Signer interface {                                // wraps a crypto descriptor; adapters never see a key
    Sign(payload []byte) ([]byte, error)
    KeyRef() KeyRef                                    // issuer, kid, alg
}
// internal/adapter: one package per protocol.
type Adapter interface {
    Name() string                                      // "rfc8693", "txn-token", "ssf-in", "ssf-out", ...
    Routes() []Route                                   // HTTP/gRPC endpoints it serves, or none
    Decode(ctx, Request, Caller) (Op, error)           // protocol request → core operation (Create/Derive/Check/Revoke)
    Encode(ctx, Result, Signer) (Response, error)      // core result → protocol artefact (JWT, SET, JSON)
}
```
`Caller` is built by the core from the verified mTLS SVID (as agentidpd does now). An adapter cannot name a tenant or an actor
that the transport did not prove.

**Worked example: the RFC 8693 adapter.** `Decode`: it verifies `subject_token` against the configured issuers, maps it to its grant
(`gnt.id`, or for a Keycloak token a Create with provenance `keycloak`), and takes the actor from the caller (an `actor_token`, if
sent, must name the same SPIFFE ID). `audience`, `resource` and `scope` become a `Narrowing`. `Encode`: it builds the JWT (`sub`,
`act` nested per actor-profile, `aud`, `exp` = min(not_after, now+300 s), `gnt`) and signs it with the descriptor Signer. Errors map to
`invalid_target`, `invalid_scope` and `invalid_request`.

**Adding a new standard** (for example AuthZEN, which Keycloak 26.8 ships as a module (`authzen/`) and Topaz speaks, AI7; or a later
revision of the actor profile): write `internal/adapter/<name>` with its unit tests, add it to the tenant file's `adapters:` list,
and add a guest table. The core changes only if the standard brings a constraint kind the core lacks. Then the schema gains a field,
and until a core knows it, invariant 4 keeps such grants unusable.

### 1.3 The grant in tokens: `gnt`
Our access tokens and Txn-Tokens carry a signed snapshot, so that agent-pep needs no call to agentidpd for each request:
`gnt = {id, nbf, naf, act:[…actions…], res, win, depth, parent:{id, act, naf}}`. Freshness comes from the feed (D8): `grant`
items revoke snapshots, `key` items revoke everything signed by a kid.

### 1.4 Guest tests: core and adapters
| Allowed | Refused, with its control |
|---|---|
| Derive with fewer actions | Derive with one extra action; wider audience; later `not_after`; removed constraint |
| depth 4 | depth 5 (`invalid_request`, nothing cut short) |
| revoke parent → every descendant is revoked, feed shows each | (control: revoking a sibling leaves the others) |
| grant with known constraints is usable | grant with an unknown constraint kind (written directly to the DB) is refused by Check and by agent-pep |
| RFC 8693 adapter answer equals the core's grant (fields compared) | adapter given an `actor_token` for another SPIFFE ID than the mTLS caller |
| a test-only adapter (`echo`, compiled only for tests) is added by configuration; the core binary is unchanged (hash compared) | the same adapter trying to write a grant bypassing Core (no such API: compile-time test) |

---

## 2. Keys: kernel crypto descriptors

### 2.1 What the kernel gives today (src `dev`, read)
- `cryptodesc_mint_key(…, CRYPTODESC_KEY_ED25519, rights ⊆ SIGN|VERIFY, ttl, public_key[32], &fd)`: the private half stays in the kernel (libcryptodesc.3; sys/sys/cryptodesc.h `cryptodesc_key_create`). Signing is `CIOCCRYPTOSIGN` over the whole message, up to 1 MiB (cryptodev.c:191,1474). That is pure Ed25519, as JWS EdDSA needs (RFC 8037).
- Rights are narrowed with `cryptodesc_restrict`. Descriptors pass by SCM_RIGHTS or the capability plane, and work in capability mode.
- TTL: a kernel timer, then `ESTALE`. BSDCrypto's policy limits the TTL to 86400 s (usr.sbin/BSDCrypto/policy.c:113).
- Revoke reaches every duplicate in every process.
- kqueue `EVFILT_CRYPTODESC`: `NOTE_CRYPTODESC_EXPIRE`, `NOTE_CRYPTODESC_REVOKE` (terminal, `EV_EOF`), `NOTE_CRYPTODESC_RIGHTS`.
- Asymmetric keys are **unnamed**: named keys are symmetric only (libcryptodesc.3, "Named keys"). A key lives as long as some process holds it, so a restart means a new key.
- Only BSDCrypto can mint (its control descriptor comes from Capsule and PID 1, BSDCrypto.8). A client reaches it as `system.Crypto` over a mac_capability channel, with at most 64 workers per label.
- ECDSA P-256 is a pending kernel request (~/5bsd-opencrypto-workload.md, item 1). RSA is last.

### 2.2 Lifecycle for each daemon (agentidpd, agent-pep, credbrokerd; the SSF transmitter is part of agentidpd)
| Step | Who | What |
|---|---|---|
| Create | the daemon's **supervisor** process, the only one with the `system.Crypto` channel | GENERATE_KEY Ed25519, rights SIGN\|VERIFY, TTL = 2R (R = rotation interval; default R = 1 h for agentidpd and agent-pep) |
| Pass | supervisor → network-facing worker | duplicate restricted to **SIGN** only, by SCM_RIGHTS; the worker has no Crypto channel, so it cannot make keys; it is in capability mode |
| Publish | supervisor | kid = RFC 7638 thumbprint of the OKP JWK (`crv: Ed25519`). agentidpd: table `signing_keys(kid, issuer, alg, x, not_before, retire_after, state)`, JWKS served from it, so every daemon serves every key. agent-pep: JWKS on a socket only the service cells' Envoy reads |
| Use | worker | signs only after the key has been published for at least L (L ≥ the longest JWKS cache among verifiers; set Envoy `remote_jwks` and agentgateway refresh ≤ 60 s) |
| Rotate | supervisor at age R | mint the next key → publish → wait L → switch → revoke the old descriptor (it signs no more). Its public key stays published until switch + longest token life + skew |
| Expire | kernel | `NOTE_CRYPTODESC_EXPIRE` on the active key with no successor (Crypto unreachable): stop issuing (503), log; **closed** |
| Revoke | operator → supervisor (root-only unix socket command `revoke-key`) | `cryptodesc_revoke`; both processes get `NOTE_CRYPTODESC_REVOKE`. The core runs `Revoke(key:kid)`: the JWKS drops the kid, a feed item `key` is written, gateways refuse that kid before any JWKS refresh, descendants of grants with that `key_ref` are revoked, and the SSF transmitter sends the event (2.4) |
| Restart | | the old key is gone with the process. Its tokens stay verifiable until `retire_after`, because the public key is in the table. A new key is published before use |

credbrokerd: the same, but its key signs only its records (lineage-append form), not tokens. The GitHub App's RS256 key belongs to
GitHub's scheme and stays inside OpenBao's plugin.

**Not checked:**
- Whether an rc.d service from ports can open a `system.Crypto` channel, or must run as a capability bundle (`.cap`, switchboard). Our daemons are rc.d services today. This decides how K0 is packaged (5bsd-port-capability-bundles.md).
- Signing rate on one descriptor (the opencrypto request, item 4).

**K0, new work:** no Go or Rust user of crypto descriptors exists in /usr/src (searched). A Go package (cgo to libcryptocmp and
libcryptodesc, with the system header `sys/cryptodesc.h`, no copied structs) providing `crypto.Signer`, and a Rust crate (bindgen on
the same header). One port each, shared by the three daemons. Upstreaming to src is to be decided.

### 2.3 Who verifies what, and with which algorithm
| Token | Signed by | Verified by | Algorithm | Evidence |
|---|---|---|---|---|
| our access tokens (AI1) | agentidpd descriptor | agentgateway jwtAuth | EdDSA ✓ | agentgateway src/http/jwt.rs:402-443 (jsonwebtoken 11.1, aws-lc, port's `crypto-aws-lc`) |
| | | Envoy jwt_authn, Agent Router (Envoy) | EdDSA ✓ | Envoy docs, jwt_authn filter: "…PS512, EdDSA" |
| | | OPA (fleet checks) | EdDSA ✓ | opa v1/topdown/tokens.go:277,791 |
| | | agent-pep (Rust jsonwebtoken), credbrokerd (Go go-jose) | EdDSA ✓ | libraries; to prove in guest |
| | | Keycloak, if it ever takes our token (not planned) | EdDSA verifier exists | services/src/main/java/org/keycloak/crypto/EdDSAClientSignatureVerifierProviderFactory.java; exact path not checked |
| Txn-Tokens (AI2) | agent-pep descriptor | service cells' Envoy jwt_authn and OPA | EdDSA ✓ | as above |
| SETs (AI3) | agentidpd descriptor | our receivers | EdDSA ✓ | ours |
| | | outside receivers under the CAEP interoperability profile | **RS256 ≥ 2048 required** | openid-caep-interoperability-profile-1_0, "Event Signatures" |
| JWT-SVIDs | **SPIRE** (not ours) | Entra | **RS256 only** | enterprise-idp/MATRIX.md:9 |
| | | AWS STS | RS256/384/512, ES256/384/512 | AWS IAM docs, "Create an OIDC identity provider" |
| | | Keycloak's SPIFFE provider, Okta, OpenBao | SPIRE's choice (ES256 default; RSA where Entra shares the trust domain) | keycloak/REPORT.md 2 |
| tokens presented **to** OpenFGA | none of ours | OpenFGA OIDC authn | **RS256 only** | openfga v1.23.1 internal/authn/oidc/oidc.go:99. Our daemons reach OpenFGA by a pre-shared key on a unix socket or by mTLS, never with our tokens |

**Until P-256 descriptors land:** nothing of ours needs ES256. SPIRE keeps its own key manager (the opencrypto note: a KeyManager on
`system.Crypto` once P-256 exists; the CA key would be lost at restart, so it needs an upstream authority). Entra-facing trust
domains keep RSA in SPIRE until RSA descriptors exist, which are last in the kernel plan. CAEP-profile receivers outside: **not
offered**, or one named exception signed by OpenBao transit RS256 (the key never in our process; Bao on the signing path for that
stream only). When P-256 lands, ES256 becomes a second key only for a verifier that needs it. None is known inside.

### 2.4 Revoke events wired to SSF
No standard CAEP or RISC event means "this issuer key is revoked".
- **Inside:** the feed item `{"kind":"key","issuer":…,"kid":…,"revoked_at":…}` is the authority (D8).
- **Outside:** the transmitter sends a private event type `https://schemas.5bsd.org/secevent/key-revoked` (SSF allows extension types), plus CAEP `session-revoked` for each live session whose grants were cascaded.
- Receivers that know neither still drop the kid at their next JWKS fetch.

### 2.5 Guest tests: keys
| Allowed | Refused, with its control |
|---|---|
| worker signs; JWKS has the kid; agentgateway, Envoy and OPA accept the token | worker tries GENERATE_KEY (no channel) → refused; tries `restrict` to add VERIFY → EACCES |
| rotation: tokens of old and new kid both accepted until `retire_after` | old kid after `retire_after` → refused |
| descriptor TTL reached with a successor → seamless | TTL reached with Crypto stopped → issuing stops (503), not a fallback key |
| `revoke-key` → `NOTE_CRYPTODESC_REVOKE` seen by both processes | a token of the revoked kid at the gateway within one feed poll, before any JWKS refresh → refused |
| restart → new kid published before first use | a token signed before restart still verifies (public key kept) — control for "restart does not revoke" |
| no interface returns the private key | (procstat shows a `crypto` descriptor, not a file; key file search on disk finds nothing) |
| Ed25519 signature checked by OpenSSL and Go on the host side of the test | a flipped bit → refused by every verifier |

---

## 3. Timed access everywhere

| Layer | Time mechanism | Role |
|---|---|---|
| **Grant record** (agentidpd) | `not_before`, `not_after`, `windows`, `max_duration_s`; expiry written by the core | **authoritative** |
| **agent-pep, Cedar** | `context.now` (gateway clock, NTP required) against `gnt` bounds; `datetime`/`duration`, `<`/`<=` on them, `.toTime()` (UTC time of day), `.offset()`, `.durationSince()`; default feature in 4.16 (cedar-policy/Cargo.toml:40; evaluator.rs:3385-3440) | **authoritative decision point** at each request |
| **OpenFGA conditional tuples** | CEL condition with `timestamp`/`duration` parameters (openfga v1.23.1 internal/condition/types/converters.go:89-103); `current_time` sent by agent-pep | relationship projection written by the core with the same bounds. Both must allow |
| **OPA** (fleet's existing Rego) | `time.now_ns`, `time.parse_rfc3339_ns` | only for the checks that stay in Rego; no grant times |
| **Token `exp`** | ≤ min(grant `not_after`, now + 300 s) | cap; cannot extend a grant |
| **Txn-Token** | `exp` ≤ 60 s, `tctx.deadline` ≤ 300 s | cap |
| **SVID TTL** (SPIRE) | ≤ 1 h for sessions | cap on transport identity |
| **Descriptor TTL** | 2R | bounds how long a *key* can sign; says nothing about access |
| **Revocation feed** | ≈ 7 s, 30 s when cut off → refuse all | **overrides all** |

Time windows in a local zone are converted by the core into UTC `windows_utc` (pairs of durations since midnight UTC, split at
midnight and at daylight-saving changes, recomputed daily). Cedar's `.toTime()` is UTC (datetime.rs `to_time`).
Clock skew budget: 5 s at agent-pep (keycloak/REPORT.md advises ≈5 s for Envoy too).

### Guest tests: time
| Allowed | Refused, with its control |
|---|---|
| request at `not_after` − 5 s | request at `not_after` + 1 s, token still unexpired (grant bound wins over `exp`) |
| inside window 08:00-18:00 local | 18:00:01 local; on a Saturday; across a DST change (fake clock in the guest) |
| OpenFGA tuple with `grant_duration: 8h` allows within 8 h | after 8 h while Cedar would allow → refused (both must allow) |
| Cedar allows, OpenFGA allows | Cedar forbids on time while OpenFGA allows → refused |
| grant expires → feed has `grant` item, state `expired` | a token of that grant at any gateway after the feed poll |
| gateway clock within 5 s | gateway clock 60 s ahead → tokens refused as not yet valid (control for the skew budget) |

---

## 4. Policy over the whole chain: Cedar plus OpenFGA at the gateway

### 4.1 How they combine (agent-pep, for each request)
Envoy jwt_authn (or agentgateway jwtAuth) checks signature, issuer, audience and `exp`. fleet's OPA checks transport and tenant.
Then **agent-pep** (ext_authz):
1. Reads the verified claims and the peer SVID. The outermost actor must be the SVID's session.
2. **OpenFGA BatchCheck**, one check per hop: `agent:<hop> invoker resource:<r>` with `current_time = now`, plus `agent:<hop-1> can_delegate_to agent:<hop>` for each link. The yes answers give the set `permittedHops`.
3. **fleet-revocationd** (unix socket): for each hop's session and for the grant and kid, is it live, and how fresh is that knowledge? This gives `liveHops`. If the knowledge is stale, every request is refused (TOPOLOGY 7a).
4. **Cedar** `is_authorized` with entities (Session, Agent, Person, Resource) and the context below. `forbid` wins; no `permit` means deny.
5. On allow: the Txn-Token adapter mints (section AI2). On deny: 403 and the reasons (policy ids) in the access log.

OpenFGA is good at relationships (who may delegate to whom, who may use what) and at conditions that look at one tuple. Cedar is good
at rules over the whole request: sets, depth, comparisons between grant and parent, time. Policies are validated against a schema
(`cedar validate`) and can be analysed (`cedar symcc`). **Not checked:** whether symcc in 4.16 covers the datetime extension. If it
does not, the time policies get unit tests only.

### 4.2 Cedar schema (excerpt)
```cedar
namespace Agent {
  entity Person;
  entity Agent;
  entity Session in [Agent];
  entity Resource;
  type Grant = { id: String, actions: Set<String>, notBefore: datetime, notAfter: datetime,
                 windowStart?: duration, windowEnd?: duration };
  action "invoke" appliesTo {
    principal: Session, resource: Resource,
    context: { now: datetime, op: String, subject: Person,
               chain: Set<Session>, depth: Long,
               grant: Grant, parent?: Grant,
               permittedHops: Set<Session>, liveHops: Set<Session> }
  };
}
```

### 4.3 Example policies
```cedar
// (a) An agent acts for a person until a time, only for granted operations.
@id("act-for-person-until")
permit (principal, action == Agent::Action::"invoke", resource)
when {
  context.chain.contains(principal) &&
  context.grant.actions.contains(context.op) &&
  context.now >= context.grant.notBefore &&
  context.now <  context.grant.notAfter
};

// (a') ...and only inside the grant's daily window, when it has one (UTC, converted by the core).
@id("window")
forbid (principal, action, resource)
when {
  context.grant has windowStart && context.grant has windowEnd &&
  (context.now.toTime() < context.grant.windowStart ||
   context.now.toTime() >= context.grant.windowEnd)
};

// (b) A sub-agent may act only within its parent's grant (also enforced by the core at derivation).
@id("child-within-parent")
forbid (principal, action, resource)
when {
  context has parent &&
  !(context.parent.actions.containsAll(context.grant.actions) &&
    context.grant.notAfter <= context.parent.notAfter &&
    context.grant.notBefore >= context.parent.notBefore)
};

// (c) Every hop must be permitted for this resource now (OpenFGA, per hop), and the depth limited.
@id("every-hop-permitted")
forbid (principal, action, resource)
unless { context.permittedHops.containsAll(context.chain) };

@id("depth")
forbid (principal, action, resource) when { context.depth > 4 };

// (d) Deny if any hop is revoked or not known to be live.
@id("any-hop-revoked")
forbid (principal, action, resource)
unless { context.liveHops.containsAll(context.chain) };
```
Cedar has no quantifier over a set, so "every hop" is written as `containsAll` against a set built from facts: OpenFGA's answers
and the feed's state, one entry per hop. agent-pep supplies facts, never the verdict. A missing fact means the hop is not in the
set, so the request is denied.

OpenFGA model (excerpt):
```
model
  schema 1.1
type user
type agent
  relations
    define can_delegate_to: [agent with within_time]
type resource
  relations
    define invoker: [agent with within_time]
condition within_time(current_time: timestamp, grant_time: timestamp, grant_duration: duration) {
  current_time >= grant_time && current_time < grant_time + grant_duration
}
```
The core writes these tuples, with `grant_time` and `grant_duration` taken from the grant, and deletes them on revocation. They are a
projection: when the feed or Cedar disagrees with them, the request is refused.

### 4.4 Guest tests: chain policy (cedar-agent not needed; agent-pep embeds the crate)
| Allowed | Refused, with its control |
|---|---|
| P → planner → coder, both hops permitted, both live, depth 2 | coder hop not `invoker` of tickets in OpenFGA |
| planner `can_delegate_to` coder | link missing (coder started by planner without that relation) |
| depth 4 | depth 5 (also refused by the core; this test bypasses the core with a hand-signed token from the test key) |
| child actions ⊆ parent | child with an extra action (hand-signed) → `child-within-parent` |
| all hops live | middle hop's session ended → `any-hop-revoked` within one poll; outermost ended; feed stale → all refused |
| principal = outermost actor | SVID of the middle hop presenting the chain → refused |
| `cedar validate` of the shipped policies against the schema passes | a policy using an undeclared attribute → validation fails at build (control) |
| symcc (EXPERIMENTAL build): "no permit with depth > 4" proven | (control: remove the `depth` policy → counterexample found) |

---

## AI1. Token exchange for agents acting for people (adapter `rfc8693` in agentidpd)

**Standards.** RFC 8693. draft-ietf-oauth-actor-profile-00: `act` objects carry `sub` and `iss`; `may_act` is never the source of
identity and is not copied out; a depth limit is required; nothing is cut short. RFC 10092 for crossing domains (not built).
draft-ietf-oauth-spiffe-client-auth-03 defines SVIDs as client authentication, not as exchange tokens.

**Keycloak 26.8** (source 26.8.2 read; port 26.8.4 not diffed):
- It does the first hop as a preview (Profile.java:90,94).
- It narrows the audience. It has no `resource` parameter.
- It takes no SVID as `actor_token` (TokenExchangeDelegationProvider.java:86-91).
- It cannot chain: no `may_act` in the output, and tokens carrying `act` are refused without an actor token (:209-213; adoc).
- It sets no `act.iss`, and cannot revoke one delegated access token.

**agentidpd today:** provider tokens (Okta ID-JAG, Entra OBO), sessions, records, the feed (core.go:250-295). No OAuth endpoint for our own resources.

**Design.**
- Keycloak's delegated token (or a provider path) becomes a first-hop grant: Create, with provenance `keycloak` and the consent event.
- `POST /t/<tenant>/oauth2/token` is the token-exchange adapter. Its rules: the actor is the caller's SVID, and must be a session the launcher registered with the parent session as parent. Both sessions are live. Narrowing only. Depth ≤ 4. `exp` ≤ min(grant, 300 s). The record is written before the answer. Signing is the descriptor (section 2).
- Output: `sub` = person; `act` = {sub: session SPIFFE ID, iss: trust domain, sub_profile: "service ai_agent", act: …}; `aud`; `gnt`.

**Guest test:**
| Allowed | Refused, with its control |
|---|---|
| child S2 (parent S1, same person) exchanges → narrower audience, nested `act` | no parent / another parent / another person / another tenant |
| subset audience and scope | one extra audience (`invalid_target`) or scope (`invalid_scope`) |
| JWT-SVID actor_token equal to mTLS identity | another session's SVID; wrong `aud`; expired |
| subject from the Keycloak realm | unknown issuer; tampered; person's own token without `act` |
| S1 live | S1 ended → refused; parent token expired → refused |
| Keycloak probe: delegated token exchanged again at Keycloak | refused (KNOWN-LIMIT, documents the fact) |

---

## AI2. Transaction tokens (adapter `txn-token` in agent-pep)

**Status.** draft-ietf-oauth-transaction-tokens-11 (2026-07-30), WG consensus, write-up pending.
- Required claims: `txn`, `sub`, `aud` (the trust domain). Recommended: `tctx`, `rctx`. `purp` became `scope` in -06.
- Not replay-proof (13.1).
- Replacement may narrow, never widen, and never changes `txn`/`sub`/`aud` (13.15).
- The agent extension (draft-araut-…-03) is an individual draft; we do not adopt `agentic_ctx` (D4).

**Design** (fleet TOPOLOGY 4-5 kept: mTLS proves the sender, the Txn-Token says for whom; `next_wl` and `tctx.deadline` are ours):
- agent-pep mints **after** its Cedar decision. It sets `Txn-Token` and removes `Authorization`. `act` and `gnt` are copied from the access token, and `tctx` is fixed for the transaction.
- Replacement endpoint (RFC 8693, `requested_token_type=urn:ietf:params:oauth:token-type:txn_token`), with mTLS caller authentication: same `txn`/`sub`/`aud`, `act` gains the calling service, a replacement count with a limit, `exp` ≤ `tctx.deadline`, and a Cedar check again with the extended chain.
- Signing: agent-pep's descriptor. Services verify with Envoy jwt_authn (EdDSA) and OPA, unchanged.
- tokenetes (Apache-2.0, Go, last push 2026-10-29, deployment under `kubernetes/`) was reviewed by README only. Since the decision and the minting now sit together in agent-pep, it is not planned.

**Guest test:**
| Allowed | Refused, with its control |
|---|---|
| gateway mints T1 after an allow | Cedar deny → no token; S ended → none |
| T1 presented by the `next_wl` service | by another service (replay) |
| replacement, same `txn`, narrower scope | wider scope; changed `sub`/`txn`/`aud`; expired T1; over the replacement limit; Cedar deny on the extended chain |
| T1 inside tenant A | at tenant B |
| client-sent `Txn-Token` dropped at the gateway | (control: the minted one is present downstream) |
| agent-pep down → refused (closed) | (control: up → allowed) |

---

## AI3. Shared Signals: adapters `ssf-in` and `ssf-out` in agentidpd

**Status.** SSF 1.0, CAEP 1.0 and RISC 1.0 are Final (Sept 2025). Push is RFC 8935, poll RFC 8936.

**Roles.**
- **Keycloak** is a transmitter (experimental `ssf`, Profile.java:181): CAEP session-revoked and credential-change; RISC account-disabled, -enabled and -purged; push and poll. agentidpd **polls** it, so no inbound port is opened. An event becomes a core `Revoke` (subject) or a hint to re-check state. An ordinary logout does not end agents (CONTRACTS.md 5).
- **Okta** pushes only to a public address: not used (D5). **Entra**: none.
- **agentidpd `ssf-out`** delivers core `Change`s by **poll**, push only to allow-listed receivers. Mappings:
  - session or grant end → CAEP session-revoked, with a complex subject (session URI plus user `iss`/`sub`);
  - agent disabled → RISC account-disabled;
  - key revoked → the private event (2.4).
- SETs are signed with the descriptor (EdDSA). For CAEP-profile receivers outside, see section 2.3.
- **Gateways are unchanged**: they read the feed through fleet-revocationd.

**Libraries.** caep.dev (MIT, Go, `secevent` + `ssfreceiver`, last push 2026-07-27): review it against the Final spec, then decide.
i2goSignals (Apache-2.0) needs MongoDB and is "not yet ready for production": no.

**Guest test:**
| Allowed | Refused or no effect, with its control |
|---|---|
| Keycloak disables P → polled SET → P's grants revoked → gateway refuses within one poll | unknown signing key; another realm; replayed `jti`; `iat` far in the future |
| credential-change → new exchanges refused | plain logout → agents continue (control: disable ends them) |
| Keycloak stream down → state check still ends a disabled P | (control: nothing disabled → nothing ends) |
| receiver polls our stream, gets session-revoked for an ended session, EdDSA verifies | unauthenticated poll; other tenant's stream; ack of unknown `jti` |
| push to allow-listed receiver | push to an address not listed (also loopback and link-local: SSRF control) |

---

## AI4. Credential brokering

**Level 1, configuration** (after S3):
- OpenBao 2.6.2 (MPL-2.0). JWT auth against SPIRE's keys (`bound_subject`, `bound_audiences`), or cert auth with X.509-SVIDs. OpenBao has no SPIFFE method; Vault's is Enterprise.
- Engines: AWS (STS assume-role), GCP, Azure, database, PKI, SSH.
- GitHub: martinbaillie/vault-plugin-secrets-github (Apache-2.0, last push 2026-12-19; installation tokens narrowed to repositories and permissions, 1 h). **Not checked** in OpenBao.
- Slack: KV plus Slack's token rotation, kept in Bao.
- agentgateway `backendAuth` (aws, gcp, azure, key) is per backend, not per agent.

**Level 2, credbrokerd** (gateway cell): an RFC 8693 adapter. agentgateway's `oauthTokenExchange` sends the agent's token with
`audience`/`resource`/`scope`.
- The request is a **grant check** on a third-party resource: core grant via `gnt`, Cedar/OpenFGA through agent-pep's library, and the feed.
- credbrokerd then reads Bao with its own SVID, one Bao role per target, narrowest scope, TTL ≤ the grant's remaining time where the target allows it.
- It records session, agent, person, target, lease and `hashed_token`, signed with its descriptor. On grant or session end it revokes the leases.
- The third-party credentials stay out of the identity cell.

**Guest test:**
| Allowed | Refused, with its control |
|---|---|
| X for P → repo R, backend sees a fresh narrowed token | repo R2 not granted; P not permitted; grant expired (time); session ended → refused **and the gateway's cached token not reused** |
| AWS via Bao, ≤ 15 min, read-only bucket B | write to B; bucket C; after TTL |
| agent's environment and files hold no third-party secret | (control: the static-key setup shows one) |
| Bao JWT auth with the right SPIFFE ID | wrong ID; wrong audience; expired SVID; Bao sealed → closed |
| lease revoked at grant end | GitHub token after grant end stays valid to its 1 h unless revoked through the API (KNOWN-LIMIT) |

---

## Where each piece lives
| Piece | Lives in | New account | Port |
|---|---|---|---|
| Grant core, RFC 8693, SSF in/out, JWKS | agentidpd 0.2+ | no | security/agentidpd |
| Gateway decision (Cedar + OpenFGA) and Txn-Tokens | agent-pep (Rust, cedar-policy =4.16.0) | yes (next free 441) | new, security/agent-pep |
| Credential broker | credbrokerd (Go) | yes | new, security/credbrokerd |
| Descriptor bindings (K0) | Go package and Rust crate | no | new, two small ports |
| GitHub engine | OpenBao plugin | runs inside openbao | new |
| Policies, schema, OpenFGA model | data shipped with agent-pep, examples in agentidpd | | |

## Not checked
- Keycloak 26.8.4 compared with 26.8.2.
- Whether agentgateway's extAuthz sets or appends headers.
- The GitHub plugin in OpenBao.
- caep.dev against the SSF Final spec.
- The vault port's actual licence.
- Whether rc.d services can reach `system.Crypto`.
- symcc's coverage of datetime.
- The signing rate on descriptors.
- Okta's accepted JWT-SVID algorithms.
- Keycloak's EdDSA path when it is the verifier of an external token.

## Requirements check (to be filled when the owner's PRDs arrive)
| PRD | Req id | Requirement (quoted) | Met by (section) | Guest test (table, row) | Status: met / partly / gap / out of scope | Note |
|---|---|---|---|---|---|---|
| | | | | | | |

Method: each requirement is quoted exactly, mapped to one or more sections above and to at least one allow/deny row; a requirement
with no test row is "partly" at best; a conflict with a decision D1-D8 is listed for the owner, not resolved silently.

