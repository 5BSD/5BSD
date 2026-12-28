# OpenCrypto for service and agent identities: what is needed

For the kernel machine. Written 2026-12-25 on the ports machine from reading src `dev`; nothing here has been built.
Owner, 2026-12-25: "We should update our OpenCrypto to be better suited for this workload." The ports do not wait for it.

## The workload
SPIRE, Envoy, the agent recorder and the gateways hold signing keys for minutes to hours. The key should be made in the kernel,
sign on request, and never be readable. Crypto descriptors already do this, but only for Ed25519 signing and X25519 exchange.

| Consumer | Needs | Today |
|---|---|---|
| Agent recorder | Ed25519 sign | works |
| SPIRE 1.15.4 keys (X.509 and JWT) | ECDSA P-256 (also offers P-384, RSA-2048, RSA-4096) | missing |
| Envoy TLS certificates | ECDSA P-256 over a given digest | missing |
| Our programs with each other | a session derived from an exchange, secret kept in the kernel | the X25519 secret is copied out |

## Wanted, in this order
1. **ECDSA P-256 keys.** Generate, sign, verify, same rights (SIGN, VERIFY), expiry, revoke and events as Ed25519.
   - Sign a **digest** given by the caller: Go's `crypto.Signer` and TLS libraries hash first. SHA-256 for P-256.
   - `cryptodesc_key_create.cd_public` is 32 bytes and a P-256 point is 65 (or 33 compressed): this needs a new ioctl or a sized
     buffer. The existing ioctl stays as it is.
   - Say in the ABI whether a signature is raw r||s or DER, and the byte order.
   - A right that separates "sign a digest" from "sign a message" is worth deciding now: whoever signs digests cannot be audited
     for what was signed.
2. **Exchange that does not copy the secret out.** X25519 (then P-256) with HKDF straight into a session descriptor.
3. **BSDCrypto / libcryptocmp:** the new key type in policy, wire schema (next version, with a pairing test) and library.
   One client gets at most 64 workers for each label: check that against a SPIRE agent with many workloads; one long session should do.
4. **Several signers at once.** Measure signatures per second on one descriptor and on many, from many threads.
5. **P-384**, only if a customer needs it. **RSA** last: large code, slow keys; use P-256 instead.

Not wanted: import, export or storage of keys. A long-lived root belongs in an HSM or TPM, not here.

## Implementation notes
- Use a reviewed implementation, not new curve code. `crypto/libecc` is in the tree (used by `secure/lib/libpkgecc` in userland):
  check its licence, constant-time properties, stack use and speed in the kernel before choosing it.
- `sys/crypto/openssl/amd64/ecp_nistz256-x86_64.S` (OpenSSL's fast P-256 field code) is already in the kernel tree; whether it can be used
  without the rest of OpenSSL's curve code was not checked. Other architectures would need a portable fallback.
- Nonces: deterministic (RFC 6979) or hedged; never from a source that can be unseeded early in boot.
- Must work in both make and Bazel builds.

## Tests it needs
Known answers (NIST, RFC 6979), Wycheproof vectors, verification of our signatures by OpenSSL and Go, wrong-right and expired and
revoked descriptors refused, concurrent signing with revoke and close, fork and passing rules, and proof that no interface returns the key.

## What the ports do afterwards
- SPIRE: a KeyManager plugin on `system.Crypto`. The server's CA key would be lost at each restart, so it needs an upstream
  authority or stays on disk. Workload keys are handed to the workload by SPIRE's API; keeping those in the kernel is a separate change.
- Envoy: a private-key provider (BoringSSL's asynchronous private key method).
- Recorder: a fresh Ed25519 key for each session, vouched for by the tenant's key. Possible now, after LINEAGE-4.
