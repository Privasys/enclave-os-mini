# Remote Attestation TLS (RA-TLS)

## Why RA-TLS?

Standard TLS proves that a client is talking to the holder of a private key. It says nothing about **what software** holds that key, or **what configuration** that software is using.

RA-TLS ties the TLS key of an enclave to a hardware attestation quote. A client that completes the RA-TLS exchange holds cryptographic evidence of:

1. **What code is running**: the `MRENCLAVE` measurement of the enclave binary (SGX).
2. **Who signed the code**: the `MRSIGNER` identity of the enclave author's signing key. For Enclave OS Mini builds this identifies nothing: see [Pin MRENCLAVE, never MRSIGNER](#pin-mrenclave-never-mrsigner).
3. **That the quote belongs to this TLS key and, in challenge mode, to this connection**: the quote's 64-byte `report_data` commits to the leaf certificate's public key and to a value derived from the TLS session.
4. **What configuration the enclave is using**: Privasys X.509 extensions on the leaf certificate carrying configuration hashes, Merkle roots and workload identities.

The client can refuse to send protected traffic to an enclave running unknown code, a wrong version or an unexpected configuration, without trusting the server operator.

### Pin MRENCLAVE, never MRSIGNER

Enclave OS Mini builds, vaults and WebAssembly runtimes alike, are signed with a fresh signing key that each build generates and nobody keeps under any custody: it is not stored, not protected and not reused, and no one can vouch that a copy was not kept. Their `ProdID` and `ISVSVN` are both 0. A `MRSIGNER` value therefore identifies no author and no product line: pinning it would mean trusting whoever might have kept that one key. To trust an Enclave OS Mini enclave, pin its `MRENCLAVE`, taken from the `mrenclave.txt` (production) or `mrenclave.dev.txt` (dev) published with each release, and update the pin with each release. The `mr_signer` policy field stays available for other SGX enclaves whose signing key is properly held.

## RA-TLS v2 in one paragraph

Enclave OS Mini implements RA-TLS v2. The leaf certificate identifies the enclave (its key, its chain to the intermediary CA, its Privasys OIDs) and **carries no quote**. After the TLS 1.3 handshake, the client asks for evidence **on the same connection** with `POST /__privasys/attest`, verifies it, and only then sends application requests. The protocol constants and message types live in [`common/src/attest.rs`](../common/src/attest.rs); the server side is in [`enclave/src/ratls/server.rs`](../enclave/src/ratls/server.rs) and the enclave's own client is in [`crates/enclave-os-egress/src/client.rs`](../crates/enclave-os-egress/src/client.rs).

RA-TLS v1 (a DCAP quote inside the leaf certificate at OID `1.2.840.113741.1.13.1.0`, bound to a nonce sent in ClientHello extension `0xFFBB` and checked during the handshake) is no longer produced. Every v2 verifier in this repository rejects a leaf that still carries a quote OID (see [Compatibility with v1](#compatibility-with-v1)).

```
 Client                                              Enclave
 ──────                                              ───────
 1. TLS 1.3 handshake (SNI selects the leaf)  ───▶
                                              ◀───   leaf (no quote) + intermediary CA
 2. Verify chain and expected OIDs on the leaf

 3. POST /__privasys/attest                   ───▶
    { v: 2, mode, leaf: b64url(SHA-256(SPKI)),
      context? }
                                                     4. Find the leaf key by its SPKI hash
                                                     5. Quote over report_data
                                                        (deterministic: cached per key;
                                                         challenge: context + TLS exporter)
                                              ◀───   { v: 2, mode, tee, quote, quote_time,
                                                       client_evidence, client_context? }
 6. Predict report_data, compare with the quote,
    check measurements, quote_time, dependency set,
    attestation servers

 7. (only if client_evidence = "required")
    POST /__privasys/attest { mode: "present", ... }  ───▶
                                                     8. Check the client's quote commits to its
                                                        certificate key and this connection
                                              ◀───   204 No Content

 9. Application requests on the same connection ───▶
```

---

## Certificate Trust Chain

```
Root CA (operator-provisioned)
 └── Intermediary CA (sealed inside the enclave)
      └── Leaf certificate (one key per hostname, 24-hour key lifetime, no quote)
               ├── Platform OIDs   (1.3.6.1.4.1.65230.1.* to 3.*)   enclave-wide leaf
               └── Workload OIDs   (1.3.6.1.4.1.65230.4.* to 7.*)   per-app leaf
```

Both the enclave-wide leaf and every per-app leaf are signed directly by the intermediary CA. The chain served in the handshake is `[leaf, intermediary CA]` ([`attestation.rs`](../enclave/src/ratls/attestation.rs), `generate_ratls_certificate` and `generate_app_certificate`).

### Intermediary CA

The CA certificate and private key (ECDSA P-256, PKCS#8) are provisioned by the operator, for example with the host's `--ca-cert` and `--ca-key` options (both must be given together). They are:

- Stored in the enclave's unified sealed configuration, sealed with the **MRENCLAVE policy**, so only the same enclave binary can unseal them ([`enclave/src/sealed_config.rs`](../enclave/src/sealed_config.rs)).
- Kept in enclave memory at runtime.
- Used to sign every leaf certificate the enclave serves and every client identity it mints.

The CA is never generated inside the enclave. After the first run the enclave unseals it on restart.

### Leaf certificates

Leaf certificates are built in [`enclave/src/ratls/attestation.rs`](../enclave/src/ratls/attestation.rs):

- **Key**: a fresh ECDSA P-256 key generated inside the enclave. Its DER `SubjectPublicKeyInfo` (91 bytes) is the input of every `report_data` recipe, and its SHA-256 identifies the leaf in an attest request.
- **One key per hostname**: the server keeps a leaf key per SNI name that resolves to a registered app (or a direct alias of one). Every other name, and a ClientHello without SNI, shares a single entry that serves the enclave-wide leaf ([`enclave/src/sni_limits.rs`](../enclave/src/sni_limits.rs), `cache_key`).
- **Key lifetime**: a key lives 24 hours (`DETERMINISTIC_VALIDITY_SECS`). When it expires, the next handshake for that hostname generates a new key.
- **Re-mint with the same key**: when the certificate store changes (an app registered or unregistered, a dependency set or a runtime extension updated), the certificate is re-minted with new extension values but the **same key**, so a deterministic quote already issued for that key stays valid.
- **Validity**: `notBefore` is the issue time minus 60 seconds; `notAfter` is the key's creation time plus 24 hours. The issue time comes from the enclave's trusted time, or its frozen floor when trusted time is unavailable (see [Trusted Time](trusted-time.md)).
- **Subject**: CN `Enclave OS RA-TLS` for the enclave-wide leaf; CN = the requested hostname for a per-app leaf. The C, ST, L, O and OU attributes are copied from the CA. The leaf carries no Subject Alternative Name.
- **Extensions**: Privasys OIDs only, all non-critical. No evidence.
- **Previous keys**: after a key is replaced, the old key stays answerable at the attest endpoint for 15 more minutes (`PREVIOUS_KEY_RETENTION_SECS`), so a client that received the old leaf just before rotation can still obtain evidence for it. Retired keys and their cached quotes are swept at most once a minute.

The TLS server only negotiates TLS 1.3 ([`server.rs`](../enclave/src/ratls/server.rs), `build_tls_config`). The evidence exchange needs the RFC 8446 exporter.

### Client identity certificates

For mutual RA-TLS the enclave mints its own client identity (`mint_client_identity`): a fresh P-256 key, CN `enclave-os client`, the app's code digest (OID 4.2) and, when present, its app id (OID 4.1), signed by the intermediary CA and valid for one hour. It carries no evidence; evidence for it is produced per connection when the server asks (see [Mutual RA-TLS](#mutual-ra-tls)).

---

## The Evidence Exchange

### Endpoint

| Item | Value |
|------|-------|
| Path | `/__privasys/attest` (`ATTEST_PATH`) |
| Method | `POST` (any other method gets `405`) |
| Body | JSON, `Content-Type: application/json` |
| Protocol version | `2` (`PROTOCOL_VERSION`, the `v` field of every message) |
| Connection | The same TLS connection the application traffic will use. The connection stays open after the response. |
| Binary fields | base64url without padding (trailing `=` is tolerated when decoding) |

The endpoint is served by the ingress server itself, before module dispatch, because it needs the TLS session (its exporter and its peer certificate).

### Request

| Field | Modes | Meaning |
|-------|-------|---------|
| `v` | all | Protocol version, must be `2`. |
| `mode` | all | `"deterministic"`, `"challenge"` or `"present"`. |
| `leaf` | deterministic, challenge | base64url of SHA-256 of the leaf's DER SPKI, as received in the handshake. |
| `context` | challenge, present | 32 bytes. In challenge mode, a fresh random value chosen by the client. In present mode, the `client_context` the server issued. |
| `tee` | present | Evidence family of the client quote (defaults to `"sgx"`). |
| `quote` | present | The client's quote. |
| `gpu_evidence` | present | Optional GPU evidence. |
| `quote_time` | present | Minute the client quote was minted (`YYYY-MM-DDTHH:MMZ`). |

### Response

| Field | Meaning |
|-------|---------|
| `v` | `2`. |
| `mode` | The mode requested, echoed. A client rejects a response whose mode differs from its request. |
| `tee` | Evidence family. Enclave OS Mini answers `"sgx"`. The shared parser accepts `sgx`, `tdx`, `tdx-gpu` and `sev-snp`. |
| `quote` | The DCAP quote. |
| `gpu_evidence` | Absent from Enclave OS Mini responses. When a server includes it, `SHA-256(gpu_evidence)` is appended to the binding (see below). |
| `quote_time` | Minute the quote was minted, `YYYY-MM-DDTHH:MMZ` (17 bytes, UTC). Present in both modes; only bound into `report_data` in deterministic mode. |
| `client_evidence` | `"none"` or `"required"` (see [Mutual RA-TLS](#mutual-ra-tls)). |
| `client_context` | 32 bytes, present when `client_evidence` is `"required"`. |
| `error` | Set on failure. |

A successful `present` message is answered with `204 No Content`.

### Modes and `report_data`

All recipes share one construction ([`common/src/attest.rs`](../common/src/attest.rs), `report_data`):

```
report_data = SHA-512( SHA-256(SPKI_DER) || binding )
```

where `SPKI_DER` is the full 91-byte DER `SubjectPublicKeyInfo` of the leaf key (the structure whose SHA-256 X.509 viewers show as the public key fingerprint). When GPU evidence is present and non-empty, `SHA-256(gpu_evidence)` is appended to `binding`.

| Mode | `binding` | What it proves | Quote lifetime |
|------|-----------|----------------|----------------|
| `deterministic` | `quote_time` (17 ASCII bytes) | The leaf key belongs to the attested enclave. No session binding: the "trust the TEE" tier. | Minted on first request for a leaf key, then served from cache for 24 hours (and at most for the life of the key). |
| `challenge` (default) | `context \|\| hctx` | The leaf key belongs to the attested enclave **and** the quote was produced for this TLS connection and this request. | Minted per request, never cached. |

`hctx` is the TLS 1.3 exporter value (RFC 8446 section 7.5) of the connection, 32 bytes, computed by both ends:

```
challenge:  hctx   = TLS-Exporter("EXPORTER-privasys-ratls-attest-v2",        context,        32)
client:     hctx_c = TLS-Exporter("EXPORTER-privasys-ratls-attest-v2-client", client_context, 32)
```

Because the exporter depends on the session's secrets, a quote obtained on one connection cannot be replayed on another.

The verifier always **predicts** `report_data` from the leaf key it received in the handshake and the values it chose or was sent; it never takes a `report_data` value from the peer (`expected_report_data`).

### Exporter labels

| Constant | Label | Used by |
|----------|-------|---------|
| `EXPORTER_LABEL_SERVER` | `EXPORTER-privasys-ratls-attest-v2` | Server evidence in challenge mode. |
| `EXPORTER_LABEL_CLIENT` | `EXPORTER-privasys-ratls-attest-v2-client` | Client evidence on a mutual leg. |
| `EXPORTER_LABEL_PEER_CLIENT` | `EXPORTER-privasys-ratls-attest-v2-peer-client` | Evidence of the dialling node on a cluster peer link. |
| `EXPORTER_LABEL_PEER_SERVER` | `EXPORTER-privasys-ratls-attest-v2-peer-server` | Evidence of the accepting node on a cluster peer link. |

### `quote_time` checks

`quote_time` has minute precision (`format_quote_time`). A verifier rejects evidence whose `quote_time` (`check_quote_time`):

- is not exactly `YYYY-MM-DDTHH:MMZ`,
- is more than 5 minutes ahead of its clock, or
- is older than 24 hours and 5 minutes (the 24-hour cache lifetime plus 5 minutes of skew).

The enclave stamps its own evidence with trusted time, or the frozen floor when there is none. Checks on a peer's evidence use trusted time only and fail closed: without trusted time, the enclave's egress client aborts the exchange and the server answers a `present` message with `503`.

### Server behaviour and errors

`handle_attest` in [`server.rs`](../enclave/src/ratls/server.rs):

| Condition | Status |
|-----------|--------|
| Method is not `POST` | `405` |
| Request arrived on the gateway terminate path or on a direct (public certificate) leg | `404` |
| Malformed JSON, `v` is not `2`, unknown mode, malformed `leaf` or `context` | `400` |
| `leaf` names no current or recently rotated key | `404` (`unknown leaf`) |
| Exporter unavailable on the connection | `400` |
| Quote provider fails | `503` |

After a successful deterministic or challenge response, the connection is tagged `"deterministic"` or `"challenge"` (it starts as `"none"`). Modules see this tag in `RequestContext::attestation` for every later request on the connection ([`common/src/modules.rs`](../common/src/modules.rs)).

The quote itself comes from the Quoting Enclave through the host: the enclave asks for the QE target info, creates an SGX report over `report_data`, and the host returns a DCAP quote (`generate_sgx_quote`). In `mock` builds the quote is `MOCK_QUOTE:` followed by `report_data`.

### Where evidence is not served

Evidence is bound to the TLS session that ends in the enclave. Two kinds of connection end in the enclave but are not RA-TLS sessions with the client, and the attest endpoint refuses both with `404`:

- **Gateway terminate path**: the platform gateway terminated the public TLS leg and marks the request with `X-Privasys-Edge: terminate`. Evidence could not be bound to the client's outer connection.
- **Direct names over the public certificate**: see [Direct domains](#direct-domains-and-the-privasys-ratls1-alpn).

On both legs, plaintext requests to paths that require sealed transport are refused with `403 sealed-transport-required`.

### Direct domains and the `privasys-ratls/1` ALPN

A direct domain is an adopter hostname whose TLS ends in the enclave with a publicly trusted certificate (see [Direct Domains](direct-domains.md)). On such a name the certificate is chosen from the ALPN list the client offers ([`crates/enclave-os-direct/src/lib.rs`](../crates/enclave-os-direct/src/lib.rs), `select`; [`enclave/src/direct.rs`](../enclave/src/direct.rs), `tls_for`):

| ALPN offered | Certificate served | Evidence |
|--------------|--------------------|----------|
| exactly `acme-tls/1` | The TLS-ALPN-01 challenge certificate | Not applicable |
| includes `privasys-ratls/1` (`RATLS_ALPN`) | The app's RA-TLS leaf, minted for the direct name through a certificate store alias | Served as on any RA-TLS connection |
| anything else | The publicly trusted certificate (the direct leg) | Refused (`404`) |

An RA-TLS client that connects to a direct name must therefore offer `privasys-ratls/1`.

### Compatibility with v1

The Intel quote OIDs stay defined in [`common/src/oids.rs`](../common/src/oids.rs) only so a v1 leaf can be recognised and rejected:

- The egress client rejects a server leaf that carries `1.2.840.113741.1.13.1.0` or `1.2.840.113741.1.5.5.1.6` during the handshake (`verify_ratls_leaf`).
- The vault rejects a client certificate that carries either OID (`dissect_peer_cert` in [`crates/enclave-os-vault/src/quote.rs`](../crates/enclave-os-vault/src/quote.rs)).
- The cluster peer link rejects a peer certificate that carries either OID (`peer_spki` in [`enclave/src/peerlink.rs`](../enclave/src/peerlink.rs)).

The ClientHello parser still reads extension `0xFFBB` along with SNI, but the value is not used: a v1 client that sends it receives a v2 leaf, and its own verifier will find no quote in it. The egress client reports a server that answers the attest request with `404` as `server has no v2 evidence endpoint (/__privasys/attest)`.

---

## Client Verification

The enclave's own outbound client (`https_fetch` / `https_fetch_async` with an `RaTlsPolicy`, in [`crates/enclave-os-egress/src/client.rs`](../crates/enclave-os-egress/src/client.rs)) is the reference verifier in this repository. With a policy set, it offers TLS 1.3 only and runs these steps; any failure aborts before the application request is sent.

**During the handshake** (`RaTlsVerifier::verify_server_cert`):

1. Standard chain validation against the caller's root store (issuer, expiry, signature). A name mismatch is ignored, because an attested leaf commonly has no SAN and the quote, not the DNS name, is the identity. Every other chain error rejects the handshake.
2. The leaf must be a v2 leaf: no SGX or TDX quote OID.
3. Every `expected_oids` entry must be present with exactly the expected value.

**After the handshake** (`attest_exchange`), on the same connection:

4. Send the attest request in the policy's mode (`ReportDataBinding::ChallengeResponse` maps to `challenge`, `ReportDataBinding::Deterministic` to `deterministic`). In challenge mode the client draws a fresh 32-byte context and computes `hctx` itself.
5. Parse the response: version, echoed mode, known `tee`, non-empty quote, `quote_time` freshness, and the `client_evidence` field. The response is capped at 64 KiB plus headers.
6. The evidence family must match the policy (`sgx` for SGX; `tdx` or `tdx-gpu` for TDX).
7. Measurements: MRENCLAVE and MRSIGNER (SGX) or MRTD (TDX) must match the policy values that are set.
8. `report_data` in the quote must equal the value predicted from the leaf's SPKI and the evidence.
9. If the policy carries an attested dependency set and the peer's leaf carries an app id (OID 4.1) that the set pins, the peer's measurement and required OIDs must match that entry (fail closed). A peer whose app id is not a declared dependency is governed by the ordinary policy only.
10. The quote is sent to each attestation server and **all** must confirm it; each reported TCB status must be acceptable under the policy (`Revoked` is always refused). Every listed server is asked, none is skipped, and the connection is refused if any of them cannot be reached, returns something other than a valid verdict, or does not confirm the quote; this holds for every RA-TLS client in the enclave (`attestation::verify_quote_for_platforms`). The servers are always this enclave's own, plus any a WASM app adds to its RA-TLS request; an app can add servers but never remove the enclave's. An enclave with no attestation server of its own refuses the connection, even when the app names some, because the quote would otherwise be confirmed only by servers the app chose, or only parsed and so open to a forgery with the expected measurements. Cluster peer checks use the enclave's own servers by the same rule (`attestation_servers::servers_for_peer`), and the vault clients refuse a vault group that names no attestation server. The enclave's own list always includes the servers compiled into the build (see [What a build fixes](#what-a-build-fixes)), and the requests to every attestation server are checked against the compiled web roots, never the host's egress CA bundle.
11. If the server answered `client_evidence: "required"`, present the client's own evidence (see below). A policy without a client identity fails here.

In `mock` builds, a mock quote skips steps 7 to 9 and the attestation servers.

WASM apps reach the same client through the SDK's HTTPS interface ([`crates/enclave-os-wasm/src/enclave_sdk/https.rs`](../crates/enclave-os-wasm/src/enclave_sdk/https.rs)): supplying a challenge nonce selects challenge mode (the SDK's own context and exporter value bind the evidence; the nonce bytes are not used), and omitting it selects deterministic mode.

---

## Mutual RA-TLS

Standard RA-TLS is server-side: the server proves its TEE identity to the client. **Mutual RA-TLS** adds a leg in which the client proves its own TEE identity to the server, on the same connection, after the handshake.

### At the TLS layer

The server's client certificate verifier (`PermissiveClientAuth` in [`server.rs`](../enclave/src/ratls/server.rs)) **offers** client authentication on every connection but does not **require** it, so browsers and other non-TEE clients connect without a certificate. It performs no chain validation: trust in a client never comes from a CA. It does check the client's CertificateVerify signature against the presented certificate's key, so the client must hold that key.

### When client evidence is required

When a client asks for server evidence (`deterministic` or `challenge`) and its handshake certificate carries the workload app id extension (OID `1.3.6.1.4.1.65230.4.1`), the certificate claims to be a fleet-minted enclave identity, and the server requires proof:

1. The server draws a random 32-byte `client_context`, remembers it for the connection, and answers with `client_evidence: "required"` and the `client_context`.
2. The client computes `hctx_c` with the client exporter label and `client_context`, and obtains a quote over

   ```
   report_data = SHA-512( SHA-256(client SPKI_DER) || client_context || hctx_c )
   ```

   (with the GPU fold when GPU evidence is present).
3. The client sends `POST /__privasys/attest` with `mode: "present"`, `context` = `client_context`, `tee`, `quote` and `quote_time`.
4. The server checks that a client certificate was presented, that a `client_context` is pending (it is consumed, so it is single-use), that `context` equals it, that `quote_time` is fresh against trusted time, and that the quote's `report_data` equals the value it predicts from the client certificate's key, the context and its own exporter value. A mismatch is `403`.
5. On success the server stores the evidence (`tee`, `quote`, `gpu_evidence`, `quote_time`) on the connection and answers `204`.

A client certificate without OID 4.1 (for example a holder-of-key certificate used by a command-line client) gets `client_evidence: "none"`: no evidence is demanded and none is recorded.

### What the server does with client evidence

The ingress server verifies only the binding (step 4). Every later request on the connection carries the accepted evidence in `RequestContext::peer_evidence`, alongside `peer_cert_der` ([`common/src/modules.rs`](../common/src/modules.rs)). A module that authorises a TEE principal takes the quote from `peer_evidence`, never from the certificate, and performs the rest of the appraisal itself. The vault does so in `tee_matches` ([`crates/enclave-os-vault/src/policy.rs`](../crates/enclave-os-vault/src/policy.rs)): no peer evidence means no TEE principal; otherwise the quote must be confirmed by the vault's own attestation servers and the profile's (the profile must name at least one; the vault's own are always added, and a vault without servers of its own refuses), the TCB status and platform identity must be acceptable, the measurement must match, and the required OIDs on the client certificate must match. See [Vault](vault.md).

### The client side

The egress client presents a client identity when its policy has a `client_identity` (`ClientCertIdentity { code_hash, app_id }`). The identity is minted on demand during the handshake by the OS-registered `EnclaveClientCertSigner`, which stamps the real code digest and app id: a caller can only name which app identity to present. When the server requires client evidence, the same signer produces the quote over the predicted `report_data` (`present_client_evidence`).

### Cluster peer links

Nodes of a cluster connect to each other over mutual RA-TLS peer links ([`enclave/src/peerlink.rs`](../enclave/src/peerlink.rs)). There the first frame each side sends is an evidence frame (`mode: "peer"`), and each side checks the other's quote against

```
report_data = SHA-512( SHA-256(peer SPKI_DER) || hctx )
hctx        = TLS-Exporter(<peer-client or peer-server label>, empty context, 32)
```

using the label of the peer's role, plus `quote_time` freshness and a measurement from the cluster's admissible set. The peer link parses the quote but does not verify its signature; the attestation-server check is done by the cluster layer after the handshake.

### Security properties of the mutual leg

| Property | Guarantee |
|----------|-----------|
| **Bidirectional attestation** | Both sides can prove their TEE identity on one connection. |
| **Connection binding** | Client evidence commits to the client's certificate key, a server-chosen single-use context and the connection's exporter value. |
| **No self-reported attestation** | Modules receive evidence verified by the ingress server, not data from the request body. |
| **Optional for other clients** | Clients without a certificate, or with one that claims no enclave identity, connect normally. |
| **Appraisal at the module** | The TLS layer and the ingress server check key possession and binding; the consumer (for example the vault) checks the quote against its policy. |

---

## X.509 OID Extensions

### Scheme and encoding

The registry in [`common/src/oids.rs`](../common/src/oids.rs) is the source of truth for every OID; each constant exists as an arc slice (for `rcgen`) and a dotted string (`_STR`, for `x509-parser`). It describes itself as the **Privasys OID scheme v2** under `1.3.6.1.4.1.65230`: platform arcs 1 to 3, mirrored by workload arcs 4 to 6, then arc 7 for trust relationships. The numbering is shared with Enclave OS Virtual, so some OIDs are defined here but emitted only there. Certificates carry no scheme version field.

Every Privasys extension is non-critical. The extension value (the content of `extnValue`) is the raw bytes listed below; only 6.2 is itself DER-encoded.

### Intel attestation quote OIDs (v1 only)

| OID | Name | Status |
|-----|------|--------|
| `1.2.840.113741.1.13.1.0` | SGX DCAP Quote | Defined; never emitted in v2. A leaf carrying it is rejected. |
| `1.2.840.113741.1.5.5.1.6` | TDX DCAP Quote | Defined; never emitted in v2. A leaf carrying it is rejected. |

### Arc 1, platform identity

| OID | Name | Value | Emitted by Enclave OS Mini |
|-----|------|-------|----------------------------|
| `1.3.6.1.4.1.65230.1.1` | Runtime Version Hash | 32-byte SHA-256 of the runtime version | No (defined) |
| `1.3.6.1.4.1.65230.1.2` | Image Profile | UTF-8 `"production"` or `"dev"` | No (defined) |
| `1.3.6.1.4.1.65230.1.3` | Enclave Instance ID | Raw 16-byte UUID received at registration | No (defined) |

### Arc 2, platform configuration

| OID | Name | Value | Emitted by Enclave OS Mini |
|-----|------|-------|----------------------------|
| `1.3.6.1.4.1.65230.2.1` | Config Merkle Root | 32-byte root of the enclave-wide config Merkle tree | Core, on the enclave-wide leaf |
| `1.3.6.1.4.1.65230.2.2` | Egress CA Bundle Hash | 32-byte SHA-256 of the egress CA bundle (PEM) | Egress module, on the enclave-wide leaf, when a bundle is configured |
| `1.3.6.1.4.1.65230.2.3` | Attestation Servers Hash | 32-byte SHA-256 of the sorted, newline-joined attestation server URL list | Core, on the enclave-wide leaf, when servers are configured |
| `1.3.6.1.4.1.65230.2.4` | Combined Workloads Hash | 32-byte SHA-256 over every app's name and code hash, sorted by name | WASM module, on the enclave-wide leaf, when at least one app is known |
| `1.3.6.1.4.1.65230.2.5` | Identity Provider Hash | 32-byte SHA-256 of the issuer, one newline (0x0A) and the audience the enclave verifies bearers with, UTF-8, no trailing newline: for example SHA-256("https://privasys.id\nprivasys-platform") | Core, on the enclave-wide leaf, when an identity provider is configured |
| `1.3.6.1.4.1.65230.2.10` | FIDO2 Relying Party Hash | 32-byte SHA-256 of the UTF-8 relying-party id the build uses for FIDO2 (compiled into the build; `privasys.org` in Privasys builds) | Core, on the enclave-wide leaf, when the build has the FIDO2 module |

### Arc 3, platform keys and state

| OID | Name | Value | Emitted by Enclave OS Mini |
|-----|------|-------|----------------------------|
| `1.3.6.1.4.1.65230.3.1` | Data Encryption Key Origin | Defined for Enclave OS Virtual | No (defined) |
| `1.3.6.1.4.1.65230.3.2` | Authenticated State Root | 40 bytes: the 32-byte root of the authenticated KV store, then the commit version as u64 big-endian; recomputed at each certificate generation | Merkle store module, on the enclave-wide leaf (see [Merkle Store](merkle-store.md)) |

### Arc 4, workload identity

| OID | Name | Value | Emitted by Enclave OS Mini |
|-----|------|-------|----------------------------|
| `1.3.6.1.4.1.65230.4.1` | Workload App ID | Platform-assigned app id, raw 16-byte UUID. Pins which app a leaf belongs to (MR_APP sealing). Omitted when no app id was supplied. | WASM module, on the per-app leaf; also on the enclave's client identity |
| `1.3.6.1.4.1.65230.4.2` | Workload Code Digest | 32-byte SHA-256 of the app's WASM component bytecode | WASM module, on the per-app leaf; also on the enclave's client identity |
| `1.3.6.1.4.1.65230.4.3` | Workload Image Ref | Defined for Enclave OS Virtual | No (defined) |

### Arc 5, workload configuration

| OID | Name | Value | Emitted by Enclave OS Mini |
|-----|------|-------|----------------------------|
| `1.3.6.1.4.1.65230.5.1` | Workload Config Merkle Root | 32-byte root of the app's config Merkle tree | Core, on the per-app leaf |
| `1.3.6.1.4.1.65230.5.2` | Workload Configuration Hash | 32-byte SHA-256 of the app's configuration metadata (auth policy from WIT `@auth` annotations, MCP settings, and similar) | WASM module, on the per-app leaf, when the app has one |
| `1.3.6.1.4.1.65230.5.4` | App-defined extensions root | Never carries a value | Root only |
| `1.3.6.1.4.1.65230.5.4.{n}` | App-defined extension | Bytes set by the app through the SDK `set-attestation-extension(arc-suffix, value)` call; `n` starts at 1, at most 16 per app, persisted across restarts | WASM module, on the per-app leaf |

### Arc 6, workload keys and state

| OID | Name | Value | Emitted by Enclave OS Mini |
|-----|------|-------|----------------------------|
| `1.3.6.1.4.1.65230.6.1` | Workload Key Source | UTF-8 `"generated"` (enclave-generated) or `"byok:<fingerprint>"` (hex SHA-256 of the raw key bytes) | WASM module, on the per-app leaf |
| `1.3.6.1.4.1.65230.6.2` | Workload Key Exportable | DER BOOLEAN: `01 01 FF` when the workload key may be exported to an authorised person outside the enclave, `01 01 00` when only the app's own enclave reads it. Published only from the key policy the runtime read over its attested connection to the vaults; absent when that read failed. Readers treat absence or any other value as unknown. | WASM module, on the per-app leaf |

### Arc 7, trust relationships

| OID | Name | Value | Emitted by Enclave OS Mini |
|-----|------|-------|----------------------------|
| `1.3.6.1.4.1.65230.7.1` | Attested Dependency Set | The canonical encoding of the direct cross-enclave dependencies this workload is pinned to ([`common/src/dependencies.rs`](../common/src/dependencies.rs)). Runtime-owned: it comes from the platform, never from the app. | WASM module, on the per-app leaf, when a set is configured |
| `1.3.6.1.4.1.65230.7.4` | Direct Domain Keys | UTF-8 lines `<host> sha256:<SPKI hex>`, sorted and newline-joined: each issued direct name bound to the key of its public certificate. Runtime-owned. | Direct domains, on the per-app leaf and its aliases, when a name is issued |

OID 7.4 is not in the central registry: it is defined as `DIRECT_DOMAIN_KEYS_OID` in [`crates/enclave-os-direct/src/binding.rs`](../crates/enclave-os-direct/src/binding.rs).

### Enclave-wide vs. per-app

| Scope | Certificate | OIDs present |
|-------|-------------|--------------|
| **Enclave-wide** | Leaf for no SNI or an SNI that resolves to no app | 2.1, 2.3 when configured, and module OIDs (2.2, 2.4, 3.2) |
| **Per-app** | Leaf for an app hostname or a direct alias of it | 5.1, plus the app's identity extensions (4.1, 4.2, 5.2, 5.4.n, 6.1, 6.2, 7.1) and runtime extensions (7.4) |

A per-app leaf carries no enclave-wide OIDs, and the enclave-wide leaf carries no per-app OIDs.

### Module OID registration

Modules implement the `EnclaveModule` trait ([`common/src/modules.rs`](../common/src/modules.rs)). Its `custom_oids()` method returns `ModuleOid { oid, value }` entries; each time the enclave-wide leaf is minted, the core collects them from every registered module (`collect_module_oids`) and adds them as non-critical extensions, after the config Merkle root and the attestation servers hash.

For example, the WASM module publishes the combined workloads hash (OID 2.4):

```
combined = SHA-256( name_1 || code_hash_1 || name_2 || code_hash_2 || … )
```

with apps sorted by name. A client can check **which set of WASM apps is loaded** with a single OID, without enumerating apps. The WASM module omits the OID when no app is known.

Per-app extensions are not module OIDs: they come from `app_identities()` (see below).

---

## Building Trust: Enclave Measurement and Configuration

### The two pillars of trust

**Pillar 1: code identity (MRENCLAVE)**

The quote contains `MRENCLAVE`, a measurement of every page loaded into the enclave at initialisation. It identifies the exact binary. Clients pin a known-good `MRENCLAVE`, and the evidence exchange binds that quote to the leaf key they are talking to.

**Pillar 2: configuration identity (Merkle root)**

The same binary can be configured differently: a different CA, a different egress CA bundle, different attestation servers, different WASM apps. The **Config Merkle Root** (OID `1.3.6.1.4.1.65230.2.1`) commits to these inputs in a single 32-byte hash. Because the leaf key is bound to the quote, the extensions on that leaf are vouched for by the attested enclave that minted it.

### Config Merkle tree

The enclave-wide tree is built once, in `finalize_and_run` ([`enclave/src/ecall.rs`](../enclave/src/ecall.rs)), after every module is registered ([`enclave/src/config_merkle.rs`](../enclave/src/config_merkle.rs)). Leaves are appended in a fixed order:

| Order | Name | Input |
|-------|------|-------|
| 0 | `core.ca_cert` | Intermediary CA certificate (DER) |
| 1 | `core.attestation_servers` | Canonical attestation server URL list (sorted, newline-joined), or absent |
| then | `<module>.<key>` | Leaves from each module's `config_leaves()`, in module registration order |
| last | `core.oidc` | The identity provider: issuer, one newline, audience (the input OID 2.8 hashes), or absent |

Leaves contributed by the modules in this repository include:

| Name | Module | Input |
|------|--------|-------|
| `egress.ca_bundle` | Egress | Egress CA bundle (PEM), or absent |
| `merkle.store_name` | Merkle store | Store name |
| `wasm.<app>.code_hash` | WASM | SHA-256 of the app's bytecode, for each known app |
| `wasm.<app>.key_source` | WASM | `"generated"` or `"byok:<fingerprint>"`, for each known app |

Each leaf hash is `SHA-256(data)`, or 32 zero bytes when the input is absent. The root is:

```
root = SHA-256( leaf_hash_0 || leaf_hash_1 || … || leaf_hash_N )
```

The tree is finalised once per enclave start and not recomputed afterwards. Changes made at runtime (an app loaded later, a new attestation server list) are reflected in the OIDs that are recomputed per certificate (2.3, 2.4, 3.2 and the per-app leaves), not in the enclave-wide root, until the next start.

### What a build fixes

Some inputs are not left to the host, because a host that could change them would change who the enclave trusts. They are compiled into the build ([`common/src/platform_profile.rs`](../common/src/platform_profile.rs)), so they are part of MRENCLAVE:

- **The identity provider.** The issuer (`https://privasys.id`), its key set (`https://privasys.id/jwks`, fetched with the compiled web roots) and the role claim; the platform roles follow the audience (`<audience>:manager`, `<audience>:monitoring`), and a host may leave them unnamed or name exactly those. The audience is compiled too: a production build accepts only `privasys-platform` and a dev build (built with `PRIVASYS_PROFILE_OIDC_AUDIENCES=privasys-platform-test`) only `privasys-platform-test`, so the two have different MRENCLAVEs and a host cannot start a production enclave with the test audience. The first start also pins the audience in the sealed configuration, and a later start with another one is refused. A start with another issuer, key set or role names is refused too. A vault refuses to start without an identity provider. The provider in use is shown by OID `1.3.6.1.4.1.65230.2.5` and the `core.oidc` leaf.
- **The base attestation servers.** `https://as.privasys.org/verify` must be in the host's `--attestation-servers` list; the host may add servers, and all of them must confirm a quote (step 10), but a start that leaves the build's server out, or whose list is malformed or has a blank entry, is refused.

A private deployment that trusts its own identity provider or attestation servers builds its own profile, by setting `PRIVASYS_PROFILE_OIDC_ISSUER`, `PRIVASYS_PROFILE_OIDC_JWKS_URI`, `PRIVASYS_PROFILE_OIDC_AUDIENCES` and `PRIVASYS_PROFILE_ATTESTATION_SERVERS` at build time. Its enclaves then have their own MRENCLAVE, which its clients pin.

See [Auditable Configuration](auditable-config.md) for how to compute expected leaf values.

### Config manifest

Along with the root, the enclave keeps a **config manifest**: the ordered list of `(name, leaf_hash)` pairs and the root. It writes each leaf to its log at start-up. Its binary serialisation (`ConfigManifest::to_bytes`) is:

```
Manifest format:
  [4 bytes: num_entries (u32 LE)]
  For each entry:
    [2 bytes: name_len (u16 LE)]
    [name_len bytes: name (UTF-8)]
    [32 bytes: leaf_hash]
  [32 bytes: root]
```

A verifier with the manifest recomputes the root and compares it with OID 2.1, which tells it exactly which inputs produced the root.

### Verification strategies

Clients choose their verification depth:

| Strategy | What to check | Trust level |
|----------|---------------|-------------|
| **Deterministic evidence + MRENCLAVE** | Attest in `deterministic` mode; quote binds the leaf key; MRENCLAVE matches | Code is correct; the leaf key is the enclave's; no session binding |
| **Challenge evidence + MRENCLAVE** | Attest in `challenge` mode | As above, and the quote was produced for this connection |
| **+ Merkle root** | + OID `1.3.6.1.4.1.65230.2.1` | Code and start-up configuration verified |
| **+ fast-path OIDs** | + OIDs under arcs 2 and 3 | Specific properties without a Merkle audit |
| **+ manifest audit** | + recompute the root from the manifest | Every input that produced the root is known |
| **Per-app verification** | + per-app OIDs (arcs 4 to 7) on the app's leaf | Specific WASM app code, configuration, key policy and dependencies |
| **+ attestation servers** | + quote confirmed by every configured attestation server | Quote signature, TCB status and platform verified independently |

### The honest reporter model

The enclave is an **honest reporter**: it computes its configuration state and publishes it on every leaf it serves, and the attested evidence binds those leaves to the enclave. Anyone with host access can change the configuration (load different WASM apps, swap the CA, change the attestation servers), but the corresponding hashes change with it. A client that pins known-good values detects the change.

---

## Per-App Certificates and SNI Routing

### Why per-app certificates?

A single enclave can host many WASM apps. Per-app certificates give:

1. **Tenant isolation**: a client connecting to `app-A` sees only that app's code digest, configuration and key policy. It learns nothing about `app-B`.
2. **Independent lifecycle**: adding, removing or updating one app re-mints only the leaves whose extensions change; every leaf keeps its key until the key's 24-hour lifetime ends.

```
Root CA (operator-provisioned)
 └── Intermediary CA (sealed inside the enclave)
      ├── Enclave-wide leaf      CN = "Enclave OS RA-TLS"
      │     ├── 2.1  Config Merkle Root
      │     ├── 2.3  Attestation Servers Hash
      │     └── 2.2, 2.4, 3.2  Module OIDs
      │
      ├── App leaf: "payments-api.example.com"
      │     ├── 5.1  Workload Config Merkle Root
      │     ├── 4.2  Workload Code Digest
      │     ├── 6.1  Workload Key Source
      │     ├── 4.1, 5.2, 6.2, 7.1, 5.4.n   when present
      │     └── 7.4  Direct Domain Keys       when a direct name is issued
      │
      └── App leaf: "analytics-api.example.com"
            └── ...
```

### How it works

1. **SNI selects the leaf**: the server reads the SNI from the ClientHello and asks the `CertStore` to resolve it. A registered hostname or a direct alias resolves to that app; anything else gets the enclave-wide leaf.
2. **One key per hostname**: each resolved name has its own leaf key, generated inside the enclave and signed by the intermediary CA with `rcgen` and ECDSA P-256. No quote is produced to mint a leaf.
3. **Evidence on demand**: a quote is produced only when a client asks for evidence. A deterministic quote is minted once per leaf key and cached; a challenge quote is minted per request.
4. **Caching**: the built TLS configuration is cached per name until the key expires, the store generation changes, or the key changes. The server keeps at most 1024 names in each of these caches (`MAX_NAME_ENTRIES`).

### Per-app Merkle tree

Each app has its own config Merkle tree, independent of the enclave-wide one. The WASM module declares the entries (`build_app_identity` in [`crates/enclave-os-wasm/src/lib.rs`](../crates/enclave-os-wasm/src/lib.rs)), in this order:

| Entry key | Input | Also emitted as |
|-----------|-------|-----------------|
| `wasm.<app>.code_hash` | SHA-256 of the app's bytecode | OID 4.2 |
| `wasm.<app>.key_source` | `"generated"` or `"byok:<fingerprint>"` | OID 6.1 |
| `wasm.<app>.configuration_hash` | Configuration metadata hash, when present | OID 5.2 |
| `wasm.<app>.key_exportable` | `01 01 FF` or `01 01 00`, when the key policy was read | OID 6.2 |
| `wasm.<app>.app_id` | Raw 16-byte app id, when supplied | OID 4.1 |
| `wasm.<app>.dependencies` | Canonical dependency set, when configured | OID 7.1 |
| `wasm.<app>.extension.<n>` | App-defined value, in arc order | OID 5.4.n |

The root ([`enclave/src/ratls/cert_store.rs`](../enclave/src/ratls/cert_store.rs), `compute_app`) is:

```
app_root = SHA-256( SHA-256(value_0) || SHA-256(value_1) || … )
```

Entry keys are recorded in the store's manifest but are not hashed into the root. The root is published as OID `1.3.6.1.4.1.65230.5.1`. Runtime extensions set with `set_runtime_extension` (currently OID 7.4) are added to the leaf but are not part of the per-app tree.

### Client verification flow

```
1. Chain: leaf  →  intermediary CA  →  root CA
2. Leaf: no quote OID; expected per-app OIDs present (4.2 code digest, 5.1 config root, …)
3. POST /__privasys/attest on the same connection (challenge or deterministic)
4. Quote: report_data commits to this leaf's key (and this connection, in challenge mode)
5. Quote: MRENCLAVE / MRSIGNER match; attestation servers confirm
```

No need to inspect other apps' certificates or a combined hash.

### SNI routing in `CertStore`

The `CertStore` ([`enclave/src/ratls/cert_store.rs`](../enclave/src/ratls/cert_store.rs)) holds, behind read-write locks:

- registered hostnames and their precomputed app data (Merkle root, OID extensions, manifest);
- direct aliases: adopter hostname to registered hostname. An alias never shadows a registered hostname or another app's alias;
- runtime-owned extensions per registered hostname, which an app cannot write;
- a generation counter, bumped on every register, unregister, alias change or runtime extension change, which the ingress server uses to detect stale cached configurations.

`resolve(hostname)` matches case-insensitively, follows an alias to its app, and returns the app's data with the requested name as the certificate CN, so a direct alias gets the app's full attested leaf under the adopter name.

Apps are registered through `EnclaveModule::app_identities()` at start-up, and the WASM module re-registers an app when it is loaded or its metadata changes:

```rust
pub struct AppIdentity {
    pub hostname: String,          // SNI name, e.g. "payments-api.example.com"
    pub config: Vec<ConfigEntry>,  // per-app Merkle entries
}

pub struct ConfigEntry {
    pub key: String,                    // e.g. "wasm.payments-api.code_hash"
    pub value: Vec<u8>,                 // SHA-256 hashed into the app's tree
    pub oid: Option<&'static [u64]>,    // if Some, also a leaf extension
}
```

See [WASM Runtime: Per-App X.509 Certificates](wasm-runtime.md#per-app-x509-certificates) for the runtime side.

---

## Security Properties

| Property | Guarantee |
|----------|-----------|
| **Key binding** | The leaf's public key is bound to the quote through `report_data`; the verifier predicts the value from the leaf it received. |
| **Connection binding** | In challenge mode the quote also commits to a fresh client context and the connection's TLS exporter value, so it cannot be replayed on another connection. |
| **Code identity** | MRENCLAVE in the quote identifies the exact enclave binary. |
| **Config identity** | The Merkle roots and fast-path OIDs on a leaf minted by the attested enclave describe its configuration and workloads. |
| **Freshness** | `quote_time` must be within 24 hours 5 minutes and not more than 5 minutes ahead; leaf keys rotate every 24 hours. |
| **Bidirectional attestation** | A client claiming an enclave identity must present evidence bound to its certificate key, a single-use server context and the connection. |
| **No evidence through intermediaries** | Evidence is refused on the gateway terminate path and on the direct public leg, where it could not be bound to the client's connection. |
| **v1 rejection** | Leaves carrying an Intel quote OID are refused by every v2 verifier in this repository. |
| **CA isolation** | The CA private key is sealed with the MRENCLAVE policy: only this enclave binary can unseal it and sign leaves. |
| **No suppression** | The enclave publishes its configuration hashes on every leaf; changing the configuration changes them. |
| **Per-app isolation** | Each app has its own leaf, key, Merkle tree and extensions. |
