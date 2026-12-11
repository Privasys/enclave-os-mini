# Remote Attestation TLS (RA-TLS)

RA-TLS v2 appraises a peer after the TLS handshake and before the client sends
protected application traffic. During the handshake, TLS authenticates possession
of the certificate key under the client's TLS policy. The subsequent evidence
exchange lets the client decide whether to trust the enclave that holds that key.
A successfully established TLS session alone gives no attestation verdict.

## Certificate trust chain

The enclave generates ECDSA P-256 leaf keys and signs the leaves with its
intermediary CA. The serving key has a 24-hour lifetime and can survive a
certificate re-mint that updates extension values. The enclave-wide and per-app
leaves carry identity and configuration extensions. The leaf carries the public key and its configured claims. It carries no
attestation evidence. The evidence endpoint returns the quote after the TLS
handshake. The v2 egress verifier rejects leaves with embedded evidence.

[Certificate generation](../enclave/src/ratls/attestation.rs)

## Client verification

1. Connect using the expected SNI and TLS policy. Record the actual peer leaf and
   derive its SubjectPublicKeyInfo (SPKI).
2. On that TLS connection, send `POST /__privasys/attest` with protocol version
   2, the selected mode and the base64url SHA-256 of that leaf's DER SPKI.
   In challenge mode, also send a fresh 32-byte context.
3. Check the response's version, mode and freshness. Appraise the quote's
   signature chain, platform TCB, TEE type and measurement against the configured
   policy. Recompute the quote's report data using the SPKI from the actual
   connection and the mode-specific inputs. Check any required certificate
   claims and dependency commitments.
4. If the response requires client evidence, complete that exchange on the same
   connection. Use the connection for protected requests only after the
   required checks succeed.

The evidence endpoint is available on the enclave RA-TLS leg. The
gateway-terminated leg and the publicly trusted direct leg refuse this endpoint.
A direct hostname can also select the enclave RA-TLS leaf using
`privasys-ratls/1`.

[Egress verifier](../crates/enclave-os-egress/src/client.rs) ·
[Server dispatch](../enclave/src/ratls/server.rs) ·
[Direct domain certificate selection](direct-domains.md#which-certificate-a-handshake-gets)

## Challenge mode and deterministic mode

Both modes bind the evidence to the leaf key. Challenge mode joins a fresh
client context to the TLS exporter, proving that the quote answers that
challenge on the connection carrying the evidence. Deterministic mode provides
a bounded quote age and allows reuse for the same leaf key across connections.

| Mode | Inputs used in the report-data binding | Freshness |
| --- | --- | --- |
| Challenge | The client context and a TLS exporter value derived on that connection with the supplied context | The client generates a new context for the exchange and checks the evidence with its locally derived exporter value. |
| Deterministic | The evidence's `quote_time` | The server can cache a quote per leaf key. The protocol checks quote age and clock skew against trusted time. TLS proves live possession of the bound key. |

The protocol source defines separate TLS exporter labels for server and client
evidence, the report-data derivation and the quote-time checks. Use the mode
required by the relying party's policy. If the policy
requires a connection-bound quote, use challenge mode.

[Evidence protocol and bindings](../common/src/attest.rs)

## X.509 OID extensions

The enclave-wide leaf can carry a configuration Merkle root, an attestation
servers hash and module extensions. The SNI-selected per-app leaf can carry its
own configuration Merkle root, code digest, key source, configuration hash,
application ID, attested dependency set and app extensions. For app appraisal,
verify the quote against the per-app leaf selected during TLS and check that
leaf's required claims under the app's policy.

These extensions describe configuration and identity under the measured
implementation. A verifier must check the claims it depends on against expected
values after establishing the key's attested binding.

[OID registry](../common/src/oids.rs) ·
[Auditable configuration](auditable-config.md)

## Mutual RA-TLS

When a presented client certificate claims a fleet identity, the evidence
response requires a second leg and supplies a fresh client context. After
appraising the server, the client sends its own quote with `mode: "present"` on
the same TLS connection. The quote binds the client certificate key, the
server-issued context and the client-direction TLS exporter.

The server checks the pending context, trusted time and report-data binding
before attaching the peer evidence to that connection. A TEE-aware consumer
such as Vault then appraises the evidence against its own policy before
authorizing protected operations. A TLS client certificate that proves key
possession without claiming enclave identity does not establish a TEE principal.

[Evidence handler](../enclave/src/ratls/server.rs) ·
[Vault TEE policy](../crates/enclave-os-vault/src/policy.rs)
