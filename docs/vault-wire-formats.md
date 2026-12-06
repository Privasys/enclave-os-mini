# Enclave Vaults: wire formats

The exact formats the vault (`crates/enclave-os-vault`) computes and checks for vault identity, owner approvals, policy digests, renewals and deletions, holder records, hardware pinning, providers and security keys, and app approvals. Section numbers are stable, so code comments cite them as "vault wire formats §N"; numbers without a section here are not used. [vault.md](vault.md) describes the vault as a whole.

## 0. Conventions

- `H(x)` is SHA-256. `b64u` is base64url without padding. Hex is lower-case.
- Every hashed text form is UTF-8, lines joined by `\n`, with no trailing newline, so every party computes the same bytes. A value that contains `\n`, or is empty, is refused. Integers are decimal without leading zeros. A missing value is the single character `-`.
- A list is a count line followed by one item per line. Sets (member ids) are sorted ascending by byte value.
- Every form starts with a versioned domain line, so no form can be mistaken for another.
- JSON policies are hashed as `H(JCS(doc))`, JCS being RFC 8785. `PD(policy)` is the hex of that (§5.1 says exactly over which JSON).
- The vault recomputes every bound value from its own state or from the request's actual content. It never takes a digest from a request.

## 1. What a vault fixes at first boot

- **The member key.** The vault's own P-256 key, generated in the enclave on first use and sealed under `__vault_signing_key_pkcs8__` (`signing.rs`).
- `member_id` = hex `H("privasys-vault-member-v1\n" || P)`, with `P` the SEC1 uncompressed public key of the member key. Stable across restarts, new with every vault. Different vaults have different member ids, and every approval names the members it is for (§5), which is what keeps one constellation's approvals from being spent on another.
- `billing_id` = hex `H("privasys-billing-implicit-v0\n" issuer "\n" audience)`, from the vault's OIDC issuer and audience, which are fixed in its sealed configuration.
- **`GetVaultIdentity`** (unauthenticated) returns `VaultIdentity { member_id, member_public_key, billing_id, mrenclave, quote_b64, capabilities }`. `member_public_key` is hex; `quote_b64` is an SGX quote (b64u) whose report data starts with `H("privasys-vault-identity-v1\n" member_id "\n" billing_id)`. `capabilities` lists what the build enforces: `generations-v1` (§9), `update-policy-from-v1` (§5.3) and `tombstones-v1` (§9.3, §9.3.1).
- **Trust.** A client takes a vault's identity only over an RA-TLS connection that pinned the vault's expected MRENCLAVE, and checks that the identity names that MRENCLAVE and that `member_id` and the quote's report data agree with the stated key and billing id. The capabilities are outside the quote, so they are believed only as read over that pinned connection.

## 4. Approval rules

**Approval by default.** A policy without an approval rule on promote, update, delete and export is refused unless it says so explicitly (`"approval": "none"`; any other value is refused). Precisely:

- only rules a person can use count: rules naming `Owner`, a `Manager` or an `Auditor`. A rule for the app's own enclaves only (`Tee`, `AnyTee`), such as an app fetching its key, needs no approval;
- the operations checked are `PromoteProfile`, `UpdatePolicy` and `DeleteKey`, and `ExportKey` when the key is exportable;
- an approval is an `OidcStepUp` with `webauthn` in `required_amr`, which the vault always checks bound to the operation (§5), or an `Approvals` condition (§13). A step-up without a passkey is not;
- checked at first creation (`CreateKey` without a predecessor or carried policy, and `FrostDkgRound1`), and at update only against a downgrade: when the current policy passes and does not opt out, the new one must pass and may not add `"approval": "none"`. A key without approvals may still be updated, and an update may add them. Renewals are exempt: their policy is copied or carried, not written (§9).

### 4.1 Adding approvals to an existing key

An owner may change an existing key's operation rules to ADD bound approvals, even when `Operations` is not in `owner_can`: a strict tightening (`v2::tightening_rules`).

- **What counts as a tightening, exactly.** The new policy equals the current one except that some rules gain ONE condition, appended at the end, the canonical bound passkey step-up:

  `{"OidcStepUp":{"required_amr":["webauthn"],"operation_bound":true,"fresh_for_seconds":300,"binding":2}}`

  and only rules that:
  - have ONLY persons as principals (`Owner`, `Manager(i)`, `Auditor(i)`). A rule naming `Tee` or `AnyTee`, even beside a person, keeps working for that enclave unchanged; a request adding a condition to it is refused ("split the rule first");
  - grant one or more of `PromoteProfile`, `UpdatePolicy`, `DeleteKey`, `ExportKey`;
  - do not already carry a wallet approval (§4).

  Nothing else may differ: the same principals, the same rule list and order, the same ops per rule, every existing condition kept as it is, the same lifecycle and mutability, and the same `approval`. The fixed shape keeps a key's owners able to meet every rule: the canonical step-up asks only for a wallet tap.
- **How the vault recognises it.** Inside `UpdatePolicy`, before the `Mutability` check: if the diff is exactly a tightening, the `Operations` field may change for the owner even though `owner_can` does not list it. Any other change to `Operations` still needs `Operations` in `owner_can` (or `manager_can`).
- **Who may do it:** the owner only.
- **`immutable`.** If `Operations` is in `mutability.immutable`, the tightening is refused like any change.
- **Which approval the change needs:** the key's current `UpdatePolicy` rule, evaluated as for any update.
- **After it:** `policy_version` moves on by one, approval by default is re-checked on the result, and the audit records the decision as `TightenApprovals`, naming the rules that changed. Callers add the condition to every eligible rule in one update, so the result passes approval by default.

## 5. Binding v2

```
privasys-vault-approval/v2
<member count>
<member_id>              one line each, sorted
<op>
<handle>
<target>
<policy_version>
<approver>
-
<nonce>
<exp>
```

- An owner approval is a bearer from the IdP whose `vault_op` claim is `b64u(H(text))`, built with the token's own `nonce` and `exp`.
- `approver` is `oidc:<provider index>:<sub>` for an approval relayed by an identity provider (index 0 on a key that names no providers, §15), a `holder_id` for a pinned wallet (§13), or `credential:<credential_id>` for a pinned security key (§15). The line after it is the holder record's head for a holder approval, otherwise `-`.
- The request carries `"binding": { "members": [...] }` (and `replaced_pd` for §5.3, `approvals` for §13 and §15). Every other value comes from the vault's state, the operation, or the token.
- The same text with a member count of `0` is an app approval (§16); no vault ever accepts it.

| `op` | `handle` | `target` (computed by the vault) | `policy_version` |
| --- | --- | --- | --- |
| `create` | the new handle | `PD(policy of the new key)`, in the vault's stored form | `0` |
| `promote` | key | `profile_binding_digest` of the staged profile | current |
| `export` | key | `-` | current |
| `update_policy_from` | key | hex `H("privasys-update-policy-from-v1\n" PD(current policy) "\n" PD(new policy))` (§5.3) | current (the version replaced) |
| `delete` | key | `-` | current |
| `delete_after` | the old key | hex `H("privasys-delete-after-v1\n" successor_handle "\n" successor_target)` (§9.2) | current |
| `reshare` | key | the hex resharing context of the threshold key (§9) | current |

- **Members.** 64 lower-case hex digits each, sorted ascending and unique. The vault refuses unless its own `member_id` is in the set.
- **Expiry and nonce.** `now <= exp <= now + 600` on the vault's trusted clock, refused when the clock is not trusted. The one exception is `delete_after`, which may live up to 24 hours (`now + 86400`), because it is presented only once a migration or upgrade has finished (§9.2). Each vault keeps `H(text)` until `exp` and refuses a second use; the real guarantee is the short expiry plus `policy_version`.
- **Freshness.** The condition's `fresh_for_seconds` bounds the token's age by its `iat` (300 s in the canonical step-up).
- **Every step-up is binding v2.** Keys written before v2 carry `OidcStepUp` without `binding` (and `operation_bound` true or false); the vault keeps those bytes, so their `PD` never changes, and checks every step-up as binding v2. `binding` other than absent or `2` is refused. A rule checks its binding once. A build without binding v1 lists capability `binding-v2-always-v1` in `GetVaultIdentity`, so a client asks for a v2 approval on every key it holds.
- `profile_binding_digest` is the hex `H` of the profile's measurements, required OIDs and platform ids rendered as lower-case `kind:value` lines (`mrenclave:`, `mrtd:`, `rtmr1:`, `rtmr2:`, `oid:<oid>=<value>`, and one `platform:<id>` per entry of `allowed_platform_ids`), sorted and joined by `\n`. It does not cover `attestation_servers` or `acceptable_tcb_statuses`: the vault refuses to stage or promote a profile whose servers (URL and pinned SPKI, in any order) and TCB statuses (absent, or the same set) are not both those of one profile the key already accepts. They change only by a policy update, whose `PD` covers the whole policy, and a key with no accepted profile takes its first one that way too.

### 5.1 The policy digest, exactly

`PD` is computed over the policy JSON **exactly as the request carries it**, not over any re-serialisation.

- **Canonical JSON** is RFC 8785 with these restrictions, and the vault refuses a policy outside them: object member names are ASCII and unique (a duplicate name is refused, not resolved); numbers are integers with absolute value at most 2^53; no floats.
- **Unknown fields are refused**, at any depth, so nothing inside the digest is ignored by the vault.
- **Already normalised.** The vault refuses a policy its normalisation would change: lower-case hex in measurements, OID values and SPKI pins; a non-zero `lifecycle.ttl_seconds` within the vault's maximum. What the owner approved is what is stored.
- **A known field sent at its default** is accepted even where the vault's own serialisation leaves it out: exactly `"approval": null` and `"binding": 0`. Any other name the vault does not know is refused, whatever its value.
- **Omitted fields** take their defaults, and the digest covers the omission.
- `GetPolicy` returns the vault's own serialisation (the stored form). `PD(current)` is the digest of that.
- **`CanonicalisePolicy { policy }`** (unauthenticated, stores nothing): returns `{ policy, pd }`, the policy in the vault's stored form and the digest of the JSON as sent.
- **A policy update sends the stored form.** Every policy update (`update_policy_from`, including the §4.1 tightening) must send `new_policy` exactly in the vault's stored form, as `CanonicalisePolicy` returns it (key order and whitespace free). Otherwise it is refused before any approval is evaluated or spent, with `new_policy is not in the vault's stored form (first difference at <json-pointer>): send the policy exactly as CanonicalisePolicy returns it`. Then `PD(new as sent)` is the stored `PD`, and the next `update_policy_from` names it as `replaced_pd`. A re-created name's policy (§9.3.1) is likewise sent in stored form.
- **The stored form, field by field:**
  - policy: `version`, `principals`, `operations`, `mutability` (absent means the default: `owner_can` `[Managers, Auditors, Tees, Operations, Lifecycle, PendingProfiles]`, `manager_can` `[]`, `immutable` `[Owner, Mutability]`; a partial object gets `[]` for each list it leaves out), `lifecycle` (`ttl_seconds`, default 2592000, 0 means the default, capped at 7776000; `auto_migrate_to_next_attestation_profile`, default false). `approval` is omitted when absent, never `null`.
  - principals: `owner`, `managers`, `auditors`, `tees` (each `[]` when empty). `Oidc`: `issuer`, `sub`, `required_roles` (`[]`), and `provider` only when set (§15). `Holder`: `holder_id` (§13). `Credential` (§15): `credential_id`, `public_key`, and `label`, `enrolled_by` only when set.
  - TEE profile (`Tee`): `name`, `measurements` (`{"Mrenclave": hex}` or `{"Tdx": {"mrtd", "rtmr1", "rtmr2"}}`), `attestation_servers` (each `url` and `pinned_spki_sha256_hex`, `null` when absent), `required_oids` (`[]`), `acceptable_tcb_statuses` (`null` when absent). Hex is lower-case.
  - operation rule: `ops`, `principals`, `requires` (`[]`).
  - conditions: `OidcStepUp` writes `required_amr`, `operation_bound`, `fresh_for_seconds`, and `binding` only when non-zero. `Approvals` writes `from`, `min_distinct`, `distinct_from_proposer` (§13).
  - TEE profile, also: `allowed_platform_ids` only when non-empty (§14).

### 5.2 Test vector, binding v2

Inputs: members `1111...1111` and `2222...2222` (64 hex digits each); `op` `update_policy`; `handle` `apps.privasys.org/0123456789abcdef0123456789abcdef/data-v2`; `target` `3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b`; `policy_version` 3; `approver` `oidc:0:test-subject-1`; `nonce` `AAECAwQFBgcICQoLDA0ODw`; `exp` 1764000600.

Text (356 bytes, no trailing newline):

```
privasys-vault-approval/v2
2
1111111111111111111111111111111111111111111111111111111111111111
2222222222222222222222222222222222222222222222222222222222222222
update_policy
apps.privasys.org/0123456789abcdef0123456789abcdef/data-v2
3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b
3
oidc:0:test-subject-1
-
AAECAwQFBgcICQoLDA0ODw
1764000600
```

`H(text)` = `f4fe5392066464c3e92ca26c442af4f53d2009e87532a398923cea5f95f31b23`; `vault_op` = `9P5TkgZkZMPpLKJsRCr09T0gCeh1MqOYkjzqX5XzGyM`.

**Vectors from the vault's code** are in [`crates/enclave-os-vault/testdata/v2_vectors.json`](../crates/enclave-os-vault/testdata/v2_vectors.json). A crate test asserts that the code still produces exactly that file, so it is the reference for client implementations: a policy digest (the policy as sent and its JCS form), a member id, the billing id of `https://privasys.id` / `privasys-platform-test`, the identity report data, a binding v2 `update_policy` whose target is that `PD`, a binding v2 `update_policy_from`, and the stored-form refusal (`stored_form_for_v2_updates`).

### 5.3 Binding the policy being replaced

An approval of a policy update may also bind the digest of the policy it replaces, so a wallet can show a diff it can trust: the "before" is checked against the vault's own current policy, the "after" against the new policy, and both are in what the owner signs.

- **The binding** keeps the §5 layout. Only the op and its target differ: `op` = `update_policy_from`, `target` = hex `H("privasys-update-policy-from-v1\n" || PD(current) || "\n" || PD(new))`, `policy_version` = the current version.
- **`PD(current)`** is the digest of the key's current policy as `GetPolicy` returns it (the stored form, §5.1).
- **The request** carries `"binding": { "members": [...], "replaced_pd": "<hex PD(current)>" }` on `UpdatePolicy`. The vault refuses unless `replaced_pd` equals its own `PD(current)`. Like `policy_version`, that stops an approval made against one "before" being spent on another.
- **Required.** A request without `replaced_pd` is refused. The vault still lists capability `update-policy-from-v1` in `GetVaultIdentity` for older clients; nothing needs to read it.

## 7. Holder records

A holder record pins a person's phones (a "holder", usually the Privasys Wallet) so the vault checks their approvals itself (§13). It is a chain of signed statements every vault verifies by itself. Implemented in [`crates/enclave-os-holder`](../crates/enclave-os-holder).

- `holder_id` = hex `H("privasys-holder-v1\n" || R0)`, with `R0` the 32-byte Ed25519 public key of the record's root at its start. Fixed for the holder's life.
- `device_id` = hex `H("privasys-device-v1\n" || K)`, with `K` the SEC1 uncompressed P-256 approval key of a phone. Each phone also pins a separate receive key, never used to sign.

```
privasys-holder-statement/v1
<holder_id>
<seq>                   0 for the first, then +1 along its line
<prev>                  hex H(previous statement text); first: -
<kind>                  genesis | add_device | remove_device | move_root
<root_epoch>
<signer>                root | <device_id>
<body>                  per kind
<issued_at>
```

| `kind` | Body lines | Signed by |
| --- | --- | --- |
| `genesis` | `root_pub` (hex); phone count; each `device_id approval_key_hex receive_key_hex attestation`, **sorted ascending by `device_id`** | The root it names |
| `add_device` | `device_id`; `approval_key_hex`; `receive_key_hex`; `attestation` (b64u or `-`) | An enrolled phone, or the root |
| `remove_device` | `device_id` | An enrolled phone, or the root |
| `move_root` | `new_root_pub`; `new_root_epoch` (= `root_epoch` + 1); `sealed` | The current root |

Root signatures are Ed25519 over the text; phone signatures are DER ECDSA P-256 SHA-256 over the text, both b64u.

**Rules each vault applies when it receives a statement:**
- a genesis whose phones are not sorted ascending, or repeat one, is refused (a record stored before this rule still replays);
- a phone-signed statement is refused unless the phone is enrolled in the vault's current record, so a removal that reached a vault is final there;
- a phone may branch only from a statement the vault received in the last 24 hours; it may always build on the current head; root statements may branch from anywhere;
- a phone removed on a line is never added back on it (a phone that returns enrols with a new key);
- quotas: 16 statements per phone, 512 phone-signed additions per record, 16 phones in a genesis, 64 KiB per statement. Root statements and removals are never counted against the record's cap.

### 7.1 Conflicts

Two statements can share a `prev` when two parties act at once. Each vault resolves from the statements and the order in which it received them:

1. A line containing a root statement after the fork beats one without. Between two root lines, the line whose first root statement this vault received first wins. `issued_at` never decides: its signer chooses it, and a root statement that reaches a vault days late (a recovery, a removal) is still taken.
2. Otherwise, a `remove_device` of phone P voids every statement signed by P after the fork, and every statement signed by a phone a voided statement added. A removal counts only if it is not itself voided. The line that loses statements this way loses.
3. Otherwise, the first line the vault received stands.

An approval signed on a losing line is refused. Operations a phone performed before its removal reached a vault stand.

**Calls.** `PutHolderStatements { holder_id, statements: [{text, signature}] }` needs a signed-in caller, and only for a holder that a key on this vault names. `GetHolderRecord { holder_id }` (no bearer) returns the stored statements and the head. A record names phones' public keys and nothing about the person. When a key moves, the client puts the record on the target vaults before the first approval there.

**Vectors:** [`crates/enclave-os-vault/testdata/holder_vectors.json`](../crates/enclave-os-vault/testdata/holder_vectors.json), written and replayed by the vault's tests: identifiers, a record, approvals accepted and refused, statements refused, quotas, and a recovery delivered 30 days late that wins over a later-received, earlier-dated root line.

## 9. Renewals and moves

The app (its runtime) renews its own key before it expires. It holds the secret and carries the policy, read fresh from the source vault over its attested connection. A renewal needs no approval: the policy it carries is the key's own.

- **In place.** `CreateKey { handle: successor, predecessor, grant, ... }`: the vault copies the predecessor's policy, `policy_version` and key check value, and ignores the grant's policy. It refuses if the predecessor is missing, expired or of another key type, if the grant changes `exportable`, or if the caller is not the key's owner or an enclave its policy names.
- **To another constellation, or a rotation.** The app reads `GetPolicy` (the policy and `policy_version`) and `GetVaultIdentity` (the source's `billing_id`) from the source vault, then calls `CreateKey { handle: successor, policy, policy_version, source_billing_id, carried_exportable, carried_key_type, grant, ... }` on each target vault. `predecessor` may name the old handle for the audit log.
- **The target vault checks:** the caller is the owner or an enclave the carried policy names; `policy_version` is at least 1; `source_billing_id` equals its own `billing_id` (keys do not cross billing configurations); `carried_exportable` and `carried_key_type` equal the grant's, so a carried key keeps its shape. It creates the successor with that policy and `policy_version`.
- **An in-place renewal records its predecessor; nothing else does.** The vault sets `renewed_in_place_from` only when it copied the policy from a predecessor on this vault, never from a request, so a carried create cannot claim to supersede a key. A renewal in place of a single-vault key must keep exactly the same value (the vault compares it); a Shamir share is fresh by design.
- **Generations exist only through renewals.** A generation is named `<base>/gen-<n>` (n >= 2), a marker nothing else uses. A first creation (no predecessor, no carried policy) of any handle whose last segment is `gen-<digits>` is refused. `GetKeyInfo` reports `renewed_in_place_from`. A client that takes a name's newest generation should accept generation n > 1 only when it names generation n - 1, or, for a carried move (no link), only when no older generation of that name exists.
- **Capability `generations-v1`.** A build that enforces the rules above, reports the link and keeps a carried key's shape lists `generations-v1`. A field's absence proves nothing, so a client trusts a link only from a vault listing the capability, over a connection pinned to its build.
- **Threshold keys** renew by resharing: same handle, same public key, under the owner's approval of the resharing context.

### 9.1 Deleting the previous generation after a renewal

After a successful automatic renewal in place, the app deletes the previous generation itself, with no approval.

`RetireKey { handle, successor, successor_members }` -> `KeyRetired { was_present }`:
- The caller is an enclave the predecessor's policy names (a `Tee` principal). This is a request of its own, not the owner's `DeleteKey` rule.
- **Only a generation the vault knows is superseded:** the successor is on this vault, unexpired, and its record's `renewed_in_place_from` is `handle`; `successor_members` (sorted, unique, non-empty) include this vault. The live generation is never reachable this way, whatever the caller claims.
- **After a move, the old generation is not retired by the app.** The old vault cannot see the successor; the old generation goes when it expires.
- Idempotent: a predecessor already gone returns `was_present: false`.
- Refused for threshold keys.
- Leaves a tombstone with op `retire` (§9.3).

### 9.2 Deleting the old key of a migration or upgrade

On a migration or an upgrade, the owner approves the old key's delete together with the promote (or creation) of its successor. The delete is presented only after the migration or upgrade has succeeded.

- **The approval** is a binding v2 with `op` `delete_after`, `handle` = the old key, and `target` = hex `H("privasys-delete-after-v1\n" successor_handle "\n" successor_target)`. `successor_target` is the target of the successor's `promote` (its profile digest), or `-` when the successor is created, not promoted.
- **The request** is `DeleteKey { handle, after: { successor, successor_target }, binding }`; the vault recomputes the target from `after`.
- **Lifetime:** up to 24 hours, for this op only (§5).
- **A key is never its own successor:** the vault refuses a `delete_after` whose successor is the key being deleted.
- **The vault refuses the delete until the successor has succeeded, where it can see it.** If the successor is on this vault, it must be live and unexpired, its policy must have the same owner principal as the key being deleted, and it must have been created later. When `successor_target` is a profile digest, the successor's policy must already list a TEE profile with that digest, which means the promote was applied. A successor tombstoned on this vault is refused.
- **Where the successor is on another constellation**, the old vault cannot see it. There the client presents the delete only after confirming the new key works. The binding still confines the approval to that successor.
- Spent once, like every binding.

### 9.3 Tombstones

A deleted key leaves a tombstone, so the deletion and the key's history can still be read, and its handle is not reused, until the key would have expired anyway.

- **When.** `DeleteKey` (plain or `delete_after`) and `RetireKey`. The key record is removed with its material; in its place the vault writes `tomb:<handle>`.
- **Material never survives a tombstone.** The sealed store has no multi-key transaction, so the order makes it safe: the tombstone is written first, then the key record (with its material), its `prev:` share and its place in the owner's index are deleted. Any later touch of the handle finds the tombstone and completes the deletion before answering. The housekeeping also completes half-done deletions: it runs on the back of ordinary requests at most every 300 s, over an index of tombstoned handles (`__tombs`), visiting at most 100 per pass from a rotating cursor.
- **What it holds, never material:**

  ```json
  {
    "handle": "...", "key_type": "...",
    "final_policy": { ... }, "final_pd": "<hex>", "final_policy_version": 7,
    "op": "delete | delete_after | retire",
    "approver": "oidc:0:<sub> | tee:<caller>",
    "vault_op": "<the binding's vault_op, or ->",
    "successor": "<handle, or ->",
    "deleted_at": 1764000000,
    "expires_at": 1771776000,
    "audit_next_seq": 12
  }
  ```

  The final policy is kept whole because it decides who may read the tombstone and the log. `expires_at` is the key's original expiry.
- **The audit log is kept.** Entries at `audit:<handle>:<seq>` stay, with the deletion as the last entry, and `ReadAuditLog` works on a tombstoned handle for the principals the final policy resolves.
- **`GetKeyInfo`** on a tombstoned handle returns `{"KeyTombstone":{"handle","key_type","op","deleted_at","successor","expires_at"}}` to the same principals (`KeyDeleted` stays the plain answer to a successful `DeleteKey`). Every other operation on it is refused with exactly `key deleted at <deleted_at> (<op>); successor <successor>; the handle is reusable after <expires_at>`. Clients match the prefix "key deleted" (Go: `IsKeyDeleted`). The platform's manager bearer is told as the principals are. `RetireKey` of a tombstoned handle answers `KeyRetired { was_present: false }` to a principal.
- **The handle cannot be created again** while the tombstone exists. Every creation path is refused: a first creation, a carried create, an in-place renewal and a threshold creation alike, with `handle deleted at <deleted_at>; reusable after <expires_at>: choose another name` (Go: `IsHandleTombstoned`).
- **Purge.** After `expires_at` the tombstone and the key's audit entries are deleted, lazily whenever the handle is touched and by the housekeeping. Never without trusted time. After the purge the handle is "not found" again and may be created.
- **Not listed.** `ListKeys` lists live keys only.
- **No existence oracle.** Handles can name a person, so only the principals the final policy resolves learn that a handle was deleted. Any other caller gets exactly the answer it would get for a live key it is not a principal of (`caller is not in policy.principals`), never "key deleted" and never `KeyTombstone`.
- **Retention.** A tombstone keeps the owner's subject, the approver and the final policy until the key's original expiry, at most 90 days after the key was created, and is then purged with the key's audit log.

#### 9.3.1 Re-created names and pending keys

**Re-created names.** A deleted name comes back as a NEW key (new value, its own creation and approvals) under a fresh handle `<base>/new-<k>` (k = 2, 3, ...), never as a generation of the deleted one.

- **The vault** accepts a first creation of a handle whose last segment is `new-<digits>` ONLY with the owner's bound `create` approval (§5: `op` `create`, the binding names the handle, `target` = `PD` of the new key's policy in the vault's stored form, as `CanonicalisePolicy` returns it, `policy_version` 0; the bearer must be the policy's owner, with the canonical step-up), never on a grant alone. The policy must be sent in stored form. A re-created name is not a renewal in place. The vault records `created_by_owner_approval: true` on the key, set by the vault, and `GetKeyInfo` reports it. The build lists it under `tombstones-v1`.
- **Clients** can rely on `created_by_owner_approval`, read from the pinned vaults, to confirm that a re-created name was made by its owner, and treat a `new-<k>` without it as unresolved. `gen-<m>` beneath `new-<k>` follows the generation rules of §9, with `new-<k>` playing generation 1.
- **Beneath `new-<k>`, only linked renewals.** Any handle with a `new-<digits>` segment that is not its last may only be created by a renewal (a predecessor here, or a carried policy) and must end in `gen-<m>`; the vault refuses any other child. Rotating a re-created key to a new value is a delete and a further re-creation (`new-<k+1>`).

**Pending threshold keys.**
- A threshold key created by a DKG or resharing session is pending on a vault from its commit until it first serves an operation (a signing round, a crypto operation, or a deal of a resharing). The vault records the session id and the creating caller.
- `FrostDkgAbort` / `FrostReshareAbort` take an optional `handle` and remove a pending key, accepted only for a key in that state, within its own session (same session id, same caller), at most 300 s after its commit, and never once the key has served any operation.
- An aborted pending key leaves no tombstone: it never existed as a usable key. The abort is audited (`AbortPendingKey`), the aborted key's audit entries stay, and a later creation of the same handle continues that log.
- A key that has served is deleted only through `DeleteKey`, with a tombstone, like any other.

## 10. Key check value

### 10.4 The key check value of a whole key

- At creation, the creator, who holds the whole key, may send `key_check` = `{ salt_b64, digest_hex }` in `CreateKey`: `digest_hex` = hex `Argon2id(password = key, salt = "privasys-key-check-v1" || salt, t = 3, m = 64 MiB, p = 1, length = 32)`, with `salt` 16 random bytes (b64u in `salt_b64`). For a split key, every vault receives the same pair beside its share. A slow function, not a hash, so a single vault's sealed state does not make a low-entropy secret cheap to guess.
- The vault checks the form (a 16-byte salt, 64 lower-case hex digits), stores it and never returns it from any call.
- A renewal in place copies it with the policy. A renewal onto another constellation, or a rotation, sends a fresh one, with a new salt, as any creator does.
- A vault cannot check `key_check` against a share. Split keys are meant for high-entropy secrets.

## 13. The `Approvals` condition and holder proofs

A rule may require consent from approvers the vault verifies itself, beside or instead of an `OidcStepUp`:

```
{"Approvals": {"from": [{"Manager": 0}], "min_distinct": 1, "distinct_from_proposer": false}}
```

- `from` names person slots (`Owner`, `Manager(i)`, `Auditor(i)`); `min_distinct` is at least 1 and at most the number of slots. A rule with two `Approvals` conditions needs both. Distinct approvers are distinct slots, not distinct people.
- **A holder consents; it never calls.** `Principal::Holder { holder_id }` sits in `managers[i]` or `auditors[i]` (never as owner, never in `tees`) and never matches a caller. A request is still made by a caller the vault authenticates.
- **Proofs travel inside `binding`:**

```
"binding": { "members": [...], "approvals": [{
  "approver": {"Manager": 0},
  "proof": {"Holder": { "device_id": "<hex>", "holder_head": "<hex>", "nonce": "<b64u, 16 bytes>",
                        "exp": 0, "signature": "<b64u DER ECDSA P-256>",
                        "statements": [{"text": "...", "signature": "..."}] }}
}]}
```

- **Checks per holder proof:** apply any `statements` (§7); `holder_head` is on the vault's winning line and `device_id` is enrolled in its latest state; the slot is in `from` and holds that holder; the §5 text rebuilt with `approver = holder_id`, `holder_head`, `nonce` and `exp` verifies under the phone's pinned approval key; `now <= exp <= now + 600` (24 hours for `delete_after`); the text is spent until `exp`.
- **A holder always guards rule changes.** When any rule requires `Approvals` from a slot, every rule that lets a person `UpdatePolicy` must name that slot too, so a sign-in alone cannot change the rules and drop the holder.
- **Adding and removing holders.** The owner may append `Holder` managers and `Approvals` conditions naming them even when `Managers` or `Operations` is not in `owner_can` (audited `AddHolders`), and remove them with the holders' own approval of that change (`RemoveHolders`). Nothing else may change in the same update, and neither field may be `immutable`.
- **Approval by default** (§4) counts an `Approvals` condition as an approval.

## 14. Hardware pinning

`AttestationProfile.allowed_platform_ids`: an optional list of platform identities, lower-case hex, as the attestation server reports them (the Platform Instance ID, else the PPID, else the SEV-SNP CHIP_ID).

- Empty or absent: no hardware check. It is absent from the stored form when empty, so existing policies and digests are unchanged. At most 64 entries of 2 to 128 hex digits, no duplicates; anything else is refused when written.
- When a request matches a profile that lists platforms, the vault sends the list to each attestation server of the profile and checks each answer itself: every server must report a platform identity on the list. No server, a mock quote or a missing identity is refused.
- The list is part of the profile everywhere: policies, staged profiles, `PD`. Auto-migration never accepts a staged profile whose list differs from the active one. The promote binding's profile digest gains one `platform:<id>` line per entry.

## 15. Providers on a key, and pinned security keys

Available from vault release `vault-v0.53.0`.

**Providers.** A policy may name the identity providers it trusts, each as issuer plus audience:

```json
"providers": [{ "iss": "https://login.microsoftonline.com/<tenant>/v2.0", "aud": "<client id>",
                "subject_claim": "oid", "roles_claim": "roles", "jwks_uri": null, "binds": false }]
```

- A token is accepted for a provider only if its `iss` equals `iss`, its `aud` contains `aud`, its signature verifies under the provider's key set, and it is in date. The subject is read from `subject_claim` (default `sub`), roles from `roles_claim` (default `roles`), verbatim.
- `Principal::Oidc { provider: <index>, sub, required_roles }` names a provider by index. A policy without `providers` uses the vault's default provider, as every earlier key does; a policy with `providers` uses indices only. At most 8 providers per key. Adding a provider counts as a change of `Managers`; editing or removing one as a change of `Owner`.
- `binds` says whether the provider puts the operation into its tokens (`vault_op`). A provider that does not bind identifies people and lets them call; it never approves. Its people approve with a pinned security key.
- A key's provider never gains the platform's right to stage builds on keys it does not own.
- Key sets are fetched only for providers a stored key or a grant names, at most 64 KiB and 20 keys per set; the cache holds at most 256 sets.

**Consent proofs.** `Approvals.from` may name `Holder` slots (§13), `Credential` slots, and `Oidc` slots whose provider binds:

- `Relayed { token }`: the provider's token for that slot's subject and roles, `amr` with `webauthn`, at most 300 s old, `vault_op` the hash of the §5 text with `approver = oidc:<index>:<subject>`.
- `Credential { credential_id, nonce, exp, assertion: { authenticator_data, signature } }`: a security key's signature, checked by the vault itself.

**Pinned security keys.** `Principal::Credential { credential_id, public_key (COSE, b64u), label, enrolled_by }`:

- The key is registered to the relying party `privasys-vault:`, which is not a web domain, so no website can ever ask it to sign. The approver's own client hands the key `H(text)` as its client data hash, over CTAP or the platform's WebAuthn API, never through a browser page.
- The vault checks `rpIdHash = H("privasys-vault:")`, user presence and user verification set, and the signature (ES256 or EdDSA) over `authenticator_data || H(text)`, with `approver = credential:<credential_id>`. The signature counter is not checked. The text is spent until `exp`.
- Enrolment is a rules change made as for holders (`AddApprovers`); the request also carries the new key's signature over `privasys-vault-enrol/v1\n<handle>\n<PD(new policy)>` as proof of possession and, when `enrolled_by` names a provider, a fresh token from it for that subject.
- **Vectors:** [`crates/enclave-os-vault/testdata/credential_vectors.json`](../crates/enclave-os-vault/testdata/credential_vectors.json).

## 16. App approvals

Approvals of an app's own operations use the §5 text with **no members**:

```
privasys-vault-approval/v2
0
<op>
<handle>
<target>
<policy version>
<approver>
-
<nonce>
<exp>
```

| `op` | `handle` | `target` | `policy version` |
| --- | --- | --- | --- |
| `app_policy` | `app:<app id>:policy` | hex `H(document bytes)`, exactly as signed and stored | the document's `seq` |
| `app_recovery` | `app:<app id>:recover:<recovery id>` (a UUID) | hex `H("privasys-drive-recovery/v2\n" recovery id "\n" tenant id "\n" grantee sub "\nread\n" ttl seconds "\n" reason)` | `0` |

- A vault refuses a text that names no member, so an app approval can never act on a key; the app, or the service that checks a recovery, rebuilds its text with none, so a vault approval never matches there. The `app:` handles are disjoint from key handles.
- The checker builds the handle itself (the app id it was loaded with, or its own recovery record), never from the request, and refuses empty values and line breaks.
- The approval request carries what the approver is shown: the policy document as signed, or the recovery's fields, checked against the target.
- App policies may be approved in a batch, each entry its own text and document; a recovery is always approved on its own, and app entries are never mixed with key operations.
- **Vectors:** [`crates/enclave-os-vault/testdata/app_approval_vectors.json`](../crates/enclave-os-vault/testdata/app_approval_vectors.json).

## 17. Who created a key

A vault that publishes `key-creator-v1` records, for every key it creates with `CreateKey`, who created it: only what it verified when it bound the creation grant to its caller (§ key-creation grants). `GetKeyInfo` returns it as `creator`, to the key's principals only.

- `{"kind": "tee", "app_id", "tee", "measurement", "rtmr1"?, "rtmr2"?, "workload_digest"?, "grant_sub", "grant_platform"}`: the grant was bound to the caller's TEE. `app_id` is the caller certificate's app-id (OID 1.3.6.1.4.1.65230.4.1), `measurement` the quote's MRENCLAVE (SGX) or MRTD (TDX), `rtmr1` and `rtmr2` the quote's TDX registers, `workload_digest` the certificate's workload image digest (OID 1.3.6.1.4.1.65230.4.2) when it carries one. All lowercase hex.
- `{"kind": "holder_of_key", "cnf", "grant_sub", "grant_platform"}`: the grant was bound by its `cnf` to the caller's certificate thumbprint.

A renewal in place also keeps its predecessor's creator as `carried_from` in the stored record. A threshold key (created by its DKG) and every key created by an earlier build have no `creator`.

What a client does with it: on a path where it expects a NEW key (a first boot, the new handle of a rotation or a move) and finds one already there, it adopts it only if every member of the group answers with a `tee` creator naming the client's own app id, measurement and workload digest (from its own sealed configuration and attested identity, never from the key's policy), all members agree, and the key check matches. Otherwise it fails closed and names the creator. A vault without `key-creator-v1` is refused on those paths. Limit: the app id and workload digest come from the caller's certificate claims; see plans/key-creator-record.md in operations.
