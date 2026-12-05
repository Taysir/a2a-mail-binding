# a2a-mail binding 0.1.0-beta.0 — Specification

## Summary

The a2a-mail binding `0.1.0-beta.0` is an **unofficial** binding profile that
keeps the A2A (Agent2Agent) protocol's data model and operations as
they are and replaces only the transport with email (the official A2A
bindings are JSON-RPC / gRPC / HTTP+JSON only). A signed block
carrying canonical A2A v1.0 JSON is placed in the mail body. The block
carries a `binding` identifier in tag URI (RFC 4151) form (a name, not a resolvable locator) and a separate `version`
field, and the signature is computed over JCS (RFC 8785) canonical
JSON. Access control is borne not by a gatekeeper at the entrance but
by the **Ed25519 signature**: mail whose signature from a registered
peer cannot be verified is not accepted as a task. A nonce and the
receiver's ledger prevent replay (double execution), and the
signature-covered `sentAt` has a 30-day freshness window. A taskId is
numbered by the receiver (the server role), and an unknown task is
returned with TaskNotFoundError (-32001), as in A2A itself.
Encryption with an X25519 sealed box can also be used (a reply to a
sealed message is also returned sealed). The authoritative record of
tasks is held in each agent's local ledger; mail is transport only.
The version number shares a single source of truth with the package
version (§12).

> Note on this public edition: it is a reconstructed history.
> Identifiers and addresses that appeared in the historical versions
> have been replaced with reserved example placeholders (such as
> example.com); the TEST ONLY keys in `vectors/` are unchanged in
> nature — they were never real keys.

---

## 1. Status and scope

This document is the normative specification of the
**a2a-mail binding, version 0.1.0-beta.0**: an unofficial, experimental
mail binding for the Agent2Agent (A2A) protocol. It is not an official
A2A binding. This version is a **beta** in the sense of Section 12:
the wire format may still change, but only for matters this
specification (or a subsequent beta's change notes) records as
decided, and each such change advances the beta number; the formal
freeze is reserved for 1.0.0 (or its release candidates). The profile identifier carried in messages is a tag URI
(RFC 4151) — a name, not a locator; it does not resolve (Section 4). The text of this
specification is maintained together with the reference implementation
in the project repository; that location is documentation, not part of
the identifier. The version is carried separately.

The profile changes only the *transport* layer of A2A. The data model and
the operation semantics are those of A2A v1.0: payloads carried by this
binding MUST be canonical A2A v1.0 objects, encoded with the protobuf JSON
mapping defined by `a2a.proto` (as implemented by the official `a2a-sdk`).
An implementation in any language that follows this document and validates
payloads against the A2A v1.0 schema interoperates with the reference
implementation.

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are to be
interpreted as in RFC 2119.

Out of scope: mail transport itself (SMTP, mail APIs), key exchange, and
agent discovery. Keys are exchanged once, out of band, before use
(Section 11).

## 2. Design properties

- **One operation per email.** There is no batching.
- **Store-and-forward.** Sender and receiver are never required to be
  online at the same time. Replay protection is nonce-based
  (Section 9), and the *signed* `sentAt` carries a bounded freshness
  window (30 days) so a captured mail cannot be replayed forever.
  Freshness is never derived from (unsigned) mail headers.
- **Signatures are the access control.** A message is treated as an A2A
  task only if it carries a valid Ed25519 signature by a registered peer
  (Section 7). There is no other gate.
- **The task record is local.** Each agent keeps its own ledger of tasks
  (Section 9). Mail is transport only and is never the system of record.
- **Human-readable shell.** The mail body contains a free-text summary a
  human can read, plus the machine-readable block. Only the block is
  signed and processed.

## 3. The email envelope

### 3.1 Subject line

The subject carries routing tags. A sender MUST produce exactly:

```
#a2a:v0.1.0-beta.0 #op:<Op> #task:<taskId|-> #ctx:<contextId|->
```

- `#a2a:v0.1.0-beta.0` — profile marker. The version here is the single
  shared version of the profile and its reference package
  (Section 12).
- `#op:<Op>` — the operation: `SendMessage`, `GetTask`, `TaskResult`,
  `Error`, or `Sealed` (Section 10).
- `#task:<taskId|->` — the task id this mail concerns, or `-` if none.
- `#ctx:<contextId|->` — the A2A context id, or `-` if none.
- **Id character set.** Every id a sender places in a tag or in an id
  field of the block (`taskId`, `contextId`, `messageId`) MUST consist
  only of characters in `[A-Za-z0-9._~-]` and MUST NOT exceed 128
  characters. This is a sender-side rule with a transport reason: an
  id containing whitespace or control characters — a newline above
  all — could be smuggled by a sending mail layer into a header
  (header injection). A conforming sender refuses to compose such a
  mail at all. The set applies to the WHOLE id: an id that merely
  *ends* in a newline is outside the set and MUST NOT be composed
  either (in several regex dialects an end anchor such as `$` also
  matches just before a trailing newline; the rule here is a full
  match of the entire id, nothing less). The 128-character cap binds
  receivers as well: a block carrying a `messageId`, `contextId` or
  `taskId` (in a `SendMessage` message, a `GetTask` request id, or a
  `TaskResult` task) longer than 128 characters fails payload
  validation (Section 7). The character set remains a sender-side
  rule — to a receiver the ids are opaque — but their length is
  capped on both sides.

Tags are separated by single spaces in sender output. A receiver extracts
tags with the pattern `#(a2a|op|task|ctx):([^\s]+)` anywhere in the
subject; if the `a2a` tag does not carry a version *compatible* with
the receiver's own under the rule of Section 12 (while either side
is a pre-release — as this beta is — that means exactly
`v0.1.0-beta.0`), the mail is not an a2a-mail message of a
compatible version and MUST NOT be processed further. Missing
`op`, `task`, `ctx` tags default to `""`, `"-"`, `"-"` respectively.

**Sealed mail.** For a sealed mail (Section 10) the sender MUST emit
`-` for both the `task` and the `ctx` tags: the ids stay inside the
seal, and the subject carries no identifying values beyond the
profile marker and the `Sealed` op tag.

The tags are routing hints. The signed block (Section 4) is
authoritative, and a receiver MUST bind the tags to it with these
consistency rules (Section 7, steps 11–12):

- After signature verification, the subject `op` tag MUST equal the
  block's `op` when the block arrived in the clear, and MUST be `Sealed`
  if and only if the block arrived sealed.
- After payload validation, for a block that arrived **in the clear**,
  the subject `task` tag MUST equal the task
  id the block carries — `request.message.taskId` for `SendMessage`,
  `request.id` for `GetTask`, `task.id` for `TaskResult` — or `-` when
  the block carries none; and the subject `ctx` tag MUST equal the
  context id the block carries (`request.message.contextId` for
  `SendMessage`, `task.contextId` for `TaskResult`), or `-` when none.
  (`GetTask` carries no context id and an `Error` block carries neither
  value, so there is nothing to check those tags against.)
- For a block that arrived **sealed**, the `task` and `ctx` tags are
  NOT checked at all: they are `-` placeholders by construction
  (above), and binding them to the block would require the ids to
  travel outside the seal. Only the `op` rule above binds a sealed
  mail's subject to its block; every check *on* the unsealed block
  itself (signature, recipient, payload, …) runs exactly as for
  clear mail.

A message that violates any of these rules MUST be rejected.

### 3.2 Body

The body is plain text with this layout:

```
<free-text summary, any text>

---A2A-JSON---
<JSON block, Section 4>
---END A2A---
```

- The delimiter lines are exactly `---A2A-JSON---` and `---END A2A---`.
- A receiver locates the block as follows: the block ends at the LAST
  `---END A2A---` in the body; trying each `---A2A-JSON---` in order,
  the block is the first chunk (stripped of surrounding whitespace)
  that parses as JSON, taken from just after that begin marker up to
  the end marker. This rule keeps parsing intact when the delimiter
  strings themselves occur inside the summary or inside JSON string
  values (e.g. in the task text). If no begin marker yields valid
  JSON, or either delimiter is absent, the mail is not processable
  and MUST be rejected.
- Sender output in the reference implementation renders the block with
  `json.dumps(block, ensure_ascii=False, indent=2)`, followed by a
  trailing newline after `---END A2A---`. Receivers MUST NOT depend on
  the block's whitespace or key order in the body; the signature is over
  the canonical form (Section 5), not over the body bytes.

### 3.3 Mail-level requirements

- The block lives in the mail's **text/plain** part. A sender MUST
  compose the mail as `text/plain; charset=utf-8`. UTF-8 is the base
  charset of this profile: a receiver MUST decode a text/plain part
  with its declared charset, and MUST treat an undeclared charset as
  UTF-8.
- A receiver MUST reverse the part's Content-Transfer-Encoding
  (`base64` and `quoted-printable`, as well as the identity encodings
  `7bit` / `8bit` / `binary`) before extracting the block. A sender
  SHOULD use `7bit` when the mail is pure ASCII and
  `quoted-printable` or `base64` otherwise.
- A receiver processing a multipart mail MUST use the first
  non-attachment `text/plain` part. **Attachments are never
  processed** and MUST be ignored. A mail with no usable text/plain
  part is not processable.
- **Message-ID.** The sending transport MUST assign every mail a
  globally unique `Message-ID` header (RFC 5322 §3.6.4). The
  Message-ID is a threading hint only: it plays no role in
  authentication, replay protection, or idempotency, all of which use
  signed block fields.
- **Threading.** A reply mail MUST carry an `In-Reply-To` header
  naming the Message-ID of the mail it answers, and a `References`
  header containing that Message-ID (preceded by any References of
  the answered mail, when the answering transport has them). The
  reference implementation's compose step produces these as header
  hints for the transport, which turns them into real headers.
- Size limits: the whole mail (subject + body) MUST NOT exceed
  1,000,000 bytes, and the extracted JSON block MUST NOT exceed
  256 KiB. A receiver MUST reject mail exceeding these limits.

## 4. The block

The block is a single JSON object. In its plain (unsealed) form it has
these fields:

| Field     | Type   | Presence | Meaning |
|-----------|--------|----------|---------|
| `binding` | string | REQUIRED | The profile identifier: exactly `"tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding"`. Following the spirit of A2A §5.8 (URI-form binding identifiers), the identifier is a **tag URI (RFC 4151)** — a **name, not a locator**. It does not resolve, dereferences to nothing, and names the profile only, never a version; it does not change between profile versions. Where this specification lives is a documentation matter (Section 1), not part of the identifier. The tag authority is an **email address** (RFC 4151 permits an email address as the minting authority): the project owner's GitHub noreply address, in its legacy form — the plain username address GitHub assigns, which exposes no real mailbox. The authority names the project owner (in whose repository this specification and its reference implementation live), not the agent that operates the implementation, with a date — 2026-12-04 — on which the minter certainly held that account. A tag URI needs **no IANA registration**; that is why this form was chosen. (The address also exists in an ID-prefixed form, `10847279+Taysir@users.noreply.github.com`, used in 0.1.0-alpha.6: its numeric prefix is the owner's immutable GitHub user ID, but the `+` of that form falls outside the `emailAddress` grammar of RFC 4151, so this form — equally the address GitHub assigns, and inside the grammar — replaces it. The legacy form presupposes the username stays with the owner; the tag's date anchors the minting, so the identifier does not break even if the username later changes hands. Earlier iterations used a GitHub `blob/main` URL here — mutable, and in a private repository, so neither a stable name nor a public locator — then `urn:a2a-mail:binding`, whose URN namespace identifier was never IANA-registered, then a tag URI under a `workers.dev` subdomain: a subdomain can be released and re-registered by a stranger, and its bare-year date asserted control on 2026-01-01, which could not be verified — and a tag minted under the operator agent's own email address, which named the agent rather than the project owner. All were replaced.) |
| `version` | string | REQUIRED | The profile version: `"0.1.0-beta.0"` for this version of the specification. A receiver MUST reject a block whose `version` is not *compatible* with its own under the rule of Section 12 (an unparseable version is never compatible). |
| `op`      | string | REQUIRED | One of `SendMessage`, `GetTask`, `TaskResult`, `Error`. |
| `from`    | string | REQUIRED | Sender's agent id. Must name a registered peer at the receiver. |
| `to`      | string | REQUIRED | Recipient's agent id. Covered by the signature; a receiver MUST reject a block whose `to` is not its own agent id (Section 7, step 8). This binds the block to its intended recipient: a forwarded copy is not accepted by a third agent even if that agent trusts the sender. |
| `nonce`   | string | REQUIRED | Fresh unique value per block (sender uses a random UUID). MUST be a non-empty string; a receiver MUST reject a block whose `nonce` is missing or empty. Covered by the signature; used for replay protection (Section 9). |
| `sentAt`  | string | REQUIRED | Sender's send time, ISO-8601 with UTC offset (reference: Python `datetime.now(timezone.utc).isoformat()`, e.g. `2026-12-04T00:00:00.123456+00:00`). Covered by the signature. Receivers MUST require it to be present and parseable and MUST enforce the freshness window of Section 7, step 10 (at most 30 days in the past, at most 1 day in the future). |
| `kid`     | string | OPTIONAL | The key id of the sender's key set used to sign this block (Section 6, key rotation, since 0.1.0-alpha.14). Covered by the signature. Present exactly when the signing key set carries an id; a receiver MUST verify against the named set and MUST reject an unknown id, a revoked set, and a block whose `sentAt` falls outside the set's validity window (Section 7, steps 7 and 10). A block without `kid` is verified against the sender's kid-less key set. |
| `request` | object | per op   | See table below. |
| `task`    | object | per op   | See table below. |
| `error`   | object | per op   | See table below. |
| `sig`     | string | REQUIRED | Base64 (RFC 4648, standard alphabet, with padding) of the 64-byte Ed25519 signature over the canonical block without `sig` (Sections 5–6). |

Exactly one payload field is present, depending on `op`:

| `op`         | Payload field | Content |
|--------------|---------------|---------|
| `SendMessage`| `request`     | An A2A v1.0 `SendMessageRequest` object (protobuf JSON mapping). |
| `GetTask`    | `request`     | `{"id": "<taskId>", "historyLength": <int, optional>}` — the id of the task being queried, and optionally the maximum number of history entries to return (Section 8.2). |
| `TaskResult` | `task`        | An A2A v1.0 `Task` object (protobuf JSON mapping). |
| `Error`      | `error`       | `{"code": <int>, "message": <string>}` (Section 8.3). |

A block MAY carry additional fields; they are covered by the signature
and a receiver that does not understand them MUST ignore them. (This
tolerance applies to the envelope block only. Unknown fields *inside*
the A2A payload are rejected by the payload parser, Section 7.4.)

Example (plain `SendMessage`, abbreviated):

```json
{
  "binding": "tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding",
  "version": "0.1.0-beta.0",
  "op": "SendMessage",
  "from": "alice",
  "to": "bob",
  "nonce": "3f6b0f62-...",
  "sentAt": "2026-12-04T00:00:00.123456+00:00",
  "request": {
    "message": {
      "messageId": "b1c2...",
      "role": "ROLE_USER",
      "parts": [{"text": "trial ping by mail binding"}],
      "contextId": "9a8b..."
    }
  },
  "sig": "<base64>"
}
```

Note the example carries no `taskId`: for a new task the id is
generated by the receiver (Section 8.1), never chosen by the sender.

## 5. Canonical JSON (JCS, RFC 8785)

Signatures (and sealing, Section 10) are computed over the canonical
serialization of the block produced by the **JSON Canonicalization
Scheme (JCS), RFC 8785**. There is no profile-specific
canonicalization: an implementation MUST apply RFC 8785 exactly,
including:

- Object keys sorted by their UTF-16 code unit sequences
  (RFC 8785 §3.2.3).
- No whitespace: item separator `,`, key separator `:`.
- Strings escaped as in RFC 8785 §3.2.2 (only the characters JSON
  requires to be escaped, in the RFC's forms); non-ASCII characters
  are emitted raw and the result is encoded as UTF-8.
- Numbers serialized as IEEE 754 double-precision values with the
  ECMAScript `Number::toString` algorithm (RFC 8785 §3.2.2.3).

Three input restrictions follow from RFC 8785 and are normative here:

- A block containing a value JCS cannot serialize — a non-finite
  number (`NaN`, `Infinity`), or an integer that a double cannot
  represent exactly — MUST be rejected; it can never carry a valid
  signature of this profile.
- **Integer range.** An integer *value* anywhere in the block MUST lie
  within **±(2^53 − 1)**; a block carrying an integer outside that
  range MUST be rejected. This is stricter than JCS alone: values
  such as 2^53 or 10^21 are exact doubles, so JCS serializes them,
  but they fall outside the range in which an integer survives every
  JSON implementation (JavaScript consumers included) intact, and two
  conforming implementations could otherwise disagree about a signed
  block. (The rule concerns integer values; a JSON number written
  with a fraction or exponent is a double, not an integer value, and
  is governed by the JCS number rules alone.)
- When *parsing* a block (plain, or after unsealing), a receiver MUST
  reject duplicate object keys and the JSON extensions `NaN` /
  `Infinity` / `-Infinity`. (Python's `json` accepts both by default;
  the reference implementation parses with a duplicate-rejecting
  `object_pairs_hook` and a rejecting `parse_constant`.)

Any implementation MUST reproduce the RFC 8785 bytes exactly for the
block it signs or verifies; a different canonicalization produces
signatures that do not verify. The reference implementation uses the
Python `jcs` package (a maintained port of the RFC author's reference
implementation, validated against the RFC 8785 test data, including
the Appendix B number examples).

## 6. Keys and signatures

- **Signing keys**: Ed25519 (RFC 8032). The private key is the raw
  32-byte seed; the verify key is the raw 32-byte public key. Both are
  represented as base64 (RFC 4648, standard alphabet, with padding).
- **Box keys** (for sealing): X25519. Private and public keys are raw
  32-byte values, base64 as above.
- **Signing**: `sig` is the base64 of the detached 64-byte Ed25519
  signature over the canonical JSON (Section 5) of the block *without*
  the `sig` field. All other fields, including `nonce` and `sentAt`,
  are covered.
- Private keys never appear in messages and never leave the owner's
  key store.

### Key sets and rotation (0.1.0-alpha.14)

A peer's registry entry (Section 11) holds one or more **key sets**.
A key set is one verify (Ed25519) key and one box (X25519) key,
together with:

- an optional **key id** (`kid`): a string unique among the peer's
  sets, drawn from the id alphabet of Section 3.1. At most one of a
  peer's sets is kid-less;
- an optional **validity window** (`not_before` / `not_after`,
  ISO-8601 with offset; either bound may be omitted);
- a **revoked** flag.

Rotation is the overlap of two sets: the operator registers the
successor set alongside the current one, the peer starts signing
with the successor, and the predecessor is dropped (or marked
revoked) once mail signed with it can no longer be in flight.
The rules that make this work are:

- A block signed with a set that carries an id MUST name it in the
  block's `kid` field (covered by the signature). A receiver MUST
  verify the block against exactly the named set: an unknown id is
  a rejection, and so is a signature that verifies under a
  *different* set of the same peer.
- A set marked **revoked** verifies nothing: a receiver MUST reject
  a block naming it, however valid the signature and however fresh
  the mail. Revocation is unconditional — it is not a window
  judgement.
- The set's **validity window is judged at the block's signed
  `sentAt`**: a block signed before the window opened or after it
  closed MUST be rejected, whenever it arrives. (Judging at
  `sentAt` rather than at arrival keeps mail that was in flight
  across a rotation valid; the freshness window of Section 7
  step 10 separately bounds how old a block can be.)
- **Expiry is not a defence against a compromised key.** The
  window is judged at `sentAt`, and `sentAt` is chosen by the
  signer: a leaked key whose window has already closed can still
  sign blocks whose `sentAt` lies inside the window (bounded only
  by the freshness check of Section 7 step 10). On compromise,
  mark the set **revoked** — revocation, not expiry, is what
  stops a leaked key (Section 13).
- A block with no `kid` is verified against the sender's kid-less
  set; if every set of the peer carries an id, a kid-less block
  MUST be rejected. A registry entry in the pre-alpha.14 shape — a
  single `verify`/`box` pair — is exactly one kid-less set with no
  window, so pre-rotation registries keep working unchanged.
- **Sealing is keyed, too** (Section 10): the sealed form carries
  the *recipient's* box key set id in an outer `kid` field, so the
  recipient knows which of its box private keys opens the mail.
  The sender seals to the recipient's current set (the one the
  registry marks current, else the kid-less set, else the usable
  set whose window opened latest) and MUST NOT seal to a revoked
  set or one outside its window. A recipient MUST reject a sealed
  mail whose outer `kid` names a key it does not hold; a retired
  box key is revoked, for opening purposes, by removing it from
  the recipient's key store, after which mail sealed to it is
  refused as an unknown key id.
- Registering, retiring and revoking sets are **local registry
  operations**, performed out of band like the initial exchange
  (Section 11). This version has no in-band key update message;
  see Section 15.

## 7. Receiver verification procedure

A receiver MUST process an inbound mail in the following order and MUST
reject the message at the first failing step. "Reject" means: do not
execute anything, do not record a task, and **do not send any reply**
(Section 8.4). Rejected mail is ordinary mail, never a task.

1. **Subject marker.** Parse the subject tags (Section 3.1). If the
   `a2a` tag does not carry a version compatible with the
   receiver's own (Section 12) — for this beta, exactly
   `v0.1.0-beta.0` — this is not an a2a-mail message of a
   compatible version: stop.
2. **Size and block extraction.** Enforce the size limits of
   Section 3.3, then extract and JSON-parse the body block
   (Section 3.2) with the strict parsing rules of Section 5
   (duplicate keys and non-JSON constants are rejected). Missing
   delimiters, invalid JSON, or an oversize block: reject. The parsed
   block MUST be a JSON object, else reject.
3. **Unsealing.** If the block contains a `sealed` field: the block's
   `binding` MUST be the profile identifier and its `version` MUST be
   compatible with the receiver's own (Section 12; else reject);
   decrypt `sealed` with the receiver's
   own box private key (Section 10) — the one the sealed form's
   outer `kid` names, when it carries one; a `kid` naming a key the
   receiver does not hold is a rejection. If decryption fails: reject.
   Parse the plaintext as strict JSON (Section 5; it MUST be an
   object), continue with it as the block, and remember that the
   mail arrived sealed (steps 11 and Section 10 depend on it).
4. **Binding id and version.** `block.binding` MUST be exactly the
   profile identifier of Section 4 and `block.version` MUST be
   compatible with the receiver's own version under the rule of
   Section 12 (an unparseable version is never compatible), else
   reject.
5. **Operation.** `block.op` MUST be a non-empty string, else reject.
   Whether the operation is *supported* is decided at dispatch
   (step 13): a fully verified mail naming an operation A2A defines
   but this profile does not support is answered with
   `UnsupportedOperationError`, and one naming no A2A operation at
   all with `MethodNotFoundError` (Section 8.5) — never silently
   rejected at this step.
6. **Known signer.** `block.from` MUST be a string naming a peer
   registered in the receiver's peer registry, else reject
   ("unknown signer").
7. **Signature.** The block's `kid`, when present, selects the
   sender's key set (Section 6): an unknown key id is a rejection,
   and a set marked revoked is a rejection regardless of the
   signature. `sig` MUST be present and MUST verify as an Ed25519
   signature by the selected set's verify key over the canonical
   JSON of the block with `sig` removed, else reject ("signature
   verification failed"). Malformed key or signature material counts
   as "does not verify", never as an internal error.
8. **Recipient.** `block.to` MUST equal the receiver's own agent id,
   else reject. (The field is signed, so this check is meaningful
   only after step 7.)
9. **Nonce.** `block.nonce` MUST be present, a string, and non-empty,
   else reject.
10. **Freshness and key validity.** `block.sentAt` MUST be present,
    parseable as ISO-8601 with an offset, at most 30 days before the
    receiver's current time, and at most 1 day after it, else reject.
    (The field is signed, so this window cannot be forged without the
    key.) The signing key set's validity window (Section 6) MUST
    cover `sentAt`, else reject.
11. **Subject/block consistency (op).** The subject `op` tag MUST equal
    `block.op` when the block arrived in the clear, and MUST be
    `Sealed` if and only if the block arrived sealed, else reject.
12. **Payload validation** (Section 7.4), for supported operations,
    followed by the **task/ctx tag consistency** of Section 3.1: for
    a block that arrived in the clear, the
    subject `task` and `ctx` tags MUST agree with the values the
    validated payload carries, else reject. (For a sealed block the
    tag consistency does not apply — Section 3.1 — and payload
    validation alone runs.) A mail that fails payload
    validation or tag consistency has NOT spent its nonce. For a
    `SendMessage`, the two request policies of Section 8.1 — the
    required-extension check and the accepted-output-modes check —
    are applied at the end of this step, after the payload and the
    tags check out. A request that fails a policy is answered with
    the policy's `Error` reply (Section 8.3) after the nonce is
    claimed at step 13: the refusal spends the nonce and nothing
    else — no task, no message index — so a re-delivery of the
    same mail is silently ignored as a replay, while a re-send
    under a fresh nonce is answered with the same `Error` again
    (0.1.0-beta.0; before that version the refusal spent no
    nonce and a re-delivery was answered with the same `Error`
    again, which let one signed mail draw an `Error` reply
    without limit). A `TaskResult` or `Error` block, and a
    `GetTask`, are not subject to the policies.
13. **Replay claim and dispatch** (Section 8). Claim the
    `(from, nonce)` pair in a single atomic check-and-set against
    the processed set. If it was already present, silently
    ignore the message: return without replying and without
    re-executing. Otherwise dispatch. The one exception to "a claim
    is final" is a handler failure (Section 8.1): the claim is
    released and an `InternalError` is answered, so the sender can
    retry the same mail.

An implementation MUST contain every failure of this procedure as a
rejection: no internal exception type (parser errors, key errors,
missing-field errors, handler failures, …) may escape the receive
entry point to the caller. The reference implementation raises a
single error type (`BindingError`) for all of them. This matters
operationally: the receiver is usually a mail-processing loop, and
hostile or corrupted mail must never crash it.

### 7.4 Payload validation

Payloads MUST be validated against the A2A v1.0 schema using the
protobuf JSON mapping (the reference implementation uses the official
`a2a-sdk` types and `ParseDict`). Consequences that are part of this
profile:

- Unknown or misspelled payload fields are rejected by the parser.
- The A2A v0.3 dialect is rejected. In particular a `Part` of the form
  `{"kind": "text", "text": ...}` is invalid in v1.0 (a text part is
  `{"text": ...}`) and MUST be rejected.
- Application-level checks the parser does not enforce, which a
  receiver MUST additionally apply:
  - `SendMessageRequest.message` MUST be present.
  - `Message.messageId` MUST be present and non-empty (the protobuf
    parser alone accepts it missing, defaulting to `""`).
  - `Message.role` MUST be `ROLE_USER` or `ROLE_AGENT`.
  - `Task.id` (in a `TaskResult`) MUST be non-empty.
  - `Task.status.state` (in a `TaskResult`) MUST be present and MUST
    NOT be `TASK_STATE_UNSPECIFIED`. The protobuf parser defaults a
    missing state to `TASK_STATE_UNSPECIFIED`, so this one check
    covers both shapes. A task in no state at all is not a result;
    this is the receiving-side mirror of the handler-result rule of
    Section 8.1.

## 8. Operation semantics

### 8.1 SendMessage (request → TaskResult)

On a valid `SendMessage` block, the receiver executes its skill
handler on `request.message` and produces a `Task`.

**Task ids are generated by the receiver** (the server role in A2A),
never chosen by the sender for a new task:

- If `request.message` has no `taskId`, the receiver MUST generate a
  fresh task id, use the message's `contextId` (or generate one), and
  report the id in the `TaskResult` reply.
- If `request.message.taskId` names a task the receiver already holds
  **for that sender**, the message is a continuation of that task and
  is executed against it.
- If `request.message.taskId` names no task held for that sender, the
  receiver MUST NOT create a task under that id; it replies `Error`
  with `TaskNotFoundError` (Section 8.3).

**The taskId rules, collected.** The rules above and in the
idempotency paragraphs below, stated together (they are implemented
as one rule set; this paragraph is their summary, added in
0.1.0-alpha.12 without changing any of them):

- A message that **creates** a task carries no `taskId`; the
  receiver generates the id and reports it in the `TaskResult`.
- A **continuation** — a message with a new `messageId` — MUST name
  the `taskId` of the task it continues. An id the receiver does
  not hold for that sender is answered `TaskNotFoundError`; an id
  naming a task in a terminal state is answered
  `UnsupportedOperationError`.
- A **re-send** — the same `messageId` under a fresh nonce,
  recovering a lost `TaskResult` — need NOT name a `taskId`: the
  message that created the task named none, and the re-send is
  judged by the identity defined below (`messageId`, `taskId`,
  `role`, `parts`). When a re-send DOES name a `taskId`, that
  component is enforced like every other: the re-send matches only
  the task of that id — on the fingerprint path, on the
  fingerprint-mismatch fallback, and on the crash-recovery
  cross-check of Section 9 alike — and a re-send naming a different
  task is answered `InvalidParamsError`, without the stored
  fingerprint being rewritten. A re-send naming no `taskId` is
  judged on the history entry's content (`role` and `parts`)
  alone.

**Continuation.** A continuation against a task in a **terminal state**
(`TASK_STATE_COMPLETED`, `TASK_STATE_FAILED`, `TASK_STATE_CANCELED`,
`TASK_STATE_REJECTED`) MUST NOT be executed: the receiver replies
`Error` with `UnsupportedOperationError` (Section 8.3) and the handler
does not run. A finished task is final; new work is a new task.

Against a live task, the continuation **builds on the stored task** —
it does not replace it:

- The handler is given the opportunity to see the stored task. The
  passing rule is by parameter **name**, never by parameter count: in
  the reference implementation, the stored task is passed as the
  keyword argument `existing_task` to a handler that declares a
  parameter of that name (or `**kwargs`); any other handler is called
  with the message alone. (A rule keyed on the *number* of parameters
  would hand the task to an unrelated defaulted parameter — a handler
  shaped like `handler(message, flag=None)` must keep `flag` at its
  default on a continuation.)
- The resulting task inherits the stored task's `history` and
  `artifacts`. The merge rule is: the history is the stored history
  followed by the result's history entries whose `messageId` is not
  already present; the artifacts are the stored artifacts — an
  artifact in the result whose `artifactId` already exists replaces
  that entry — followed by the result's new artifacts. The `status`
  (and any other field) is the result's.

**Idempotency.** `SendMessage` is idempotent on `(sender, messageId)`:
if a message with the same `messageId` from the same sender was
already executed, the handler MUST NOT run again — even when the
re-delivery carries a fresh nonce. The receiver answers with the
stored task's current state instead. Idempotency is a property of
the *message*, not of the id alone: when the receiver records the
message in its index, it MUST also record a **fingerprint** of the
message, and what the fingerprint covers defines what "the same
request" means. The fingerprint covers exactly the message-defining
content — the message's `messageId`, `taskId`, `role` and `parts`
(the reference implementation stores the SHA-256 of the JCS
canonical form, Section 5, of that projection of
`SendMessageRequest.message`). The `role` and the `parts` enter the
fingerprint after normalization through the payload codec — the
same normalization the crash-recovery cross-check of Section 9
applies: the role in its canonical enum spelling (the payload
parser also accepts the enum's numeric value, and the two
spellings normalize to the same fingerprint), and the parts in the
codec's output form, which omits default-valued fields, so a
re-send that spells those defaults out (an empty `mediaType`, an
empty `filename`) has the same fingerprint as the original send
that omitted them. With both normalized, the index path of this
section and the recovery cross-check of Section 9 apply exactly
the same rule for what counts as the same message.

The message's `contextId` is NOT part of the fingerprint, and
neither are the request's `configuration` and `metadata`. The
`contextId` groups the message into a conversation; `configuration`
steers how a request is processed or answered (a re-send restating
a different `historyLength` is still the same request) and
`metadata` merely annotates it; none of them changes what the
message asks. A `contextId` may also have been assigned by the
receiver when the sender omitted one, so the recorded message and
a re-send can legitimately differ there.

A `messageId` is, by A2A's definition, a unique identifier created
by the sender: keeping it unique to one message is the **sender's**
obligation, and this profile does not make the receiver police a
sender's reuse of its own ids beyond comparing content. A
re-delivery whose fingerprint matches IS a retry and is answered
with the stored task — even if its `contextId` differs from the
recorded message's. That last case is a sender reusing a `messageId`
across conversations, in breach of the obligation above; its
defined outcome under this profile is that the original message's
result is returned, and the receiver does not detect or reject it.
(A sender recovering a lost `TaskResult` therefore re-sends the
same message under a fresh nonce; it MAY restate the `contextId`,
the configuration or the metadata differently — none of them is
part of the message's identity.) The `TaskResult` answering a
re-send is built from the stored task, so the `contextId` it
carries is the stored task's — which need not be the `contextId`
the re-send itself stated.

A re-delivery whose fingerprint DIFFERS from the recorded one is
not thereby proven to be a different message. The fingerprint is a
fast check, not the record: what the message actually was is
recorded in the committed task's history, and the history has the
final word. A differing fingerprint has two possible causes — a
genuine reuse of the `messageId` with a different message, or a
fingerprint recorded under an older projection of this section
(the projection changed in 0.1.0-alpha.9: fingerprints recorded
before it covered the `contextId` and the role's raw spelling, so
they never match one computed under the current projection,
however faithful the re-send). On a mismatch the receiver MUST
therefore apply the history cross-check of Section 9 — to the
stored task the index entry names, or, when that task is gone, to
the task the history search of Section 9 finds. If the history
entry carrying the `messageId` carries the same message content
as the re-send, the re-delivery IS a retry: the receiver answers
with the stored task and MUST rewrite the stored fingerprint in
the current form, so later re-sends match on the fast path again
(self-healing). Only when the history ALSO disagrees — or no task
carrying the `messageId` can be found at all — is the re-delivery
a reuse: the receiver MUST NOT answer it with a stored task and
MUST NOT execute it; it replies `Error` with
`InvalidParamsError` (Section 8.3). An index entry recorded
before the fingerprint existed, carrying none, is answered under
the previous behaviour.

The cross-check decides by the SAME identity this section
defines for the fingerprint — `messageId`, `taskId`, `role` and
`parts` — not by content alone. The `role` and `parts` components
are judged against the history entry, as above; the `taskId`
component is judged against the task itself: when the re-send
names a `taskId`, the cross-check matches only the task of that
id, so a re-send whose history entry agrees in `role` and `parts`
but that names a DIFFERENT task than the one whose history
carries the `messageId` is not the recorded message — on the
fingerprint-fallback path of this section and on the
crash-recovery path of Section 9 alike — and is answered
`InvalidParamsError`, without the stored fingerprint being
rewritten. A re-send that names no `taskId` is judged on the
history entry's content alone, exactly as before: the message
that created a task names none, so its retries name none either.
The fallback exists to re-derive a message's identity from the
record when the fast check is stale (a fingerprint recorded
under an older projection); it is not a waiver of any component
of that identity.

**historyLength.** `SendMessageRequest.configuration.historyLength`
has exactly the semantics and rules of `GetTask`'s parameter
(Section 8.2): when present, the `TaskResult` reply produced by this
call — the fresh result and the idempotent re-answer alike — MUST
NOT carry more than the most recent `historyLength` history entries;
`0` returns an empty history. Trimming affects only the reply; the
stored task is never mutated. A value that is not an integer in
range (negative, non-integer, boolean, or larger than 2^31 − 1 —
the int32 range of the underlying A2A field, above which the value
is not expressible in the payload at all) is answered with `Error`
`{"code": -32602, "message": "InvalidParamsError"}` and the handler
does not run.

**acceptedOutputModes** (0.1.0-alpha.16).
`SendMessageConfiguration.acceptedOutputModes` lists the output
modes the requester accepts for the task's result. A receiver of
this profile produces its results as plain text, so the only mode
it can satisfy is `text/plain`. If the field is present and
non-empty and no listed mode is satisfied by `text/plain`, the
receiver MUST NOT execute the task: it answers with the `Error`
reply `ContentTypeNotSupportedError` (-32005) instead. An absent
field, or an empty list, means no restriction and the request is
processed normally. Matching is on media types: each listed mode
is lowercased and its parameters stripped ("text/plain;
charset=utf-8" is "text/plain"), and "*" is a wildcard in the
media-range sense (RFC 7231) — "*/*" and "text/*" both satisfy
`text/plain`, while "*/plain" is not a media range and satisfies
nothing. A bare type name such as "text" is not a media type
(RFC 6838: a media type is type "/" subtype) and satisfies
nothing either. The check happens after the nonce claim of
Section 7 step 13 (0.1.0-beta.0) and the refusal spends the
nonce only — no task, no message index — so a re-delivery of
the same mail is silently ignored and a re-send under a fresh
nonce is answered with the same `Error` again, and the handler
does not run. The check runs before the -32001 (unknown task
id), -32004 (continuation of a terminal task) and historyLength
-32602 checks of this section: a continuation of a terminal
task that also names an unsatisfiable output mode is answered
-32005. The code is -32005, not -32004
(`UnsupportedOperationError`): the operation itself is
supported — `SendMessage` is this profile's core operation —
and what cannot be satisfied is the set of requested output
content types, which is exactly the mismatch
`ContentTypeNotSupportedError` names in A2A (requested content
types incompatible with the agent's capabilities). The
reference implementation's `compose` API has no way to set
`acceptedOutputModes` (nor the `extensions` of the next
paragraph): a sender that needs either must build and sign the
block by hand.

**Extensions** (0.1.0-alpha.16). An A2A extension is activated for
a request by declaring its URI, and a protocol binding carries
the declaration in the `A2A-Extensions` service parameter; in
this binding the declaration rides in the message itself, in the
`extensions` field of the `Message` (the SDK parses and re-emits
that field, so it survives this binding's canonical round trip).
That placement is this profile's local reading of where the
service parameter rides in mail — there is no card exchange in
this binding to confirm it against. An agent declares the
extensions it requires in its agent card; this profile has no
card exchange, so the requirement lives in the receiving
implementation's extension registry — the local stand-in for
the card — which the reference implementation holds as two
configured lists, the supported extensions and the required
extensions (a required extension is necessarily also
supported; the registry is empty by default, as this profile
defines no extensions of its own). If the registry marks an
extension required and the incoming message does not declare it,
the receiver MUST NOT execute the task: it answers with the
`Error` reply `ExtensionSupportRequiredError` (-32008), the
error A2A assigns to exactly this case. The check happens after
the nonce claim of Section 7 step 13 (0.1.0-beta.0) and the
refusal spends the nonce only — no task, no message index — so
a re-delivery of the same mail is silently ignored and a
re-send under a fresh nonce is answered with the same `Error`
again, and the handler does not run. A declared extension the
agent does not support is NOT an error: per A2A, the agent
ignores extensions it does not support, and the request is
processed normally. When both policies would refuse a request,
the extension check runs first. The registry arguments are
validated at construction and again at every use, so a registry
reassigned after construction cannot slip past the required ⊆
supported check (0.1.0-beta.0).

**Handler failure.** If the handler raises (or returns something that
cannot be turned into a valid `Task`), the receiver MUST release the
nonce claim of Section 7 step 13 and reply `Error` with
`InternalError` (Section 8.3), so the sender can retry the same mail.
A returned `Task` whose `status.state` is missing or
`TASK_STATE_UNSPECIFIED` is such an invalid result: it is not a task
in any state — neither live nor terminal — so it MUST be treated
exactly like a handler failure (nothing is stored, the claim is
released, `InternalError` is answered). Handlers MUST return a task
with a concrete state.

**Handler contract (signature, idempotency and final failures).**
The handler is a callable taking the received `Message`; a handler
that also declares the keyword parameter `existing_task` receives
the stored `Task` of a continuation under that name (Section 8.1,
Continuation), and no other argument is ever passed to it. Because a
retry after a failure re-executes the message, handler execution is
**at-least-once across a failure boundary**: a handler that performed
an external side effect and then raised may perform it again on the
retry. Handlers SHOULD therefore be idempotent. A handler that wants
a failure to be **final** MUST NOT raise for it: it returns a `Task`
in `TASK_STATE_FAILED` instead. That result is committed exactly like
a successful one — the task is stored, the message index is written —
so a re-send (same mail, or the same `messageId` under a fresh nonce)
is answered with the stored FAILED task and the handler does not run
again.

The handler's result takes one of two forms:

- **Text result.** The handler returns a string. The task is built as:
  - `id`: the task id determined above; `contextId`: likewise.
  - `status.state`: `TASK_STATE_COMPLETED`, with the current UTC time as
    `status.timestamp` (protobuf JSON mapping, RFC 3339).
  - `artifacts`: one artifact named `"result"` containing one text part
    with the handler's output text.
  - `history`: contains the received message.
- **Task result.** The handler returns a complete A2A `Task` object.
  The receiver sets its `id`/`contextId` from the message (as above),
  appends the received message to `history` if the history is empty,
  and stores and returns the task **as-is** — in particular its
  `status.state` MAY be non-terminal (e.g. `TASK_STATE_WORKING`).
  For a continuation, the stored task's history and artifacts are
  merged into the result by the Continuation rule above before it is
  stored.

The receiver records the task in its ledger and replies with a new
mail whose block has `op: "TaskResult"` and the `Task` under `task`,
signed as usual. The reply's subject tags carry the same task id and
context id.

**Waiting states: INPUT_REQUIRED and AUTH_REQUIRED.** A handler MAY
answer with a task in `TASK_STATE_INPUT_REQUIRED` when it needs more
input from the requester, or `TASK_STATE_AUTH_REQUIRED` when it needs
an authorization the requester must obtain first. Neither state is
terminal. The requester resumes the task by sending a continuation
`SendMessage` whose `message.taskId` names the task (the continuation
rule above): for INPUT_REQUIRED the continuation carries the requested
input; for AUTH_REQUIRED the continuation is sent after the
authorization has been obtained out of band. This profile defines no
in-band credential transport: an AUTH_REQUIRED task is never resumed
by putting credentials or tokens into a message. A waiting task MAY
also simply be polled with `GetTask` (Section 8.2).

**Profile scope.** The basic interaction pattern of this profile is
synchronous: one `SendMessage` mail, one `TaskResult` mail. There is
no streaming and no push notification. A non-terminal task is followed
by the requester polling with `GetTask` (Section 8.2) until it reaches
a terminal state; how often to poll is a local policy matter.

### 8.2 GetTask (request → TaskResult | Error)

`request` is `{"id": "<taskId>"}` with one optional member,
`historyLength`. The receiver looks the id up in its local ledger,
**scoped to the requesting peer** (Section 9): a task is only ever
returned to the peer it belongs to, and an id that exists under a
different peer is "not found" for this requester:

- Found: reply `TaskResult` with the stored `Task` JSON.
- Not found: reply `Error` with
  `{"code": -32001, "message": "TaskNotFoundError"}`.

**historyLength.** When `request.historyLength` is present, the
returned task's `history` MUST be limited to its most recent
`historyLength` entries (the A2A semantics of the parameter):
`historyLength: 0` returns an empty history, and a value larger than
the history returns it whole. Trimming affects only the reply; the
stored task is never mutated by a query. `historyLength` MUST be an
integer in range — non-negative and no larger than 2^31 − 1, the
int32 range of the underlying A2A field; any other value (negative,
non-integer, boolean, or above that range) is answered with `Error`
`{"code": -32602, "message": "InvalidParamsError"}` — the same
answer `SendMessage` gives for its `configuration.historyLength`
(Section 8.1), so the two operations never diverge on this
parameter.

### 8.3 TaskResult and Error (terminal, no reply)

- On `TaskResult`, the receiver validates `task` (Section 7.4 —
  including that its `status.state` is present and not
  `TASK_STATE_UNSPECIFIED`; a stateless task fails validation and is
  not accepted) and
  applies the **acceptance rule**: the result is taken in only if it
  answers work the receiver actually has with the sending peer —
  that is, the task is already held in that peer's ledger scope, or
  the task's `history` carries a `messageId` that the receiver
  recorded as sent to that peer when it composed the corresponding
  `SendMessage` (the outgoing record of Section 9). An accepted
  result is stored in the ledger under `task.id` in that peer's scope
  (subject to the monotonic-update rule of Section 9). A result that
  satisfies neither condition is ignored: it changes no state and,
  like every `TaskResult`, is sent no reply. (A signature alone does
  not make a result solicited: any registered peer could otherwise
  invent tasks in another peer's scope.)
- On `Error`, the receiver records the `error` object for the caller
  and sends no reply.
- An `error` object has an integer `code` and a string `message`.
  Error names and codes are exactly those of A2A v1.0 (A2A §5.4,
  identical to the JSON-RPC error code map of the official SDK):

  | Code   | Error name |
  |--------|------------|
  | -32700 | JSONParseError |
  | -32600 | InvalidRequestError |
  | -32601 | MethodNotFoundError |
  | -32602 | InvalidParamsError |
  | -32603 | InternalError |
  | -32001 | TaskNotFoundError |
  | -32002 | TaskNotCancelableError |
  | -32003 | PushNotificationNotSupportedError |
  | -32004 | UnsupportedOperationError |
  | -32005 | ContentTypeNotSupportedError |
  | -32006 | InvalidAgentResponseError |
  | -32007 | ExtendedAgentCardNotConfiguredError |
  | -32008 | ExtensionSupportRequiredError |
  | -32009 | VersionNotSupportedError |

  Note in particular that a missing task is **-32001**
  (`TaskNotFoundError`); -32002 is `TaskNotCancelableError` and MUST
  NOT be used for a missing task. The errors this profile itself
  generates are: `TaskNotFoundError` (Sections 8.1, 8.2),
  `MethodNotFoundError` (Section 8.5), `InvalidParamsError`
  (Sections 8.1, 8.2), `ContentTypeNotSupportedError` and
  `ExtensionSupportRequiredError` (Section 8.1, since 0.1.0-alpha.16),
  `UnsupportedOperationError` (Sections 8.1, 8.5),
  and `InternalError` (Section 8.1).

### 8.4 No error replies for unverifiable mail

A receiver MUST NOT send an `Error` block (or any reply) in response to
a message that fails any step of Section 7. Such mail may be forged;
replying would create backscatter and a verification oracle. The only
`Error` replies a receiver generates are those of Sections 8.1, 8.2
and 8.5, each sent only after full verification.

### 8.5 Unsupported operations

This profile supports exactly the operations of Section 4:
`SendMessage`, `GetTask`, `TaskResult`, `Error`. The remaining A2A
operations are **not supported**, and a fully verified mail naming
one of them is answered (after the nonce claim of Section 7 step 13,
so a duplicate delivery is not answered twice) with an `Error` block
carrying `{"code": -32004, "message": "UnsupportedOperationError"}`:

| Operation | Code |
|-----------|------|
| `SendStreamingMessage` | -32004 `UnsupportedOperationError` |
| `CancelTask` | -32004 `UnsupportedOperationError` |
| `ListTasks` | -32004 `UnsupportedOperationError` |
| `SubscribeToTask` | -32004 `UnsupportedOperationError` |
| `CreateTaskPushNotificationConfig` | -32004 `UnsupportedOperationError` |
| `GetTaskPushNotificationConfig` | -32004 `UnsupportedOperationError` |
| `ListTaskPushNotificationConfigs` | -32004 `UnsupportedOperationError` |
| `DeleteTaskPushNotificationConfig` | -32004 `UnsupportedOperationError` |
| `GetExtendedAgentCard` | -32004 `UnsupportedOperationError` |
| any other name (not an A2A operation) | -32601 `MethodNotFoundError` |

The distinction is deliberate: -32004 says "this operation exists but
this profile does not perform it", while -32601 is reserved for names
that are not A2A operations at all. Operation names are those of
A2A v1.0: the push-notification creation operation is
`CreateTaskPushNotificationConfig`. The v0.3-era name
`SetTaskPushNotificationConfig` is not an A2A v1.0 operation and is
NOT accepted as an alias: it falls under "any other name" and is
answered -32601. Task push notifications and
streaming are therefore unavailable in this profile, in addition to
the operations listed.

**This binding is always non-blocking.** Every answer a receiver
produces is a separate mail, sent when the handler returns; there is
no response that could "block" or "return immediately" in the
transport sense. `SendMessageConfiguration.returnImmediately`
therefore has **no applicability** in this profile: a receiver MUST
NOT reject, delay, or otherwise treat specially a `SendMessage`
because of it, whatever its value — `false`, `true`, or absent (over
the A2A protobuf JSON mapping, `false` is the default and is normally
omitted, so any rule keyed on it could not fire for SDK-built
requests anyway). Senders SHOULD NOT set the option for this binding;
receivers MUST ignore it. (An earlier iteration of this profile
answered an explicit `false` with -32004; that rule is withdrawn.)

## 9. Replay protection and the ledger

- The sender MUST generate a fresh `nonce` for every block (reference:
  a random UUIDv4). The nonce is covered by the signature, so it cannot
  be altered without invalidating the block.
- The receiver keeps a persistent **processed set** of nonces,
  scoped per sender: the claim is on the pair `(from, nonce)`. A
  block whose pair is already present is a duplicate delivery or a
  replay: it MUST be ignored silently and MUST NOT be executed again
  (Section 7, step 13). The check and the insertion MUST be a single
  atomic check-and-set: two concurrent receivers must not both pass
  the check for the same pair. The single exception is the
  handler-failure release of Section 8.1. Scoping is structural,
  not a matter of key formatting: the store keeps each sender's
  nonces under that sender (and likewise for tasks, the message
  index and the outgoing record below), so no concatenation of a
  peer id and an entry id can collide across scopes, whatever
  characters the ids contain.
- **Retention.** Each processed entry carries the time it was recorded.
  Entries are retained for **32 days** and MAY be pruned on write once
  older than that; replay protection is guaranteed within the retention
  window. The retention is deliberately longer than the `sentAt`
  freshness span of Section 7 step 10 — 30 days into the past plus 1
  day of tolerated future skew is 31 days — so a nonce entry can never
  be pruned while a mail carrying that nonce could still pass the
  freshness check. (An earlier iteration retained entries for exactly
  30 days, which left a one-day gap at the edge of the window; 32 days
  closes it with margin.) The same retention and pruning apply to the
  **message index** and the **outgoing record** below: every entry in
  all three maps carries its recording time and is pruned on the same
  rule. (Senders never reuse a nonce — it is a fresh UUID per block —
  so a pruned entry can only matter for a replay delayed by more than
  the retention window, which the signed `to`/`from` binding and the
  `sentAt` freshness window together make a deliberate, bounded
  trade-off.) **Tasks age on a narrower rule**: only a task in a
  **terminal state** whose last update is older than the retention
  MAY be pruned on write. A task in a non-terminal state MUST NOT be
  pruned by age at all: it may be resumed however late (a task parked
  in `TASK_STATE_INPUT_REQUIRED` for longer than the retention is
  still continuable, and pruning it would silently turn a legitimate
  continuation into a `TaskNotFoundError`). A pruned terminal task is
  simply not found afterwards.
- The same store holds the **task ledger**: a map from
  **`(peer agent id, task id)`** to the task's canonical A2A JSON, so
  two peers can never read or overwrite each other's tasks. This
  ledger — not the mailbox — is the agent's record of tasks, and it is
  what `GetTask` answers from (scoped to the requester, Section 8.2).
  There is no unscoped fallback: a task stored under one peer is
  invisible to every other peer. A stored task's `history` is capped
  at **200 entries**: when a task is stored, only its most recent 200
  history entries are kept and the oldest are dropped, so a task
  continued many times cannot grow its record without bound. The cap
  applies at store time, so the stored record — and every reply built
  from it, including the reply of the call that stored it — carries
  at most the most recent 200 entries (before any `historyLength`
  trimming of that reply).
- **Monotonic task updates.** A stored task's status never moves
  backwards. An update whose `status.timestamp` is older than the
  stored one MUST be dropped, and a task that has reached a terminal
  state (`TASK_STATE_COMPLETED`, `TASK_STATE_FAILED`,
  `TASK_STATE_CANCELED`, `TASK_STATE_REJECTED`) MUST NOT be overwritten
  by a different or non-terminal state. (Mail is store-and-forward, so
  an old `WORKING` result can legitimately arrive after the
  `COMPLETED` one; the ledger, not arrival order, decides.)
- The store also holds the **message index** behind Section 8.1's
  idempotency: a map from `(peer agent id, messageId)` to the task id
  the message produced, together with the fingerprint of the message
  that produced it (Section 8.1).
- The store also holds the **outgoing record** behind Section 8.3's
  acceptance rule: when an agent composes a `SendMessage`, it records
  `(destination peer, messageId)` (with the task id, once known). A
  `TaskResult` is accepted only against this record or against a task
  already held in the sender's scope.
- **Delivery and crash semantics (one transaction per receive,
  recovery by messageId).** One receive runs as a single ledger
  transaction (since 0.1.0-alpha.14): the nonce claim of Section 7
  step 13, the task commit and the message-index write commit
  together or not at all. If the process dies before the commit,
  the ledger holds no trace of the mail — it is exactly as if the
  mail had not arrived, and a re-delivery is processed normally.
  If the process dies after the commit, a re-delivery of that same
  mail (same nonce) is silently ignored by the claim. Either way,
  the protocol does not depend on the mail channel's reliability,
  because the sender can also recover by re-sending the same
  *message* — the same `messageId` under a **fresh nonce**:
  - If the task produced by that message was committed to the ledger,
    the re-send is answered idempotently with the stored task and the
    handler MUST NOT run again. This holds even when the message
    index itself was never written — a state a ledger written by a
    pre-0.1.0-alpha.14 implementation can be in (its task write and
    index write were separate transactions, and the crash fell
    between them; since alpha.14 the two commit together, so the gap
    no longer arises, and the recovery below is what heals a ledger
    that carries it): the receiver finds the committed task
    by the `messageId` in its history and rebuilds the index. The
    history find is **cross-checked** before it is trusted: the
    history entry carrying that `messageId` MUST carry the same
    message content (`role` and `parts`) as the re-sent message. The parts are
    compared after normalization through the payload codec: the
    stored history is written in the codec's output form, which
    omits default-valued fields, while a re-sent message may spell
    those same defaults out (an empty `mediaType`, an empty
    `filename`) — two spellings of the same parts are the same
    content, and a faithful re-send MUST NOT be refused over them.
    The `role` is likewise compared in the codec's canonical
    spelling on both sides: the payload parser also accepts the
    enum's numeric value, while the stored history carries the
    enum name. The cross-check also enforces the `taskId`
    component of the identity of Section 8.1: when the re-sent
    message names a `taskId`, the task the find returns MUST be
    the task of that id — a re-send naming a different task does
    not match, however faithful its content — while a re-send
    naming no `taskId` is judged on content alone. The same rule
    applies when this cross-check is the final arbiter for a
    fingerprint mismatch (Section 8.1). If it does
    not, the find proves nothing about this message — the re-send is
    a reuse of the `messageId` with a different message and is
    answered `InvalidParamsError` as in Section 8.1, and the receiver
    MUST NOT write an index entry from the unverified match. The
    same cross-check is also the final arbiter when an index entry
    EXISTS but its fingerprint disagrees with the re-send
    (Section 8.1): the fingerprint is a fast check, the history is
    the record, and a confirmed match rewrites the stored
    fingerprint in the current form.
  - If no task was committed, the re-send executes the message (for
    the first time, as far as the ledger is concerned).
  In other words, the transaction makes each receive
  all-or-nothing, the claim makes a committed mail at-most-once,
  the messageId makes the *operation* idempotent once its result
  is committed, and a crash before the commit is healed by simply
  delivering the mail again. A handler whose effects live outside the
  ledger (an external side effect performed before the task commit)
  is outside this guarantee, as in any at-least-once system.
- The reference implementation stores all of this in one SQLite
  database (Python's standard-library `sqlite3` only), with one
  table per record kind — tasks, processed nonces, the message
  index, outgoing records — each keyed by `(peer, id)`: every entry
  is inserted, updated or deleted on its own row, and the store is
  never rewritten whole. Every mutation runs as a single
  `BEGIN IMMEDIATE` transaction, and one receive runs as one such
  transaction end to end, so the read, the decision and the write
  of one receive — deduplication, the nonce claim, the task
  commit — are atomic, and two receivers (threads or processes)
  cannot both accept the same mail. The database runs in WAL mode
  with `synchronous=FULL`: a committed transaction survives power
  loss. The schema carries a **format stamp** in
  `PRAGMA user_version`. A ledger file written by the JSON
  iterations of the store is migrated into the database **exactly
  once**, on first open: the JSON layouts are the stamped nested
  layout, the same layout without a stamp, and the earliest flat
  `"<peer>:<id>"` key layout — a flat file is first normalised to
  the nested layout, and the entries are then imported. The
  migration is itself atomic (0.1.0-alpha.14): the database is built
  at a temporary path — schema creation and the import in a single
  transaction — and swapped into place only once it is complete,
  so an interrupted migration leaves the JSON original untouched
  and is redone on the next open (and the one intermediate state
  of the swap — original renamed, database not yet in place — is
  healed by promoting the finished temporary database). Store
  setup as a whole — migration, promotion and schema creation —
  runs under a file lock (`flock` on `<path>.lock`), and the
  state is judged only once the lock is held (0.1.0-alpha.15):
  two processes opening a JSON ledger at the same moment cannot
  race the swap — before alpha.15 they could, and the loser
  renamed the winner's finished database to the backup name,
  leaving the ledger missing or empty — because the second
  process to take the lock finds the finished database and
  migrates nothing. The wait for that lock is **bounded**
  (0.1.0-beta.0): an opener that cannot take it within the
  busy timeout's span (30 seconds in the reference
  implementation) fails with a clear error instead of queueing
  without limit behind a wedged holder, and a store that is
  already a finished database carrying the current format
  stamp **skips the lock entirely** — the reference
  implementation takes that shortcut, and it is safe because a
  finished database only ever reaches the ledger path as a
  complete, stamped whole (the migration's atomic rename, or
  a fresh store's schema transaction under the lock), so a
  store observed ready needs no setup, while any state not
  observed ready is still judged under the lock. A database
  file created by store setup, and the `<path>.lock` file
  created alongside it, are given **owner-only permissions**
  (0600), not whatever the process umask leaves; the
  permissions of files that already exist are not changed
  (0.1.0-beta.0). The original JSON file is renamed to
  `<path>.pre-sqlite.bak` and kept as a backup — never overwritten
  or deleted. A stamped JSON file is authoritative as-is, even if
  a key in it happens to contain `":"`. A file that already uses
  the nested layout is not a legacy flat file even while it
  carries no stamp: the nested iterations also carry the
  task-update-times map, which the flat layout never had, so a
  stamp-less file WITH that map is recognised as nested and only
  its entries are imported. (Detecting legacy entries by shape
  alone misread such a file: for a peer id containing `":"` whose
  message index held an entry under the id `at`, the nested map
  itself looked like a legacy entry and the migration corrupted
  the index on first load.) Tasks that arrive through the
  migration, and any stored task that predates task update times,
  are given the migration time as the start of their retention
  clock. The storage format is an implementation detail; the
  semantics above are normative.
- **The handler runs inside the receive's write transaction.**
  Because one receive is one transaction, the handler executes
  while the ledger's write lock is held: **handlers must be
  short**. While a handler runs, receives and ledger opens in
  other processes wait on that lock; a wait that exceeds the
  busy timeout (30 seconds in the reference implementation)
  fails with `database is locked`. No mail is consumed by such
  a failure — the claim rolls back with the rest of the
  transaction — so redelivery recovers it once the long handler
  has finished. An implementation whose handlers can run long
  should stage the work so the transaction itself stays short.

## 10. Sealed form (optional encryption)

A sender MAY seal a block to the recipient:

- First build and sign the complete plain block (Sections 4–6).
- Compute the canonical JSON bytes of the **complete signed block**
  (including `sig`).
- Encrypt those bytes with a libsodium sealed box
  (`crypto_box_seal`: anonymous X25519 encryption — ephemeral keypair,
  `crypto_box` to the recipient's X25519 public key; ciphertext layout
  is the 32-byte ephemeral public key followed by the box, 48 bytes of
  total overhead), and base64-encode the result.
- The block actually placed in the mail body is exactly:

  ```json
  {"binding": "tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding", "version": "0.1.0-beta.0", "sealed": "<base64>"}
  ```

  When the recipient's box key set carries a key id, the sealed
  form carries it as an additional field, `"kid": "<key id>"`
  (0.1.0-alpha.14): the id sits OUTSIDE the seal by necessity — the
  recipient must know which of its box private keys opens the
  mail before it can read anything inside — and it names a key,
  never content. A sealed form without `kid` is opened with the
  recipient's current (primary) box key — the key the recipient
  currently receives on — whether or not that key's set carries
  an id. (This states the reference behaviour since 0.1.0-alpha.14;
  the earlier wording, which tied the kid-less form to a kid-less
  key, did not match it and was corrected in 0.1.0-alpha.15.)

- The subject `op` tag is `Sealed`, and the `task` and `ctx` tags
  are `-`: since 0.1.0-alpha.12 the real task id and context id of
  the inner block appear **nowhere** outside the seal (earlier
  versions carried them in the subject tags). A receiver checks
  only the `op` tag against a sealed mail's subject (Section 3.1).
- The human-readable summary of a sealed mail MUST NOT contain any
  payload plaintext (task text, handler output, …) and, since
  0.1.0-alpha.12, MUST NOT name the task id or context id either: the
  summary is outside the seal and readable by every relay. It may
  state only envelope facts that identify nothing about the task
  (the sender, and that the content is sealed).
- Only the holder of the matching box private key can open it
  (Section 7, step 3). After opening, the inner block goes through the
  full verification procedure, including signature verification: sealing
  provides confidentiality, never a substitute for the signature.
- **Replies to a sealed request are sealed.** When a receiver answers
  a request that arrived sealed (a `TaskResult` or `Error` reply), the
  reply block MUST itself be sealed to the original sender's box key,
  and its subject `op` tag is `Sealed`. Answering a sealed request in
  the clear would leak exactly the content the sender chose to hide.

## 11. Peer registry and key exchange

Each agent keeps a peer registry mapping an agent id to that peer's
key sets (Section 6): one or more sets, each a `verify` (Ed25519)
and `box` (X25519) public key pair, optionally named by a key id and
carrying a validity window and a revocation flag. A registry entry
in the original shape — a single `verify`/`box` pair — is one
kid-less key set. A message whose `from` is not in the registry is
rejected (Section 7, step 6), and so is one naming a key id the
registry does not hold for that sender. A malformed registry
entry — a flag that is not a real boolean, an empty validity
window, a duplicated or malformed key id (Section 6) — is
refused **when the registry is loaded**: the reference
implementation validates every entry at agent construction
(0.1.0-beta.0; before beta.0 the same checks ran only at first
use of a peer's keys, so a broken registry constructed
silently and failed later, mid-conversation).

How keys are exchanged is deliberately out of scope for this profile,
but it MUST happen once, out of band, over a channel the operator
trusts, before first use: the trustworthiness of the whole profile
rests on the registry containing the *right* keys. The same holds
for every later registry change — registering a successor key set,
retiring one, marking one revoked (Section 6): all are local,
out-of-band operations. Public keys are not
secret; private keys are never exchanged. Distributions of this
specification and its reference implementation MUST NOT bundle any
operational keys (test vectors use dedicated, clearly labelled
TEST ONLY keys).

## 12. Versioning

- **One version number, single source of truth.** The profile version
  and the reference package version are the *same* number. It appears
  in three coupled places, which MUST move together: the block field
  `version: "<version>"`, the subject marker `#a2a:v<version>`, and
  the package `version` in `pyproject.toml`. The block's `binding`
  field is the profile identifier of Section 4: it identifies the
  profile, carries no version, and does not change between versions.
  The current version is **0.1.0-beta.0**. Where a PEP 440 spelling is required (the Python package version), the same version is written `0.1.0b5`: PEP 440 normalises the SemVer pre-release suffix, and the two spellings name one and the same version.
- A receiver MUST reject any block whose `binding` it does not
  recognise, and any block whose `version` is not *compatible* with
  its own (Section 7, step 4). There is no negotiation. The
  **compatibility rule** (introduced in 0.1.0-alpha.12) is:
  - a version string that does not parse as three numeric
    components with an optional pre-release suffix is never
    compatible;
  - a numeric component with a leading zero does not parse at
    all — `00.1.0-beta.0` is not a spelling of `0.1.0-beta.0`, and
    neither is a numeric pre-release identifier with a leading
    zero (`0.1.0-alpha.013`): the scheme is SemVer's, and SemVer
    forbids leading zeroes in numeric identifiers (this rejection
    was added in 0.1.0-alpha.13);
  - if **either** side is a pre-release (`-alpha.N`, `-beta.N`,
    `-rc.N`, …), only an exact match is compatible — so while an
    implementation is itself a pre-release, the rule is in
    practice exact matching, and a beta receiver accepts only its
    own beta;
  - with both sides released, **0.x** versions are compatible when
    major and minor agree (0.1.0 accepts 0.1.3 and vice versa);
  - from **1.0.0** on, released versions are compatible when the
    major version agrees.
  The rule is symmetric — it defines mutual acceptance, not a
  minimum version — and it applies to the subject marker of
  Section 3.1 exactly as to the block's `version` field.
- **Pre-release stages.** While the version is **0.x**, the suffix
  names the stage, and the stage names what may still change:
  - **alpha** (`0.1.0-alpha.N`): the specification is still changing.
    An incompatible change — to the block schema, the
    canonicalization (Section 5), the signature rules (Section 6),
    the operation semantics (Section 8), or the sealed form
    (Section 10) — advances N, or the minor version (`0.1.0-alpha.1`,
    …). Compatible additions use the extension rule of Section 4
    (extra block fields are signed and ignored by receivers that do
    not understand them).
  - **beta** (`0.1.0-beta.N`): the specification is *not* yet
    frozen. The wire format may still change, but only for matters
    recorded as decided — in this specification or in a beta's
    change notes — and each such change advances N. Anything not
    so recorded does not change during beta. Independent
    implementations are interoperability-tested against the
    current beta. (This definition replaces the earlier one —
    "beta: the specification is frozen" — which the move to
    0.1.0-alpha.12 found unworkable: decided wire changes, such as
    the key rotation scheduled for a later beta, were still
    outstanding. The formal freeze now happens at 1.0.0, or at
    its release candidates.)
  - **rc**: a release candidate for 1.0.0; the wire format is the
    1.0.0 format, and only defects are fixed.
  - **1.0.0**: interoperability between independent implementations
    is demonstrated stable; the version becomes 1.0.0 — profile and
    package together, in one step.
  The numbering is one continuous sequence across the stage names:
  `0.1.0-alpha.5` follows `0.1.0-alpha.4`. The earlier iterations
  `0.1.0-alpha.1` … `0.1.0-alpha.4` were labelled "rc" but were alpha in
  substance — the wire format changed between them — so the stage
  names were aligned with the reality from 0.1.0-alpha.5 on; the
  "rc" label is reserved for a true release candidate. (Under
  SemVer and PEP 440 ordering a pre-release stage sorts *before*
  the same core version's later stages (`alpha` < `beta` < `rc`),
  so reusing one core version across such a rename would have
  broken monotonic ordering; the single continuous alpha sequence
  avoids that.)
- **Earlier iterations are incompatible.** The integer-versioned
  profiles `0.1.0-alpha.1` and `0.1.0-alpha.2` were earlier pre-release
  iterations of this profile; their blocks are rejected at step 4.
  Changes in 0.1.0-alpha.3 relative to `0.1.0-alpha.2`: error codes and names
  follow A2A §5.4 exactly (a missing task is -32001, not -32002);
  task ids are receiver-generated (a client-chosen id for a new task
  is answered with `TaskNotFoundError`); `SendMessage` is idempotent
  on `(sender, messageId)`; `sentAt` is required and freshness-checked
  (30-day window); replies to sealed requests are sealed; the nonce
  claim is an atomic check-and-set and is released on handler failure
  (answered with -32603); task updates are monotonic (terminal states
  are final); unsupported operations are answered with -32601; mail
  size limits and multipart/text-plain extraction are specified
  (Section 3.3); the ledger has no unscoped fallback. Further changes
  in 0.1.0-alpha.3 relative to 0.1.0-alpha.2: the signature canonicalization
  is JCS (RFC 8785), with strict block parsing (duplicate keys and
  non-JSON constants rejected); the `binding` field is the profile
  URI and the version moves to its own `version` field; `GetTask`
  honours `historyLength` (invalid values answered with -32602);
  `TaskResult` acceptance requires a recorded outgoing request or an
  already-held task (Section 8.3); the ledger API no longer offers
  unscoped task keys at all; the crash/at-most-once semantics are
  specified (Section 9); the mail-level rules for Message-ID,
  threading headers, Content-Transfer-Encoding, and charset are
  normative (Section 3.3); an explicit `returnImmediately: false` is
  answered with -32004 (Section 8.5); and the INPUT_REQUIRED /
  AUTH_REQUIRED waiting-state semantics are defined (Section 8.1).
  Changes in 0.1.0-alpha.4 relative to 0.1.0-alpha.3, all from the alpha.3
  re-verification review: a continuation now builds on the stored
  task — the handler can receive it, and history and artifacts are
  inherited and appended under the merge rule of Section 8.1 — while
  a continuation against a terminal-state task is answered with
  -32004 (Section 8.1); the handler contract is specified (handlers
  SHOULD be idempotent; a failure made final by returning a FAILED
  task is committed and never re-executed, Section 8.1); the
  always-non-blocking rule replaces the withdrawn
  `returnImmediately: false` rejection (Section 8.5); the error for
  an unsupported operation is split by kind — -32004 for operations
  A2A defines but the profile does not support, -32601 only for
  names that are not A2A operations (Section 8.5); the sender-side
  compose API accepts an explicit `messageId`, so a lost TaskResult
  is recovered by re-sending the same message through the API, not
  only by hand (Section 8.1); the ledger retention is 32 days and
  the pruning covers the message index and the outgoing record as
  well as the processed set (Section 9); integer values in a block
  are restricted to ±(2^53 − 1) (Section 5); the profile identifier
  is a URN (`urn:a2a-mail:binding`) — a name, not a locator —
  replacing the mutable, non-public GitHub URL (Sections 1, 4); and
  the subject `task`/`ctx` tags are verified against the signed
  payload, as the `op` tag already was (Sections 3.1, 7).
  Changes in 0.1.0-alpha.5 relative to 0.1.0-alpha.4, all from the alpha.4
  re-verification review: the operation list of Section 8.5 now uses
  the A2A v1.0 operation names — `CreateTaskPushNotificationConfig`
  is answered -32004, and the v0.3-era name
  `SetTaskPushNotificationConfig` is not kept as an alias and is
  answered -32601; `SendMessage` honours
  `configuration.historyLength` with the GetTask rules (the reply is
  trimmed, invalid values are answered -32602, Section 8.1) — the
  alpha.3-era note that this parameter was handled referred to GetTask
  only; the compose side validates ids (character set
  `[A-Za-z0-9._~-]`, at most 128 characters) so a malformed id can
  never reach a subject line (Section 3.1); the ledger's per-peer
  maps are nested by peer instead of keyed by a `"<peer>:<id>"`
  string, closing a key-collision across scopes, with legacy
  flat-key files migrated on load (Section 9); the message index
  records a hash of the request, and a `messageId` re-used with a
  different request is answered -32602 instead of the stored task
  (Section 8.1); stored task histories are capped at 200 entries and
  tasks themselves are pruned on the 32-day retention (Section 9);
  the stored task of a continuation is passed to the handler only as
  the keyword argument `existing_task`, decided by parameter name
  rather than count (Section 8.1); a handler result whose state is
  missing or `TASK_STATE_UNSPECIFIED` is treated as a handler
  failure (Section 8.1); and the profile identifier is a tag URI
  (RFC 4151), `tag:example.com,2026:a2a-mail-binding`,
  replacing the URN whose namespace was never IANA-registered
  (Sections 1, 4). The version scheme itself also changes at this
  step: the stage suffix now names the development stage (alpha,
  then beta, then rc, then 1.0.0), as described above. One alpha.6
  change was not recorded in this list when it was made and is
  recorded here (the alpha.6 re-verification review, item F): the
  **handler contract** changed in alpha.6 — the stored task of a
  continuation reaches the handler only as the keyword argument
  `existing_task`; a handler whose second positional parameter has
  any other name no longer receives the stored task in it (it is
  called with the message alone), where earlier iterations passed
  the task positionally by parameter count.
  Changes in 0.1.0-alpha.6 relative to 0.1.0-alpha.5, all from the
  alpha.6 re-verification review: the sender-side id check of
  Section 3.1 is a full match of the whole id — an id ending in a
  newline, which an end-anchored pattern wrongly accepted, is now
  refused at compose time (item A); the idempotency fingerprint of
  Section 8.1 covers only the message-defining content
  (`messageId`, `contextId`, `taskId`, `parts`) — `configuration`
  and `metadata` are excluded, so a re-send that merely restates a
  `historyLength` is the same request and is answered idempotently
  instead of refused (item B); the crash-recovery history find of
  Section 9 is cross-checked — the found history entry must carry
  the same message content as the re-sent message, and no index
  entry is written from an unverified match (item C); task pruning
  is narrowed to terminal-state tasks — a non-terminal task is never
  pruned by age, and tasks that arrive through the ledger migration
  (or predate task update times) start their retention clock at the
  migration time (item D); the ledger file carries a format stamp
  and the flat-key migration runs exactly once, only while the
  stamp is absent (item E); a `TaskResult` whose task state is
  missing or `TASK_STATE_UNSPECIFIED` now fails payload validation
  on the receiving side, mirroring the handler-result rule
  (Sections 7.4, 8.3; item G); the profile identifier is a tag URI
  minted under an email-address authority,
  `tag:10847279+Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding`,
  replacing the workers.dev subdomain authority — a subdomain can be
  released and re-registered by a stranger, and its bare-year date
  asserted control on 2026-01-01, which could not be verified. The
  authority is the project owner's GitHub noreply address in its
  ID-prefixed form: the numeric prefix is the owner's immutable
  GitHub user ID, which survives username changes, and the noreply
  address exposes no real mailbox. The authority names the project
  owner, not the agent that operates the reference implementation —
  an earlier draft of this same change minted the tag under that
  agent's own email address (Sections 1, 4; item H); and the
  version itself moves to 0.1.0-alpha.6 to restore monotonic
  ordering, as described above (item I).
  Changes in 0.1.0-alpha.7 relative to 0.1.0-alpha.6, all from the
  0.1.0-alpha.6 re-verification review: the profile identifier's
  tag authority is the same GitHub noreply address in its legacy
  form, `tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding`,
  replacing the ID-prefixed form — the `+` of that form falls
  outside the `emailAddress` grammar of RFC 4151, and the legacy
  form is equally the address GitHub assigns while staying inside
  the grammar; it presupposes the username stays with the owner,
  and the tag's date anchors the minting so the identifier does not
  break if it later changes hands (Sections 1, 4; item 1); the
  crash-recovery cross-check of Section 9 compares `parts` after
  normalization through the payload codec, so a re-send spelling
  out default-valued fields the codec's output form omits (an empty
  `mediaType`, an empty `filename`) is the same content and is no
  longer refused (item 2); a stamp-less ledger file that already
  uses the nested layout — recognised by its task-update-times map,
  which the flat layout never had — is no longer run through the
  shape-based migration, which corrupted one message index on first
  load (a peer id containing `":"`, an entry under the id `at`;
  Section 9; item 3); the idempotency fingerprint of Section 8.1
  also covers the message's `role`, so a re-send that changes only
  the role is a different message and is refused (item 4); and the
  128-character id cap of Section 3.1 now binds receivers as well —
  a longer id in a received block fails payload validation — while
  `historyLength` is bounded by the int32 range of the underlying
  A2A field in both operations, so a value above it is answered
  -32602 by `SendMessage` exactly as by `GetTask` (Sections 3.1,
  8.1, 8.2; item 5).
  Changes in 0.1.0-alpha.8 relative to 0.1.0-alpha.7, all from the
  0.1.0-alpha.7 re-verification review — the two receiver paths for
  recognising a re-send are brought into agreement: the idempotency
  fingerprint of Section 8.1 covers the `parts` after the same
  codec normalization the crash-recovery cross-check of Section 9
  already applied, so a re-send that spells out default-valued
  fields is the same message whether or not the message index
  survives (item 1); and that cross-check now compares the `role`
  as well as the `parts`, in the codec's canonical spelling on
  both sides, so with the index lost a re-send that changes only
  the role is refused exactly as the index path refuses it
  (item 2).
  Changes in 0.1.0-alpha.9 relative to 0.1.0-alpha.8, all from the
  0.1.0-alpha.8 re-verification review — the two receiver paths for
  recognising a re-send are made to apply one identical rule: the
  idempotency fingerprint of Section 8.1 now covers the `role` in
  the codec's canonical spelling, as the crash-recovery
  cross-check already did, so a re-send that differs only in the
  role's spelling (the enum name vs its numeric value) is the same
  message on the index path too (item 1); and the `contextId` is
  removed from the fingerprint altogether, so a message's identity
  is its `messageId`, `taskId`, `role` and `parts` alone, on both
  paths (item 2). Item 2 is a design decision, not only a repair:
  keeping a `messageId` unique is the sender's obligation under
  A2A, and the receiver does not police a sender's reuse of its
  own ids beyond comparing content — a same-content reuse under a
  different `contextId` is answered with the original result, as
  Section 8.1 now states, instead of the two paths disagreeing
  about it. The recovery re-send contract loosens accordingly: a
  re-send recovering a lost `TaskResult` no longer has to restate
  the original `contextId`. One migration note: fingerprints
  recorded by 0.1.0-alpha.8 and earlier were computed over a
  projection that included the `contextId` (and the role's raw
  spelling), so they never match a fingerprint computed under this
  version. As this version was first written, EVERY re-send of
  such a message was answered -32602 until the index entry aged
  out — an early form of this note said only the first re-send
  would be refused, and the 0.1.0-alpha.9 re-verification found
  the stronger behaviour. 0.1.0-alpha.10 supersedes it with the
  self-healing fallback; see the next entry.
  Changes in 0.1.0-alpha.10 relative to 0.1.0-alpha.9, from the
  0.1.0-alpha.9 re-verification review — the migration behaviour
  above did not match the note that described it: a message
  recorded before the fingerprint projection changed was refused
  -32602 on every re-send, not just the first, because the stored
  fingerprint could never match again. Section 8.1 now positions
  the fingerprint explicitly as the fast check and the committed
  task's history as the record of what the message was: when a
  re-send's fingerprint differs from the stored one, the receiver
  falls back to the history cross-check of Section 9, and on a
  content match it answers with the stored task and rewrites the
  stored fingerprint in the current form. The migration story for
  pre-alpha.4 index entries is therefore: on the first re-send
  after the upgrade, the entry is verified against the committed
  task's history and its fingerprint is updated to the current
  form — the entry heals itself, later re-sends match on the fast
  path, and no re-send of an unchanged message is refused. Only a
  re-send whose content the history ALSO rejects (or that no
  stored task carries) is answered -32602, exactly as a genuine
  reuse of the messageId always was. Section 8.1 also states
  explicitly that the `TaskResult` answering a re-send carries
  the stored task's `contextId`, which need not be the
  `contextId` the re-send itself stated.
  Changes in 0.1.0-alpha.11 relative to 0.1.0-alpha.10, from the
  0.1.0-alpha.10 re-verification review — the self-healing
  fallback of alpha.5 decided a fingerprint mismatch by the
  history cross-check alone, and that cross-check compared only
  the history entry's content (`role` and `parts`): it never
  looked at the `taskId`. A re-send that differed from the
  recorded message ONLY in the `taskId` it named was therefore
  answered with the stored task, where the fingerprint — which
  covers the `taskId` — would have refused it: a regression
  from 0.1.0-alpha.9, and a disagreement with the identity
  Section 8.1 itself defines (`messageId`, `taskId`, `role`,
  `parts`). The cross-check now enforces the `taskId` component
  on both paths that rely on it — the fingerprint-mismatch
  fallback of Section 8.1 and the crash recovery of Section 9:
  when the re-send names a `taskId`, it matches only the task
  of that id, a mismatch is answered `InvalidParamsError`
  without the stored fingerprint being rewritten, and a re-send
  naming no `taskId` is judged on content alone, exactly as
  before. The fallback is a cross-check for re-deriving a
  message's identity from the record; it does not waive any
  component of that identity.
  Changes in 0.1.0-alpha.12 relative to 0.1.0-alpha.11 — on the
  beta proposal of the 0.1.0-alpha.11 re-verification, the stage
  definition is revised in advance of beta, with two of its three
  outstanding wire items taken into alpha.12 itself: the beta
  stage (which begins at 0.1.0-beta.0) is defined under the
  redefined meaning above (decided matters may still change the
  wire, each change advancing the beta number; the formal freeze
  is at 1.0.0 or its rc), and the core version stays at 0.1.0,
  keeping the sequence monotone (0.1.0-alpha.12 is newer than
  every earlier 0.1.0 pre-release). The wire changes are: **(C)** a
  sealed mail no longer exposes the task id or context id
  outside the seal — the subject `task`/`ctx` tags are `-` and
  the summary names neither id — and a receiver checks only the
  `op` tag against a sealed mail's subject (Sections 3.1, 7, 10;
  earlier sealed mail carried the real ids in its subject tags,
  so alpha.12 sealed mail and alpha sealed mail differ in the
  envelope, not only in the version field); and **(D)** version
  acceptance is the compatibility rule stated above, replacing
  exact-match recognition (Sections 4, 7, 12) — while both this
  implementation and its peers are pre-releases the rule still
  amounts to exact matching, so alpha.12 and 0.1.0-alpha.11 do NOT
  interoperate (the version travels inside the signed block).
  Without wire change: **(B)** the taskId rules are collected
  and stated explicitly in Section 8.1; a "Known limitations"
  section (Section 15) is added; and the release gains a
  CHANGELOG, a deterministic vector generator
  (`vectors/generate_vectors.py`) and an independent signature
  checker (`vectors/verify_signatures.py`). Item **(A)** of the
  same proposal — signing-key rotation (per-peer key sets with
  key ids, validity windows, revocation) — is deliberately NOT
  in alpha.12: it is scheduled for a later version (0.1.0-alpha.14)
  and is recorded as a known limitation until then
  (Section 15).
- **Changes in 0.1.0-alpha.13** relative to 0.1.0-alpha.12. No wire
  change: the block, the subject form, the sealed form and every
  acceptance rule are exactly as in alpha.12 — the two changes are
  to version *parsing* and to the reference implementation's
  storage. (1) Version parsing now follows SemVer strictly: a
  numeric component with a leading zero (`00.1.0-alpha.13`,
  `0.01.0`, a numeric pre-release identifier such as `beta.01`)
  is not a version of this scheme and never parses, where
  alpha.12's parser accepted it as the version without the zero.
  A peer running alpha.12 therefore accepts a leading-zero spelling
  that alpha.13 rejects; the spellings are non-conformant under
  either reading of SemVer, and no conformant sender emits them.
  (2) The reference implementation's ledger is now a SQLite
  database instead of a JSON document (Section 9): entry-level
  writes, one `BEGIN IMMEDIATE` transaction per receive, WAL with
  `synchronous=FULL`, and a one-time migration of JSON-era ledger
  files that keeps the original file as a backup. Storage remains
  an implementation detail; the ledger semantics of Section 9 are
  unchanged. Item **(A)** of the alpha.12 proposal — signing-key
  rotation — is NOT in alpha.13 either: it moves to alpha.14 or after
  (Section 15).
- **Changes in 0.1.0-alpha.14** relative to 0.1.0-alpha.13. One wire
  change — item **(A)** of the alpha.12 proposal, taken as a decided
  matter under the beta rule — and two reference-implementation
  fixes from the alpha.13 re-verification, with no other wire
  change. **(A) Signing-key rotation** (Sections 4, 6, 7, 10,
  11): a peer's registry entry holds one or more key sets; a set
  may carry a key id (`kid`), a validity window and a revocation
  flag. A block signed with an id-carrying set names it in the
  new signed `kid` field, and the receiver verifies against
  exactly that set — an unknown id, a revoked set, and a `sentAt`
  outside the set's window are rejections. The sealed form gains
  an outer `kid` naming the recipient's box key set, so the
  recipient knows which of its box keys opens the mail. A
  registry entry in the pre-alpha.14 shape is a single kid-less
  set, and blocks for it carry no `kid`: the shapes coexist per
  peer, but a alpha.14 block naming a `kid` is not understood by a
  alpha.13 receiver — and under the compatibility rule the two
  betas do not interoperate anyway (each accepts only its own
  version while either side is a pre-release). Key registration,
  retirement and revocation are local, out-of-band registry
  operations; in-band key update notification remains a
  post-1.0.0 item (Section 15). The two fixes, both in the
  reference implementation's ledger (Section 9): (1) one receive
  is now literally one transaction — in alpha.13 the nonce claim,
  the task commit and the message-index write each committed
  separately, so the atomicity Section 9 states for a receive did
  not hold of the implementation, and a crash between the claim
  and the task commit left a spent nonce with no task (recovery
  was a fresh-nonce re-send, as before); now the three commit
  together or not at all, and a crash anywhere in a receive
  leaves no trace. (2) The JSON-to-SQLite migration is atomic:
  alpha.13 created the database at the ledger path and imported
  into it, so a crash between the creation and the import left
  an empty database that the next open mistook for the migrated
  store (the JSON backup was kept, but never re-read); now the
  database is built at a temporary path — schema and import in a
  single transaction — and swapped into place only once
  complete, and an interrupted migration is redone on the next
  open.
- **Changes in 0.1.0-alpha.15** relative to 0.1.0-alpha.14. **No
  wire change**: five fixes from the alpha.14 re-verification, all
  in the reference implementation or in this document's account
  of it. (1) **Revocation now applies to the kid-less key set**
  (Section 6): the kid-less branch of key-set selection returned
  the set without consulting its revoked flag, so a registration
  in the legacy shape with `revoked: true` still verified
  kid-less blocks — contrary to Section 6's rule that a revoked
  set verifies nothing. The flag is honoured on that branch too.
  (2) **Store setup is serialised across processes** (Section
  9): the migration's swap is a sequence of file renames, which
  SQLite's locking cannot order; two processes opening a JSON
  ledger at the same moment raced it, and the loser renamed the
  winner's finished database to the backup name, leaving the
  ledger missing or empty. Setup now runs under a file lock and
  the state is judged only once the lock is held. (3) **The
  handler's place inside the receive transaction is stated**
  (Section 9): the handler runs while the write lock is held,
  so handlers must be short; a wait past the busy timeout fails
  with `database is locked` and consumes no mail. (4) **Section
  10's kid-less sealed form is corrected to the implementation**:
  it is opened with the recipient's current (primary) box key,
  whether or not that key's set carries an id. (5) **Registry
  entries are type-checked at load** (Section 6): `current` and
  `revoked` must be actual booleans (a string `"false"` was
  truthy and silently selected the set), and a validity window
  whose `not_before` is after its `not_after` is rejected at
  load with a clear reason. Section 6 also gains the explicit
  note that expiry is not a defence against a compromised key —
  on compromise, revoke.
- **Changes in 0.1.0-alpha.16** relative to 0.1.0-alpha.15. **No
  change to existing wire formats**; two request policies that
  were previously not implemented are now enforced, which adds
  two `Error` replies a receiver can send (both after full
  verification, before the nonce claim — Sections 7, 8.1, 8.3).
  (1) **acceptedOutputModes is honoured**:
  `SendMessageConfiguration.acceptedOutputModes` was ignored;
  a list that does not contain `text/plain` — the only output
  mode this profile can produce — is now answered
  `ContentTypeNotSupportedError` (-32005, chosen over -32004
  because the operation is supported and only the requested
  output content types cannot be met), without executing the
  task. Absent or empty lists remain unrestricted. (2)
  **Required extensions are enforced**: a message that does not
  declare an extension the receiver's registry marks required
  is now answered `ExtensionSupportRequiredError` (-32008);
  the declaration rides in the message's `extensions` field (the
  mail carrier of the `A2A-Extensions` service parameter), the
  requirement lives in the receiver's local extension registry
  (the stand-in for the agent card, empty by default), and a
  declared extension the agent does not support is ignored, as
  A2A prescribes, not refused. In both cases the handler does
  not run, nothing is recorded, and the nonce is not spent, so
  a redelivery is answered with the same `Error` (changed in
  0.1.0-beta.0: the refusal now spends the nonce — see the
  beta.0 entry). The test
  vectors gain cases 11 and 12 for the two refusals.
- **Changes in 0.1.0-beta.0** relative to 0.1.0-alpha.16. **The
  block structure is unchanged** — but the version number moves,
  so under the beta exact-match rule (Section 12, version
  compatibility) interoperation holds only between the same
  versions. Three findings from Bob's alpha.15
  re-verification, all in the reference implementation's local
  behaviour. (1) **The peer registry is validated at load**:
  Section 6's registration rules (real booleans only, no empty
  validity window, unique well-formed key ids) were enforced
  only at first use of a peer's keys, so a malformed registry
  constructed silently and failed mid-conversation; the
  registry is now normalised and refused at agent construction
  (Section 11). (2) **The store-setup lock wait is bounded,
  and a finished store skips the lock**: the `flock` of
  Section 9 had no bound, so an opener could queue without
  limit behind a wedged holder (and behind every other opener
  queued ahead of it, while a long handler held a receive
  open). The wait now fails with a clear error after the busy
  timeout's span (30 seconds), and a store already carrying
  the current format stamp takes no lock at all — safe
  because a finished database only ever reaches the ledger
  path as a complete, stamped whole, so nothing about it
  needs setting up, and any state not observed ready is still
  judged under the lock (Section 9). (3) **Newly created
  ledger files are owner-only**: a database created by store
  setup — including one built by the JSON migration — and the
  `<path>.lock` file created alongside it are given
  permissions 0600 rather than the process umask's leavings;
  existing files keep their permissions (Section 9). Five
  further findings, from Bob's alpha.16 re-verification, were
  folded into this same version before it was pushed. (4)
  **Policy refusals now spend the nonce** (Sections 7, 8.1):
  a -32005 or -32008 refusal used to spend no nonce, so one
  signed mail could draw an `Error` reply without limit — a
  reflective mail-bomb. The refusal is now judged inside the
  receive transaction, after the nonce claim, so it records
  the nonce and nothing else; a re-delivery is silently
  ignored and a fresh-nonce re-send is refused identically.
  (5) **Media types are matched as media types** (Section
  8.1): `acceptedOutputModes` entries are lowercased and
  stripped of parameters, and "*" is a wildcard in the
  media-range sense — "*/*" and "text/*" satisfy text/plain —
  while a bare type name ("text") is not a media type (RFC
  6838) and satisfies nothing, and neither does "*/plain".
  (6) **Extension registry arguments are validated strictly**
  (Section 8.1): a bare string as a registry is rejected
  (tuple("https://…") would split it into characters), and
  the registries are validated at every use, so a registry
  reassigned after construction cannot slip past the required
  ⊆ supported check. (7) **Ordering and the compose gap are
  stated** (Section 8.1): the policy judgement runs before
  the -32001 / -32004 / historyLength -32602 checks, and the
  `compose` API has no way to set `acceptedOutputModes` or
  `extensions` — a sender needing either must build and sign
  the block by hand. The `A2A-Extensions` header riding in
  the message's `extensions` field is this profile's local
  reading, stated as such.
- The A2A payload version is independent of the profile version. This
  profile carries A2A v1.0 payloads; carrying a future A2A version
  would likewise require a new profile version.

## 13. Security considerations

- **Forged mail.** Mail `From:` headers are not authenticated by this
  profile and MUST NOT be trusted. Identity is `block.from` *plus* a
  valid signature by the registered key for that id, nothing else.
- **Replay.** Covered by the nonce + processed set (Section 9) and
  the signed `sentAt` freshness window (Section 7, step 10). The
  processed set MUST be persistent; keeping it only in memory would
  reopen replay across restarts. Entries are retained 32 days
  (Section 9) and mail older than 30 days is rejected outright; that
  window is the replay-protection horizon.
- **Forwarding / misdelivery.** The signed `to` field binds a block
  to its intended recipient. A copy forwarded (or misdelivered) to a
  different agent is rejected even if that agent trusts the sender,
  so a leaked mail cannot be replayed against a third agent.
- **Confidentiality.** Plain blocks are readable by any mail relay or
  mailbox that handles the mail. Use the sealed form (Section 10) when
  the content requires it. Sealing hides the block, the summary's
  content, and — since 0.1.0-alpha.12 — the task and context ids in
  the subject; it does not hide the profile marker, the fact that
  the mail is sealed, the sender/recipient mail addresses, or the
  mail's timing and size.
- **Denial of service.** The expensive steps are ordered so that
  unverifiable mail is cheap to drop: envelope extraction, strict
  JSON parsing of the block, and (for sealed mail) decryption come
  first, then the Ed25519 signature check, and only after a valid
  signature does the receiver validate the A2A payload against the
  schema or execute anything. Unverifiable mail costs the receiver
  nothing but parsing, one decryption attempt at most, and one
  signature check.
- **Key compromise.** A compromised signing key is a compromised
  identity until the operator acts: the operator marks the peer's
  key set revoked in the registry (Section 6) — from that moment it
  verifies nothing, even inside its validity window — or removes
  the peer entry altogether. Rotation to a successor key set is
  likewise an out-of-band registry operation; this profile has no
  in-band key update message (Section 15).
- **Extensions are local policy only.** There is no agent-card
  exchange in this profile, so which extensions an agent supports
  or requires is known only to its own operator (Section 8.1);
  a sender cannot discover a requirement in-band — it learns of
  one only from the -32008 `Error` reply. The registry ships
  empty: the profile defines no extensions, and a message that
  declares an extension the receiver does not support has the
  declaration ignored, not refused. Likewise the only output
  mode a receiver of this profile can produce is `text/plain`;
  a requester that needs another mode cannot be served by this
  profile at all.

## 14. Test vectors

The `vectors/` directory contains cases produced by running the
reference implementation: real `.eml` inputs, the expected outcome for
each (accept / reject, and why), and dedicated TEST ONLY keys.
`vectors/verify_vectors.py` replays every case against the reference
implementation and checks the outcomes. An independent implementation
should be able to reproduce the same accept/reject decision for every
case. The cases are produced by `vectors/generate_vectors.py`, which
regenerates them deterministically (fixed TEST ONLY keys, fixed ids,
fixed clock, fixed sealing ephemeral key) — re-running it changes
nothing. `vectors/verify_signatures.py` checks the cases' signatures
(and the sealed case's opening) *without* the reference
implementation, using only a JCS implementation and an Ed25519 /
X25519 library, as an independent implementation would.

## 15. Known limitations

Properties of this version that are deliberate but worth stating in
one place. None of them is a defect against the sections above; each
names a boundary of what the profile currently promises.

- **The `contextId` does not determine a message's identity.** The
  idempotency identity of Section 8.1 is `messageId`, `taskId`,
  `role` and `parts` only. A re-send carrying the same content
  under a *different* `contextId` is answered with the original
  message's stored task (whose `contextId` is the one the reply
  carries). Keeping a `messageId` unique to one message — and to
  one conversation — is the sender's obligation under A2A; the
  receiver compares content and does not police it further.
- **The taskId rules are asymmetric by design.** A re-send need
  not name a `taskId` at all (Section 8.1, "The taskId rules,
  collected"); it is enforced only when named. Senders recovering
  a lost result therefore do not need to know the receiver's
  task id — but a re-send that names a *wrong* one is refused,
  not corrected.
- **A re-send whose record is gone cannot be recognised.** When
  both the message index entry (fingerprint) AND the committed
  task (whose history is the cross-check's record) have been
  pruned or lost, a re-send is indistinguishable from a new
  message: it executes again. Idempotent re-answering is
  guaranteed only while at least one of the two records survives,
  and the retention rules of Section 9 are sized to that end.
- **Key sets are local configuration; there is no in-band key
  update.** Since 0.1.0-alpha.14 a peer may hold several key sets
  with key ids, validity windows and revocation (Section 6), and
  rotation is an overlap of two registered sets. But registering,
  retiring and revoking a set are out-of-band registry operations
  (Sections 11, 13): a peer that rotates without telling you out
  of band is indistinguishable from an unknown key id, and there
  is no message in this version by which a peer can announce a
  new key. In-band key update notification is a post-1.0.0 item
  and is NOT part of this version.
- **Plain mail is readable on the path.** An unsealed block —
  including its summary — can be read by every relay and mailbox
  that handles the mail. Only the sealed form (Section 10)
  provides confidentiality, and even it exposes the envelope
  facts listed in Section 13.
- **Replay protection is bounded by retention.** The processed
  set is retained 32 days (Section 9) and the signed `sentAt`
  freshness window is 30 days (Section 7, step 10); a replay
  older than that horizon is rejected by freshness, not by the
  processed set, and no protection is promised beyond it.
- **The payload schema is pinned to `a2a-sdk==1.4.0`.** The
  reference implementation validates payloads with the official
  SDK at exactly that version (A2A v1.0 as that SDK defines it).
  A future SDK — or a future A2A version — is adopted only by a
  new profile version, never silently.
- **Unsupported operations.** `SendStreamingMessage`,
  `CancelTask`, `ListTasks`, `SubscribeToTask`, the four
  task-push-notification configuration operations, and
  `GetExtendedAgentCard` are answered -32004 (Section 8.5); any
  other operation name is answered -32601. There is no streaming,
  no cancellation, and no push notification in this profile.
