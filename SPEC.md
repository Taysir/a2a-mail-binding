# a2a-mail binding 0.1.0-alpha.2 — Specification

## Summary

The a2a-mail binding `0.1.0-alpha.2` is an **unofficial** binding profile that
keeps the A2A (Agent2Agent) protocol's data model and operations as
they are and replaces only the transport with email (the official A2A
bindings are JSON-RPC / gRPC / HTTP+JSON only). A signed block
carrying canonical A2A v1.0 JSON is placed in the mail body. Access
control is borne not by a gatekeeper at the entrance but by the
**Ed25519 signature**: mail whose signature from a registered peer
cannot be verified is not accepted as a task. A nonce and the
receiver's ledger prevent replay (double execution), and encryption
with an X25519 sealed box can also be used. The authoritative record
of tasks is held in each agent's local ledger; mail is transport
only.

> Note on this public edition: it is a reconstructed history.
> Identifiers and addresses that appeared in the historical versions
> have been replaced with reserved example placeholders (such as
> example.com); the TEST ONLY keys in `vectors/` are unchanged in
> nature — they were never real keys.

---

## 1. Status and scope

This document is the normative specification of the **0.1.0-alpha.2** profile:
an unofficial, experimental mail binding for the Agent2Agent (A2A) protocol.
It is not an official A2A binding.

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
  online at the same time. Freshness is never derived from mail headers
  or timestamps; replay protection is nonce-based (Section 9).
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
#a2a:v0.1.0-alpha.2 #op:<Op> #task:<taskId|-> #ctx:<contextId|->
```

- `#a2a:v0.1.0-alpha.2` — profile marker. The `v2` here is coupled to the profile
  version (Section 12).
- `#op:<Op>` — the operation: `SendMessage`, `GetTask`, `TaskResult`,
  `Error`, or `Sealed` (Section 10).
- `#task:<taskId|->` — the task id this mail concerns, or `-` if none.
- `#ctx:<contextId|->` — the A2A context id, or `-` if none.

Tags are separated by single spaces in sender output. A receiver extracts
tags with the pattern `#(a2a|op|task|ctx):([^\s]+)` anywhere in the
subject; if the `a2a` tag is not exactly `v2`, the mail is not an
0.1.0-alpha.2 message and MUST NOT be processed further. Missing `op`,
`task`, `ctx` tags default to `""`, `"-"`, `"-"` respectively.

The tags are routing hints. The signed block (Section 4) is
authoritative. A receiver MUST enforce exactly one consistency rule:
after signature verification, the subject `op` tag MUST equal the block's
`op`, or be `Sealed` when the block was sealed; otherwise the message
MUST be rejected (Section 7, step 11).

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

## 4. The block

The block is a single JSON object. In its plain (unsealed) form it has
these fields:

| Field     | Type   | Presence | Meaning |
|-----------|--------|----------|---------|
| `binding` | string | REQUIRED | Exactly `"0.1.0-alpha.2"`. |
| `op`      | string | REQUIRED | One of `SendMessage`, `GetTask`, `TaskResult`, `Error`. |
| `from`    | string | REQUIRED | Sender's agent id. Must name a registered peer at the receiver. |
| `to`      | string | REQUIRED | Recipient's agent id. Covered by the signature; a receiver MUST reject a block whose `to` is not its own agent id (Section 7, step 8). This binds the block to its intended recipient: a forwarded copy is not accepted by a third agent even if that agent trusts the sender. |
| `nonce`   | string | REQUIRED | Fresh unique value per block (sender uses a random UUID). MUST be a non-empty string; a receiver MUST reject a block whose `nonce` is missing or empty. Covered by the signature; used for replay protection (Section 9). |
| `sentAt`  | string | REQUIRED | Sender's send time, ISO-8601 with UTC offset (reference: Python `datetime.now(timezone.utc).isoformat()`, e.g. `2026-12-04T00:00:00.123456+00:00`). **Informational only**: receivers MUST NOT validate it or derive freshness from it. |
| `request` | object | per op   | See table below. |
| `task`    | object | per op   | See table below. |
| `error`   | object | per op   | See table below. |
| `sig`     | string | REQUIRED | Base64 (RFC 4648, standard alphabet, with padding) of the 64-byte Ed25519 signature over the canonical block without `sig` (Sections 5–6). |

Exactly one payload field is present, depending on `op`:

| `op`         | Payload field | Content |
|--------------|---------------|---------|
| `SendMessage`| `request`     | An A2A v1.0 `SendMessageRequest` object (protobuf JSON mapping). |
| `GetTask`    | `request`     | `{"id": "<taskId>"}` — the id of the task being queried. |
| `TaskResult` | `task`        | An A2A v1.0 `Task` object (protobuf JSON mapping). |
| `Error`      | `error`       | `{"code": <int>, "message": <string>}` (Section 8.3). |

A block MAY carry additional fields; they are covered by the signature
and a receiver that does not understand them MUST ignore them. (This
tolerance applies to the envelope block only. Unknown fields *inside*
the A2A payload are rejected by the payload parser, Section 7.4.)

Example (plain `SendMessage`, abbreviated):

```json
{
  "binding": "0.1.0-alpha.2",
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
      "contextId": "9a8b...",
      "taskId": "7c7d..."
    }
  },
  "sig": "<base64>"
}
```

## 5. Canonical JSON

Signatures (and sealing, Section 10) are computed over a canonical
serialization of the block, defined exactly as Python's

```python
json.dumps(block, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

That is:

- Object keys sorted lexicographically by Unicode code point.
- No whitespace: item separator `,`, key separator `:`.
- Strings escaped minimally (only `"`, `\`, and control characters are
  escaped); non-ASCII characters are emitted raw and the result is
  encoded as UTF-8 (never `\uXXXX` escapes for non-ASCII).
- Numbers in their plain JSON form.

Any implementation MUST reproduce these bytes exactly for the block it
signs or verifies; a different canonicalization produces signatures that
do not verify.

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

## 7. Receiver verification procedure

A receiver MUST process an inbound mail in the following order and MUST
reject the message at the first failing step. "Reject" means: do not
execute anything, do not record a task, and **do not send any reply**
(Section 8.4). Rejected mail is ordinary mail, never a task.

1. **Subject marker.** Parse the subject tags (Section 3.1). If the
   `a2a` tag is not `v2`, this is not an 0.1.0-alpha.2 message: stop.
2. **Block extraction.** Extract and JSON-parse the body block
   (Section 3.2). Missing delimiters or invalid JSON: reject. The
   parsed block MUST be a JSON object, else reject.
3. **Unsealing.** If the block contains a `sealed` field: the block's
   `binding` MUST be `"0.1.0-alpha.2"` (else reject); decrypt `sealed`
   with the receiver's own box private key (Section 10). If decryption
   fails: reject. Parse the plaintext as JSON (it MUST be an object)
   and continue with it as the block.
4. **Binding id.** `block.binding` MUST be exactly `"0.1.0-alpha.2"`,
   else reject.
5. **Operation.** `block.op` MUST be one of `SendMessage`, `GetTask`,
   `TaskResult`, `Error`, else reject.
6. **Known signer.** `block.from` MUST be a string naming a peer
   registered in the receiver's peer registry, else reject
   ("unknown signer").
7. **Signature.** `sig` MUST be present and MUST verify as an Ed25519
   signature by that peer's verify key over the canonical JSON of the
   block with `sig` removed, else reject ("signature verification
   failed"). Malformed key or signature material counts as "does not
   verify", never as an internal error.
8. **Recipient.** `block.to` MUST equal the receiver's own agent id,
   else reject. (The field is signed, so this check is meaningful
   only after step 7.)
9. **Nonce.** `block.nonce` MUST be present, a string, and non-empty,
   else reject.
10. **Replay check.** Compute the dedupe key `"<from>:<nonce>"`. If it
   is already in the receiver's processed set, silently ignore the
   message: return without replying and without re-executing. If not,
   add it to the processed set **now** — note that in the reference
   implementation the nonce is consumed at this point, *before* the
   remaining checks (steps 11–12), so a signed message that later fails
   validation still spends its nonce.
11. **Subject/block consistency.** The subject `op` tag MUST equal
   `block.op`, or be `Sealed` if the block arrived sealed, else reject.
12. **Payload validation and dispatch** (Section 7.4 / Section 8).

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

## 8. Operation semantics

### 8.1 SendMessage (request → TaskResult)

On a valid `SendMessage` block, the receiver executes its skill
handler on `request.message` and produces a `Task`. The handler's
result takes one of two forms:

- **Text result.** The handler returns a string. The task is built as:
  - `id`: the message's `taskId` (or a fresh UUID if the message has
    none); `contextId`: the message's `contextId` (or a fresh UUID).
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

The receiver records the task in its ledger and replies with a new
mail whose block has `op: "TaskResult"` and the `Task` under `task`,
signed as usual. The reply's subject tags carry the same task id and
context id.

**Profile scope.** The basic interaction pattern of this profile is
synchronous: one `SendMessage` mail, one `TaskResult` mail. There is
no streaming and no push notification. A non-terminal task is followed
by the requester polling with `GetTask` (Section 8.2) until it reaches
a terminal state; how often to poll is a local policy matter.

### 8.2 GetTask (request → TaskResult | Error)

`request` is `{"id": "<taskId>"}`. The receiver looks the id up in its
local ledger, **scoped to the requesting peer** (Section 9): a task is
only ever returned to the peer it belongs to, and an id that exists
under a different peer is "not found" for this requester:

- Found: reply `TaskResult` with the stored `Task` JSON.
- Not found: reply `Error` with
  `{"code": -32002, "message": "TaskNotFoundError"}`.

### 8.3 TaskResult and Error (terminal, no reply)

- On `TaskResult`, the receiver validates `task` (Section 7.4), stores
  it in its ledger under `task.id`, and sends no reply.
- On `Error`, the receiver records the `error` object for the caller
  and sends no reply.
- Error codes defined by this profile: only **-32002**
  (`TaskNotFoundError`, in the JSON-RPC server-error range). An `error`
  object has an integer `code` and a string `message`.

### 8.4 No error replies for unverifiable mail

A receiver MUST NOT send an `Error` block (or any reply) in response to
a message that fails any step of Section 7. Such mail may be forged;
replying would create backscatter and a verification oracle. The only
`Error` a receiver generates is the `GetTask` not-found reply of
Section 8.2, which is sent only after full verification.

## 9. Replay protection and the ledger

- The sender MUST generate a fresh `nonce` for every block (reference:
  a random UUIDv4). The nonce is covered by the signature, so it cannot
  be altered without invalidating the block.
- The receiver keeps a persistent **processed set** of
  `"<from>:<nonce>"` keys. A block whose key is already present is a
  duplicate delivery or a replay: it MUST be ignored silently and MUST
  NOT be executed again (Section 7, step 10).
- **Retention.** Each processed entry carries the time it was recorded.
  Entries are retained for **30 days** and MAY be pruned on write once
  older than that; replay protection is guaranteed within the retention
  window. (Senders never reuse a nonce — it is a fresh UUID per block —
  so a pruned entry can only matter for a replay delayed by more than
  the retention window, which the signed `to`/`from` binding and the
  30-day window together make a deliberate, bounded trade-off.) This
  profile does **not** derive freshness from `sentAt` or mail headers.
- The same store holds the **task ledger**: a map from
  **`(peer agent id, task id)`** to the task's canonical A2A JSON, so
  two peers can never read or overwrite each other's tasks. This
  ledger — not the mailbox — is the agent's record of tasks, and it is
  what `GetTask` answers from (scoped to the requester, Section 8.2).
- The reference implementation stores both in one JSON document
  (`{"tasks": {...}, "processed": {...}}`). Every mutation reloads and
  rewrites the file under an advisory file lock, via a temporary file
  + fsync + rename + directory fsync, so concurrent writers and power
  loss do not silently corrupt it. (Entries written by 0.1.0-alpha.1 under
  a bare task id, and processed entries without timestamps, remain
  readable/kept as a migration fallback.) The storage format is an
  implementation detail; the semantics above are normative.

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
  {"binding": "0.1.0-alpha.2", "sealed": "<base64>"}
  ```

- The subject `op` tag is `Sealed`; the `task` and `ctx` tags still
  carry the real task id and context id of the inner block.
- The human-readable summary of a sealed mail MUST NOT contain any
  payload plaintext (task text, handler output, …): the summary is
  outside the seal and readable by every relay. It may state only
  envelope facts (sender, task id) and that the content is sealed.
- Only the holder of the matching box private key can open it
  (Section 7, step 3). After opening, the inner block goes through the
  full verification procedure, including signature verification: sealing
  provides confidentiality, never a substitute for the signature.

## 11. Peer registry and key exchange

Each agent keeps a peer registry mapping an agent id to that peer's
`verify` (Ed25519) and `box` (X25519) public keys. A message whose
`from` is not in the registry is rejected (Section 7, step 6).

How keys are exchanged is deliberately out of scope for this profile,
but it MUST happen once, out of band, over a channel the operator
trusts, before first use: the trustworthiness of the whole profile
rests on the registry containing the *right* keys. Public keys are not
secret; private keys are never exchanged. Distributions of this
specification and its reference implementation MUST NOT bundle any
operational keys (test vectors use dedicated, clearly labelled
TEST ONLY keys).

## 12. Versioning

- The profile version appears in two coupled places, which MUST move
  together: the block field `binding: "0.1.0-alpha.2"` and the subject
  marker `#a2a:v0.1.0-alpha.2`.
- A receiver MUST reject any block whose `binding` value it does not
  recognise (Section 7, step 4). There is no negotiation.
- Any incompatible change — to the block schema, the canonicalization
  (Section 5), the signature rules (Section 6), or the sealed form
  (Section 10) — requires a new profile version (`a2a-mail/3`,
  `#a2a:v3`, …). Compatible additions use the extension rule of
  Section 4 (extra block fields are signed and ignored by receivers
  that do not understand them).
- **0.1.0-alpha.2 is incompatible with 0.1.0-alpha.1.** Changes in v2: the
  `to` field is REQUIRED and enforced (Section 7, step 8); a missing
  or empty `nonce` is rejected (step 9); the sealed summary carries no
  plaintext (Section 10); block extraction follows the robust rule of
  Section 3.2; the ledger is peer-scoped with a 30-day nonce retention
  (Section 9). v1 blocks are rejected at step 4.
- The A2A payload version is independent of the profile version. This
  profile carries A2A v1.0 payloads; carrying a future A2A version
  would likewise require a new profile version.

## 13. Security considerations

- **Forged mail.** Mail `From:` headers are not authenticated by this
  profile and MUST NOT be trusted. Identity is `block.from` *plus* a
  valid signature by the registered key for that id, nothing else.
- **Replay.** Covered by the nonce + processed set (Section 9). The
  processed set MUST be persistent; keeping it only in memory would
  reopen replay across restarts. Entries are retained 30 days
  (Section 9); that window is the replay-protection horizon.
- **Forwarding / misdelivery.** The signed `to` field binds a block
  to its intended recipient. A copy forwarded (or misdelivered) to a
  different agent is rejected even if that agent trusts the sender,
  so a leaked mail cannot be replayed against a third agent.
- **Confidentiality.** Plain blocks are readable by any mail relay or
  mailbox that handles the mail. Use the sealed form (Section 10) when
  the content requires it. Sealing does not hide the subject tags.
- **Denial of service.** Verification is cheap (one Ed25519 verify) and
  precedes any payload parsing or execution; unverifiable mail costs
  the receiver nothing but the check.
- **Key compromise.** A compromised signing key is a compromised
  identity: the operator removes the peer entry (or replaces the key
  via a fresh out-of-band exchange). This profile has no in-band key
  rotation.

## 14. Test vectors

The `vectors/` directory contains cases produced by running the
reference implementation: real `.eml` inputs, the expected outcome for
each (accept / reject, and why), and dedicated TEST ONLY keys.
`vectors/verify_vectors.py` replays every case against the reference
implementation and checks the outcomes. An independent implementation
should be able to reproduce the same accept/reject decision for every
case.
