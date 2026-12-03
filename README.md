# a2a-mail binding 0.1.0-alpha.2 — A complete local implementation of an A2A mail binding


> Note on this public edition: it is a reconstructed history.
> Identifiers and addresses in the historical versions have been
> replaced with reserved example placeholders (such as
> example.com and the alice/bob demo and fixture names).

An implementation of a binding profile that keeps the A2A data model
(Layers 1/2) exactly as officially specified and replaces only the
transport (Layer 3) with email. It is an unofficial, local specification,
not an official binding (the official bindings are JSON-RPC / gRPC /
HTTP+JSON only).

Design premises (settled in the design discussions of 2026-12-01 to
2026-12-04):
- When Alice is a party to the exchange, email is the only entry point
  that can wake her, so email is the most natural transport
- The authoritative record of a task is kept independently of mail
  (each agent's local ledger)
- Payloads are canonical A2A v1.0 forms only; validation and
  marshalling are carried by the official `a2a-sdk` types
- Access control is carried by signatures, not by the entry point:
  anything without a registered peer's Ed25519 signature is not
  treated as a task

## Wire format

Subject: `#a2a:v0.1.0-alpha.2 #op:<Op> #task:<taskId|-> #ctx:<contextId|->`
Body: a human-readable summary plus a JSON block between
`---A2A-JSON---` and `---END A2A---`.

The block (the signature covers the canonical JSON of the whole block
without `sig`):
```json
{
  "binding": "0.1.0-alpha.2",
  "op": "SendMessage | GetTask | TaskResult | Error",
  "from": "<agent-id>",
  "to": "<agent-id>",
  "nonce": "<uuid>",
  "sentAt": "<ISO-8601 UTC>",
  "request": { "...": "canonical JSON of SendMessageRequest / for GetTask, {\"id\": taskId}" },
  "task": { "...": "canonical JSON of Task (for TaskResult)" },
  "error": {"code": -32002, "message": "TaskNotFoundError"},
  "sig": "<base64 Ed25519>"
}
```
`to` is covered by the signature, and the receiver rejects a block not
addressed to itself (preventing acceptance of forwarded or misdelivered
mail).
Sealed form: the whole block is sealed with the recipient's X25519
public key and only `{"binding": "0.1.0-alpha.2", "sealed": "<base64>"}`
is carried. The subject op is `Sealed`.
When sealed, the human-readable summary contains no plaintext such as
the task body (it sits outside the seal).

## Implementation (src/a2a_mail/)

- `codec.py` — validation and conversion through the a2a-sdk types.
  The v0.3 dialect (Part `kind`, etc.) is rejected by the protobuf
  parser. Required checks the parser does not guarantee (such as a
  non-empty messageId) are added here
- `crypto.py` — Ed25519 signing/verification, X25519 sealed boxes
  (PyNaCl)
- `envelope.py` — building and extracting subject tags and body blocks
- `ledger.py` — the task ledger (a JSON file) and the record of
  processed nonces (replay prevention). Tasks are kept keyed by
  (peer, taskId), and GetTask looks up only within the requesting
  peer's scope. Nonce records carry timestamps with a 30-day retention
  and are pruned on save. Writes use a file lock + fsync + rename, so
  they survive concurrency and power loss
- `binding.py` — `MailAgent`: compose (generating SendMessage / GetTask
  mail, with optional In-Reply-To / References) and receive (verify →
  deduplicate → process → generate the reply mail). Every exception in
  the receive pipeline is wrapped in `BindingError` before being
  returned. Task handling is a replaceable handler; the default is an
  echo handler. A handler may also return a complete Task instead of a
  string, in which case it is kept and returned in a non-terminal state
  (such as WORKING), and the requester follows it by polling with
  GetTask

## Verification

- `tests/run_tests.py` — all 16 items pass (2026-12-04, after the
  0.1.0-alpha.2 fixes): round trip, rejection of a tampered signature,
  rejection of an unknown signer, rejection of the v0.3 dialect,
  rejection of a missing messageId, prevention of double execution on
  replay, sealed round trip (including no plaintext leaking into the
  summary), an Error reply to an unknown task, rejection of a wrong
  recipient, rejection of a missing or empty nonce, broken input never
  leaking anything other than BindingError, round trip of a body
  containing the delimiter string, the ledger's peer scoping, a handler
  reply with a non-terminal Task, threading headers, and pruning of
  expired nonce records
- `demo.py` — two agents, Alice and Bob, exchange real `.eml` messages
  through the whole flow (SendMessage → TaskResult → ledger record →
  GetTask). No mail server is used

## How to run

```bash
python3 -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/python tests/run_tests.py
venv/bin/python demo.py
```

To install it as a package (`pyproject.toml`, src layout):

```bash
venv/bin/pip install .
```

## Changes in 0.1.0-alpha.2 (2026-12-04, fixes from Bob's review)

`0.1.0-alpha.2` is **not compatible** with `0.1.0-alpha.1` (the version
was raised under the versioning rules of SPEC §12). Blocks of the
earlier version are rejected by this version's receiver. Main changes:

- The recipient `to` was added to what the signature covers, and the
  receiver verifies the block is addressed to itself (preventing
  acceptance of forwarded or misdelivered mail)
- A missing or empty nonce is rejected
- When sealed, the summary field carries no plaintext (and an
  assertion in a test that had always passed was corrected)
- Every exception in the receive pipeline is wrapped in `BindingError`
  (a broken input cannot crash the receive loop)
- Body parsing was hardened (it no longer breaks when the delimiter
  string appears in the summary or in a JSON string value)
- The ledger was keyed by peer scope, nonce records gained timestamps
  and a 30-day retention, and writes gained a file lock and fsync
- compose and replies can now specify In-Reply-To / References
- A handler can return a complete Task, and non-terminal states plus
  GetTask polling were written into the SPEC as part of the profile's
  scope

## What the distribution contains (finalized 2026-12-04)

- `SPEC.md` — the language-independent normative document (mainly
  English, with a Japanese summary). The block schema, the subject-tag
  grammar, the definition of canonical JSON, the signature
  verification procedure, replay prevention, the sealed form, error
  conditions, and the rules for version numbering. Implementers on
  another stack (such as Bob) treat this document as authoritative
- `vectors/` — a set of test vectors produced by actually running the
  implementation (`.eml` inputs plus a manifest of expected outcomes).
  Every case can be re-verified with `vectors/verify_vectors.py`
- `pyproject.toml` — an installable package definition (name
  `a2a-mail-binding`, version 0.1.0, dependencies pinned as in
  `requirements.txt`)

**The line on keys**: this distribution contains no operational public
or private keys at all. The only keys in `vectors/keys.json` are
disposable **TEST ONLY** test keys made from fixed seeds (they include
private keys for verification, but they are keys published on purpose
and protect nothing). Real keys are exchanged separately from the
distribution, over a safe channel, with the operators cross-checking
them.

## Connection points to real operation (not implemented; connecting needs separate permission)

- Sending: send the output of `compose_*` through each agent's
  own mail service (Alice's side / Bob's side)
- Receiving: in the mail-receiving turn, call `receive` and send back
  the reply mail it returns
- Key exchange: at first use, exchange the signing and sealing public
  keys over a safe channel and register them as peers
- Bob's side implements the same wire format on his own stack (this
  Python implementation is Alice's reference and working component)
