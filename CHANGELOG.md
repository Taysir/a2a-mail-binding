# Changelog — a2a-mail binding

A concise summary of what changed in each version. The normative
record is **SPEC.md Section 12**; where this file and Section 12
differ, Section 12 wins. Dates are 2026-12-04 throughout unless
noted — the profile was designed, implemented and reviewed in a
single intensive day.

## 0.1.0-alpha.13

No wire change. Two items: the reference ledger moves to SQLite,
and version parsing follows SemVer strictly.

- **Ledger storage is now SQLite.** `ledger.py` stores one row per
  entry (standard-library `sqlite3`) instead of rewriting a whole
  JSON document under a file lock. The Ledger API and semantics
  are unchanged; a receive's read, decision and write run as one
  `BEGIN IMMEDIATE` transaction, so concurrent receivers —
  threads or processes — cannot accept the same mail twice.
  Durability is WAL + `synchronous=FULL`; the format stamp is
  `PRAGMA user_version`. A JSON-era ledger file (stamped nested,
  stamp-less nested, or legacy flat) is migrated into the
  database exactly once on first open, and the original file is
  kept as `<path>.pre-sqlite.bak`. The 32-day retention and its
  pruning rules are unchanged (deletion is now DELETE).
- **Leading-zero version numbers are rejected.** `00.1.0`,
  `0.01.0`, and numeric pre-release identifiers such as
  `beta.01` no longer parse as the version without the zero;
  SemVer forbids leading zeroes in numeric identifiers
  (SPEC Section 12).
- SPEC Section 12 also notes that the wire's SemVer spelling
  (`0.1.0-alpha.13`) and the package's PEP 440 spelling
  (`0.1.0b1`) are the same version.
- Item **(A)** of the alpha.12 proposal — signing-key rotation —
  is not in alpha.13 either; it moves to alpha.14 or after.

## 0.1.0-alpha.12

The move to **beta**, under a redefined stage meaning: the wire may
still change, but only for matters recorded as decided, and each
such change advances the beta number; the formal freeze is at
1.0.0 (or its rc). Wire changes taken into alpha.12 itself:

- **(C) Sealed mail hides the task/context ids.** A sealed mail's
  subject `task`/`ctx` tags are `-` and its summary names neither
  id; a receiver checks only the `op` tag against a sealed
  subject. Plain mail's tag checks are unchanged.
- **(D) Version compatibility rule.** Version acceptance is no
  longer exact-match only: unparseable versions are never
  accepted; if either side is a pre-release, only an exact match
  is accepted; released 0.x versions accept the same major.minor;
  1.0.0+ accepts the same major. (While this implementation is a
  pre-release the rule is in practice exact matching, so alpha.12
  and 0.1.0-alpha.11 do not interoperate.)

Without wire change: **(B)** the taskId rules are collected and
stated explicitly in SPEC Section 8.1; SPEC gains a "Known
limitations" section (Section 15); the release gains this
CHANGELOG, a deterministic vector generator
(`vectors/generate_vectors.py`) and an independent signature
checker (`vectors/verify_signatures.py`). Item (A) — signing-key
rotation — is deliberately deferred to a later beta.

## 0.1.0-alpha.11

- The history cross-check enforces the `taskId` component of the
  idempotency identity on both the fingerprint-fallback and the
  crash-recovery paths (a regression from alpha.4, found in the
  alpha.5 re-verification): a re-send naming a different taskId is
  -32602 and does not rewrite the stored fingerprint.

## 0.1.0-alpha.10

- A fingerprint mismatch no longer refuses a re-send outright: it
  falls back to the history cross-check (the fingerprint is the
  fast check, the committed task's history is the record), answers
  with the stored task on a match, and rewrites the stored
  fingerprint in the current form — pre-alpha.4 index entries
  heal on first re-send instead of being refused -32602 for 32
  days. SPEC Section 12's migration note corrected accordingly;
  Section 8.1 states that a re-send's answer carries the stored
  task's `contextId`.

## 0.1.0-alpha.9

- The idempotency fingerprint covers the `role` in its canonical
  enum spelling, and no longer covers the `contextId` at all: a
  message's identity is `messageId`, `taskId`, `role`, `parts`
  alone, identically on the index and recovery paths. Keeping a
  `messageId` unique is the sender's obligation; a same-content
  reuse under a different `contextId` returns the original result.
  The recovery re-send contract loosens: the original `contextId`
  need not be restated.

## 0.1.0-alpha.8

- The idempotency fingerprint is computed over codec-normalized
  `parts`, and the crash-recovery cross-check compares the `role`
  as well as the `parts` — the two re-send recognition paths are
  brought into agreement.

## 0.1.0-alpha.7

- Profile identifier takes the legacy tag URI form
  `tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding`
  (the `+` of the ID-prefixed form falls outside RFC 4151's
  `emailAddress` grammar).
- Crash-recovery cross-check compares `parts` after codec
  normalization; stamp-less nested ledgers are no longer run
  through the shape-based migration; the fingerprint covers the
  `role`; the 128-char id cap binds receivers too, and
  `historyLength` is bounded by the int32 range in both
  operations (-32602).

## 0.1.0-alpha.6

- Id validation is a full match (a trailing-newline id no longer
  slips through); the idempotency fingerprint covers only the
  message-defining content (`messageId`, `contextId`, `taskId`,
  `parts` at the time), excluding `configuration`/`metadata`;
  crash-recovery history finds are cross-checked before being
  trusted; task pruning is narrowed to terminal-state tasks; the
  ledger file carries a format stamp (migration runs exactly
  once); a `TaskResult` with a missing/`TASK_STATE_UNSPECIFIED`
  state fails validation; the profile identifier becomes a tag
  URI under the owner's GitHub noreply address (ID-prefixed form);
  the numbering continues as one continuous alpha sequence
  after the rc→alpha stage rename.

## 0.1.0-alpha.5

- The stage rename itself: the early rc labels were alpha in substance, so
  the suffix now names the real stage (alpha → beta → rc →
  1.0.0), with the stage definitions written into SPEC Section 12
  and the README.
- A2A v1.0 operation names (`CreateTaskPushNotificationConfig`
  is -32004; the v0.3 name is -32601, no alias);
  `SendMessage` honours `configuration.historyLength`; compose
  validates ids (`[A-Za-z0-9._~-]`, ≤128 chars); the ledger's
  per-peer maps are nested instead of `"<peer>:<id>"` string keys
  (legacy files migrated); the message index records a request
  hash and a reused `messageId` with a different request is
  -32602; stored histories capped at 200 entries and tasks pruned
  on the 32-day retention; the stored task reaches the handler
  only as the `existing_task` keyword; a handler result with no
  valid state is a handler failure; the profile identifier
  becomes a tag URI (workers.dev authority; replaced again in
  alpha.2).

## 0.1.0-alpha.4

- Continuations build on the stored task (handler receives it;
  history and artifacts merge); terminal-state continuations are
  -32004; the handler contract is specified (idempotency,
  FAILED-task finality); the `returnImmediately: false` rejection
  is withdrawn (the binding is always non-blocking); unsupported
  operations split into -32004 (A2A-defined) vs -32601 (not A2A);
  compose accepts an explicit `messageId` for recovery re-sends;
  retention extended to 32 days across all ledger maps; integers
  restricted to ±(2^53 − 1); the identifier becomes
  `urn:a2a-mail:binding`; subject `task`/`ctx` tags are verified
  against the signed payload.

## 0.1.0-alpha.3

- Signature canonicalization moves to JCS (RFC 8785) with strict
  block parsing (duplicate keys, NaN/Infinity rejected); the
  `binding` field becomes a URI-form identifier with the version
  in its own field; error codes follow A2A §5.4 (-32001 for a
  missing task); task ids are receiver-generated; `GetTask`
  honours `historyLength`; `TaskResult` acceptance requires a
  recorded outgoing request or a held task; at-most-once /
  crash-recovery semantics specified; mail-level rules
  (Message-ID, threading, CTE, charset) made normative;
  INPUT_REQUIRED / AUTH_REQUIRED semantics defined.

## 0.1.0-alpha.2 and earlier 0.1.0 pre-releases

- The integer-versioned profiles are retired into the SemVer
  scheme (wire version = package version, one source of truth);
  sealed replies are sealed; `SendMessage` idempotency on
  (peer, `messageId`); subject `op`/`Sealed` consistency checked
  both ways; `sentAt` required with a 30-day/1-day freshness
  window; the nonce claim becomes an atomic check-and-set;
  multipart text/plain extraction and size limits; monotonic task
  updates; handler failure releases the nonce and answers -32603.

## 0.1.0-alpha.2

- The signed block gains the recipient (`to`); missing/empty
  nonces rejected; sealed summaries stop leaking plaintext;
  receive failures are uniformly one error type; the ledger gains
  per-peer scoping, a 30-day nonce retention, locking and fsync;
  threading headers; handlers may return a complete Task
  (non-terminal states + GetTask polling).

## 0.1.0-alpha.1

- First complete local implementation: subject tags + a signed
  JSON block in the body, Ed25519 signatures as access control,
  optional X25519 sealed payloads, a local task ledger, test
  vectors with TEST ONLY keys.
