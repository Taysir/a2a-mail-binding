# Changelog — a2a-mail binding

A concise summary of what changed in each version. The normative
record is **SPEC.md Section 12**; where this file and Section 12
differ, Section 12 wins. Dates are 2026-12-04 throughout unless
noted — the profile was designed, implemented and reviewed in a
single intensive day.

## 0.1.0-beta.0 (2026-12-05)

The block structure is unchanged — but the version number moves,
so under the beta exact-match rule interoperation holds only
between the same versions. Three findings from Bob's alpha.15
re-verification, all in the reference implementation's local
behaviour (SPEC Section 12 is the normative record).

- **The peer registry is validated at load.** The registration
  rules of Section 6 (real booleans only, no empty validity
  window, unique well-formed key ids) were enforced only at
  first use of a peer's keys, so a malformed registry
  constructed silently and failed later, mid-conversation.
  Every entry is now normalised and refused at agent
  construction.
- **The store-setup lock wait is bounded, and a finished store
  skips the lock.** The `flock` serialising store setup had no
  bound on its wait; it now fails with a clear `TimeoutError`
  after 30 seconds (the SQLite busy timeout's span), and a
  store already carrying the current format stamp takes no
  lock at all — safe because a finished database only ever
  reaches the ledger path as a complete, stamped whole, and
  any state not observed ready is still judged under the lock.
- **Newly created ledger files are owner-only.** A database
  created by store setup (including one built by the JSON
  migration) and the `<path>.lock` file created alongside it
  are given permissions 0600 instead of the process umask's
  leavings; existing files keep their permissions.

Five further findings, from Bob's alpha.16 re-verification,
were folded into this same version before it was pushed:

- **Policy refusals now spend the nonce.** A -32005 or -32008
  refusal used to spend no nonce, so one signed mail could draw
  an `Error` reply without limit. The refusal is now judged
  inside the receive transaction, after the nonce claim, so it
  records the nonce and nothing else; a re-delivery is silently
  ignored and a fresh-nonce re-send is refused identically.
- **Media types are matched as media types.**
  `acceptedOutputModes` entries are lowercased and stripped of
  parameters, and `*` is a wildcard in the media-range sense:
  `*/*` and `text/*` satisfy `text/plain`. A bare type name
  (`text`) is not a media type (RFC 6838) and satisfies nothing,
  and neither does `*/plain`.
- **Extension registry arguments are validated strictly.** A
  bare string as a registry is rejected, and the registries are
  validated at every use, so a registry reassigned after
  construction cannot slip past the required ⊆ supported check.
- **Ordering and the compose gap are stated.** The policy
  judgement runs before the -32001 / -32004 / historyLength
  -32602 checks, and the `compose` API has no way to set
  `acceptedOutputModes` or `extensions` — a sender needing
  either must build and sign the block by hand. The
  `A2A-Extensions` header riding in the message's `extensions`
  field is this profile's local reading, stated as such in SPEC
  Section 8.1.

## 0.1.0-alpha.16 (2026-12-05)

No change to existing wire formats. Two request policies that
were previously unimplemented are now enforced, adding two
`Error` replies a receiver can send — both after full
verification and before the nonce claim (SPEC Sections 7, 8.1
and 8.3 are the normative record).

- **acceptedOutputModes is honoured.**
  `SendMessageConfiguration.acceptedOutputModes` was ignored.
  A present, non-empty list that does not contain `text/plain`
  — the only output mode this profile can produce — is now
  answered `ContentTypeNotSupportedError` (-32005) without
  executing the task; absent or empty lists stay unrestricted,
  and a list containing `text/plain` is processed normally.
  The code is -32005, not -32004 (`UnsupportedOperationError`):
  the operation is supported; only the requested output content
  types cannot be met, which is the mismatch -32005 names.
- **Required extensions are enforced.** A message that does
  not declare an extension the receiver's extension registry
  marks required is now answered
  `ExtensionSupportRequiredError` (-32008). The declaration
  rides in the message's `extensions` field — the mail carrier
  of the `A2A-Extensions` service parameter — and the
  requirement lives in the receiver's local registry (the
  stand-in for the agent card; empty by default, since the
  profile defines no extensions). A declared extension the
  agent does not support is ignored, as A2A prescribes, not
  refused; a required extension must also be supported, which
  the registry validates at construction.
- In both refusals the handler does not run, nothing is
  recorded, and the nonce is not spent, so a redelivery of the
  same mail is answered with the same `Error` (changed in
  0.1.0-beta.0: the refusal now spends the nonce). Tests grow
  from 91 to 93; the vectors gain case 11 (-32005) and case 12
  (-32008, with the verifier configuring the receiver's
  registry for that case only), for 12 cases in total.

## 0.1.0-alpha.15 (2026-12-05)

No wire change. Five fixes from the alpha.14 re-verification
(SPEC Section 12 is the normative record).

- **Revocation applies to the kid-less key set.** Key-set
  selection's kid-less branch did not consult the set's revoked
  flag, so a legacy-shape registration
  `{"verify": ..., "box": ..., "revoked": true}` still verified
  kid-less blocks, contrary to SPEC Section 6's rule that a
  revoked set verifies nothing. The flag is now honoured there.
- **Store setup is serialised across processes.** The
  JSON→SQLite migration's swap is a sequence of file renames
  that SQLite's own locking cannot order: two processes opening
  a JSON ledger at the same moment raced it, and the loser
  renamed the winner's finished database to the backup name,
  leaving the ledger missing or empty. Setup — migration,
  promotion and schema creation — now runs under an `flock` on
  `<ledger path>.lock`, and the state is judged only once the
  lock is held.
- **The handler's premise is stated.** The handler runs inside
  the receive's write transaction; SPEC Section 9 and the README
  now say handlers must be short, that other processes wait on
  the write lock meanwhile, that a wait past the 30-second busy
  timeout fails with `database is locked`, and that no mail is
  consumed by such a failure (redelivery recovers it). No
  implementation change.
- **SPEC Section 10 corrected to the implementation.** A
  sealed form without `kid` is opened with the recipient's
  current (primary) box key, whether or not that key's set
  carries an id; the previous wording tied it to a kid-less key.
- **Registry entries are type-checked at load.** `current` and
  `revoked` must be actual booleans — a string `"false"` was
  truthy and silently selected the set for sealing — and a
  validity window whose `not_before` is after its `not_after`
  is rejected at load with a clear reason. SPEC Section 6 also
  gains the note that expiry is not a defence against a
  compromised key: on compromise, revoke.

## 0.1.0-alpha.14

One wire change — item **(A)**, signing-key rotation — and two
ledger fixes from the alpha.13 re-verification.

- **(A) Signing-key rotation.** A peer registry entry now holds
  one or more key sets (an Ed25519 verify key and an X25519 box
  key). A set may carry a key id (`kid`), a validity window
  (`not_before` / `not_after`) and a `revoked` flag. A block
  signed with an id-carrying set names it in the new signed
  `kid` field, and the receiver verifies against exactly that
  set: an unknown id is rejected, a revoked set is rejected
  unconditionally (even inside its window), and a block whose
  `sentAt` falls outside the set's window is rejected (the
  window is judged at `sentAt`). Sealing is keyed too: the
  sealed form's outer `kid` names the recipient's box key set,
  and the recipient opens the mail with the matching private
  key — a retired key it still holds opens mail sealed to that
  set, and removing the retired key revokes it for opening.
  The pre-alpha.14 registry shape (`{"verify": ..., "box": ...}`)
  is a single kid-less key set and keeps working unchanged;
  blocks for such a peer carry no `kid`. Adding and revoking
  key sets are local registry operations; in-band key update
  notification is a post-1.0.0 item (SPEC Sections 6, 11, 15).
- **One receive is one transaction.** In alpha.13 the nonce claim,
  the task commit and the message-index write each committed
  separately, so the single-`BEGIN IMMEDIATE` atomicity SPEC
  Section 9 states for a receive did not hold of the
  implementation. The Ledger gains `transaction()` and
  `MailAgent.receive` runs inside it: the three writes commit
  together or not at all, and a failure anywhere in a receive
  leaves no trace.
- **The JSON→SQLite migration is atomic.** Beta.1 created the
  database at the ledger path and imported into it, so a crash
  between the creation and the import left an empty database
  that the next open mistook for the migrated store. The
  database is now built at a temporary path — schema creation
  and the import in a single transaction — and swapped into
  place only once complete; an interrupted migration is redone
  on the next open, and the swap's intermediate state is healed
  by promoting the finished temporary database. The
  `.pre-sqlite.bak` backup is kept as before.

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
