# a2a-mail binding 0.1.0-beta.0 — A complete local implementation of an A2A mail binding


> Note on this public edition: it is a reconstructed history.
> Identifiers and addresses in the historical versions have been
> replaced with reserved example placeholders (such as
> example.com and the alice/bob demo and fixture names).

An implementation of a binding profile that keeps the A2A data model
(Layers 1/2) exactly as officially specified and replaces only the
transport (Layer 3) with email. It is an unofficial, local specification,
not an official binding (the official bindings are JSON-RPC / gRPC /
HTTP+JSON only).

The current stage is **beta** (in the sense of SPEC §12: the wire
may change only for decided matters, advancing the number each time;
the formal freeze is at 1.0.0 (or its rc)). A summary of the change
history is in `CHANGELOG.md`; the normative record is SPEC §12.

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

Subject: `#a2a:v0.1.0-beta.0 #op:<Op> #task:<taskId|-> #ctx:<contextId|->`
Body: a human-readable summary plus a JSON block between
`---A2A-JSON---` and `---END A2A---`. The block is placed in the
text/plain part (in multipart mail, the first non-attachment text/plain
part is used; attachments are not processed).

The block (the signature covers the JCS (RFC 8785) canonical JSON of
the whole block without `sig`):
```json
{
  "binding": "tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding",
  "version": "0.1.0-beta.0",
  "op": "SendMessage | GetTask | TaskResult | Error",
  "from": "<agent-id>",
  "to": "<agent-id>",
  "nonce": "<uuid>",
  "sentAt": "<ISO-8601 UTC>",
  "request": { "...": "canonical JSON of SendMessageRequest / for GetTask, {\"id\": taskId, \"historyLength\": optional}" },
  "task": { "...": "canonical JSON of Task (for TaskResult)" },
  "error": {"code": -32001, "message": "TaskNotFoundError"},
  "sig": "<base64 Ed25519>"
}
```
`binding` is a tag URI (RFC 4151) identifier that does not include
the version
(`tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding`;
a name, not a resolvable locator. The authority is an email address:
the project owner's GitHub noreply address in its legacy form — the
plain username address — and no real mail address is exposed. The
authority names the owner, not the operating agent. The ID-prefixed
form (`10847279+Taysir@...`) is also an address GitHub assigns, but
its "+" falls outside the `emailAddress` grammar of RFC 4151, so the
legacy form, which fits the grammar, was chosen. The legacy form
presupposes the username stays the same, but the date anchors it, so
an identifier once issued does not break even if the username later
changes hands. A tag URI needs no IANA registration, which avoids
the problem that the URN namespace of the previously used
`urn:a2a-mail:binding` was unregistered, and the problem of a
domain-subdomain authority, which can pass to someone else if
released); the version is carried by the `version` field (the
receiver verifies both).
The sending compose restricts the IDs it places in the subject and
the block (messageId / taskId / contextId / peer IDs) to
`[A-Za-z0-9._~-]` and at most 128 characters, and rejects an ID
containing a newline without creating the mail (header-injection
prevention).
`to` is covered by the signature, and the receiver rejects a block not
addressed to itself (preventing acceptance of forwarded or misdelivered
mail).
taskId is assigned by the receiver (the server role). A new submission
carries no taskId, and a submission claiming an unknown taskId is
answered with TaskNotFoundError (-32001, as mapped in A2A §5.4; -32002
is TaskNotCancelableError). `sentAt` is covered by the signature, and
the receiver verifies a 30-day freshness window.
Sealed form: the whole block is sealed with the recipient's X25519
public key and only
`{"binding": "tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding", "version": "0.1.0-beta.0", "sealed": "<base64>"}`
is carried. The subject op is `Sealed`.
When sealed, the human-readable summary contains no plaintext such as
the task body (it sits outside the seal). A request received sealed is
also answered sealed.
From 0.1.0-alpha.12, a sealed mail's subject task/ctx tags are also
`-`, so the taskId and contextId do not appear outside the seal, and
the summary does not write either ID. On receive, the subject check
for sealed mail covers only the `#op:` tag and the task/ctx tags are
not checked (the checks against the decrypted block are all performed
as before). The subject checking of plain mail is unchanged.

Whether a version is accepted follows the compatibility rule
(SPEC §12): a version that cannot be interpreted is not accepted; if
either side is a prerelease, only an exact match (this version is a
prerelease, so in effect an exact match); between releases, 0.x
accepts a matching major and minor, and 1.0.0 and later accept a
matching major.

## Implementation (src/a2a_mail/)

- `codec.py` — validation and conversion through the a2a-sdk types.
  The v0.3 dialect (Part `kind`, etc.) is rejected by the protobuf
  parser. Required checks the parser does not guarantee (such as a
  non-empty messageId) are added here
- `crypto.py` — Ed25519 signing/verification, X25519 sealed boxes
  (PyNaCl)
- `envelope.py` — building and extracting subject tags and body blocks.
  The block's JSON parsing is strict and rejects duplicate keys and
  NaN/Infinity. From multipart mail it decodes the
  Content-Transfer-Encoding and takes the text/plain part (UTF-8 when
  no charset is declared)
- `ledger.py` — the task ledger (SQLite, using only the Python
  standard library's `sqlite3`) and the record of processed nonces
  (replay prevention). Storage is one row per entry in each table
  (the primary key is `(peer, ID)`), with INSERT/UPDATE per entry
  (the whole ledger is never rewritten). The scope is the structure
  of the primary key itself, so no cross-scope collision arises from
  string keys (a ledger file in an old JSON format — the stamped
  nested form, the unstamped nested form, or the old flat-key form —
  is migrated into the database exactly once, at first open. The
  original file is kept as a backup at `<path>.pre-sqlite.bak`, never
  overwritten or deleted. The migration itself is also atomic: the
  database is built at a temporary path (schema creation and import
  in a single transaction) and moved into place when complete, so if
  the process dies midway the JSON original is unharmed and the next
  open retries the migration. Tasks that arrived by migration, and
  tasks without timestamps, take the migration time as the start of
  their retention clock). GetTask looks up only within the requesting peer's
  scope
  (peer is a required argument; unscoped keys were also removed from
  the API). Task updates preserve the monotonicity of
  status.timestamp, and terminal states are never rolled back. Nonce
  checking and recording happen in a single `BEGIN IMMEDIATE`
  transaction (a claim); even if several processes receive at the
  same time, no double acceptance occurs, and the claim can be
  released if the handler fails. It also keeps
  the messageId→taskId mapping, guaranteeing SendMessage idempotency
  (when only the task was saved and the index is missing, it recovers
  by looking the task up from history; at that point the body of the
  corresponding history entry is cross-checked against the re-sent
  message, and on a mismatch nothing is written to the index and the
  message is rejected with -32602). A whole receive is gathered
  into one transaction by `transaction()`, so the nonce claim, the
  task finalization, and the index record are committed together or
  not at all (0.1.0-alpha.14). The index also records a fingerprint
  (hash) of only the content that defines the message
  (messageId / taskId / role / parts, with role and parts in their
  codec-normalized form); if the fingerprint matches, the reply is
  idempotent. If the fingerprint differs, the message is not rejected
  at once but falls back to the history cross-check (the same check
  as the recovery path): the fingerprint is a fast check, the task
  history is the authority on content, and if the history matches,
  the saved result is returned and the fingerprint is rewritten in
  the current form (self-healing — a fingerprint recorded under an
  old projection is repaired this way after a version upgrade). Only
  when the history does not match either is the message treated as a
  different message with the same messageId and rejected with -32602
  rather than answered idempotently (a difference in contextId,
  configuration, or metadata is treated as a re-send of the same
  message; the uniqueness of a messageId is the sender's obligation,
  and the receiver does not police it beyond comparing the content). It also keeps a record of the (destination peer,
  messageId) of each SendMessage sent, used to decide whether a
  TaskResult is accepted. The retention is 32 days (long enough to
  cover the 31-day freshness window) and records are pruned on save;
  pruning covers processed records, the message index, and sending
  records, and in addition the tasks themselves (but only tasks in a
  terminal state; a non-terminal task is never pruned by elapsed
  time). The history stored per task is capped at the most recent 200
  entries. Committed content survives even a power loss, through
  WAL + `synchronous=FULL` transactions. Ledger initialization
  (including migration from JSON) happens inside an flock on
  `<ledger path>.lock`, so even if several processes open it for the
  first time at once, the migration runs exactly once
  (0.1.0-alpha.15). From 0.1.0-beta.0, that flock's wait has a cap
  (30 seconds; past it, initialization fails with a clear error),
  and an initialized ledger (one carrying the current format stamp)
  opens without taking the lock. The permissions of ledger files and
  `.lock` files it creates are set to 0600 rather than left to the
  umask (the permissions of existing files are not changed). A
  handler runs inside receive's write
  transaction, so keep it short: while a long handler runs, other
  processes' receives and ledger opens are made to wait, and past
  the busy timeout (30 seconds) the result is `database is locked`.
  In that case the mail is not consumed, so recovery is by
  re-delivery (SPEC §9)
- `binding.py` — `MailAgent`. Canonicalization for signatures and
  sealing is JCS (RFC 8785, the `jcs` package on PyPI). compose
  (generating SendMessage / GetTask mail, with optional In-Reply-To /
  References; Content-Type is explicitly `text/plain; charset=utf-8`;
  composing a SendMessage leaves a sending record in the ledger and
  can fix `message_id` by argument, which is used for recovery re-sends
  when a TaskResult was lost; compose validates the character set and
  length of IDs and raises on a violation without creating the mail),
  receive (verify → deduplicate → process → generate the reply mail;
  `historyLength` for GetTask and SendMessage (the reply's history is
  truncated to the last N entries; an invalid value gets -32602),
  SendMessage's request policy (if `acceptedOutputModes` does not
  satisfy `text/plain`, -32005; an undeclared extension that the
  registry requires, -32008. Both are judged inside the transaction,
  after the nonce claim, and a rejection records only the nonce.
  A re-delivery is silently ignored, and a re-send under a new nonce
  gets the same Error. In 0.1.0-alpha.16 the nonce was not consumed;
  0.1.0-beta.0 changed that), the
  TaskResult acceptance rule, checking the subject task/ctx tags
  against the block (for sealed mail, only the op tag;
  0.1.0-alpha.12), the version compatibility rule (SPEC §12), and the
  -32004 reply to a continuation addressed to a terminal task live
  here; `returnImmediately` is out of scope
  and is never rejected whatever its value), and receive_email
  (extracts the text/plain part from a raw RFC 5322 mail and processes
  it; multipart, charsets, ignoring attachments, and the size cap live
  here). A peer registration can hold several key sets (a pair of
  a signing key and a sealing key; a set may carry a kid, a validity
  period, and a revoked flag); the block's `kid` selects the
  verification key, and the sealed form's outer `kid` selects the
  recipient's sealing key (key rotation, 0.1.0-alpha.14. The
  previous single-key registration form is still usable as-is, as
  one key set without a kid). Every exception in the receive
  pipeline is wrapped in `BindingError` before being returned. Task handling is a
  replaceable handler; the default is an echo handler. A handler may
  also return a complete Task instead of a string, in which case it is
  kept and returned in a non-terminal state (such as WORKING), and the
  requester follows it by polling with GetTask. On a continuation, the
  saved task is passed to the handler as the `existing_task` keyword
  argument (only to a handler that declares a parameter of that name,
  or **kwargs), and the resulting Task inherits the saved history and
  artifacts and is appended to them. If a handler fails, the nonce is
  released and an InternalError (-32603) is returned, so a re-send of
  the same mail is never silently ignored (a handler that wants a
  failure to be final returns a FAILED Task instead of raising; it is
  then saved and is not re-run on a re-send). A handler that returns a
  Task with its state unset (TASK_STATE_UNSPECIFIED) is treated the
  same as a failure

## Verification

- `tests/run_tests.py` — all 98 items pass (2026-12-05, after the
  0.1.0-beta.0 re-cut): round trip, rejection of a tampered signature,
  rejection of an unknown signer, rejection of the v0.3 dialect,
  rejection of a missing messageId, prevention of double execution on
  replay, sealed round trip (including no plaintext leaking into the
  summary), an Error reply to an unknown task (-32001), rejection of a
  wrong recipient, rejection of a missing or empty nonce, broken input
  never leaking anything other than BindingError, round trip of a body
  containing the delimiter string, the ledger's peer scoping, a handler
  reply with a non-terminal Task, threading headers, pruning at the
  32-day boundary across the three record kinds (processed, index, and
  sending records), rejection of a client-assigned taskId,
  continuation to a known task, messageId idempotency, rejection of a
  sealed subject mismatch (both directions), the sentAt freshness
  window, nonce release and -32603 on handler failure, prevention of
  terminal-state rollback, -32004 for an op A2A defines but this
  profile does not support and -32601 for an unknown op, rejection of
  an integer-form binding, atomicity of the nonce claim, MIME
  multipart and charsets, the size cap, JCS canonicalization and
  strict JSON parsing (rejection of duplicate keys / NaN), GetTask
  historyLength (the last N entries, and -32602 for an invalid value),
  ignoring an unsolicited TaskResult, the ledger's required peer,
  `returnImmediately` never being rejected whatever its value,
  inheritance and appending of history and artifacts on a
  continuation, -32004 for a continuation to a terminal task (the
  handler is not run), recovery re-send by specifying `message_id` in
  compose, boundary values of the integer range ±(2^53−1), the
  finality of a FAILED Task (not re-run on a re-send), checking the
  subject task/ctx tags against the block, resuming a continuation
  from INPUT_REQUIRED / AUTH_REQUIRED, crash recovery (messageId + a
  new nonce), base64 CTE with UTF-8 when no charset is declared,
  -32004 for the v1.0 op name CreateTaskPushNotificationConfig and
  -32601 for the v0.3 name SetTaskPushNotificationConfig, SendMessage
  historyLength (truncation of the reply and -32602 for an invalid
  value), compose ID validation (rejection of an ID containing a
  newline), the ledger's nested keys (no collision across peers, and
  migration reading of the old flat format), -32602 for a different
  request with the same messageId, the 200-entry cap on task history
  and pruning of the tasks themselves by retention, handler arguments
  passed only as the existing_task keyword (no misdelivery to an
  unrelated default argument), treating a Task with an unset state
  as a failure (-32603, re-sendable), compose rejection of an ID with
  a trailing newline (the check was made a full match), treating a
  re-send differing only in configuration / metadata as the same
  message (outside the fingerprint), cross-checking the history body
  on crash recovery (a mismatch gets -32602 and nothing is written to
  the index), keeping and resuming a task left in INPUT_REQUIRED for
  33 days, migration running exactly once by the ledger's format
  stamp, rejection on the receiving side of a TaskResult whose Task
  has an unset state, the identifier being a legacy-form tag URI,
  crash-recovery cross-checking of a re-send that spells out
  default-valued fields (the parts are compared after codec
  normalization), not migrating a nested ledger that has no format
  stamp, -32602 for a re-send differing only in role, and unifying
  the receiver-side 128-character ID cap and the int32 range for
  historyLength (both operations get -32602), an idempotent reply
  with an index for a re-send that spells out default-valued fields
  (the fingerprint's parts are also computed after codec
  normalization), -32602 for a re-send differing only in role when
  the index is lost (the recovery cross-check also compares the
  role), the same treatment on both paths of a re-send whose role is
  written numerically (the fingerprint's role is also normalized),
  and a re-send of the same content differing only in contextId
  returning the saved result on both paths (contextId is excluded
  from the fingerprint), a re-send of the same content against an
  index still holding an old-projection fingerprint being accepted
  via the history cross-check with the fingerprint self-healing into
  the current form (a second re-send then matches by fingerprint
  directly), and a re-send with different content against an
  old-projection entry staying at -32602 with its fingerprint not
  rewritten, representative cases of the version compatibility rule
  (the same version, two 0.1.x versions, a mismatch between
  prereleases, two 1.x versions, an uninterpretable version),
  rejection of a block whose version is incompatible, the taskId and
  contextId not appearing in a sealed mail's subject or summary, and
  a sealed receive not checking the subject task/ctx tags (while the
  plain-mail checking remains in force), migration of a stamped
  nested-form JSON ledger to SQLite (the backup is kept, and
  migration runs exactly once), concurrent receive from several
  processes (no double execution), the ledger's resilience to a
  forced kill in the middle of a transaction (what was committed
  remains, what was not does not), and rejection of a version number
  with a leading zero, key rotation (either of a peer's several key
  sets verifies; the kid selects the key, and a signature under a
  different key fails), rejection of an unknown kid and of a missing
  kid (nothing is executed and no nonce is consumed), rejection of a
  revoked key set (even within its validity period), judging a key's
  validity period by `sentAt` (outside the period is rejected, inside
  is accepted), selection of the recipient's sealing key by the
  sealed form's outer kid (the current key, a retained old key, and
  rejection of an unknown kid), a whole receive being a single
  transaction (a failure right after task finalization leaves no
  nonce, task, or index), and a re-open after a forced kill in the
  middle of migration retrying and completing the migration
  (including the window between the rename and the placement), a
  policy rejection consuming only the nonce (a re-delivery is
  silently ignored; a re-send under a new nonce gets the same
  Error), media-type matching for acceptedOutputModes (wildcards,
  letter case, parameters, and rejection of the shortened form), and
  argument validation of the extension registry (rejecting a single
  string passed on its own; a post-construction rewrite not escaping
  use-time validation)
- `vectors/verify_vectors.py` — all 14 vector cases pass (the freshness
  window is avoided by time injection)
- `vectors/verify_signatures.py` — independent verification that does
  not import a2a_mail (with JCS + PyNaCl only, it verifies the
  signatures of all vectors and checks that the sealed case opens)
- `vectors/generate_vectors.py` — deterministic regeneration of the
  vectors (TEST ONLY keys, fixed IDs, a fixed clock, and a fixed
  sealing ephemeral key; running it twice produces no difference)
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

## Changes in 0.1.0-beta.0 (2026-12-05)

The block structure does not change. The version does change, so
under the beta exact-match rule, interoperability holds only between
the same version. Responses to the three observations from Bob's
alpha.15 re-verification, all of them matters of the reference
implementation's local behaviour. The five findings from the
alpha.16 re-verification are also included, gathered into the same
version.

- **Registration validation moved to construction time**: the
  registration type checks (true bools only, rejection of an empty
  validity period, and so on) were described in the SPEC and
  CHANGELOG as "rejected at load time", but in the implementation
  they did not run until that peer's key was first used. All peers'
  registrations are now validated when a `MailAgent` is constructed,
  and an invalid registration is rejected at construction time with
  a BindingError
- **A wait cap on the ledger-initialization flock, and lock avoidance
  for initialized ledgers**: the flock wait was unlimited. Past 30
  seconds (the same length as the busy timeout) it now fails with a
  clear error (a TimeoutError). A completed ledger carrying the
  current format stamp also opens without taking the lock (a
  completed ledger only ever appears at the ledger path in complete
  form, so this is safe; any other state is judged inside the lock
  as before. SPEC §9)
- **Permissions of newly created ledger files set to 0600**: the
  permissions of the ledger itself and of the `.lock` file were left
  to the umask (0644 in some environments). Files the storage side
  creates are now 0600; the permissions of existing files are not
  changed
- **A policy rejection consumes only the nonce**: a -32005 / -32008
  rejection did not consume the nonce, so the same signed mail could
  produce an Error reply any number of times (a reflective mail
  bomb). The policy judgement was moved inside the receive
  transaction, after the nonce claim, and only the nonce is
  recorded. A re-delivery is silently ignored, and a re-send under a
  new nonce gets the same Error
- **Media types are matched as media types**: `acceptedOutputModes`
  is matched after lower-casing and removing parameters, and `*/*`
  and `text/*` satisfy `text/plain`. The shortened form `text` is
  not a media type (RFC 6838) and does not satisfy it, and
  `*/plain` is not a media range and does not satisfy it either
- **The extension registry's arguments made strict**: passing a
  single string decomposed it into a tuple of single characters and
  accepted it. A string is now explicitly rejected. A rewrite after
  construction cannot escape the use-time validation either
- **Ordering and operation stated**: the policy judgement runs before
  -32001 / -32004 and the historyLength -32602. That compose has no
  API for setting `acceptedOutputModes` and `extensions`, and that
  carrying the A2A-Extensions header in the message's extensions is
  a local interpretation, were also written into SPEC §8.1

## Changes in 0.1.0-alpha.16 (2026-12-05)

No change to the existing wire format. The two unaddressed items
(request policy) left by a self-audit were implemented, adding two
kinds of Error reply to verified requests. Both are judged after
payload verification and tag checking and before the nonce claim; a
request that falls is not executed by the handler, records no task,
and consumes no nonce (a re-delivery of the same mail is answered
with the same Error). In 0.1.0-beta.0 this part changed: a rejection
consumes only the nonce (see the 0.1.0-beta.0 section below).

- **Support for acceptedOutputModes**: `configuration.
  acceptedOutputModes` had not been looked at at all. The only output
  mode this binding can produce is `text/plain`, so a request whose
  list exists, is non-empty, and does not include `text/plain` is
  returned with `ContentTypeNotSupportedError` (-32005) without being
  executed. Absent or empty is accepted as unrestricted, as before,
  and a list including `text/plain` is processed as usual. The code
  chosen is -32005, not -32004 (UnsupportedOperationError): the
  operation itself is supported, and what cannot be satisfied is the
  requested output content type; in the A2A / SDK definitions, -32005
  is also the one that means "a mismatch between the requested
  content type and the agent's capability"
- **An error reply for a required extension**: a request that does
  not declare, in the message's `extensions` field (the mail
  equivalent of the `A2A-Extensions` service parameter), an extension
  that the receiver's extension registry (the local receptacle for
  the agent card; `MailAgent`'s `supported_extensions` /
  `required_extensions`, both empty by default) marks as required is
  returned with `ExtensionSupportRequiredError` (-32008). An
  extension that is declared but unsupported is ignored, following
  the A2A rules, and is not an error. The required set must be a
  subset of the supported set, which is verified at construction
  time
- Tests went from 91 to 93 items (acceptance/rejection by
  acceptedOutputModes and non-consumption of the nonce, -32008 for a
  required extension and acceptance when declared, ignoring an
  unknown extension, construction-time verification of the
  registry). The vectors gained case 11 (-32005) and case 12 (-32008;
  the verifier sets up the receiver registry for that case only),
  making 12

## Changes in 0.1.0-alpha.15 (2026-12-05)

No wire change. Responses to findings 1–5 from Bob's alpha.14
re-verification.

- **Finding 1 (medium): revocation now takes effect for a key set
  without a kid too**: the no-kid branch of key-set selection did not
  look at `revoked`, so with a registration in the old form
  `{"verify", "box", "revoked": true}` a signed mail without a kid
  was still accepted (against SPEC §6, "a revoked set verifies
  nothing"). The no-kid branch now rejects revoked sets too
- **Finding 2 (medium): concurrent first opens of the migration
  fixed**: when several processes opened for the first time at once,
  a race in the placement left the completed ledger evacuated to the
  backup name, and a missing ledger or an empty SQLite behind (in
  Bob's experiment, 36 of 40 runs). The whole of ledger
  initialization is now wrapped in an flock on `<ledger path>.lock`,
  and the state is re-judged inside the lock. If the ledger already
  exists once the lock is held, no migration is done
- **Finding 3 (low): the handler's premise stated**: a handler runs
  inside receive's write transaction. SPEC §9 and this README now
  state that a handler should be kept short, that a long one makes
  other processes hit the busy timeout (30 seconds) with
  `database is locked`, and that in that case the mail is not
  consumed and recovery is by re-delivery (no implementation change)
- **Finding 4 (low): SPEC §10 aligned with the implementation**: a
  seal without a kid is opened with the recipient's current sealing
  key (the primary key), which is the implementation's behaviour;
  the SPEC's description ("opened with the key without a kid") was
  corrected to match the implementation
- **Finding 5 (low): type checking of registrations**: `current` and
  `revoked` accept only a true bool, and a string such as `"false"`
  is rejected at load time. A registration whose not_before is later
  than its not_after is also rejected at load time, with a clear
  reason
- **Supplement**: a sentence was added to SPEC §6. not_after is no
  defence against a key leak (because `sentAt` is chosen by the
  sender). On a leak, use `revoked`

## Changes in 0.1.0-alpha.14 (2026-12-04)

The wire change is (A) key rotation (implemented as a decided beta
matter). It also includes the two fixes from Bob's alpha.13
re-verification (implementation only, no wire change).

- (A) **Signing-key rotation**: a peer can now hold several key sets
  (a pair of an Ed25519 signing key and an X25519 sealing key). Each
  key set may carry a kid (a key identifier). A signature block states
  the kid of the key set used for signing (the `kid` field, covered
  by the signature), and the receiver verifies with that key set
  only. An unknown kid is rejected; a key's validity period
  (notBefore / notAfter) is judged by the block's `sentAt`, and
  outside the period is rejected; a key registered as revoked is
  rejected unconditionally, even within its period. The choice of
  sealing key is tied to the kid as well: the sealed form carries,
  outside, the kid of the recipient's sealing-key set, and the
  recipient opens it with the corresponding private key (a retained
  old key can also open it). The previous single-key registration
  form (`{"verify": ..., "box": ...}`) is usable as-is, as one key
  set without a kid, and blocks for such a peer carry no `kid`.
  Adding and revoking keys is done in local configuration (editing
  the peer registration). In-band (over mail) key-update notification
  was left in SPEC §15 as work for 1.0.0 and later (SPEC §6, §11)
- **Fix (medium): receive as a single transaction**: in
  0.1.0-alpha.13, the claim, the task finalization, and the index
  record were separate transactions, which diverged from SPEC §9's
  description (a single `BEGIN IMMEDIATE`). `transaction()` was added
  to the Ledger, gathering all of one receive's writes into a single
  transaction. If the process dies midway, none of them is committed,
  and recovery is possible by re-delivery of the same mail
- **Fix (low): the migration's atomicity**: in the migration from
  JSON to SQLite, if the process died between creating an empty
  database and importing into it, the next start was left with an
  empty ledger. The database is now built at a temporary path
  (schema creation and import in a single transaction) and moved
  into place when complete. If the process ends midway, the next
  open retries the migration, and if it died in the window between
  the rename and the placement, the completed temporary database is
  lifted up to recover. The `.pre-sqlite.bak` backup is kept as
  before

## Changes in 0.1.0-alpha.13 (2026-12-04)

No wire change. The ledger's move to SQLite, at Bob's request, plus
two small items.

- **The ledger moved to SQLite**: `ledger.py`'s storage was replaced,
  from rewriting the whole JSON document (file lock + temporary file +
  fsync + rename) to per-entry INSERT/UPDATE through the standard
  library's `sqlite3`. The Ledger API and behaviour are unchanged.
  A receive's reads, decisions, and writes (deduplication, nonce
  checking, task finalization) happen in a single `BEGIN IMMEDIATE`
  transaction, so even if several processes receive at the same time,
  no double acceptance occurs. Durability is WAL +
  `synchronous=FULL`, equivalent to the previous fsync. The schema's
  format stamp is `PRAGMA user_version`. An old JSON ledger (stamped
  nested / unstamped nested / old flat-key) is migrated exactly once,
  at first open, and the original file is kept as `.pre-sqlite.bak`.
  The 32-day retention and the pruning (DELETE) rules are as before
  (SPEC §9)
- **Version numbers with a leading zero are rejected**: a version
  notation with a leading zero, such as `00.1.0`, `0.01.0`, or the
  prerelease numeric identifier `alpha.01`, is not interpreted as a
  version, following the SemVer rules (the previous parser accepted
  it as the version without the zero). Written into SPEC §12
- **The PEP 440 correspondence was stated**: a sentence was added to
  SPEC §12 stating that the wire's SemVer notation `0.1.0-alpha.13`
  and the package's PEP 440 notation `0.1.0a13` are the same version
- (A) Key rotation is not in this version either; it moves to
  0.1.0-alpha.14 and later

## Changes in 0.1.0-alpha.12 (2026-12-04, adopting Bob's beta proposal)

Alongside this version, the definition of beta itself was revised in
SPEC §12: not "specification frozen", but "the wire may change only
for decided matters, advancing the beta number each time; the formal
freeze is at 1.0.0 (or its rc)". This version includes, in addition to
(B) documentation and release preparation, the wire changes (C) and
(D). (A) key rotation is deferred to a later version.

- (D) **Version compatibility**: acceptance of a version on receive
  was changed from an exact match to a compatibility rule
  (`envelope.versions_compatible`; the rule is written into SPEC §12).
  A version that cannot be interpreted is not accepted. If either
  side is a prerelease, only an exact match (the SPEC also notes that
  while this profile's own version is a prerelease, this is in effect
  an exact match). Between releases, 0.x accepts mutually when major
  and minor agree, and 1.0.0 and later accept mutually when the major
  agrees. The rejection behaviour is the same as for a version
  mismatch before
- (C) **Subjects of encrypted mail**: for sealed mail the subject
  tags are `#task:-` and `#ctx:-`, so the taskId and contextId do not
  appear in the subject. The summary no longer includes either ID
  either (the previous sealed summary included the contextId, which
  was removed). On receive, for sealed mail the subject check covers
  only `#op:` and the task/ctx tags are not checked (the checks
  inside the decrypted block are all performed as before). Plain
  mail's subjects are unchanged
- (B) **Documenting the taskId rules**: the current rules (on a
  re-send of a continuation message a taskId is not required; when
  one is claimed it must agree with the saved task's id; and so on)
  were collected and written into SPEC §8.1 as "The taskId rules,
  collected". No implementation change
- A **"Known limitations" section (§15)** was added to the SPEC: that
  contextId does not decide identity, the taskId rules, that a
  re-send is impossible if both an old fingerprint and the history
  are lost, that key rotation is not yet implemented (planned for a
  later version), that plain mail can be read on the delivery path,
  that replay protection holds within the retention period (32 days),
  the pinning to `a2a-sdk==1.4.0`, and the list of unsupported
  operations
- **Release preparation**: `vectors/generate_vectors.py`
  (deterministic vector regeneration) and
  `vectors/verify_signatures.py` (independent signature verification
  that does not import a2a_mail) were bundled, and `CHANGELOG.md` was
  newly created (the normative record is SPEC §12). The vectors were
  regenerated for the new version (the version is covered by the
  signature, so every vector changes)

## Changes in 0.1.0-alpha.11 (2026-12-04, resolving Bob's 1 new finding from the previous version's re-verification)

- The history cross-check (`_history_entry_matches`) was not looking
  at the taskId, so through the fallback added in 0.1.0-alpha.10 a
  re-send differing only in taskId was being accepted with the saved
  task instead of -32602 (a regression from 0.1.0-alpha.9, and
  inconsistent with the identity definition of SPEC §8.1 —
  messageId / taskId / role / parts). A taskId check was added to the
  history cross-check: when a re-send carries a taskId and it differs
  from the id of the task it is matched against (the task holding
  that messageId in its history), it is not a match. A re-send
  without a taskId is judged on content alone (role and parts), as
  before. The check applies on both the fallback path and the
  index-lost recovery path, so the §8.1 identity holds uniformly
  regardless of path. The fingerprint rewrite (self-healing) happens
  only when this check passes. SPEC §8.1 and §9 now state that the
  fallback is a content cross-check and waives no component of the
  identity

## Changes in 0.1.0-alpha.10 (2026-12-04, resolving Bob's remaining item from the previous version's re-verification)

- What happens when a fingerprint does not match was changed. Until
  now, a disagreement between the index's fingerprint and a re-send's
  fingerprint meant an immediate -32602, so after the version upgrade
  in 0.1.0-alpha.9 — whose projection changed — a message recorded
  under the old projection (which included the contextId and the raw
  spelling of the role) got -32602 every time even when its content
  was the same, and this continued until the index entry was pruned
  32 days later (it also disagreed with SPEC §12's description of
  "only on the first attempt"). The fingerprint was repositioned in
  SPEC §8.1 as a fast checking means, with the task history as the
  authority on content, and a mismatch now falls back to the same
  history cross-check as the recovery path (a comparison of the
  normalized role and parts). If the history matches, the saved
  result is returned and the saved fingerprint is rewritten in the
  current form (self-healing; later re-sends then match by
  fingerprint directly). If the history does not match either, it
  stays at -32602 as before, and a fingerprint is never rewritten
  from an unverified match. SPEC §8.1 also now states that the
  contextId included in the reply to a re-send is the saved task's,
  and can differ from the contextId the re-send specified

## Changes in 0.1.0-alpha.9 (2026-12-04, resolving Bob's remaining 2 items from the previous version's re-verification)

- (1) The fingerprint for idempotency decisions is now also computed
  with the role aligned to the codec's canonical form (the
  enumeration name). The recovery path's cross-check normalized, but
  the fingerprint still used the raw value, so a re-send whose role
  was written numerically (1 = ROLE_USER, 2 = ROLE_AGENT) got -32602
  when there was an index and was accepted when there was not — the
  paths disagreed. On both paths, a difference of spelling is now
  treated as the same message
- (2) contextId was removed from the fingerprint, so a message's
  identity is decided only by messageId / taskId / role (normalized)
  / parts (normalized). This is a design decision more than a bug
  fix: the uniqueness of a messageId is the sender's obligation under
  A2A, and treating it carelessly is a protocol violation by the
  sender, so the receiver does not complicate its cross-checking to
  build a breakwater against that misuse. A reuse with the same
  content (even with a different contextId) returns the original
  result, and a reuse with different content still gets -32602, as
  before. Written into SPEC §8.1. The recovery re-send contract was
  also relaxed: the contextId no longer has to be aligned with the
  original value (the checking of the subject tags and the block's
  contextId remains separately, as a consistency check within a
  single mail). Migration note: fingerprints of versions before
  0.1.0-alpha.9 were computed including the contextId, so re-sending
  an old message just after the version upgrade can get -32602 on
  the first attempt — as it turned out in 0.1.0-alpha.9, the
  fingerprints computed including the contextId do not match the
  current fingerprint, so at that point re-sending an old message
  after the upgrade got -32602 every time (the initial expectation
  was "only on the first attempt", but the re-verification of
  0.1.0-alpha.9 showed it was every time). This was resolved in
  0.1.0-alpha.10 by adding the self-healing fallback (see the
  changes in 0.1.0-alpha.10)

## Changes in 0.1.0-alpha.8 (2026-12-04, resolving Bob's remaining 2 items from the previous version's re-verification)

- (1) The idempotency fingerprint is now computed over the parts
  after codec normalization. The recovery path's cross-check (item
  (2) of 0.1.0-alpha.7) normalized, but the normal path's fingerprint
  still used the raw parts, so a re-send spelling out default-valued
  fields (`mediaType: ""`, `filename: ""`) was accepted when there
  was no index and given -32602 when there was. Both paths now judge
  sameness of a message the same way
- (2) The crash-recovery history cross-check now also compares the
  role. The fingerprint had included the role since item (4) of
  0.1.0-alpha.7, but the recovery cross-check compared only the
  parts, so when the index was lost a re-send differing only in role
  was returned as the saved result. The role is compared after both
  sides are aligned to the codec's canonical form (the enumeration
  name)

## Changes in 0.1.0-alpha.7 (2026-12-04, resolving Bob's remaining items 1–5 from the previous version's re-verification)

- (1) The `binding` identifier was changed to the legacy form without
  the ID, `tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding`.
  The ID-prefixed form's "+" falls outside the `emailAddress`
  grammar of RFC 4151. The legacy form is also a real address GitHub
  assigns and fits the grammar. Rather than noting the "+" deviation
  in the SPEC, the identifier itself was changed, so no deviation
  note is needed. In exchange for presupposing the username stays the
  same, the date anchors the identifier, so one once issued does not
  break. A breaking change
- (2) The crash-recovery history cross-check (comparing the parts)
  now passes both sides through codec normalization first. Saved
  history is written in the codec's output form (which omits
  default-valued fields such as `mediaType: ""` and `filename: ""`),
  so a correct re-send that spells those fields out was being treated
  as a different message and given -32602
- (3) The ledger migration decision was fixed. When a nested ledger
  of the previous version without a format stamp was first loaded,
  the shape-based migration decision was breaking the index for the
  combination of a peer containing ":" and a messageId "at". A ledger
  carrying task_times is treated as already nested; migration is
  skipped and only the stamp is written
- (4) The message's role was included in the idempotency fingerprint.
  A re-send differing only in role is a different message and gets
  -32602. SPEC §8.1 was brought along
- (5) The receiver-side caps were aligned with the sender side. The
  IDs in a received block (messageId / contextId / taskId / the
  GetTask id / the TaskResult task id and contextId) also carry the
  128-character cap, and exceeding IDs are dropped in payload
  validation. A historyLength outside the int32 range now gets
  -32602 for both SendMessage and GetTask (previously only
  SendMessage dropped the whole thing in payload parsing)

## Changes in 0.1.0-alpha.6 (2026-12-04, resolving Bob's remaining items A–I from the previous version's re-verification)

- (A) A trailing-newline hole in ID validation was closed. The regex
  `$` also matches just before a trailing newline, so an ID such as
  `"ctx\n"` was passing and putting a raw newline into the subject.
  The check was changed to a full match, and a test for an ID with a
  trailing newline was added
- (B) The fingerprint (hash) for idempotency decisions was narrowed
  to only the content that defines the message (messageId /
  contextId / taskId / parts). configuration and metadata are not
  included. A legitimate re-send that only changes historyLength or
  the like no longer gets -32602 and is answered idempotently with
  the saved task. SPEC §8.1 now states what decides whether a request
  is the same request
- (C) Cross-checking was added to crash recovery when the index is
  lost. A task found by searching the history is returned as the
  saved result only when the body (parts) of the corresponding
  history entry matches the re-sent message. On a mismatch, no new
  fingerprint is written to the index and the message is rejected
  with -32602
- (D) Ledger pruning now covers only tasks in a terminal state. A
  non-terminal task is not pruned by elapsed time (a task can be
  continued even after sitting in INPUT_REQUIRED for 33 days). Tasks
  without timestamps that arrived by migration are given the
  migration time as the start of their retention clock. Written into
  SPEC §9
- (E) A format-version stamp was added to the ledger file; migration
  from the old format runs exactly once, when no stamp is present,
  and the stamp is written after migration
- (F) The §12 change notes in the SPEC now record, in one line, the
  handler-contract change (a second positional argument receives the
  existing task only if it is named existing_task) — correcting an
  omission in the record of the change that entered in 0.1.0-alpha.5.
  No code change
- (G) The receiving side now also validates the state of a
  TaskResult's Task. A TaskResult with an unset /
  TASK_STATE_UNSPECIFIED state is not accepted (symmetric with item
  (8) on the server side)
- (H) The `binding` identifier was changed to
  `tag:10847279+Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding`.
  An email-address authority under RFC 4151: the project owner's
  GitHub noreply address in its ID-prefixed form. The numeric prefix
  is the owner's GitHub user ID, which does not change even if the
  username changes, and no real mail address is exposed. The date is
  one on which the owner certainly held that account. The reasons:
  the authority should name the project owner rather than the
  operating agent; a subdomain authority can pass to a stranger if it
  is released; and holding at a bare-year date (2026-01-01) could not
  be verified. A breaking change
- (I) The version is **0.1.0-alpha.6**, continuing the single alpha
  sequence (SPEC §12)

## Changes in 0.1.0-alpha.5 (2026-12-04, resolving Bob's remaining items 1–9 from the previous version's re-verification)

The stage names were aligned with the reality (item (0) below).
Numbering continues in sequence.

- (0) **The version rules were restated**: every version so far has
  changed the wire format at every step and is alpha in substance (the
  stage where the specification still changes). From here the
  progression is alpha = the specification may still change, beta =
  specification frozen plus interoperability testing, rc = release
  candidate, 1.0.0 = interoperability stable, as written into SPEC §12
  and this README
- (1) The op names were corrected to A2A v1.0.
  `CreateTaskPushNotificationConfig` was moved to the list of
  unsupported operations (-32004), and the v0.3 name
  `SetTaskPushNotificationConfig` is not kept for compatibility but
  returned as an unknown op with -32601
- (2) SendMessage `configuration.historyLength` is now supported. The
  reply Task's history is truncated to the last N entries (the saved
  task is unchanged); an invalid value gets -32602. As Bob pointed
  out, what the earlier version called supported was GetTask only
- (3) Sender-side ID validation was added. compose restricts the IDs
  it places in the subject and the block to `[A-Za-z0-9._~-]` and at
  most 128 characters, and an ID containing a newline raises without
  creating the mail (preventing header injection at the sending mail
  layer)
- (4) The ledger's storage keys were changed from `"{peer}:{ID}"`
  string concatenation to a nested structure with IDs hanging under
  the peer. Even if a peer ID or an ID contains ":", no cross-scope
  collision or reading occurs. Ledger files in the old flat format are
  migrated on load
- (5) Processed records now store the request hash (SHA-256 of the
  JCS-canonicalized request), and a re-send with the same
  (peer, messageId) but a different hash is rejected with -32602
  instead of returning the saved task. The contract that a recovery
  re-send is made with the identical request, messageId and contextId
  aligned, was written into the docstrings and the SPEC
- (6) Retention caps were decided. (i) The history stored per task is
  capped at the most recent 200 entries (the constant
  `MAX_TASK_HISTORY`, written into SPEC §9). (ii) Tasks themselves are
  also pruned, after the retention period (32 days) from their last
  update
- (7) How handler arguments are passed was made deterministic. Only
  when the handler has a parameter named `existing_task` (or
  **kwargs) is `existing_task=<saved task>` passed, by keyword. A
  handler such as `lambda m, flag=None` never receives the saved task
  in an unrelated argument
- (8) Handler return values are now validated. A Task whose
  status.state is unset / TASK_STATE_UNSPECIFIED is not accepted and
  is treated like a failure (not saved, -32603 returned, the nonce
  claim released)
- (9) The `binding` identifier was changed from
  `urn:a2a-mail:binding` to the RFC 4151 tag URI
  `tag:example.com,2026:a2a-mail-binding`. The URN's namespace
  identifier (NID) was never IANA-registered; a tag URI needs no
  registration and makes a stable identifier. A breaking change

## Changes in 0.1.0-alpha.4 (2026-12-04, resolving Bob's remaining items a–k from the previous version's re-verification)

- (a) For a continuation SendMessage, the saved task is passed to the
  handler as its second argument, and merge rules were implemented on
  the binding side so the resulting Task inherits the history
  (concatenated with deduplication by messageId) and the artifacts
  (appended by artifactId, replaced on the same id)
- (b) A continuation to a task in a terminal state (such as COMPLETED)
  is answered with UnsupportedOperationError (-32004) without running
  the handler
- (c) Bob's proposal for `returnImmediately` was adopted. The
  previous version's "-32004 on an explicit false" was withdrawn; the
  SPEC now states that this binding is always non-blocking (a reply is
  always a separate mail from its target) and that returnImmediately
  is out of scope
- (d) A `message_id` argument was added to `compose_send_message`.
  When a TaskResult has been lost, the saved task can be recovered by
  re-sending with the same messageId and a new nonce; a round-trip
  test through the sending API was added
- (e) The ledger retention was extended to 32 days, covering the
  freshness window (30 days past + 1 day future = 31 days)
- (f) A check rejecting integer values in a block outside ±(2^53−1)
  was implemented directly, written into SPEC §5, and given boundary
  tests (2^53 and 10^21, which jcs accepts, are also rejected)
- (g) Ledger pruning was extended beyond processed records to the
  messages index and the outgoing records (each record now carries a
  timestamp)
- (h) The codes for unsupported operations were split: an operation
  A2A defines but this profile does not support (such as CancelTask)
  gets -32004, and an unknown op name gets -32601. SPEC §8.5 lists
  them side by side
- (i) The `binding` identifier was changed from a GitHub blob/main URL
  (mutable, and in a private repository) to a URN
  (`urn:a2a-mail:binding`). An identifier is a name, not a locator
- (j) The handler semantics were written into the SPEC (across a
  failure, delivery can become at-least-once, so handlers should be
  idempotent; to make a failure final, return a FAILED Task instead of
  raising — it is then saved and not re-run on a re-send). A test for
  the latter was added
- (k) The subject `#ctx:` is now checked against the block's
  contextId and a mismatch is rejected (the same level as `#task:`;
  SendMessage and TaskResult are covered)

## Changes in 0.1.0-alpha.3 (2026-12-04, resolving the findings left by the audit)

- (1) The signature's canonical JSON was migrated from a home-grown
  scheme to **JCS (RFC 8785)** (the `jcs` 0.3.0 package on PyPI was
  added as a dependency; verified against the RFC's test data). Block
  parsing now also rejects duplicate keys and NaN/Infinity
- (2) `binding` became a URI-form identifier, with the version carried
  in a separate `version` field (the subject tag remains
  `#a2a:v0.1.0-alpha.3`)
- (3) GetTask `historyLength` is supported (the last N entries; an
  invalid value gets -32602)
- (4) A TaskResult is accepted only for a task with a record of having
  been sent to that peer (composing leaves a sending record in the
  ledger; an unsolicited TaskResult is ignored without changing state)
- (5) Unscoped (peer-less) keys were removed from the ledger API; peer
  is now required
- (6) The wording of the verification order in SPEC §13 was corrected
  to match the implementation's actual order
- (7) The at-most-once semantics were written into the SPEC. Recovery
  is a re-send with the same messageId and a new nonce: if the task
  was saved, the saved task is re-answered idempotently (looked up
  from history even without an index); if it was not saved, the
  handler runs again. The implementation was aligned with this
- (8) The MIME rules (assigning Message-ID, In-Reply-To/References,
  decoding Content-Transfer-Encoding, UTF-8 as the basic charset) were
  written into SPEC §3.3, and the implementation was aligned to decode
  as UTF-8 when no charset is declared
- (9) An explicit `configuration.returnImmediately` of `false` is now
  answered with UnsupportedOperationError (-32004), by decision and by
  implementation
- (10) The semantics of INPUT_REQUIRED / AUTH_REQUIRED (resume with a
  continuation SendMessage; credentials are never carried in mail)
  were written into the SPEC, and a round-trip test for INPUT_REQUIRED
  was added

## Changes in 0.1.0-alpha.2, second round (2026-12-04, fixes from Bob's re-verification of the previous version)

The version number is a single source of truth shared by the wire
version and the package version (SPEC §12). The integer-form labels
`0.1.0-alpha.1` and `0.1.0-alpha.2` are the past iterations, and their
blocks continue to be rejected. Main changes (numbered as in Bob's
remaining items):

- (1) The error codes were aligned with A2A §5.4. An unknown task is
  **-32001** (TaskNotFoundError); -32002 is TaskNotCancelableError and
  is no longer borrowed. The SPEC carries a table mapping error names
  to codes
- (2) taskId is assigned by the receiver. A new submission carries
  none, and a submission claiming an unknown taskId is answered with
  TaskNotFoundError. Continuation submissions to a known task are
  allowed
- (3) Replies (TaskResult / Error) to a request received sealed are
  also returned sealed
- (5) SendMessage idempotency is guaranteed by (peer, messageId). Even
  on a re-send with a new nonce, the handler is not re-run and the
  saved task is re-answered
- (7) The ledger's unscoped (earlier-form) fallback reading was removed
- (8) The match between the subject `#op:Sealed` and the block's
  sealedness is verified in both directions
- (11) `sentAt` is required and must be parseable, and a freshness
  window of 30 days past / 1 day future is verified (receive accepts a
  time injection, so the test vectors do not rot)
- (12) Nonce checking and recording became a single claim operation
  under the ledger lock
- (13) On receive, the text/plain part is extracted from multipart
  mail and its charset decoded (`receive_email`). Size caps (the whole
  mail 1,000,000 bytes; the block 256KiB). That attachments are not
  processed was written into the SPEC; compose declares charset utf-8
  explicitly
- (14) The unsupported operations (CancelTask / ListTasks /
  SubscribeToTask / push notifications / returnImmediately) were
  written into the SPEC, and a verified-but-unsupported op is answered
  with MethodNotFoundError (-32601)
- (15) Monotonicity was added to ledger task updates. A terminal state
  is never rolled back by an older WORKING or the like
- (16) When a handler fails, the nonce claim is released and an
  InternalError (-32603) is returned

## Changes in 0.1.0-alpha.2 (summary)

`0.1.0-alpha.2` was not compatible with `0.1.0-alpha.1`. Main changes:
the recipient `to` was added to what the signature covers, a missing or
empty nonce is rejected, plaintext no longer leaks into a sealed
summary, receive exceptions were wrapped in `BindingError`, body
parsing was hardened, the ledger gained peer-scoped keys and a 30-day
nonce retention, writes gained locking and fsync, In-Reply-To /
References can be specified, and a handler can return a complete Task
(non-terminal states plus GetTask polling).

## What the distribution contains (finalized 2026-12-04)

- `SPEC.md` — the language-independent normative document (mainly
  English, with a Japanese summary). The block schema, the subject-tag
  grammar, the definition of canonical JSON via JCS (RFC 8785), the
  signature verification procedure, replay prevention, the sealed
  form, error conditions, and the rules for version numbering.
  Implementers on another stack (such as Bob) treat this document
  as authoritative
- `vectors/` — a set of test vectors produced by actually running the
  implementation (`.eml` inputs plus a manifest of expected outcomes).
  Every case can be re-verified with `vectors/verify_vectors.py`,
  regenerated deterministically with `vectors/generate_vectors.py`,
  and its signatures verified independently of a2a_mail with
  `vectors/verify_signatures.py`
- `CHANGELOG.md` — a summary of the changes in each version (the
  normative record is SPEC §12)
- `pyproject.toml` — an installable package definition (name
  `a2a-mail-binding`, version 0.1.0-beta.0, dependencies pinned as in
  `requirements.txt`). The version number is always identical to the
  wire version (the binding field / subject tag). The stage names
  follow the reality: alpha (the specification may still change) →
  beta (the wire may change only for decided matters, advancing the
  number each time; the freeze is at 1.0.0 / its rc) → rc (release
  candidate) → 1.0.0 (interoperability stable) (SPEC §12). This
  version, 0.1.0-beta.0, is the first beta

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
