# 0.1.0-alpha.1 test vectors

Cases for the `0.1.0-alpha.1` profile (see `../SPEC.md`), produced by
running the reference implementation. Each case is a real `.eml` input
plus the outcome a conforming receiver MUST produce.

## ⚠ TEST ONLY keys

`keys.json` contains the keys of the three test agents (`alice`,
`bob`, `mallory`), **including private keys**, derived from fixed,
published seeds so the vectors are reproducible. They are **TEST ONLY**:
they protect nothing, are public by design, and MUST NEVER be used
operationally. No operational key material — public or private — is
part of this distribution.

## Layout

- `manifest.json` — the case list, in delivery order. Each entry names
  the `.eml` file, the agent it is delivered to, and the expected
  outcome:
  - `{"outcome": "reply", "reply_op": "TaskResult"}` — accepted, and a
    reply mail with that op is produced.
  - `{"outcome": "none"}` — accepted (or, for the replay case, silently
    ignored), no reply.
  - `{"outcome": "reject", "error_contains": "..."}` — rejected; the
    error message contains the given substring.
- `keys.json` — TEST ONLY keys. Build two agents, `alice` and `bob`,
  from these keys, register each as the other's peer, and use fresh,
  empty ledgers.
- `NN-*.eml` — the inputs. Case `08-replay-of-01` re-delivers case 01's
  file, so there are 7 files for 8 cases.

## Cases

| # | Case | Expected |
|---|------|----------|
| 01 | Valid signed SendMessage | accept, reply TaskResult |
| 02 | Valid signed TaskResult (reply to 01) | accept, no reply |
| 03 | Body tampered after signing | reject (signature) |
| 04 | Signed by unregistered agent `mallory` | reject (unknown signer) |
| 05 | A2A v0.3 dialect payload (`Part.kind`), validly signed | reject (payload parser) |
| 06 | `Message.messageId` missing, validly signed | reject (application check) |
| 07 | Sealed SendMessage | accept after unsealing, reply TaskResult |
| 08 | Replay of case 01 | silently ignored, not executed twice |

## Checking an implementation

For the reference implementation:

```bash
python vectors/verify_vectors.py
```

It replays every case in manifest order and compares the actual
outcome with the expected one. An independent implementation should
reach the same accept/reject decision on every case.
