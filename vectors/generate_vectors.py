"""Regenerate the a2a-mail binding test vectors, deterministically.

This is the script that produces every file in this directory except
keys.json (which is fixed) and the two verifiers. It runs the
reference implementation exactly as verify_vectors.py replays it —
same agents, same cases — but with every source of randomness
pinned, so re-running it reproduces the committed files byte for
byte:

- the TEST ONLY keys of keys.json (fixed published seeds);
- fixed message/context ids for the composed cases;
- a fixed clock: binding's _now_iso and the task-status timestamp
  draw successive seconds from 2026-12-04T00:00:00Z;
- fixed UUIDs: uuid.uuid4 is replaced by a counter (nonce, task id
  and artifact id come out the same on every run);
- a fixed sealing ephemeral key: crypto.seal is replaced by a
  libsodium-compatible sealed box built on a fixed ephemeral
  secret, so case 07's ciphertext is stable — and still opens with
  the ordinary SealedBox, as the verifiers prove.

Run:  python vectors/generate_vectors.py
It rewrites the .eml files and manifest.json in place. Running it
twice in a row must leave the directory unchanged.
"""
import base64
import hashlib
import itertools
import json
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

import a2a_mail.binding as binding_mod  # noqa: E402
from a2a_mail import MailAgent, Ledger, crypto, envelope  # noqa: E402

EPOCH = datetime(2026, 12, 4, 0, 0, 0, tzinfo=timezone.utc)
_ticks = itertools.count()


def _tick() -> datetime:
    return EPOCH + timedelta(seconds=next(_ticks))


class _FixedDateTime(datetime):
    @classmethod
    def now(cls, tz=None):
        t = _tick()
        return t if tz is not None else t.replace(tzinfo=None)


_uuids = itertools.count(1)


def _fixed_uuid4():
    return uuid.UUID(int=next(_uuids), version=4)


_EPHEMERAL_SECRET = hashlib.sha256(
    b"a2a-mail test vectors TEST ONLY ephemeral seal key").digest()


def _deterministic_seal(public_b64: str, data: bytes) -> str:
    """libsodium crypto_box_seal with a fixed ephemeral keypair:
    ephemeral public key || box, where the box nonce is
    BLAKE2b-24(ephemeral_pk || recipient_pk), exactly as libsodium
    derives it. Opens with the standard SealedBox."""
    from nacl import bindings as nacl_bindings
    recipient_pub = base64.b64decode(public_b64)
    ephemeral_pub = nacl_bindings.crypto_scalarmult_base(_EPHEMERAL_SECRET)
    nonce = hashlib.blake2b(ephemeral_pub + recipient_pub,
                            digest_size=nacl_bindings.crypto_box_NONCEBYTES).digest()
    box = nacl_bindings.crypto_box(data, nonce, recipient_pub, _EPHEMERAL_SECRET)
    return base64.b64encode(ephemeral_pub + box).decode("ascii")


def pin_randomness():
    binding_mod._now_iso = lambda: _tick().isoformat()
    binding_mod.datetime = _FixedDateTime
    uuid.uuid4 = _fixed_uuid4
    crypto.seal = _deterministic_seal


def load_agents(tmp):
    with open(os.path.join(HERE, "keys.json"), encoding="utf-8") as f:
        keys = json.load(f)["agents"]
    agents = {}
    for agent_id, k in keys.items():
        agents[agent_id] = MailAgent(
            agent_id, k["sign_private"], k["sign_verify"],
            k["box_private"], k["box_public"],
            peers={}, ledger=Ledger(os.path.join(tmp, f"{agent_id}.json")))
    for a_id, agent in agents.items():
        for p_id, k in keys.items():
            if p_id != a_id and p_id != "mallory":  # mallory is never registered
                agent.peers[p_id] = {"verify": k["sign_verify"],
                                     "box": k["box_public"]}
    register_key_sets(agents, keys)
    return agents, keys


def register_key_sets(agents, keys):
    """Register each agent's ADDITIONAL key sets (the "key_sets" of
    keys.json, 0.1.0-alpha.14) in the other agents' peer registries:
    the entry becomes the primary (kid-less) set — marked current,
    so sealing keeps targeting it — plus the kid'd sets."""
    for a_id, agent in agents.items():
        for p_id, k in keys.items():
            if p_id == a_id or p_id == "mallory":
                continue
            sets = k.get("key_sets")
            if not sets:
                continue
            agent.peers[p_id] = {
                "verify": k["sign_verify"], "box": k["box_public"],
                "current": True,
                "keys": [{"kid": s["kid"], "verify": s["sign_verify"],
                          "box": s["box_public"],
                          "not_before": s.get("not_before"),
                          "not_after": s.get("not_after")}
                         for s in sets]}


def to_eml(frm, to, subject, body, message_id):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = to
    m["Subject"] = subject
    m["Message-ID"] = f"<{message_id}@a2a-mail.invalid>"
    m.set_content(body, charset="utf-8")
    return m.as_string()


def write_eml(name, frm, to, subject, body, message_id):
    with open(os.path.join(HERE, name), "w", encoding="utf-8",
              newline="") as f:
        f.write(to_eml(frm, to, subject, body, message_id))
    print(f"wrote {name}")


def receive_now(body, agent):
    """The delivery clock verify_vectors.py will also use: one
    minute after the block's signed sentAt."""
    block = envelope.parse_body(body)
    if "sealed" in block:
        block = envelope.parse_json_strict(
            crypto.unseal(agent.box_priv, block["sealed"]).decode("utf-8"))
    sent_at = datetime.fromisoformat(block["sentAt"].replace("Z", "+00:00"))
    return sent_at + timedelta(minutes=1)


def signed_block(agent, fields):
    block = {"binding": envelope.BINDING_URI,
             "version": envelope.PROFILE_VERSION,
             "from": agent.agent_id}
    block.update(fields)
    block["sig"] = crypto.sign(agent.sign_priv, binding_mod._canonical(block))
    return block


MANIFEST = {
    "binding": envelope.BINDING_URI,
    "version": envelope.PROFILE_VERSION,
    "warning": "TEST ONLY keys (see keys.json). The .eml files are inputs produced by the reference implementation; expected outcomes are what a conforming receiver must produce when the cases are delivered in the listed order to fresh agents whose peer registries contain the alice/bob test keys. Verification injects the receiver clock near each block's signed sentAt, so the cases do not expire with the 30-day freshness window. For case 02, the verifier first seeds alice's ledger with the outgoing record for case 01's message, as alice would hold after composing it (a TaskResult is only accepted against such a record). For case 12, the verifier first configures the receiving agent's extension registry with the case's required extension (the local stand-in for the agent card) and restores the default empty registry afterwards. Case 14 re-delivers case 11's file: its outcome (silently ignored) depends on case 11 having spent its nonce, so the cases must be delivered in the listed order. The files are generated by generate_vectors.py and regenerate byte-for-byte.",
    "keys": "keys.json",
    "cases": [
        {
            "id": "01-send-message-ok",
            "file": "01-send-message-ok.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reply", "reply_op": "TaskResult"},
            "description": "Valid signed SendMessage carrying NO taskId. Receiver accepts, generates the task id itself (A2A server role), executes the echo handler, replies TaskResult.",
        },
        {
            "id": "02-task-result-ok",
            "file": "02-task-result-ok.eml",
            "deliver_to": "alice",
            "expected": {"outcome": "none"},
            "description": "Valid signed TaskResult (the reply to case 01, with the receiver-generated task id). It answers the outgoing request alice recorded for case 01, so the receiver accepts and records the task, and sends no reply.",
        },
        {
            "id": "03-tampered-signature",
            "file": "03-tampered-signature.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reject", "error_contains": "signature"},
            "description": "Body text altered after signing. Signature verification fails; receiver rejects and does not execute.",
        },
        {
            "id": "04-unknown-signer",
            "file": "04-unknown-signer.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reject", "error_contains": "unknown signer"},
            "description": "Correctly signed, but the sender (mallory) is not in the receiver's peer registry. Rejected.",
        },
        {
            "id": "05-v03-dialect",
            "file": "05-v03-dialect.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reject", "error_contains": "kind"},
            "description": "Signature is valid, but the payload uses the A2A v0.3 dialect (Part {\"kind\": \"text\"}). The v1.0 payload parser rejects it.",
        },
        {
            "id": "06-missing-message-id",
            "file": "06-missing-message-id.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reject", "error_contains": "messageId"},
            "description": "Signature is valid and the payload parses, but Message.messageId is absent. The application-level check rejects it.",
        },
        {
            "id": "07-sealed-send-message-ok",
            "file": "07-sealed-send-message-ok.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reply", "reply_op": "Sealed"},
            "description": "Sealed (X25519 sealed box) SendMessage. The subject task/ctx tags are '-' and the summary names neither id: the ids exist only inside the seal. Receiver unseals, verifies the inner signature, executes, and replies with a SEALED TaskResult (subject op tag 'Sealed').",
        },
        {
            "id": "08-replay-of-01",
            "file": "01-send-message-ok.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "none"},
            "description": "Exact re-delivery of case 01 after it was processed. The nonce is already in the processed set: silently ignored, handler does NOT run again, no reply.",
        },
        {
            "id": "09-key-rotation-ok",
            "file": "09-key-rotation-ok.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reply", "reply_op": "TaskResult"},
            "description": "SendMessage signed with alice's SECOND key set (0.1.0-alpha.14 key rotation), naming it in the block's kid field (alice-key-2). The receiver's registry for alice holds both sets — the kid-less primary set and alice-key-2 (validity window 2026) — so the block verifies against the NAMED set and is executed.",
        },
        {
            "id": "10-kid-names-other-key",
            "file": "10-kid-names-other-key.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reject", "error_contains": "signature"},
            "description": "The block names alice's second key set in kid but is signed with the FIRST set's key. The kid selects the verification key, the signature does not match that key, and the mail is rejected.",
        },
        {
            "id": "11-accepted-output-modes-refused",
            "file": "11-accepted-output-modes-refused.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reply", "reply_op": "Error", "reply_error_code": -32005},
            "description": "SendMessage whose configuration.acceptedOutputModes names only application/json — a mode this profile cannot produce (its results are text). The receiver answers Error ContentTypeNotSupportedError (-32005) before the nonce claim: the handler does not run and no task is recorded (0.1.0-alpha.16).",
        },
        {
            "id": "12-required-extension-not-declared",
            "file": "12-required-extension-not-declared.eml",
            "deliver_to": "bob",
            "receiver_supported_extensions": ["https://example.com/extensions/vector-required/v1"],
            "receiver_required_extensions": ["https://example.com/extensions/vector-required/v1"],
            "expected": {"outcome": "reply", "reply_op": "Error", "reply_error_code": -32008},
            "description": "The receiving agent's extension registry (the local stand-in for its agent card) marks https://example.com/extensions/vector-required/v1 required, and this SendMessage does not declare it in the message's extensions. The receiver answers Error ExtensionSupportRequiredError (-32008) before the nonce claim: the handler does not run and no task is recorded (0.1.0-alpha.16). The verifier configures the registry for this case only and restores the default empty registry afterwards.",
        },
        {
            "id": "13-media-type-wildcard-accepted",
            "file": "13-media-type-wildcard-accepted.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "reply", "reply_op": "TaskResult"},
            "description": "SendMessage whose configuration.acceptedOutputModes names \"text/*\" — a media range this profile satisfies, since its results are text/plain. Media types are matched after lowercasing and parameter stripping, with \"*\" as a wildcard in the media-range sense (0.1.0-beta.0). The receiver executes the handler and replies TaskResult.",
        },
        {
            "id": "14-refused-mail-replay-ignored",
            "file": "11-accepted-output-modes-refused.eml",
            "deliver_to": "bob",
            "expected": {"outcome": "none"},
            "description": "Exact re-delivery of case 11 after it was refused. The refusal spends the nonce (0.1.0-beta.0): the nonce is already in the processed set, so the re-delivery is silently ignored and no second Error reply is sent.",
        },
    ],
}


def main():
    pin_randomness()
    tmp = tempfile.mkdtemp(prefix="a2a-mail-generate-")
    agents, keys = load_agents(tmp)
    alice, bob, mallory = agents["alice"], agents["bob"], agents["mallory"]

    # 01 — plain SendMessage, fixed ids.
    s1, b1 = alice.compose_send_message(
        "bob", "hello from the test vectors",
        context_id="11111111-2222-4333-8444-555555555555",
        message_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
    write_eml("01-send-message-ok.eml", "alice@example.com",
              "bob@example.com", s1, b1, "vector-01")

    # 02 — the TaskResult bob produces for case 01.
    reply = bob.receive(s1, b1, now=receive_now(b1, bob))
    assert reply is not None
    write_eml("02-task-result-ok.eml", "bob@example.com",
              "alice@example.com", reply[0], reply[1], "vector-02")

    # 03 — case 01 with the block's text altered after signing.
    b3 = b1.replace('"text": "hello from the test vectors"',
                    '"text": "hello from the test vectors (altered)"')
    assert b3 != b1
    write_eml("03-tampered-signature.eml", "alice@example.com",
              "bob@example.com", s1, b3, "vector-03")

    # 04 — correctly signed by mallory, who is never registered.
    s4, b4 = mallory.compose_send_message(
        "bob", "trust me",
        context_id="44444444-5555-4666-8777-888888888888",
        message_id="99999999-aaaa-4bbb-8ccc-dddddddddddd")
    write_eml("04-unknown-signer.eml", "mallory@example.com",
              "bob@example.com", s4, b4, "vector-04")

    # 05 — A2A v0.3 dialect payload, validly signed.
    block5 = signed_block(alice, {
        "op": "SendMessage", "to": "bob", "nonce": "vector-05-nonce",
        "sentAt": _tick().isoformat(),
        "request": {"message": {"messageId": "vector-05-msg",
                                "role": "ROLE_USER",
                                "parts": [{"kind": "text",
                                           "text": "old dialect"}]}}})
    write_eml("05-v03-dialect.eml", "alice@example.com",
              "bob@example.com",
              envelope.build_subject("SendMessage"),
              envelope.build_body("A2A SendMessage from alice (v0.3 dialect).",
                                  block5),
              "vector-05")

    # 06 — messageId missing, validly signed.
    block6 = signed_block(alice, {
        "op": "SendMessage", "to": "bob", "nonce": "vector-06-nonce",
        "sentAt": _tick().isoformat(),
        "request": {"message": {"role": "ROLE_USER",
                                "parts": [{"text": "no id here"}]}}})
    write_eml("06-missing-message-id.eml", "alice@example.com",
              "bob@example.com",
              envelope.build_subject("SendMessage"),
              envelope.build_body(
                  "A2A SendMessage from alice (missing messageId).", block6),
              "vector-06")

    # 07 — sealed SendMessage, fixed ids (inside the seal only).
    s7, b7 = alice.compose_send_message(
        "bob", "hello from the sealed test vectors", seal=True,
        context_id="77777777-8888-4999-8aaa-bbbbbbbbbbbb",
        message_id="77777777-0000-4000-8000-777777777777")
    write_eml("07-sealed-send-message-ok.eml", "alice@example.com",
              "bob@example.com", s7, b7, "vector-07")

    # 09 — SendMessage signed with alice's SECOND key set, naming
    # its kid (0.1.0-alpha.14). The signing agent is alice with the
    # second set's keys and sign_kid set; its box keys are the
    # primary set's (unused by this plain case).
    kb = keys["alice"]["key_sets"][0]
    alice_b = MailAgent(
        "alice", kb["sign_private"], kb["sign_verify"],
        keys["alice"]["box_private"], keys["alice"]["box_public"],
        peers={"bob": {"verify": keys["bob"]["sign_verify"],
                          "box": keys["bob"]["box_public"]}},
        ledger=Ledger(os.path.join(tmp, "alice-b.json")),
        sign_kid=kb["kid"])
    s9, b9 = alice_b.compose_send_message(
        "bob", "hello from alice's second key",
        context_id="99999999-8888-4777-8666-555555555555",
        message_id="12121212-3434-4565-8787-909090909090")
    write_eml("09-key-rotation-ok.eml", "alice@example.com",
              "bob@example.com", s9, b9, "vector-09")

    # 10 — the block NAMES the second key set in kid but is signed
    # with the FIRST set's key: the kid selects the verification
    # key, so the signature does not verify.
    block10 = signed_block(alice, {
        "op": "SendMessage", "to": "bob", "nonce": "vector-10-nonce",
        "sentAt": _tick().isoformat(), "kid": kb["kid"],
        "request": {"message": {"messageId": "vector-10-msg",
                                "role": "ROLE_USER",
                                "parts": [{"text": "signed with the wrong key"}]}}})
    write_eml("10-kid-names-other-key.eml", "alice@example.com",
              "bob@example.com",
              envelope.build_subject("SendMessage"),
              envelope.build_body(
                  "A2A SendMessage from alice (kid names the second "
                  "key set; the signature is the first set's).", block10),
              "vector-10")

    # 11 — acceptedOutputModes naming only a mode this profile
    # cannot produce (0.1.0-alpha.16): answered Error -32005 before
    # the nonce claim; nothing is executed.
    block11 = signed_block(alice, {
        "op": "SendMessage", "to": "bob", "nonce": "vector-11-nonce",
        "sentAt": _tick().isoformat(),
        "request": {"message": {"messageId": "vector-11-msg",
                                "role": "ROLE_USER",
                                "parts": [{"text": "answer as JSON only"}]},
                    "configuration": {
                        "acceptedOutputModes": ["application/json"]}}})
    write_eml("11-accepted-output-modes-refused.eml", "alice@example.com",
              "bob@example.com",
              envelope.build_subject("SendMessage"),
              envelope.build_body(
                  "A2A SendMessage from alice (acceptedOutputModes "
                  "excludes text/plain).", block11),
              "vector-11")

    # 12 — a plain SendMessage declaring no extension
    # (0.1.0-alpha.16). The case bites only against a receiver whose
    # extension registry marks the vector extension required; the
    # verifier configures that registry for this case alone (see
    # manifest.json) and the expected answer is Error -32008.
    block12 = signed_block(alice, {
        "op": "SendMessage", "to": "bob", "nonce": "vector-12-nonce",
        "sentAt": _tick().isoformat(),
        "request": {"message": {"messageId": "vector-12-msg",
                                "role": "ROLE_USER",
                                "parts": [{"text": "no extensions declared"}]}}})
    write_eml("12-required-extension-not-declared.eml", "alice@example.com",
              "bob@example.com",
              envelope.build_subject("SendMessage"),
              envelope.build_body(
                  "A2A SendMessage from alice (no extensions declared).",
                  block12),
              "vector-12")

    # 13 — acceptedOutputModes naming a wildcard media range
    # (0.1.0-beta.0): "text/*" satisfies text/plain, so the
    # request is executed and answered TaskResult.
    block13 = signed_block(alice, {
        "op": "SendMessage", "to": "bob", "nonce": "vector-13-nonce",
        "sentAt": _tick().isoformat(),
        "request": {"message": {"messageId": "vector-13-msg",
                                "role": "ROLE_USER",
                                "parts": [{"text": "answer as any text"}]},
                    "configuration": {
                        "acceptedOutputModes": ["text/*"]}}})
    write_eml("13-media-type-wildcard-accepted.eml", "alice@example.com",
              "bob@example.com",
              envelope.build_subject("SendMessage"),
              envelope.build_body(
                  "A2A SendMessage from alice (acceptedOutputModes "
                  "is a wildcard that covers text/plain).", block13),
              "vector-13")

    # 14 — no new file: the exact re-delivery of case 11, whose
    # expected outcome ("none") is declared in the manifest. The
    # refusal spent case 11's nonce (0.1.0-beta.0), so the replay
    # is silently ignored.

    with open(os.path.join(HERE, "manifest.json"), "w",
              encoding="utf-8", newline="") as f:
        json.dump(MANIFEST, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print("wrote manifest.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
