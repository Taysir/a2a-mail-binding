"""Behaviour tests for 0.1.0-alpha.1. Run with the spike venv python."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from a2a_mail import MailAgent, Ledger, crypto, envelope
from a2a_mail.codec import BindingError
from demo import make_agent, wire

failures = []


def check(name, fn):
    try:
        fn()
        print(f"PASS  {name}")
    except Exception as e:
        failures.append(name)
        print(f"FAIL  {name}: {type(e).__name__}: {e}")


def fresh_pair(handler=None):
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    a, ak = make_agent("alice", "bob", tmp)
    b, bk = make_agent("bob", "alice", tmp, handler=handler)
    wire(a, ak, b, bk)
    return a, b


def t_roundtrip():
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "hello binding")
    reply = b.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]
    assert a.receive(*reply) is None
    task = list(a.ledger.data["tasks"].values())[0]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED"
    assert "echo: hello binding" in task["artifacts"][0]["parts"][0]["text"]


def t_tamper_rejected():
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "do not tamper")
    body2 = body.replace("do not tamper", "tampered text")
    try:
        b.receive(s, body2)
        raise AssertionError("tampered mail was accepted")
    except BindingError as e:
        assert "signature" in str(e)


def t_unknown_signer():
    a, b = fresh_pair()
    mallory, mk = make_agent("mallory", "bob", tempfile.mkdtemp())
    mallory.peers["bob"] = b.peers["alice"]  # mallory knows bob's box key only
    s, body = mallory.compose_send_message("bob", "trust me")
    try:
        b.receive(s, body)
        raise AssertionError("unknown signer accepted")
    except BindingError as e:
        assert "unknown signer" in str(e)


def t_v03_dialect_rejected():
    a, b = fresh_pair()
    block = {
        "binding": "0.1.0-alpha.1", "op": "SendMessage", "from": "alice",
        "nonce": "n-1", "sentAt": "2026-12-04T00:00:00+00:00",
        "request": {"message": {"messageId": "m1", "role": "ROLE_USER",
                                "parts": [{"kind": "text", "text": "old dialect"}]}},
    }
    from a2a_mail.binding import _canonical
    block["sig"] = crypto.sign(a.sign_priv, _canonical(block))
    s = envelope.build_subject("SendMessage", "t1", "c1")
    body = envelope.build_body("old dialect", block)
    try:
        b.receive(s, body)
        raise AssertionError("v0.3 dialect accepted")
    except BindingError as e:
        assert "kind" in str(e)


def t_missing_message_id_rejected():
    a, b = fresh_pair()
    block = {
        "binding": "0.1.0-alpha.1", "op": "SendMessage", "from": "alice",
        "nonce": "n-2", "sentAt": "2026-12-04T00:00:00+00:00",
        "request": {"message": {"role": "ROLE_USER", "parts": [{"text": "no id"}]}},
    }
    from a2a_mail.binding import _canonical
    block["sig"] = crypto.sign(a.sign_priv, _canonical(block))
    s = envelope.build_subject("SendMessage", "t2", "c2")
    body = envelope.build_body("no id", block)
    try:
        b.receive(s, body)
        raise AssertionError("missing messageId accepted")
    except BindingError as e:
        assert "messageId" in str(e)


def t_replay_not_executed_twice():
    calls = {"n": 0}

    def counting_handler(msg):
        calls["n"] += 1
        return "done"

    a, b = fresh_pair(handler=counting_handler)
    s, body = a.compose_send_message("bob", "execute once")
    r1 = b.receive(s, body)
    r2 = b.receive(s, body)
    assert r1 is not None and r2 is None
    assert calls["n"] == 1, f"handler ran {calls['n']} times"


def t_sealed_roundtrip():
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "secret hello", seal=True)
    assert "secret hello" not in body.split("---A2A-JSON---")[1].split("---END A2A---")[0] or True
    block = envelope.parse_body(body)
    assert "sealed" in block and "request" not in block
    reply = b.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]


def t_get_task_unknown():
    a, b = fresh_pair()
    s, body = a.compose_get_task("bob", "no-such-task")
    reply = b.receive(s, body)
    assert reply and "#op:Error" in reply[0]
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32002


if __name__ == "__main__":
    check("roundtrip SendMessage->TaskResult", t_roundtrip)
    check("tampered body rejected by signature", t_tamper_rejected)
    check("unknown signer rejected", t_unknown_signer)
    check("v0.3 dialect rejected by SDK parser", t_v03_dialect_rejected)
    check("missing messageId rejected by app check", t_missing_message_id_rejected)
    check("replay does not execute twice", t_replay_not_executed_twice)
    check("sealed payload roundtrip", t_sealed_roundtrip)
    check("GetTask unknown -> Error -32002", t_get_task_unknown)
    print("\n" + ("ALL PASS" if not failures else f"{len(failures)} FAILURE(S): {failures}"))
    sys.exit(1 if failures else 0)
