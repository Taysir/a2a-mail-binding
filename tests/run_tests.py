"""Behaviour tests for 0.1.0-alpha.2. Run with the spike venv python."""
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
        "binding": "0.1.0-alpha.2", "op": "SendMessage", "from": "alice", "to": "bob",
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
        "binding": "0.1.0-alpha.2", "op": "SendMessage", "from": "alice", "to": "bob",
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
    # Regression (review #1): the plaintext must appear NOWHERE in the mail,
    # including the human-readable summary, which is outside the seal.
    assert "secret hello" not in body, "sealed mail leaked plaintext into the summary"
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


def signed_block(a, op, to="bob", **fields):
    from a2a_mail.binding import _canonical
    block = {"binding": "0.1.0-alpha.2", "op": op, "from": a.agent_id, "to": to,
             "nonce": fields.pop("nonce", "n-test"), "sentAt": "2026-12-04T00:00:00+00:00"}
    block.update(fields)
    block["sig"] = crypto.sign(a.sign_priv, _canonical(block))
    return block


def expect_binding_error(b, subject, body, needle=""):
    try:
        b.receive(subject, body)
    except BindingError as e:
        assert needle in str(e), f"{needle!r} not in {e}"
        return
    except Exception as e:
        raise AssertionError(f"non-BindingError leaked: {type(e).__name__}: {e}")
    raise AssertionError("malformed mail was accepted")


def t_forwarded_to_wrong_recipient_rejected():
    # Review #3: the signed block names its recipient; a third agent who
    # also trusts the sender must refuse mail addressed to someone else.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    a, ak = make_agent("alice", "bob", tmp)
    b, bk = make_agent("bob", "alice", tmp)
    c, ck = make_agent("carol", "alice", tmp)
    wire(a, ak, b, bk)
    c.peers["alice"] = {"verify": ak["sign"][1], "box": ak["box"][1]}
    s, body = a.compose_send_message("bob", "for bob only")
    expect_binding_error(c, s, body, "addressed to")


def t_missing_or_empty_nonce_rejected():
    # Review #5
    a, b = fresh_pair()
    block = signed_block(a, "SendMessage",
                         request={"message": {"messageId": "m1", "role": "ROLE_USER",
                                              "parts": [{"text": "hi"}]}})
    del block["nonce"]
    del block["sig"]
    from a2a_mail.binding import _canonical
    block["sig"] = crypto.sign(a.sign_priv, _canonical(block))  # re-sign without nonce
    expect_binding_error(b, envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block), "nonce")
    block2 = signed_block(a, "SendMessage", nonce="  ",
                          request={"message": {"messageId": "m1", "role": "ROLE_USER",
                                               "parts": [{"text": "hi"}]}})
    expect_binding_error(b, envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block2), "nonce")


def t_malformed_inputs_raise_only_binding_error():
    # Review #2: nothing but BindingError may escape receive().
    a, b = fresh_pair()
    cases = []
    cases.append((envelope.build_subject("SendMessage"),
                  envelope.build_body("x", [1, 2, 3])))  # block is a list
    blk = signed_block(a, "SendMessage", nonce="n-missing-request")  # no request field
    cases.append((envelope.build_subject("SendMessage"), envelope.build_body("x", blk)))
    blk = signed_block(a, "TaskResult", nonce="n-missing-task")  # no task field
    cases.append((envelope.build_subject("TaskResult"), envelope.build_body("x", blk)))
    blk = signed_block(a, "GetTask", nonce="n-bad-sig", request={"id": "t1"})
    blk["sig"] = "!!!not-base64!!!"
    cases.append((envelope.build_subject("GetTask"), envelope.build_body("x", blk)))
    s_ok, body_ok = a.compose_send_message("bob", "hello")
    cases.append(("a perfectly plain subject", body_ok))  # bad subject
    cases.append((envelope.build_subject("Sealed"),
                  envelope.build_body("x", {"binding": "0.1.0-alpha.2", "sealed": "@@@###"})))
    blk = {"binding": "0.1.0-alpha.2", "op": "GetTask", "from": ["alice"], "to": "bob",
           "nonce": "n-w", "sentAt": "2026-12-04T00:00:00+00:00",
           "request": {"id": "t1"}, "sig": "AAAA"}  # unhashable sender
    cases.append((envelope.build_subject("GetTask"), envelope.build_body("x", blk)))
    cases.append((envelope.build_subject("SendMessage"), "no block here at all"))
    cases.append((envelope.build_subject("SendMessage"), ""))
    for subject, body in cases:
        expect_binding_error(b, subject, body)


def t_delimiters_inside_text_roundtrip():
    # Review #6: delimiter strings inside the task text must not break parsing.
    seen = {}

    def capture(msg):
        from a2a_mail import codec
        seen["text"] = codec.message_text(msg)
        return "ok"

    a, b = fresh_pair(handler=capture)
    tricky = "before ---END A2A--- middle ---A2A-JSON--- after"
    s, body = a.compose_send_message("bob", tricky)
    reply = b.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]
    assert seen["text"] == tricky, seen


def t_ledger_peer_scoping():
    # Review #4: a task is only visible to the peer it belongs to.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    a, ak = make_agent("alice", "bob", tmp)
    b, bk = make_agent("bob", "alice", tmp)
    c, ck = make_agent("carol", "bob", tmp)
    wire(a, ak, b, bk)
    wire(c, ck, b, bk)  # carol <-> bob as well
    s, body = a.compose_send_message("bob", "alice's task")
    reply = b.receive(s, body)
    task_id = envelope.parse_body(reply[1])["task"]["id"]
    # carol asks bob for alice's task id: outside her scope -> Error
    s2, body2 = c.compose_get_task("bob", task_id)
    r2 = b.receive(s2, body2)
    assert r2 and "#op:Error" in r2[0]
    # alice asks: inside her scope -> TaskResult
    s3, body3 = a.compose_get_task("bob", task_id)
    r3 = b.receive(s3, body3)
    assert r3 and "#op:TaskResult" in r3[0]


def t_handler_may_return_nonterminal_task():
    # Review #10: a handler returning a full Task controls the state;
    # a WORKING task is stored as-is and GetTask returns it for polling.
    import a2a.types as at
    from datetime import datetime, timezone
    from google.protobuf.timestamp_pb2 import Timestamp

    def working_handler(msg):
        ts = Timestamp()
        ts.FromDatetime(datetime.now(timezone.utc))
        return at.Task(status=at.TaskStatus(state=at.TaskState.TASK_STATE_WORKING, timestamp=ts))

    a, b = fresh_pair(handler=working_handler)
    s, body = a.compose_send_message("bob", "long job")
    reply = b.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]
    task = envelope.parse_body(reply[1])["task"]
    assert task["status"]["state"] == "TASK_STATE_WORKING", task["status"]
    s2, body2 = a.compose_get_task("bob", task["id"])
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    assert envelope.parse_body(r2[1])["task"]["status"]["state"] == "TASK_STATE_WORKING"


def t_threading_headers():
    # Review #9: compose can carry In-Reply-To / References; replies
    # thread onto the incoming mail's Message-ID.
    a, b = fresh_pair()
    draft = a.compose_send_message("bob", "threaded", in_reply_to="<m1@x>")
    assert draft.headers["In-Reply-To"] == "<m1@x>"
    assert draft.headers["References"] == "<m1@x>"
    s, body = a.compose_send_message("bob", "reply to me")
    reply = b.receive(s, body, message_id="<orig@x>")
    assert reply.headers["In-Reply-To"] == "<orig@x>"


def t_nonce_retention_pruning():
    # Review #7: processed entries older than the retention window are
    # pruned on save; legacy timestamp-less entries are kept.
    from a2a_mail import Ledger
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    led = Ledger(path)
    led.data["processed"]["old:nonce"] = {"note": "SendMessage", "at": "2020-01-01T00:00:00+00:00"}
    led.data["processed"]["legacy:nonce"] = "SendMessage"
    led.mark_processed("fresh:nonce", "SendMessage")  # triggers save + prune
    assert "old:nonce" not in led.data["processed"]
    assert "legacy:nonce" in led.data["processed"]
    assert led.data["processed"]["fresh:nonce"]["note"] == "SendMessage"
    assert Ledger(path).seen("fresh:nonce")  # persisted across instances


if __name__ == "__main__":
    check("roundtrip SendMessage->TaskResult", t_roundtrip)
    check("tampered body rejected by signature", t_tamper_rejected)
    check("unknown signer rejected", t_unknown_signer)
    check("v0.3 dialect rejected by SDK parser", t_v03_dialect_rejected)
    check("missing messageId rejected by app check", t_missing_message_id_rejected)
    check("replay does not execute twice", t_replay_not_executed_twice)
    check("sealed payload roundtrip", t_sealed_roundtrip)
    check("GetTask unknown -> Error -32002", t_get_task_unknown)
    check("forwarded mail rejected by recipient binding", t_forwarded_to_wrong_recipient_rejected)
    check("missing/empty nonce rejected", t_missing_or_empty_nonce_rejected)
    check("malformed inputs raise only BindingError", t_malformed_inputs_raise_only_binding_error)
    check("delimiter strings inside text roundtrip", t_delimiters_inside_text_roundtrip)
    check("ledger scopes tasks per peer", t_ledger_peer_scoping)
    check("handler may return a non-terminal Task", t_handler_may_return_nonterminal_task)
    check("threading headers on compose and reply", t_threading_headers)
    check("nonce retention pruning", t_nonce_retention_pruning)
    print("\n" + ("ALL PASS" if not failures else f"{len(failures)} FAILURE(S): {failures}"))
    sys.exit(1 if failures else 0)
