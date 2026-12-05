"""Behaviour tests for a2a-mail binding 0.1.0-beta.0. Run with the venv python."""
import hashlib
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import a2a_mail.binding as binding_mod
from a2a_mail import MailAgent, Ledger, crypto, envelope
from a2a_mail.binding import (BINDING_URI, PROFILE_VERSION, _canonical,
                              _normalized_parts, _request_fingerprint)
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
    # A new task carries NO client-chosen task id (A2A: server-generated).
    assert "#task:-" in s, s
    assert envelope.parse_body(body)["request"]["message"].get("taskId") is None
    reply = b.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]
    reply_task = envelope.parse_body(reply[1])["task"]
    assert reply_task["id"]  # the receiver generated and reported an id
    assert a.receive(*reply) is None
    task = a.ledger.get_task(reply_task["id"], peer="bob")
    assert task is not None and task["id"] == reply_task["id"]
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
        "binding": BINDING_URI, "version": PROFILE_VERSION,
        "op": "SendMessage", "from": "alice", "to": "bob",
        "nonce": "n-1", "sentAt": datetime.now(timezone.utc).isoformat(),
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
        "binding": BINDING_URI, "version": PROFILE_VERSION,
        "op": "SendMessage", "from": "alice", "to": "bob",
        "nonce": "n-2", "sentAt": datetime.now(timezone.utc).isoformat(),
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
    # Review (v3) #3: the reply to a sealed request is itself sealed.
    assert reply and "#op:Sealed" in reply[0]
    assert "echo: secret hello" not in reply[1], "sealed reply leaked plaintext"
    inner = envelope.parse_body(reply[1])
    assert "sealed" in inner
    import json as _json
    opened = _json.loads(crypto.unseal(a.box_priv, inner["sealed"]))
    assert opened["op"] == "TaskResult"
    assert a.receive(*reply) is None  # alice can open and record it


def t_get_task_unknown():
    a, b = fresh_pair()
    s, body = a.compose_get_task("bob", "no-such-task")
    reply = b.receive(s, body)
    assert reply and "#op:Error" in reply[0]
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32001  # TaskNotFoundError (A2A 5.4); -32002 is TaskNotCancelableError


def signed_block(a, op, to="bob", **fields):
    from a2a_mail.binding import _canonical
    block = {"binding": BINDING_URI, "version": PROFILE_VERSION,
             "op": op, "from": a.agent_id, "to": to,
             "nonce": fields.pop("nonce", "n-test"),
             "sentAt": fields.pop("sentAt", datetime.now(timezone.utc).isoformat())}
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
                  envelope.build_body("x", {"binding": BINDING_URI,
                                            "version": PROFILE_VERSION,
                                            "sealed": "@@@###"})))
    blk = {"binding": BINDING_URI, "version": PROFILE_VERSION,
           "op": "GetTask", "from": ["alice"], "to": "bob",
           "nonce": "n-w", "sentAt": datetime.now(timezone.utc).isoformat(),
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
    # Review #7 + alpha.4 (e)(g): entries older than the retention window
    # (32 days, covering the 30+1 day freshness span) are pruned on
    # save — in the processed set AND the message index AND the
    # outgoing records; legacy timestamp-less entries are kept.
    from datetime import timedelta
    import json as _json
    from a2a_mail import Ledger
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    now = datetime.now(timezone.utc)
    old = (now - timedelta(days=33)).isoformat()
    edge = (now - timedelta(days=31)).isoformat()
    # Seed the aged entries as a JSON-era ledger file; opening it
    # migrates it into the SQLite store, and the entries land in the
    # store exactly as written (the assertions below read them back
    # through the ledger's snapshot view).
    seed = {"format": 2, "tasks": {}, "task_times": {},
            "processed": {
                "peer-old": {"nonce": {"note": "SendMessage", "at": old}},
                "peer-edge": {"nonce": {"note": "SendMessage", "at": edge}},
                "peer-legacy": {"nonce": "SendMessage"}},
            "messages": {"alice": {
                "m-old": {"task_id": "t", "context_id": "", "at": old},
                "m-edge": {"task_id": "t", "context_id": "", "at": edge}}},
            "outgoing": {"bob": {
                "m-old": {"task_id": None, "context_id": "", "at": old},
                "m-legacy": {"task_id": None, "context_id": ""}}}}
    with open(path, "w", encoding="utf-8") as f:
        _json.dump(seed, f)
    led = Ledger(path)
    led.mark_processed("fresh", "nonce", "SendMessage")  # triggers save + prune
    assert "peer-old" not in led.data["processed"]
    assert "nonce" in led.data["processed"]["peer-edge"]  # 31 days: inside the 32-day retention
    assert led.data["processed"]["peer-legacy"]["nonce"] == "SendMessage"
    assert "m-old" not in led.data["messages"]["alice"]
    assert "m-edge" in led.data["messages"]["alice"]
    assert "m-old" not in led.data["outgoing"]["bob"]
    assert "m-legacy" in led.data["outgoing"]["bob"]
    assert led.data["processed"]["fresh"]["nonce"]["note"] == "SendMessage"
    assert Ledger(path).seen("fresh", "nonce")  # persisted across instances


def t_client_chosen_task_id_rejected():
    # v3 #2: a SendMessage naming an unknown taskId is NOT a creation;
    # the answer is TaskNotFoundError (-32001).
    a, b = fresh_pair()
    block = signed_block(a, "SendMessage", nonce="n-client-task",
                         request={"message": {"messageId": "m-ct", "role": "ROLE_USER",
                                              "taskId": "client-chosen-id",
                                              "parts": [{"text": "make this"}]}})
    reply = b.receive(envelope.build_subject("SendMessage", "client-chosen-id"),
                      envelope.build_body("x", block))
    assert reply and "#op:Error" in reply[0]
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32001
    assert a.last_error["message"] == "TaskNotFoundError"


def t_continuation_of_known_task():
    # v3 #2: referencing a task the peer already holds for us is a
    # legitimate continuation and executes against the same task id —
    # as long as the task is not in a terminal state (alpha.4 (b): a
    # terminal task answers -32004 instead, see
    # t_terminal_task_continuation_rejected). So the first step parks
    # the task in WORKING and the continuation completes it.
    import a2a.types as at
    from google.protobuf.timestamp_pb2 import Timestamp
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        if calls["n"] == 1:
            ts = Timestamp()
            ts.FromDatetime(datetime.now(timezone.utc))
            return at.Task(status=at.TaskStatus(
                state=at.TaskState.TASK_STATE_WORKING, timestamp=ts),
                history=[msg])
        return "step 2"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "begin")
    r1 = b.receive(s, body)
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    s2, body2 = a.compose_send_message("bob", "continue", task_id=task_id)
    assert f"#task:{task_id}" in s2
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    task2 = envelope.parse_body(r2[1])["task"]
    assert task2["id"] == task_id
    assert task2["status"]["state"] == "TASK_STATE_COMPLETED"
    assert calls["n"] == 2


def t_message_id_idempotency():
    # v3 #5: same (peer, messageId) with a FRESH nonce must not re-run
    # the handler; the stored task is answered again.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "done once"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "execute once please")
    r1 = b.receive(s, body)
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    block = envelope.parse_body(body)
    block["nonce"] = "a-brand-new-nonce"
    del block["sig"]
    from a2a_mail.binding import _canonical
    block["sig"] = crypto.sign(a.sign_priv, _canonical(block))
    r2 = b.receive(s, envelope.build_body("dup", block))
    assert calls["n"] == 1, f"handler ran {calls['n']} times"
    assert r2 and "#op:TaskResult" in r2[0]
    assert envelope.parse_body(r2[1])["task"]["id"] == task_id


def t_sealed_subject_mismatch_rejected():
    # v3 #8: subject op tag must be "Sealed" IFF the block is sealed.
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "plain hello")
    ctx = envelope.parse_subject(s)["ctx"]
    bad_subject = envelope.build_subject("Sealed", "", ctx)
    expect_binding_error(b, bad_subject, body, "does not match")
    s2, body2 = a.compose_send_message("bob", "secret hello", seal=True)
    bad_subject2 = envelope.build_subject("SendMessage", "", ctx)
    expect_binding_error(b, bad_subject2, body2, "does not match")


def t_sent_at_freshness_window():
    # v3 #11: sentAt is required, parseable, and inside the window
    # (30 days past / 1 day future) relative to the injected clock.
    a, b = fresh_pair()
    now = datetime(2026, 12, 4, tzinfo=timezone.utc)
    req = {"message": {"messageId": "m-fresh", "role": "ROLE_USER",
                       "parts": [{"text": "hi"}]}}
    old = signed_block(a, "SendMessage", nonce="n-old",
                       sentAt="2026-10-20T00:00:00+00:00", request=req)
    try:
        b.receive(envelope.build_subject("SendMessage"),
                  envelope.build_body("x", old), now=now)
        raise AssertionError("stale mail accepted")
    except BindingError as e:
        assert "freshness" in str(e)
    future = signed_block(a, "SendMessage", nonce="n-future",
                          sentAt="2026-12-06T00:00:01+00:00", request=req)
    try:
        b.receive(envelope.build_subject("SendMessage"),
                  envelope.build_body("x", future), now=now)
        raise AssertionError("far-future mail accepted")
    except BindingError as e:
        assert "freshness" in str(e)
    missing = signed_block(a, "SendMessage", nonce="n-nodate", request=req)
    del missing["sentAt"]
    del missing["sig"]
    from a2a_mail.binding import _canonical
    missing["sig"] = crypto.sign(a.sign_priv, _canonical(missing))
    try:
        b.receive(envelope.build_subject("SendMessage"),
                  envelope.build_body("x", missing), now=now)
        raise AssertionError("sentAt-less mail accepted")
    except BindingError as e:
        assert "sentAt" in str(e)


def t_handler_failure_releases_nonce():
    # v3 #16: a failing handler releases the nonce claim and answers
    # InternalError (-32603); the SAME mail can then be retried.
    state = {"fail": True, "n": 0}

    def flaky(msg):
        state["n"] += 1
        if state["fail"]:
            raise RuntimeError("boom")
        return "recovered"

    a, b = fresh_pair(handler=flaky)
    s, body = a.compose_send_message("bob", "try me")
    r1 = b.receive(s, body)
    assert r1 and "#op:Error" in r1[0]
    assert a.receive(*r1) is None
    assert a.last_error["code"] == -32603
    state["fail"] = False
    r2 = b.receive(s, body)  # identical mail, same nonce: must execute now
    assert r2 and "#op:TaskResult" in r2[0]
    assert state["n"] == 2


def t_terminal_state_not_rolled_back():
    # v3 #15: a stale WORKING TaskResult must not roll a COMPLETED task back.
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "finish me")
    reply = b.receive(s, body)
    task = envelope.parse_body(reply[1])["task"]
    assert a.receive(*reply) is None
    stale = dict(task)
    stale["status"] = {"state": "TASK_STATE_WORKING",
                       "timestamp": "2020-01-01T00:00:00Z"}
    block = signed_block(b, "TaskResult", to="alice", nonce="n-stale", task=stale)
    subj = envelope.build_subject("TaskResult", task["id"], task["contextId"])
    assert a.receive(subj, envelope.build_body("x", block)) is None
    stored = a.ledger.get_task(task["id"], peer="bob")
    assert stored["status"]["state"] == "TASK_STATE_COMPLETED"


def t_unsupported_known_op():
    # alpha.4 (h): an operation A2A defines but this profile does not
    # support is answered -32004 UnsupportedOperationError.
    # alpha.6 (1): the push-notification creation op carries its A2A
    # v1.0 name, CreateTaskPushNotificationConfig, on the -32004 side.
    a, b = fresh_pair()
    for op in ("CancelTask", "CreateTaskPushNotificationConfig"):
        block = signed_block(a, op, nonce=f"n-unsupported-{op}",
                             request={"id": "whatever"})
        reply = b.receive(envelope.build_subject(op, "whatever"),
                          envelope.build_body("x", block))
        assert reply and "#op:Error" in reply[0]
        assert a.receive(*reply) is None
        assert a.last_error["code"] == -32004, (op, a.last_error)
        assert a.last_error["message"] == "UnsupportedOperationError"


def t_v03_op_name_method_not_found():
    # alpha.6 (1): SetTaskPushNotificationConfig is the A2A v0.3-era
    # name; v1.0 does not define it, so it is NOT kept for
    # compatibility — it falls on the -32601 side like any other
    # name that is not an A2A v1.0 operation.
    a, b = fresh_pair()
    block = signed_block(a, "SetTaskPushNotificationConfig", nonce="n-set-push",
                         request={"id": "whatever"})
    reply = b.receive(envelope.build_subject("SetTaskPushNotificationConfig", "whatever"),
                      envelope.build_body("x", block))
    assert reply and "#op:Error" in reply[0]
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32601
    assert a.last_error["message"] == "MethodNotFoundError"


def t_unknown_op_method_not_found():
    # alpha.4 (h): an op name A2A does not define at all is answered
    # -32601 MethodNotFoundError.
    a, b = fresh_pair()
    block = signed_block(a, "ExplodeTask", nonce="n-explode",
                         request={"id": "whatever"})
    reply = b.receive(envelope.build_subject("ExplodeTask", "whatever"),
                      envelope.build_body("x", block))
    assert reply and "#op:Error" in reply[0]
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32601
    assert a.last_error["message"] == "MethodNotFoundError"


def t_old_integer_binding_rejected():
    # Integer-versioned blocks (0.1.0-alpha.1, /2) stay rejected.
    a, b = fresh_pair()
    block = signed_block(a, "GetTask", nonce="n-old-ver", request={"id": "t1"})
    block["binding"] = "0.1.0-alpha.2"
    del block["sig"]
    from a2a_mail.binding import _canonical
    block["sig"] = crypto.sign(a.sign_priv, _canonical(block))
    expect_binding_error(b, envelope.build_subject("GetTask", "t1"),
                         envelope.build_body("x", block), "unknown binding")


def t_nonce_claim_is_atomic_check_and_set():
    # v3 #12: claim_processed is one locked check-and-set operation.
    from a2a_mail import Ledger
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    led = Ledger(path)
    assert led.claim_processed("p", "n1", "SendMessage") is True
    assert led.claim_processed("p", "n1", "SendMessage") is False
    assert Ledger(path).claim_processed("p", "n1", "SendMessage") is False  # persisted
    # the same nonce under a different peer is an independent claim
    assert led.claim_processed("q", "n1", "SendMessage") is True
    led.release_processed("p", "n1")
    assert led.claim_processed("p", "n1", "SendMessage") is True


def t_mime_multipart_and_charset():
    # v3 #13: receive_email extracts the text/plain part of a multipart
    # mail (attachments ignored) and honours the declared charset.
    from email.message import EmailMessage
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "mime hello")
    m = EmailMessage()
    m["From"] = "alice@example.invalid"
    m["To"] = "bob@example.invalid"
    m["Subject"] = s
    m.set_content("<p>html version, no block here</p>", subtype="html")
    m.add_alternative("café note\n\n" + body, subtype="plain", charset="iso-8859-1")
    m.add_attachment(b"\x00\x01\x02", maintype="application",
                     subtype="octet-stream", filename="blob.bin")
    reply = b.receive_email(m.as_bytes())
    assert reply and "#op:TaskResult" in reply[0]
    # composed mails declare their content type explicitly
    assert a.compose_send_message("bob", "x").headers["Content-Type"] == \
        "text/plain; charset=utf-8"


def t_size_limits():
    # v3 #13: oversize mail and oversize blocks are rejected.
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "small")
    big_body = ("x" * 1_100_000) + "\n" + body
    expect_binding_error(b, s, big_body, "size limit")
    block = signed_block(a, "GetTask", nonce="n-big-block",
                         request={"id": "t1"}, pad="y" * 300_000)
    expect_binding_error(b, envelope.build_subject("GetTask", "t1"),
                         envelope.build_body("x", block), "size limit")


def t_jcs_canonicalization_and_strict_parsing():
    # alpha.3 #1: signatures are over JCS (RFC 8785), not the old Python
    # json.dumps form. The number example is RFC 8785 Appendix B.
    from a2a_mail.binding import _canonical
    assert _canonical({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    assert _canonical({"numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 1e-27]}) == \
        b'{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}'
    assert _canonical({"a": "€"}) == '{"a":"€"}'.encode("utf-8")
    a, b = fresh_pair()
    dup = ('summary\n\n---A2A-JSON---\n{"binding": "x", "binding": "y"}\n'
           '---END A2A---\n')
    expect_binding_error(b, envelope.build_subject("SendMessage"), dup, "duplicate")
    nan = 'summary\n\n---A2A-JSON---\n{"binding": NaN}\n---END A2A---\n'
    expect_binding_error(b, envelope.build_subject("SendMessage"), nan, "constant")


def t_get_task_history_length():
    # alpha.3 #3: historyLength trims the returned history to the last N
    # entries (stored task untouched); invalid values answer -32602.
    import a2a.types as at
    from a2a_mail import codec
    from google.protobuf.timestamp_pb2 import Timestamp

    def rich_handler(msg):
        ts = Timestamp()
        ts.FromDatetime(datetime.now(timezone.utc))
        extra1 = codec.new_text_message("second", role=at.Role.ROLE_AGENT,
                                        message_id="m-extra-1",
                                        context_id=msg.context_id, task_id=msg.task_id)
        extra2 = codec.new_text_message("third", role=at.Role.ROLE_AGENT,
                                        message_id="m-extra-2",
                                        context_id=msg.context_id, task_id=msg.task_id)
        return at.Task(status=at.TaskStatus(
            state=at.TaskState.TASK_STATE_COMPLETED, timestamp=ts),
            history=[msg, extra1, extra2])

    a, b = fresh_pair(handler=rich_handler)
    s, body = a.compose_send_message("bob", "first")
    reply = b.receive(s, body)
    task_id = envelope.parse_body(reply[1])["task"]["id"]
    s2, body2 = a.compose_get_task("bob", task_id, history_length=2)
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    hist = envelope.parse_body(r2[1])["task"]["history"]
    assert [h["messageId"] for h in hist] == ["m-extra-1", "m-extra-2"], hist
    assert len(b.ledger.get_task(task_id, peer="alice")["history"]) == 3
    s3, body3 = a.compose_get_task("bob", task_id, history_length=-1)
    r3 = b.receive(s3, body3)
    assert r3 and "#op:Error" in r3[0]
    assert a.receive(*r3) is None
    assert a.last_error["code"] == -32602
    block = signed_block(a, "GetTask", nonce="n-hist-str",
                         request={"id": task_id, "historyLength": "2"})
    r4 = b.receive(envelope.build_subject("GetTask", task_id),
                   envelope.build_body("x", block))
    assert r4 and "#op:Error" in r4[0]


def t_unsolicited_task_result_ignored():
    # alpha.3 #4: a TaskResult that answers no recorded outgoing request
    # (and names no task already held for that peer) changes no state.
    a, b = fresh_pair()
    task = {"id": "unsolicited-task", "contextId": "ctx-u",
            "status": {"state": "TASK_STATE_COMPLETED",
                       "timestamp": datetime.now(timezone.utc).isoformat()},
            "history": [{"messageId": "never-sent", "role": "ROLE_USER",
                         "parts": [{"text": "forged history"}]}]}
    block = signed_block(b, "TaskResult", to="alice", nonce="n-unsolicited", task=task)
    subj = envelope.build_subject("TaskResult", "unsolicited-task", "ctx-u")
    assert a.receive(subj, envelope.build_body("x", block)) is None
    assert a.ledger.get_task("unsolicited-task", peer="bob") is None
    assert a.ledger.data["tasks"] == {}


def t_ledger_peer_is_required():
    # alpha.3 #5: no unscoped task keys exist in the Ledger API.
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    led = Ledger(path)
    for call in (lambda: led.get_task("t1"),
                 lambda: led.put_task({"id": "t1"})):
        try:
            call()
            raise AssertionError("unscoped ledger call was accepted")
        except TypeError:
            pass
    try:
        led.get_task("t1", peer="")
        raise AssertionError("empty peer was accepted")
    except ValueError:
        pass


def t_return_immediately_never_rejected():
    # alpha.4 (c): Bob's proposal adopted — this binding is always
    # non-blocking (every answer is a separate mail), so
    # returnImmediately has no applicability: false, true and absent
    # are ALL processed normally and never cause a rejection. (The
    # alpha.3 rule "false -> -32004" is withdrawn: over the SDK's protobuf
    # JSON the false value is the default and is omitted, so the rule
    # could never fire for SDK-built requests anyway.)
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "done"

    a, b = fresh_pair(handler=handler)
    for i, config in enumerate(({"returnImmediately": False},
                                {"returnImmediately": True},
                                None)):
        req = {"message": {"messageId": f"m-ri-{i}", "role": "ROLE_USER",
                           "parts": [{"text": "process me"}]}}
        if config is not None:
            req["configuration"] = config
        block = signed_block(a, "SendMessage", nonce=f"n-ri-{i}", request=req)
        reply = b.receive(envelope.build_subject("SendMessage"),
                          envelope.build_body("x", block))
        assert reply and "#op:TaskResult" in reply[0], (config, reply)
    assert calls["n"] == 3


def t_input_required_resume():
    # alpha.3 #10: a handler may park a task in INPUT_REQUIRED; the client
    # resumes it with a continuation SendMessage naming the task id.
    import a2a.types as at
    from google.protobuf.timestamp_pb2 import Timestamp

    def handler(msg):
        from a2a_mail import codec
        if codec.message_text(msg) == "start":
            ts = Timestamp()
            ts.FromDatetime(datetime.now(timezone.utc))
            return at.Task(status=at.TaskStatus(
                state=at.TaskState.TASK_STATE_INPUT_REQUIRED, timestamp=ts),
                history=[msg])
        return "input accepted"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "start")
    r1 = b.receive(s, body)
    task = envelope.parse_body(r1[1])["task"]
    assert task["status"]["state"] == "TASK_STATE_INPUT_REQUIRED", task["status"]
    assert a.receive(*r1) is None  # solicited result: recorded
    s2, body2 = a.compose_send_message("bob", "here is the input",
                                       task_id=task["id"])
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    task2 = envelope.parse_body(r2[1])["task"]
    assert task2["id"] == task["id"]
    assert task2["status"]["state"] == "TASK_STATE_COMPLETED"


def t_auth_required_resume():
    # AUTH_REQUIRED counterpart to the INPUT_REQUIRED round trip: the
    # handler parks the task pending an out-of-band authorization, the
    # state is stored and returned, and a continuation completes it.
    # The continuation carries no credential or token (SPEC 8.1).
    import a2a.types as at
    from google.protobuf.timestamp_pb2 import Timestamp

    def handler(msg):
        from a2a_mail import codec
        if codec.message_text(msg) == "start authorization":
            ts = Timestamp()
            ts.FromDatetime(datetime.now(timezone.utc))
            return at.Task(status=at.TaskStatus(
                state=at.TaskState.TASK_STATE_AUTH_REQUIRED, timestamp=ts),
                history=[msg])
        return "authorization confirmed out of band; resumed"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "start authorization")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    task = envelope.parse_body(r1[1])["task"]
    assert task["status"]["state"] == "TASK_STATE_AUTH_REQUIRED", task["status"]
    assert a.receive(*r1) is None  # solicited result: recorded

    # The waiting state is held in the receiver's ledger and can be polled.
    s_poll, body_poll = a.compose_get_task("bob", task["id"])
    r_poll = b.receive(s_poll, body_poll)
    assert r_poll and "#op:TaskResult" in r_poll[0]
    polled = envelope.parse_body(r_poll[1])["task"]
    assert polled["id"] == task["id"]
    assert polled["status"]["state"] == "TASK_STATE_AUTH_REQUIRED"

    s2, body2 = a.compose_send_message(
        "bob", "authorization completed out of band", task_id=task["id"])
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    task2 = envelope.parse_body(r2[1])["task"]
    assert task2["id"] == task["id"]
    assert task2["status"]["state"] == "TASK_STATE_COMPLETED"


def t_crash_recovery_semantics():
    # alpha.3 #7: recovery after a crash is by (messageId, fresh nonce).
    # A committed task is re-answered even if the message index was
    # never written; with no committed task, the message executes.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "executed"

    a, b = fresh_pair(handler=handler)
    committed = {"id": "committed-task", "contextId": "ctx-crash",
                 "status": {"state": "TASK_STATE_COMPLETED",
                            "timestamp": datetime.now(timezone.utc).isoformat()},
                 "history": [{"messageId": "m-crash", "role": "ROLE_USER",
                              "parts": [{"text": "do it"}]}]}
    b.ledger.put_task(committed, peer="alice")
    req = {"message": {"messageId": "m-crash", "role": "ROLE_USER",
                       "contextId": "ctx-crash", "parts": [{"text": "do it"}]}}
    block = signed_block(a, "SendMessage", nonce="n-crash-1", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "", "ctx-crash"),
                      envelope.build_body("x", block))
    assert reply and "#op:TaskResult" in reply[0]
    assert envelope.parse_body(reply[1])["task"]["id"] == "committed-task"
    assert calls["n"] == 0, "committed task was re-executed"
    # No committed task: an earlier claim alone (crash before commit)
    # does not block a fresh-nonce retry of the same messageId.
    b.ledger.claim_processed("alice", "nonce-from-crashed-mail", "SendMessage")
    req2 = {"message": {"messageId": "m-crash-2", "role": "ROLE_USER",
                        "parts": [{"text": "do it too"}]}}
    block2 = signed_block(a, "SendMessage", nonce="n-crash-2", request=req2)
    reply2 = b.receive(envelope.build_subject("SendMessage"),
                       envelope.build_body("x", block2))
    assert reply2 and "#op:TaskResult" in reply2[0]
    assert calls["n"] == 1


def t_mime_base64_without_charset():
    # alpha.3 #8: a base64 Content-Transfer-Encoding is reversed by the
    # receiver, and an undeclared charset falls back to UTF-8.
    import base64
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "base64 café")
    raw = (
        "From: alice@example.invalid\r\n"
        "To: bob@example.invalid\r\n"
        f"Subject: {s}\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "Message-ID: <mime-b64@a2a-mail.invalid>\r\n"
        "\r\n"
        + base64.b64encode(body.encode("utf-8")).decode("ascii")
    )
    reply = b.receive_email(raw)
    assert reply and "#op:TaskResult" in reply[0]


def t_continuation_merges_history_and_artifacts():
    # alpha.4 (a): a continuation hands the stored task to the handler and
    # the result INHERITS the stored history and artifacts instead of
    # replacing them.
    import a2a.types as at
    from google.protobuf.timestamp_pb2 import Timestamp
    seen_existing = []

    def handler(msg, existing_task=None):
        from a2a_mail import codec
        if existing_task is None:
            ts = Timestamp()
            ts.FromDatetime(datetime.now(timezone.utc))
            return at.Task(
                status=at.TaskStatus(
                    state=at.TaskState.TASK_STATE_INPUT_REQUIRED, timestamp=ts),
                artifacts=[at.Artifact(artifact_id="art-partial", name="partial",
                                       parts=[at.Part(text="partial data")])],
                history=[msg])
        seen_existing.append(existing_task)
        return "final answer"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "begin the job")
    r1 = b.receive(s, body)
    task1 = envelope.parse_body(r1[1])["task"]
    assert task1["status"]["state"] == "TASK_STATE_INPUT_REQUIRED"
    s2, body2 = a.compose_send_message("bob", "here is the input",
                                       task_id=task1["id"])
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    task2 = envelope.parse_body(r2[1])["task"]
    assert task2["id"] == task1["id"]
    assert task2["status"]["state"] == "TASK_STATE_COMPLETED"
    # the handler was given the stored task as its second argument
    assert len(seen_existing) == 1 and seen_existing[0].id == task1["id"]
    # history: both messages, in order, no duplication
    hist_ids = [h["messageId"] for h in task2["history"]]
    msg1_id = envelope.parse_body(body)["request"]["message"]["messageId"]
    msg2_id = envelope.parse_body(body2)["request"]["message"]["messageId"]
    assert hist_ids == [msg1_id, msg2_id], hist_ids
    # artifacts: the parked partial artifact AND the new result artifact
    art_ids = [x["artifactId"] for x in task2["artifacts"]]
    assert "art-partial" in art_ids and len(art_ids) == 2, art_ids
    texts = [p["text"] for x in task2["artifacts"] for p in x["parts"] if "text" in p]
    assert "partial data" in texts and "final answer" in texts


def t_terminal_task_continuation_rejected():
    # alpha.4 (b): continuing a task in a terminal state answers -32004
    # and the handler does NOT run again.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "done"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "one-shot job")
    r1 = b.receive(s, body)
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1
    s2, body2 = a.compose_send_message("bob", "continue anyway", task_id=task_id)
    r2 = b.receive(s2, body2)
    assert r2 and "#op:Error" in r2[0]
    assert a.receive(*r2) is None
    assert a.last_error["code"] == -32004
    assert a.last_error["message"] == "UnsupportedOperationError"
    assert calls["n"] == 1, "handler re-ran against a terminal task"


def t_compose_message_id_recovery():
    # alpha.4 (d): the sender can pin message_id when composing. When the
    # TaskResult reply is lost, re-composing the same message (same
    # messageId, fresh nonce) is answered with the stored task and the
    # handler does NOT run again — recovery through the sender API.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "recovered result"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "recover me",
                                     context_id="ctx-recover", message_id="m-recover-1")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    # ... the reply is lost in transit; alice re-sends the same message.
    # A re-send must reproduce the same message content: since
    # alpha.6 (5) the receiver fingerprints the message, and the same
    # messageId carrying different content is refused with -32602
    # instead of answered with the stored task. (The contextId is
    # pinned here too, but since 0.1.0-alpha.9 it is no longer part
    # of the fingerprint and need not match.)
    s2, body2 = a.compose_send_message("bob", "recover me",
                                       context_id="ctx-recover", message_id="m-recover-1")
    assert s2 != s or body2 != body  # fresh nonce: a new mail, the same message
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    assert envelope.parse_body(r2[1])["task"]["id"] == task_id
    assert calls["n"] == 1, f"handler ran {calls['n']} times"


def t_integer_range_rejected():
    # alpha.4 (f): integer values outside +/-(2^53 - 1) are rejected even
    # though JCS alone would serialize some of them (2^53, 10^21 are
    # exact doubles). Floats are unaffected.
    from a2a_mail.binding import _canonical
    assert _canonical({"n": 2**53 - 1}) == b'{"n":9007199254740991}'
    assert _canonical({"n": -(2**53 - 1)}) == b'{"n":-9007199254740991}'
    assert _canonical({"n": 1.5}) == b'{"n":1.5}'
    for bad in (2**53, -(2**53), 10**21, [2**53], {"x": 2**60}):
        try:
            _canonical({"n": bad})
            raise AssertionError(f"out-of-range integer accepted: {bad!r}")
        except BindingError as e:
            assert "2^53" in str(e)
    # ... and on the wire: such a block cannot even be verified.
    a, b = fresh_pair()
    block = signed_block(a, "GetTask", nonce="n-bigint", request={"id": "t1"})
    block["x-num"] = 2**53
    expect_binding_error(b, envelope.build_subject("GetTask", "t1"),
                         envelope.build_body("x", block), "2^53")


def t_failed_task_result_is_final():
    # alpha.4 (j): a handler that returns a FAILED Task (instead of
    # raising) commits that failure: a re-send — same mail or fresh
    # nonce — is answered with the stored FAILED task and the handler
    # does NOT run again.
    import a2a.types as at
    from google.protobuf.timestamp_pb2 import Timestamp
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        ts = Timestamp()
        ts.FromDatetime(datetime.now(timezone.utc))
        return at.Task(status=at.TaskStatus(
            state=at.TaskState.TASK_STATE_FAILED, timestamp=ts), history=[msg])

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "fail finally")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    task1 = envelope.parse_body(r1[1])["task"]
    assert task1["status"]["state"] == "TASK_STATE_FAILED"
    assert b.receive(s, body) is None  # same mail: nonce claim stands
    block = envelope.parse_body(body)
    block["nonce"] = "fresh-nonce-for-failed"
    del block["sig"]
    from a2a_mail.binding import _canonical
    block["sig"] = crypto.sign(a.sign_priv, _canonical(block))
    r2 = b.receive(s, envelope.build_body("retry", block))
    assert r2 and "#op:TaskResult" in r2[0]
    assert envelope.parse_body(r2[1])["task"]["id"] == task1["id"]
    assert envelope.parse_body(r2[1])["task"]["status"]["state"] == "TASK_STATE_FAILED"
    assert calls["n"] == 1, f"handler ran {calls['n']} times"


def t_subject_task_ctx_tags_checked():
    # alpha.4 (k): the subject #task:/#ctx: tags must agree with the
    # signed block, for SendMessage and TaskResult alike.
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "tag check")
    tags = envelope.parse_subject(s)
    bad_ctx = envelope.build_subject("SendMessage", "", "not-the-context")
    expect_binding_error(b, bad_ctx, body, "ctx tag")
    bad_task = envelope.build_subject("SendMessage", "not-a-task", tags["ctx"])
    expect_binding_error(b, bad_task, body, "task tag")
    # the untouched mail still processes fine
    reply = b.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]
    # ... and a TaskResult whose subject ctx disagrees with its task
    rtags = envelope.parse_subject(reply[0])
    bad_reply = envelope.build_subject("TaskResult", rtags["task"], "not-the-context")
    try:
        a.receive(bad_reply, reply[1])
        raise AssertionError("TaskResult with wrong ctx tag accepted")
    except BindingError as e:
        assert "ctx tag" in str(e)
    assert a.receive(*reply) is None  # the genuine reply is accepted


def t_send_message_history_length():
    # alpha.6 (2): SendMessage's configuration.historyLength trims the
    # TaskResult reply's history to the most recent N entries (the
    # stored task is never mutated); an invalid value is answered
    # -32602. (Bob's alpha.4 re-verification measured the SendMessage
    # reply returning the full history despite historyLength=1; the
    # alpha.3-era claim that this was handled referred to GetTask only.)
    import a2a.types as at
    from a2a_mail import codec
    from google.protobuf.timestamp_pb2 import Timestamp

    def rich_handler(msg):
        ts = Timestamp()
        ts.FromDatetime(datetime.now(timezone.utc))
        extra1 = codec.new_text_message("second", role=at.Role.ROLE_AGENT,
                                        message_id="sm-extra-1",
                                        context_id=msg.context_id, task_id=msg.task_id)
        extra2 = codec.new_text_message("third", role=at.Role.ROLE_AGENT,
                                        message_id="sm-extra-2",
                                        context_id=msg.context_id, task_id=msg.task_id)
        return at.Task(status=at.TaskStatus(
            state=at.TaskState.TASK_STATE_COMPLETED, timestamp=ts),
            history=[msg, extra1, extra2])

    a, b = fresh_pair(handler=rich_handler)
    req = {"message": {"messageId": "m-sm-hist", "role": "ROLE_USER",
                       "parts": [{"text": "first"}]},
           "configuration": {"historyLength": 1}}
    block = signed_block(a, "SendMessage", nonce="n-sm-hist", request=req)
    reply = b.receive(envelope.build_subject("SendMessage"),
                      envelope.build_body("x", block))
    assert reply and "#op:TaskResult" in reply[0]
    task = envelope.parse_body(reply[1])["task"]
    assert [h["messageId"] for h in task["history"]] == ["sm-extra-2"], task["history"]
    stored = b.ledger.get_task(task["id"], peer="alice")
    assert len(stored["history"]) == 3  # trimming never mutates the stored task
    # historyLength: 0 -> empty history in the reply
    req0 = {"message": {"messageId": "m-sm-hist0", "role": "ROLE_USER",
                        "parts": [{"text": "first"}]},
            "configuration": {"historyLength": 0}}
    block0 = signed_block(a, "SendMessage", nonce="n-sm-hist0", request=req0)
    reply0 = b.receive(envelope.build_subject("SendMessage"),
                       envelope.build_body("x", block0))
    assert reply0 and "#op:TaskResult" in reply0[0]
    assert envelope.parse_body(reply0[1])["task"]["history"] == []
    # a negative value -> -32602 InvalidParamsError
    reqb = {"message": {"messageId": "m-sm-hist-bad", "role": "ROLE_USER",
                        "parts": [{"text": "first"}]},
            "configuration": {"historyLength": -1}}
    blockb = signed_block(a, "SendMessage", nonce="n-sm-hist-bad", request=reqb)
    rb = b.receive(envelope.build_subject("SendMessage"),
                   envelope.build_body("x", blockb))
    assert rb and "#op:Error" in rb[0]
    assert a.receive(*rb) is None
    assert a.last_error["code"] == -32602


def t_compose_id_validation():
    # alpha.6 (3): the compose APIs validate every id they place in a
    # subject tag or the block: [A-Za-z0-9._~-] only, at most 128
    # characters. An id carrying a newline must never be composed —
    # the sending mail layer could turn it into a header injection.
    a, b = fresh_pair()
    bad_calls = [
        lambda: a.compose_send_message(
            "bob", "x", context_id="ctx\nBcc: evil@example.invalid"),
        lambda: a.compose_send_message("bob", "x", task_id="task id with spaces"),
        lambda: a.compose_send_message("bob", "x", message_id="m\r\nInjected: 1"),
        lambda: a.compose_send_message("bob", "x", context_id="c" * 129),
        lambda: a.compose_send_message("bad peer", "x"),
        lambda: a.compose_get_task("bob", "task\nid"),
        lambda: a.compose_get_task("bob", ""),
    ]
    for call in bad_calls:
        try:
            call()
            raise AssertionError("malformed id accepted by compose")
        except BindingError:
            pass
    # well-formed ids, including the full allowed punctuation, are fine
    ok = a.compose_send_message("bob", "x", context_id="ctx-1.2_~ok",
                                message_id="m-1.2_~")
    assert ok is not None and "#ctx:ctx-1.2_~ok" in ok[0]


def t_ledger_nested_keys_no_cross_peer_collision():
    # alpha.6 (4): ledger storage is nested {peer: {id: entry}}, not
    # "<peer>:<id>" string keys. With flat keys, peer "a" + task id
    # "b:x" and peer "a:b" + task id "x" would share the single key
    # "a:b:x"; nested, they are distinct entries, and neither scope
    # can read the other's task.
    import json as _json
    from a2a_mail import Ledger
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    led = Ledger(path)
    now = datetime.now(timezone.utc).isoformat()
    t1 = {"id": "b:x", "status": {"state": "TASK_STATE_COMPLETED", "timestamp": now}}
    t2 = {"id": "x", "status": {"state": "TASK_STATE_WORKING", "timestamp": now}}
    led.put_task(t1, peer="a")
    led.put_task(t2, peer="a:b")
    assert led.get_task("b:x", peer="a")["status"]["state"] == "TASK_STATE_COMPLETED"
    assert led.get_task("x", peer="a:b")["status"]["state"] == "TASK_STATE_WORKING"
    assert led.get_task("x", peer="a") is None      # no cross-scope read
    assert led.get_task("b:x", peer="a:b") is None
    assert set(led.data["tasks"].keys()) == {"a", "a:b"}  # the store itself is nested
    assert Ledger(path).get_task("x", peer="a:b") is not None
    # a legacy flat-key file (peer ids without ":") is migrated on load
    legacy = {"tasks": {"alice:task-9": {"id": "task-9", "status": {
                  "state": "TASK_STATE_COMPLETED", "timestamp": now}}},
              "processed": {"alice:nonce-9": {"note": "SendMessage", "at": now}},
              "messages": {}, "outgoing": {}}
    with open(path, "w", encoding="utf-8") as f:
        _json.dump(legacy, f)
    led2 = Ledger(path)
    assert led2.get_task("task-9", peer="alice") is not None
    assert led2.get_task("task-9", peer="bob") is None
    assert led2.seen("alice", "nonce-9")


def t_message_id_reuse_with_different_request_rejected():
    # alpha.6 (5): the same (peer, messageId) re-sent with a DIFFERENT
    # request under a fresh nonce is not a retry but a reuse of the
    # id: it is answered -32602 InvalidParamsError, the stored task is
    # NOT handed out, and the handler does not run. A genuine re-send
    # of the same request is still answered idempotently.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "original result"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "original text",
                                     context_id="ctx-reuse", message_id="m-reuse")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    assert calls["n"] == 1
    s2, body2 = a.compose_send_message("bob", "DIFFERENT text",
                                       context_id="ctx-reuse", message_id="m-reuse")
    r2 = b.receive(s2, body2)
    assert r2 and "#op:Error" in r2[0]
    assert a.receive(*r2) is None
    assert a.last_error["code"] == -32602
    assert a.last_error["message"] == "InvalidParamsError"
    assert calls["n"] == 1
    s3, body3 = a.compose_send_message("bob", "original text",
                                       context_id="ctx-reuse", message_id="m-reuse")
    r3 = b.receive(s3, body3)
    assert r3 and "#op:TaskResult" in r3[0]
    assert envelope.parse_body(r3[1])["task"]["id"] == \
        envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1


def t_task_history_cap_and_task_pruning():
    # alpha.6 (6): (i) a stored task's history is capped at
    # MAX_TASK_HISTORY entries, the newest kept; (ii) tasks themselves
    # are pruned once their last update is older than the retention
    # (32 days), like the other ledger maps.
    # 0.1.0-alpha.6 (D): the pruning of (ii) applies ONLY to tasks in
    # a terminal state. A non-terminal task is never pruned by age —
    # its owner may resume it however late.
    import json as _json
    from datetime import timedelta
    from a2a_mail import Ledger
    from a2a_mail.ledger import MAX_TASK_HISTORY
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    led = Ledger(path)
    now = datetime.now(timezone.utc)
    big = {"id": "t-big", "status": {"state": "TASK_STATE_COMPLETED",
           "timestamp": now.isoformat()},
           "history": [{"messageId": f"m-{i}"} for i in range(MAX_TASK_HISTORY + 25)]}
    led.put_task(big, peer="alice")
    stored = led.get_task("t-big", peer="alice")
    assert len(stored["history"]) == MAX_TASK_HISTORY
    assert stored["history"][0]["messageId"] == "m-25"  # the oldest were dropped
    assert stored["history"][-1]["messageId"] == f"m-{MAX_TASK_HISTORY + 24}"
    # a live (non-terminal) task stored alongside, also backdated below
    led.put_task({"id": "t-live", "status": {"state": "TASK_STATE_INPUT_REQUIRED",
                  "timestamp": now.isoformat()}}, peer="alice")
    # backdate both tasks' last update beyond the retention, in the store
    old = (now - timedelta(days=33)).isoformat()
    import sqlite3
    conn = sqlite3.connect(path)
    conn.execute("UPDATE tasks SET updated_at = ?"
                 " WHERE peer = 'alice' AND task_id IN ('t-big', 't-live')",
                 (old,))
    conn.commit()
    conn.close()
    led2 = Ledger(path)
    led2.mark_processed("alice", "fresh-nonce", "SendMessage")  # save triggers prune
    assert led2.get_task("t-big", peer="alice") is None       # terminal: pruned
    assert led2.get_task("t-live", peer="alice") is not None  # non-terminal: kept
    # a recently updated task survives the same prune cycle
    led2.put_task({"id": "t-new", "status": {"state": "TASK_STATE_WORKING",
                   "timestamp": now.isoformat()}}, peer="alice")
    led2.mark_processed("alice", "fresh-nonce-2", "SendMessage")
    assert led2.get_task("t-new", peer="alice") is not None


def t_handler_existing_task_keyword_rule():
    # alpha.6 (7): the stored task reaches the handler ONLY as the
    # keyword `existing_task`, and only when the handler declares
    # that name (or **kwargs). A handler with an unrelated defaulted
    # second parameter must never receive the task in it.
    import a2a.types as at
    from google.protobuf.timestamp_pb2 import Timestamp

    def parking_task(msg):
        ts = Timestamp()
        ts.FromDatetime(datetime.now(timezone.utc))
        return at.Task(status=at.TaskStatus(
            state=at.TaskState.TASK_STATE_INPUT_REQUIRED, timestamp=ts),
            history=[msg])

    flags = []

    def flaggy(msg, flag=None):
        flags.append(flag)
        if len(flags) == 1:
            return parking_task(msg)
        return "continued"

    a, b = fresh_pair(handler=flaggy)
    s, body = a.compose_send_message("bob", "begin")
    r1 = b.receive(s, body)
    tid = envelope.parse_body(r1[1])["task"]["id"]
    s2, body2 = a.compose_send_message("bob", "more", task_id=tid)
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    assert flags == [None, None], flags  # the task never landed in `flag`

    seen_kw = {}

    def kw_handler(msg, **kwargs):
        seen_kw.update(kwargs)
        if kwargs.get("existing_task") is None:
            return parking_task(msg)
        return "continued via kwargs"

    a2, b2 = fresh_pair(handler=kw_handler)
    s, body = a2.compose_send_message("bob", "begin")
    r1 = b2.receive(s, body)
    tid = envelope.parse_body(r1[1])["task"]["id"]
    s2, body2 = a2.compose_send_message("bob", "more", task_id=tid)
    r2 = b2.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0]
    assert envelope.parse_body(r2[1])["task"]["status"]["state"] == "TASK_STATE_COMPLETED"
    assert seen_kw.get("existing_task") is not None
    assert seen_kw["existing_task"].id == tid


def t_handler_unspecified_state_is_failure():
    # alpha.6 (8): a handler returning a Task whose status.state is
    # TASK_STATE_UNSPECIFIED (or missing) has not produced a task:
    # nothing is stored, the answer is InternalError (-32603), and the
    # nonce claim is released so the same mail can be retried once the
    # handler is fixed.
    import a2a.types as at
    state = {"bad": True}

    def handler(msg):
        if state["bad"]:
            return at.Task(status=at.TaskStatus(
                state=at.TaskState.TASK_STATE_UNSPECIFIED))
        return "proper result"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "state check")
    r1 = b.receive(s, body)
    assert r1 and "#op:Error" in r1[0]
    assert a.receive(*r1) is None
    assert a.last_error["code"] == -32603
    assert b.ledger.data["tasks"] == {}  # nothing was stored
    state["bad"] = False
    r2 = b.receive(s, body)  # the identical mail now executes
    assert r2 and "#op:TaskResult" in r2[0]


def t_compose_id_trailing_newline_rejected():
    # 0.1.0-alpha.6 (A): the id check must not let a TRAILING newline
    # through. Python's "$" anchor also matches just before a final
    # newline, so the alpha.6 pattern ^[A-Za-z0-9._~-]+$ accepted
    # "ctx\n" — and the newline then travelled into the subject line,
    # exactly the header-injection shape Section 3.1 exists to stop.
    # The check is a fullmatch now.
    from a2a_mail.binding import _validate_id
    for bad in ("ctx\n", "task\n", "m\n", "ctx\r\n", "a\nb", "ctx\n\n"):
        try:
            _validate_id(bad, "contextId")
            raise AssertionError(f"newline-carrying id accepted: {bad!r}")
        except BindingError:
            pass
    a, b = fresh_pair()
    bad_calls = [
        lambda: a.compose_send_message("bob", "x", context_id="ctx\n"),
        lambda: a.compose_send_message("bob", "x", task_id="task\n"),
        lambda: a.compose_send_message("bob", "x", message_id="m\n"),
        lambda: a.compose_get_task("bob", "task\n"),
    ]
    for call in bad_calls:
        try:
            call()
            raise AssertionError("compose accepted a trailing-newline id")
        except BindingError:
            pass
    # a well-formed id still composes, and no composed subject ever
    # contains a raw newline inside a tag value
    ok = a.compose_send_message("bob", "x", context_id="ctx-ok")
    assert "#ctx:ctx-ok" in ok[0]


def t_resend_differing_only_in_configuration_is_same_request():
    # 0.1.0-alpha.6 (B): the idempotency fingerprint covers the
    # message-defining content only (messageId, taskId, role,
    # parts — the contextId was part of it until 0.1.0-alpha.9
    # removed it). A re-send that merely restates configuration
    # (historyLength) or adds metadata is the SAME request and is
    # answered with the stored task; the alpha.6 whole-request hash
    # refused such re-sends with -32602.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "fingerprint result"

    a, b = fresh_pair(handler=handler)
    req1 = {"message": {"messageId": "m-fp", "role": "ROLE_USER",
                        "contextId": "ctx-fp", "parts": [{"text": "same text"}]}}
    block1 = signed_block(a, "SendMessage", nonce="n-fp-1", request=req1)
    r1 = b.receive(envelope.build_subject("SendMessage", "", "ctx-fp"),
                   envelope.build_body("x", block1))
    assert r1 and "#op:TaskResult" in r1[0]
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1
    # re-send: same message, but configuration and metadata added
    req2 = {"message": {"messageId": "m-fp", "role": "ROLE_USER",
                        "contextId": "ctx-fp", "parts": [{"text": "same text"}]},
            "configuration": {"historyLength": 0},
            "metadata": {"trace": "abc"}}
    block2 = signed_block(a, "SendMessage", nonce="n-fp-2", request=req2)
    r2 = b.receive(envelope.build_subject("SendMessage", "", "ctx-fp"),
                   envelope.build_body("x", block2))
    assert r2 and "#op:TaskResult" in r2[0], r2
    assert envelope.parse_body(r2[1])["task"]["id"] == task_id
    assert calls["n"] == 1, "configuration-only difference re-executed the handler"
    # ... while a difference in the message content itself is still
    # a reuse of the id and still refused (existing rule, unchanged)
    req3 = {"message": {"messageId": "m-fp", "role": "ROLE_USER",
                        "contextId": "ctx-fp", "parts": [{"text": "OTHER text"}]},
            "configuration": {"historyLength": 0}}
    block3 = signed_block(a, "SendMessage", nonce="n-fp-3", request=req3)
    r3 = b.receive(envelope.build_subject("SendMessage", "", "ctx-fp"),
                   envelope.build_body("x", block3))
    assert r3 and "#op:Error" in r3[0]
    assert a.receive(*r3) is None
    assert a.last_error["code"] == -32602
    assert calls["n"] == 1


def t_crash_recovery_verifies_history_content():
    # 0.1.0-alpha.6 (C): the crash-recovery history search must
    # cross-check CONTENT, not just the messageId. If the committed
    # task's history carries the messageId with DIFFERENT parts, the
    # re-send is a reuse of the id: it is refused with -32602, the
    # handler does not run, the stored task is NOT handed out, and —
    # the alpha.6 defect — no index entry is written recording the
    # new request's fingerprint against the found task.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "executed"

    a, b = fresh_pair(handler=handler)
    committed = {"id": "committed-other", "contextId": "ctx-c2",
                 "status": {"state": "TASK_STATE_COMPLETED",
                            "timestamp": datetime.now(timezone.utc).isoformat()},
                 "history": [{"messageId": "m-shared", "role": "ROLE_USER",
                              "parts": [{"text": "the original ask"}]}]}
    b.ledger.put_task(committed, peer="alice")
    req = {"message": {"messageId": "m-shared", "role": "ROLE_USER",
                       "contextId": "ctx-c2",
                       "parts": [{"text": "a DIFFERENT ask"}]}}
    block = signed_block(a, "SendMessage", nonce="n-c2-1", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "", "ctx-c2"),
                      envelope.build_body("x", block))
    assert reply and "#op:Error" in reply[0]
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32602
    assert calls["n"] == 0, "handler ran on an unverified history match"
    assert b.ledger.get_message("alice", "m-shared") is None, \
        "an index entry was written from the unverified match"


def t_input_required_task_survives_retention_and_resumes():
    # 0.1.0-alpha.6 (D), binding level: a task parked in
    # INPUT_REQUIRED for longer than the retention (33 days) is NOT
    # pruned — non-terminal tasks never are — and a continuation
    # still resumes it instead of answering TaskNotFoundError.
    import a2a.types as at
    import json as _json
    from datetime import timedelta
    from google.protobuf.timestamp_pb2 import Timestamp

    def handler(msg, existing_task=None):
        if existing_task is None:
            ts = Timestamp()
            ts.FromDatetime(datetime.now(timezone.utc))
            return at.Task(status=at.TaskStatus(
                state=at.TaskState.TASK_STATE_INPUT_REQUIRED, timestamp=ts),
                history=[msg])
        return "resumed after a long wait"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "a slow question")
    r1 = b.receive(s, body)
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert envelope.parse_body(r1[1])["task"]["status"]["state"] == \
        "TASK_STATE_INPUT_REQUIRED"
    # backdate the task's last update 33 days in the ledger store,
    # then force save cycles (each save prunes what may be pruned)
    path = b.ledger.path
    import sqlite3
    conn = sqlite3.connect(path)
    conn.execute("UPDATE tasks SET updated_at = ? WHERE task_id = ?",
                 ((datetime.now(timezone.utc)
                   - timedelta(days=33)).isoformat(), task_id))
    conn.commit()
    conn.close()
    b.ledger.mark_processed("alice", "prune-trigger", "SendMessage")
    assert b.ledger.get_task(task_id, peer="alice") is not None, \
        "a non-terminal task was pruned by age"
    s2, body2 = a.compose_send_message("bob", "here is the input",
                                       task_id=task_id)
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0], r2
    assert envelope.parse_body(r2[1])["task"]["status"]["state"] == \
        "TASK_STATE_COMPLETED"


def t_ledger_format_stamp_migrates_once():
    # 0.1.0-alpha.6 (E): the ledger carries a format stamp. The
    # legacy flat-key migration runs only while the stamp is absent —
    # exactly once — and tasks that arrive through it (or predate
    # task update times) get the migration time as their clock start.
    # 0.1.0-alpha.13: the stamp is now the SQLite store's schema stamp
    # (PRAGMA user_version), and the migration is the one-time import
    # of a JSON-era ledger file into the database: the JSON file
    # becomes a backup and the path a database, so a second open
    # cannot migrate again. (The JSON-era second half of this test —
    # a flat-looking key added to a stamped JSON file is not
    # migrated — has no counterpart here: a stamped JSON file is
    # imported as nested, which the stampless/stamped nested tests
    # cover.)
    import json as _json
    import sqlite3
    from a2a_mail import Ledger
    from a2a_mail.ledger import FORMAT_VERSION
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    now = datetime.now(timezone.utc).isoformat()
    legacy = {"tasks": {"alice:task-7": {"id": "task-7", "status": {
                  "state": "TASK_STATE_COMPLETED", "timestamp": now}}},
              "processed": {}, "messages": {}, "outgoing": {}}
    with open(path, "w", encoding="utf-8") as f:
        _json.dump(legacy, f)
    led = Ledger(path)
    assert led.get_task("task-7", peer="alice") is not None  # migrated
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == \
        FORMAT_VERSION, "stamp was not written"
    conn.close()
    assert led.data["task_times"]["alice"]["task-7"], \
        "migrated task got no retention clock"
    # the original JSON file is preserved as the migration backup
    backup = path + ".pre-sqlite.bak"
    with open(backup, encoding="utf-8") as f:
        assert _json.load(f)["tasks"]["alice:task-7"]["id"] == "task-7"
    # a second open does not migrate again: no further backup appears
    led2 = Ledger(path)
    assert not os.path.exists(backup + ".1"), \
        "migration ran again on a SQLite ledger"
    assert led2.get_task("task-7", peer="alice") is not None


def t_task_result_unspecified_state_rejected():
    # 0.1.0-alpha.6 (G): the client-side receive applies the same
    # state rule as the server side (alpha.6 item 8): a TaskResult
    # whose task has status.state missing — which the protobuf parser
    # defaults to TASK_STATE_UNSPECIFIED — or explicitly UNSPECIFIED
    # is not accepted and not stored.
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "job for state test")
    r1 = b.receive(s, body)
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    for label, task in (
        ("explicit UNSPECIFIED",
         {"id": task_id, "contextId": "ctx-st",
          "status": {"state": "TASK_STATE_UNSPECIFIED"}, "history": []}),
        ("missing status",
         {"id": task_id, "contextId": "ctx-st", "history": []}),
    ):
        block = signed_block(b, "TaskResult", to="alice", nonce=f"n-g-{label}",
                             task=task)
        subject = envelope.build_subject("TaskResult", task_id, "ctx-st")
        try:
            a.receive(subject, envelope.build_body("x", block))
            raise AssertionError(f"TaskResult with {label} accepted")
        except BindingError as e:
            assert "UNSPECIFIED" in str(e), (label, e)
    # nothing was stored from the rejected results on alice's side
    assert a.ledger.get_task(task_id, peer="bob") is None
    # the genuine TaskResult for the same task is still accepted
    assert a.receive(*r1) is None
    assert a.ledger.get_task(task_id, peer="bob") is not None


def t_binding_identifier_legacy_tag_form():
    # 0.1.0-alpha.7 (1): the profile identifier is minted under the
    # owner's GitHub noreply address in its LEGACY form. The
    # ID-prefixed form used in alpha.1 ("10847279+Taysir@...") is the
    # same assigned address, but its "+" falls outside RFC 4151's
    # emailAddress grammar; the legacy form is equally the assigned
    # address and fits the grammar, so no deviation note is needed.
    assert BINDING_URI == \
        "tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding"
    assert "+" not in BINDING_URI


def t_crash_recovery_matches_default_valued_parts():
    # 0.1.0-alpha.7 (2): the crash-recovery cross-check compares parts
    # AFTER normalization through the payload codec. The stored
    # history is written in the codec's output form, which omits
    # default-valued fields; a faithful re-send that spells those
    # defaults out ("mediaType": "", "filename": "") is the SAME
    # message and is answered from the committed task — earlier it
    # was refused -32602 as if it were a different message.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "executed"

    a, b = fresh_pair(handler=handler)
    committed = {"id": "committed-def", "contextId": "ctx-d2",
                 "status": {"state": "TASK_STATE_COMPLETED",
                            "timestamp": datetime.now(timezone.utc).isoformat()},
                 "history": [{"messageId": "m-def", "role": "ROLE_USER",
                              "parts": [{"text": "the ask"}]}]}
    b.ledger.put_task(committed, peer="alice")
    req = {"message": {"messageId": "m-def", "role": "ROLE_USER",
                       "contextId": "ctx-d2",
                       "parts": [{"text": "the ask", "mediaType": "",
                                  "filename": ""}]}}
    block = signed_block(a, "SendMessage", nonce="n-d2-1", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "", "ctx-d2"),
                      envelope.build_body("x", block))
    assert reply and "#op:TaskResult" in reply[0], reply
    assert envelope.parse_body(reply[1])["task"]["id"] == "committed-def"
    assert calls["n"] == 0, "handler ran on a crash-recovery match"
    assert b.ledger.get_message("alice", "m-def") is not None, \
        "the index was not rebuilt from the verified match"
    # the same defaults with DIFFERENT text are still a reuse of the
    # id: refused -32602 on the history path, no index entry written
    committed2 = {"id": "committed-def2", "contextId": "ctx-d2",
                  "status": {"state": "TASK_STATE_COMPLETED",
                             "timestamp": datetime.now(timezone.utc).isoformat()},
                  "history": [{"messageId": "m-def2", "role": "ROLE_USER",
                               "parts": [{"text": "original"}]}]}
    b.ledger.put_task(committed2, peer="alice")
    req2 = {"message": {"messageId": "m-def2", "role": "ROLE_USER",
                        "contextId": "ctx-d2",
                        "parts": [{"text": "tampered", "mediaType": "",
                                   "filename": ""}]}}
    block2 = signed_block(a, "SendMessage", nonce="n-d2-2", request=req2)
    reply2 = b.receive(envelope.build_subject("SendMessage", "", "ctx-d2"),
                       envelope.build_body("x", block2))
    assert reply2 and "#op:Error" in reply2[0]
    assert a.receive(*reply2) is None
    assert a.last_error["code"] == -32602
    assert calls["n"] == 0
    assert b.ledger.get_message("alice", "m-def2") is None


def t_ledger_nested_stampless_not_migrated():
    # 0.1.0-alpha.7 (3): a ledger written by the first nested
    # iteration (alpha.6) has the nested layout and task_times but NO
    # format stamp. Loading it must not run the shape-based
    # migration: for peer "a:b" with a message index entry under the
    # id "at", the nested map itself matched the legacy-entry shape
    # ("at" is a key of it) and the migration corrupted the index.
    # A task_times map marks the file as already nested; it is
    # imported as nested and the database carries the stamp.
    # (0.1.0-alpha.13: the file is a JSON-era ledger; opening it
    # migrates it into the SQLite store.)
    import json as _json
    from a2a_mail import Ledger
    from a2a_mail.ledger import FORMAT_VERSION
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    now = datetime.now(timezone.utc).isoformat()
    task = {"id": "t-1", "status": {"state": "TASK_STATE_COMPLETED",
                                    "timestamp": now}}
    alpha6 = {
        "tasks": {"a:b": {"t-1": task}},
        "task_times": {"a:b": {"t-1": now}},
        "processed": {"a:b": {"n-1": {"note": "SendMessage", "at": now}}},
        "messages": {"a:b": {"at": {"task_id": "t-1", "context_id": "ctx-3",
                                    "request_hash": "h", "at": now}}},
        "outgoing": {"a:b": {"m-9": {"task_id": "t-1", "context_id": "ctx-3",
                                     "at": now}}},
    }
    with open(path, "w", encoding="utf-8") as f:
        _json.dump(alpha6, f)
    led = Ledger(path)
    entry = led.get_message("a:b", "at")
    assert entry is not None and entry["task_id"] == "t-1", entry
    assert led.get_task("t-1", peer="a:b") is not None
    assert led.get_outgoing("a:b", "m-9") is not None
    assert led.seen("a:b", "n-1")
    import sqlite3
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == \
        FORMAT_VERSION, "stamp was not written"
    conn.close()
    assert set(led.data["messages"].keys()) == {"a:b"}, led.data["messages"]
    assert set(led.data["tasks"].keys()) == {"a:b"}, led.data["tasks"]


def t_resend_with_different_role_rejected():
    # 0.1.0-alpha.7 (4): the idempotency fingerprint covers the
    # message's role too. A re-send of the same messageId with only
    # the role flipped (ROLE_USER -> ROLE_AGENT) is a DIFFERENT
    # message: answered -32602, the handler does not run again, and
    # the stored task is not handed out for it.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "executed"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "role test")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    assert calls["n"] == 1
    orig = envelope.parse_body(body)["request"]["message"]
    req = {"message": {"messageId": orig["messageId"], "role": "ROLE_AGENT",
                       "contextId": orig["contextId"],
                       "parts": [{"text": "role test"}]}}
    block = signed_block(a, "SendMessage", nonce="n-role-2", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "", orig["contextId"]),
                      envelope.build_body("x", block))
    assert reply and "#op:Error" in reply[0]
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32602
    assert calls["n"] == 1


def t_receive_id_length_and_history_length_range():
    # 0.1.0-alpha.7 (5): the receiver applies the same limits as the
    # sender. (i) An id longer than 128 characters in a received
    # block fails payload validation (BindingError, no reply) — for
    # SendMessage, GetTask and TaskResult alike; exactly 128 is
    # within the cap. (ii) A historyLength above the int32 range is
    # answered -32602 by BOTH SendMessage and GetTask: SendMessage
    # used to drop the whole request inside the payload parser
    # (protobuf int32) while GetTask accepted the value.
    a, b = fresh_pair()
    long_id = "x" * 129
    req = {"message": {"messageId": long_id, "role": "ROLE_USER",
                       "contextId": "ctx-long",
                       "parts": [{"text": "hi"}]}}
    block = signed_block(a, "SendMessage", nonce="n-long-1", request=req)
    try:
        b.receive(envelope.build_subject("SendMessage", "", "ctx-long"),
                  envelope.build_body("x", block))
        raise AssertionError("overlong messageId accepted")
    except BindingError as e:
        assert "128" in str(e)
    block = signed_block(a, "GetTask", nonce="n-long-2", request={"id": long_id})
    try:
        b.receive(envelope.build_subject("GetTask", long_id),
                  envelope.build_body("x", block))
        raise AssertionError("overlong GetTask id accepted")
    except BindingError as e:
        assert "128" in str(e)
    task = {"id": long_id, "contextId": "ctx-long",
            "status": {"state": "TASK_STATE_COMPLETED"}, "history": []}
    block = signed_block(b, "TaskResult", to="alice", nonce="n-long-3", task=task)
    try:
        a.receive(envelope.build_subject("TaskResult", long_id, "ctx-long"),
                  envelope.build_body("x", block))
        raise AssertionError("overlong TaskResult id accepted")
    except BindingError as e:
        assert "128" in str(e)
    # exactly 128 characters is within the cap and executes
    ok_id = "y" * 128
    req = {"message": {"messageId": ok_id, "role": "ROLE_USER",
                       "contextId": "ctx-long",
                       "parts": [{"text": "hi"}]}}
    block = signed_block(a, "SendMessage", nonce="n-long-4", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "", "ctx-long"),
                      envelope.build_body("x", block))
    assert reply and "#op:TaskResult" in reply[0]
    task_id = envelope.parse_body(reply[1])["task"]["id"]
    # historyLength above the int32 range: -32602 from GetTask...
    block = signed_block(a, "GetTask", nonce="n-long-5",
                         request={"id": task_id, "historyLength": 2**31})
    r = b.receive(envelope.build_subject("GetTask", task_id),
                  envelope.build_body("x", block))
    assert r and "#op:Error" in r[0]
    assert a.receive(*r) is None
    assert a.last_error["code"] == -32602
    # ...and the same -32602 from SendMessage (not a dropped mail)
    req = {"message": {"messageId": "m-huge-hist", "role": "ROLE_USER",
                       "contextId": "ctx-long", "parts": [{"text": "hi"}]},
           "configuration": {"historyLength": 2**31}}
    block = signed_block(a, "SendMessage", nonce="n-long-6", request=req)
    r = b.receive(envelope.build_subject("SendMessage", "", "ctx-long"),
                  envelope.build_body("x", block))
    assert r and "#op:Error" in r[0]
    assert a.receive(*r) is None
    assert a.last_error["code"] == -32602
    # the int32 maximum itself is in range
    block = signed_block(a, "GetTask", nonce="n-long-7",
                         request={"id": task_id, "historyLength": 2**31 - 1})
    r = b.receive(envelope.build_subject("GetTask", task_id),
                  envelope.build_body("x", block))
    assert r and "#op:TaskResult" in r[0]


def t_resend_with_default_valued_parts_is_same_request():
    # 0.1.0-alpha.8 (1): the idempotency fingerprint is computed over
    # the codec-NORMALIZED parts — the same normalization the
    # crash-recovery cross-check has applied since alpha.2. A
    # re-send that spells default-valued fields out ("mediaType":
    # "", "filename": "") is the same message as the original send
    # that omitted them, and with the message index present it is
    # answered with the stored task; before this fix the fingerprint
    # hashed the raw parts, so the index path refused such a re-send
    # -32602 while the index-less recovery path accepted it.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "fingerprint result"

    a, b = fresh_pair(handler=handler)
    req1 = {"message": {"messageId": "m-fpn", "role": "ROLE_USER",
                        "contextId": "ctx-fpn", "parts": [{"text": "same text"}]}}
    block1 = signed_block(a, "SendMessage", nonce="n-fpn-1", request=req1)
    r1 = b.receive(envelope.build_subject("SendMessage", "", "ctx-fpn"),
                   envelope.build_body("x", block1))
    assert r1 and "#op:TaskResult" in r1[0]
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1
    assert b.ledger.get_message("alice", "m-fpn") is not None, \
        "the first send left no index entry — the index path is not under test"
    # re-send: same message, default-valued fields spelled out
    req2 = {"message": {"messageId": "m-fpn", "role": "ROLE_USER",
                        "contextId": "ctx-fpn",
                        "parts": [{"text": "same text", "mediaType": "",
                                   "filename": ""}]}}
    block2 = signed_block(a, "SendMessage", nonce="n-fpn-2", request=req2)
    r2 = b.receive(envelope.build_subject("SendMessage", "", "ctx-fpn"),
                   envelope.build_body("x", block2))
    assert r2 and "#op:TaskResult" in r2[0], r2
    assert envelope.parse_body(r2[1])["task"]["id"] == task_id
    assert calls["n"] == 1, "default-spelling difference re-executed the handler"


def t_crash_recovery_rejects_role_mismatch():
    # 0.1.0-alpha.8 (2): the crash-recovery cross-check compares the
    # role as well as the parts, matching the idempotency
    # fingerprint (which has covered the role since alpha.2). With
    # the message index lost, a re-send of the same messageId and
    # parts but a flipped role (ROLE_USER -> ROLE_AGENT) is NOT the
    # committed message: it is refused -32602, the handler does not
    # run, and no index entry is written from the unverified match.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "executed"

    a, b = fresh_pair(handler=handler)
    committed = {"id": "committed-role", "contextId": "ctx-r3",
                 "status": {"state": "TASK_STATE_COMPLETED",
                            "timestamp": datetime.now(timezone.utc).isoformat()},
                 "history": [{"messageId": "m-role", "role": "ROLE_USER",
                              "parts": [{"text": "the ask"}]}]}
    b.ledger.put_task(committed, peer="alice")
    req = {"message": {"messageId": "m-role", "role": "ROLE_AGENT",
                       "contextId": "ctx-r3",
                       "parts": [{"text": "the ask"}]}}
    block = signed_block(a, "SendMessage", nonce="n-r3-1", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "", "ctx-r3"),
                      envelope.build_body("x", block))
    assert reply and "#op:Error" in reply[0]
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32602
    assert calls["n"] == 0, "handler ran on a role-mismatched recovery match"
    assert b.ledger.get_message("alice", "m-role") is None, \
        "an index entry was written from the unverified match"


def t_resend_with_numeric_role_is_same_request():
    # 0.1.0-alpha.9 (1): the idempotency fingerprint covers the role
    # in the codec's canonical spelling — the same normalization the
    # crash-recovery cross-check applies. The payload parser accepts
    # the role as the enum's numeric value (1 = ROLE_USER,
    # 2 = ROLE_AGENT); before this fix the fingerprint hashed the
    # raw value, so with the message index present a re-send that
    # differed only in the role's spelling was refused -32602,
    # while the index-less recovery path, which normalizes,
    # accepted it (Bob's 0.1.0-alpha.8 re-verification, item 1).
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "fingerprint result"

    a, b = fresh_pair(handler=handler)
    req1 = {"message": {"messageId": "m-rn", "role": "ROLE_USER",
                        "contextId": "ctx-rn", "parts": [{"text": "same text"}]}}
    block1 = signed_block(a, "SendMessage", nonce="n-rn-1", request=req1)
    r1 = b.receive(envelope.build_subject("SendMessage", "", "ctx-rn"),
                   envelope.build_body("x", block1))
    assert r1 and "#op:TaskResult" in r1[0]
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1
    assert b.ledger.get_message("alice", "m-rn") is not None, \
        "the first send left no index entry — the index path is not under test"
    # re-send: same message, the role spelled as its numeric value
    req2 = {"message": {"messageId": "m-rn", "role": 1,
                        "contextId": "ctx-rn", "parts": [{"text": "same text"}]}}
    block2 = signed_block(a, "SendMessage", nonce="n-rn-2", request=req2)
    r2 = b.receive(envelope.build_subject("SendMessage", "", "ctx-rn"),
                   envelope.build_body("x", block2))
    assert r2 and "#op:TaskResult" in r2[0], r2
    assert envelope.parse_body(r2[1])["task"]["id"] == task_id
    assert calls["n"] == 1, "role-spelling difference re-executed the handler"


def t_crash_recovery_accepts_numeric_role_spelling():
    # 0.1.0-alpha.9 (1), the recovery side of the same rule: with
    # the message index lost, a re-send whose role is spelled as the
    # enum's numeric value (1 = ROLE_USER) matches the committed
    # history entry carrying the enum name, is answered with the
    # stored task, and rebuilds the index — the two receiver paths
    # treat the two spellings of a role identically.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "executed"

    a, b = fresh_pair(handler=handler)
    committed = {"id": "committed-numrole", "contextId": "ctx-rn2",
                 "status": {"state": "TASK_STATE_COMPLETED",
                            "timestamp": datetime.now(timezone.utc).isoformat()},
                 "history": [{"messageId": "m-rn2", "role": "ROLE_USER",
                              "parts": [{"text": "the ask"}]}]}
    b.ledger.put_task(committed, peer="alice")
    req = {"message": {"messageId": "m-rn2", "role": 1,
                       "contextId": "ctx-rn2",
                       "parts": [{"text": "the ask"}]}}
    block = signed_block(a, "SendMessage", nonce="n-rn2-1", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "", "ctx-rn2"),
                      envelope.build_body("x", block))
    assert reply and "#op:TaskResult" in reply[0], reply
    assert envelope.parse_body(reply[1])["task"]["id"] == "committed-numrole"
    assert calls["n"] == 0, "handler ran on a committed message"
    assert b.ledger.get_message("alice", "m-rn2") is not None, \
        "the recovery did not rebuild the index"


def t_resend_with_different_context_id_is_same_request():
    # 0.1.0-alpha.9 (2): the contextId is NOT part of the
    # idempotency fingerprint. A re-send of the same messageId with
    # the same content under a DIFFERENT contextId is the same
    # request and is answered with the stored task — exactly as the
    # crash-recovery path, which has never compared the contextId,
    # already answered it. (Reusing a messageId at all breaches the
    # sender's A2A obligation to keep it unique; the receiver does
    # not police the contextId on top of the content comparison —
    # SPEC Section 8.1.)
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "context result"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "same content",
                                     context_id="ctx-first", message_id="m-ctx")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1
    s2, body2 = a.compose_send_message("bob", "same content",
                                       context_id="ctx-second", message_id="m-ctx")
    r2 = b.receive(s2, body2)
    assert r2 and "#op:TaskResult" in r2[0], r2
    assert envelope.parse_body(r2[1])["task"]["id"] == task_id
    assert calls["n"] == 1, "contextId difference re-executed the handler"


def t_crash_recovery_with_different_context_id():
    # 0.1.0-alpha.9 (2), the recovery side: with the message index
    # lost, a re-send whose contextId differs from the committed
    # task's is still answered with the stored task when the message
    # content (role and parts) matches — the same rule the index
    # path applies, since the contextId is no part of a message's
    # identity in either path.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "executed"

    a, b = fresh_pair(handler=handler)
    committed = {"id": "committed-ctx", "contextId": "ctx-committed",
                 "status": {"state": "TASK_STATE_COMPLETED",
                            "timestamp": datetime.now(timezone.utc).isoformat()},
                 "history": [{"messageId": "m-ctxrec", "role": "ROLE_USER",
                              "contextId": "ctx-committed",
                              "parts": [{"text": "the ask"}]}]}
    b.ledger.put_task(committed, peer="alice")
    req = {"message": {"messageId": "m-ctxrec", "role": "ROLE_USER",
                       "contextId": "ctx-other",
                       "parts": [{"text": "the ask"}]}}
    block = signed_block(a, "SendMessage", nonce="n-ctxrec-1", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "", "ctx-other"),
                      envelope.build_body("x", block))
    assert reply and "#op:TaskResult" in reply[0], reply
    assert envelope.parse_body(reply[1])["task"]["id"] == "committed-ctx"
    assert calls["n"] == 0, "handler ran on a committed message"
    assert b.ledger.get_message("alice", "m-ctxrec") is not None, \
        "the recovery did not rebuild the index"


def _legacy_fingerprint(request):
    """The idempotency fingerprint as 0.1.0-alpha.8 and earlier
    computed it: the projection still carried the contextId and the
    role's RAW spelling (the parts were already codec-normalized).
    Used to plant pre-upgrade index entries."""
    message = request.get("message") or {}
    projection = {
        "messageId": message.get("messageId", ""),
        "contextId": message.get("contextId", ""),
        "taskId": message.get("taskId", ""),
        "role": message.get("role", ""),
        "parts": _normalized_parts(message.get("parts")),
    }
    return hashlib.sha256(_canonical(projection)).hexdigest()


def t_legacy_fingerprint_entry_heals_on_resend():
    # 0.1.0-alpha.10: an index entry whose fingerprint was recorded
    # under the pre-alpha.4 projection (which covered the contextId
    # and the role's raw spelling) never matches a fingerprint
    # computed now. Under alpha.4 EVERY re-send of such a message
    # was refused -32602 until the entry aged out (32 days) — the
    # alpha.4 SPEC note said only the first re-send would be, and
    # Bob's 0.1.0-alpha.9 re-verification found the stronger
    # behaviour. Now a fingerprint mismatch falls back to the
    # history cross-check (the fingerprint is the fast check, the
    # committed task's history is the record): content the history
    # confirms is answered with the stored task, and the stored
    # fingerprint is rewritten in the current form, so the NEXT
    # re-send matches on the fast path — proven here by counting
    # cross-check calls during the second re-send.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "legacy result"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "heal me",
                                     context_id="ctx-heal", message_id="m-heal")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1
    entry = b.ledger.get_message("alice", "m-heal")
    assert entry is not None and entry.get("request_hash")
    # Plant the pre-upgrade fingerprint, as an alpha.3 receiver
    # would have recorded it for this very message.
    legacy_hash = _legacy_fingerprint(envelope.parse_body(body)["request"])
    assert legacy_hash != entry["request_hash"], \
        "test setup: the two projections must disagree on this message"
    b.ledger.record_message("alice", "m-heal", task_id,
                            entry.get("context_id", ""),
                            request_hash=legacy_hash)
    assert b.ledger.get_message("alice", "m-heal")["request_hash"] == legacy_hash

    cross_checks = {"n": 0}
    original = binding_mod._history_entry_matches

    def counting(task_json, request):
        cross_checks["n"] += 1
        return original(task_json, request)

    binding_mod._history_entry_matches = counting
    try:
        # First re-send after the "upgrade": answered with the
        # stored task via the history cross-check, handler not
        # re-run, fingerprint rewritten in the current form.
        s2, body2 = a.compose_send_message("bob", "heal me",
                                           context_id="ctx-heal",
                                           message_id="m-heal")
        r2 = b.receive(s2, body2)
        assert r2 and "#op:TaskResult" in r2[0], r2
        assert envelope.parse_body(r2[1])["task"]["id"] == task_id
        assert calls["n"] == 1, "healed re-send re-executed the handler"
        assert cross_checks["n"] >= 1, "the fallback cross-check did not run"
        healed = b.ledger.get_message("alice", "m-heal")
        assert healed["request_hash"] == \
            _request_fingerprint(envelope.parse_body(body2)["request"]), \
            "the stored fingerprint was not rewritten in the current form"
        assert healed["request_hash"] != legacy_hash
        # Second re-send: the fingerprint now matches directly, so
        # the fast path answers and the cross-check never runs.
        cross_checks["n"] = 0
        s3, body3 = a.compose_send_message("bob", "heal me",
                                           context_id="ctx-heal",
                                           message_id="m-heal")
        r3 = b.receive(s3, body3)
        assert r3 and "#op:TaskResult" in r3[0], r3
        assert envelope.parse_body(r3[1])["task"]["id"] == task_id
        assert calls["n"] == 1
        assert cross_checks["n"] == 0, \
            "the second re-send needed the cross-check — the entry did not heal"
    finally:
        binding_mod._history_entry_matches = original


def t_legacy_fingerprint_entry_with_different_content_still_rejected():
    # 0.1.0-alpha.10, the other half of the fallback rule: a legacy
    # fingerprint entry does NOT open the door to a different
    # message. A re-send whose parts differ fails the history
    # cross-check as well and stays -32602; the handler does not
    # run, and the stored fingerprint is left untouched — nothing
    # is healed from an unverified match.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "original result"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "original text",
                                     context_id="ctx-legacy2",
                                     message_id="m-legacy2")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1
    entry = b.ledger.get_message("alice", "m-legacy2")
    legacy_hash = _legacy_fingerprint(envelope.parse_body(body)["request"])
    b.ledger.record_message("alice", "m-legacy2", task_id,
                            entry.get("context_id", ""),
                            request_hash=legacy_hash)
    s2, body2 = a.compose_send_message("bob", "DIFFERENT text",
                                       context_id="ctx-legacy2",
                                       message_id="m-legacy2")
    r2 = b.receive(s2, body2)
    assert r2 and "#op:Error" in r2[0], r2
    assert a.receive(*r2) is None
    assert a.last_error["code"] == -32602
    assert a.last_error["message"] == "InvalidParamsError"
    assert calls["n"] == 1, "different content was executed"
    assert b.ledger.get_message("alice", "m-legacy2")["request_hash"] == \
        legacy_hash, "an unverified re-send rewrote the stored fingerprint"


def t_legacy_fingerprint_entry_with_different_task_id_rejected():
    # 0.1.0-alpha.11: the fingerprint-mismatch fallback applies the
    # FULL identity of SPEC Section 8.1 — messageId, taskId, role
    # and parts — not content alone. The alpha.5 cross-check
    # compared only role and parts, so a re-send that differed from
    # the recorded message ONLY in the taskId it named was answered
    # with the stored task, where the fingerprint (which covers the
    # taskId) would have refused it — a regression from alpha.4
    # (Bob's 0.1.0-alpha.10 re-verification). Now such a re-send
    # is -32602, the handler does not run, and the stored
    # fingerprint is NOT rewritten: the entry heals only for a
    # re-send the cross-check verifies in full.
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "original result"

    a, b = fresh_pair(handler=handler)
    s, body = a.compose_send_message("bob", "same text",
                                     context_id="ctx-legacy3",
                                     message_id="m-legacy3")
    r1 = b.receive(s, body)
    assert r1 and "#op:TaskResult" in r1[0]
    task_id = envelope.parse_body(r1[1])["task"]["id"]
    assert calls["n"] == 1
    entry = b.ledger.get_message("alice", "m-legacy3")
    legacy_hash = _legacy_fingerprint(envelope.parse_body(body)["request"])
    b.ledger.record_message("alice", "m-legacy3", task_id,
                            entry.get("context_id", ""),
                            request_hash=legacy_hash)
    # Same messageId, same content — but naming a different task.
    s2, body2 = a.compose_send_message("bob", "same text",
                                       context_id="ctx-legacy3",
                                       message_id="m-legacy3",
                                       task_id="some-other-task")
    r2 = b.receive(s2, body2)
    assert r2 and "#op:Error" in r2[0], r2
    assert a.receive(*r2) is None
    assert a.last_error["code"] == -32602
    assert a.last_error["message"] == "InvalidParamsError"
    assert calls["n"] == 1, "taskId-mismatched re-send was executed"
    assert b.ledger.get_message("alice", "m-legacy3")["request_hash"] == \
        legacy_hash, "a taskId-mismatched re-send rewrote the stored fingerprint"


def t_crash_recovery_rejects_different_task_id():
    # 0.1.0-alpha.11, the recovery side of the same rule: with the
    # message index lost, the history cross-check enforces the
    # taskId component of the identity as well. A re-send whose
    # messageId, role and parts all match the committed history
    # entry but that names a DIFFERENT taskId than the committed
    # task's id is not that task's message: it is refused -32602,
    # the handler does not run, and no index entry is written from
    # the unverified match. (A re-send naming NO taskId is judged
    # on content alone and still recovers — see the crash-recovery
    # tests above, whose re-sends name none.)
    calls = {"n": 0}

    def handler(msg):
        calls["n"] += 1
        return "executed"

    a, b = fresh_pair(handler=handler)
    committed = {"id": "committed-taskid", "contextId": "ctx-t6",
                 "status": {"state": "TASK_STATE_COMPLETED",
                            "timestamp": datetime.now(timezone.utc).isoformat()},
                 "history": [{"messageId": "m-t6", "role": "ROLE_USER",
                              "parts": [{"text": "the ask"}]}]}
    b.ledger.put_task(committed, peer="alice")
    req = {"message": {"messageId": "m-t6", "role": "ROLE_USER",
                       "taskId": "another-task",
                       "contextId": "ctx-t6",
                       "parts": [{"text": "the ask"}]}}
    block = signed_block(a, "SendMessage", nonce="n-t6-1", request=req)
    reply = b.receive(envelope.build_subject("SendMessage", "another-task",
                                             "ctx-t6"),
                      envelope.build_body("x", block))
    assert reply and "#op:Error" in reply[0], reply
    assert a.receive(*reply) is None
    assert a.last_error["code"] == -32602
    assert calls["n"] == 0, "handler ran on a taskId-mismatched recovery match"
    assert b.ledger.get_message("alice", "m-t6") is None, \
        "an index entry was written from the unverified match"


def t_version_compatibility_matrix():
    # 0.1.0-alpha.12 (D): version acceptance is the compatibility rule
    # of SPEC Section 12, implemented by envelope.versions_compatible
    # and applied to the block version and the subject marker alike.
    # While either side is a pre-release only an exact match counts —
    # so for THIS beta the rule is in practice exact matching — but
    # the released-version cases are pinned here against a
    # hypothetical non-pre-release own version.
    from a2a_mail.envelope import versions_compatible as vc
    # Same version, either stage.
    assert vc("0.1.0-alpha.12", "0.1.0-alpha.12")
    assert vc("0.1.0", "0.1.0")
    # 0.x released: same major.minor is mutually acceptable.
    assert vc("0.1.0", "0.1.3") and vc("0.1.3", "0.1.0")
    assert not vc("0.1.0", "0.2.0")
    assert not vc("0.1.9", "0.2.0")
    # Pre-release on either side: exact match only.
    assert not vc("0.1.0-alpha.12", "0.1.0-alpha.13")
    assert not vc("0.1.0-alpha.13", "0.1.0-alpha.12")
    assert not vc("0.1.0", "0.1.0-alpha.12")
    assert not vc("0.1.0-alpha.12", "0.1.0")
    assert vc("1.0.0-rc.1", "1.0.0-rc.1")
    assert not vc("1.0.0-rc.1", "1.0.0-rc.2")
    assert not vc("1.0.0-rc.1", "1.0.0")
    # 1.0.0 and later, released: same major is mutually acceptable.
    assert vc("1.0.0", "1.2.3") and vc("1.2.3", "1.0.0")
    assert not vc("2.0.0", "1.0.0")
    assert not vc("1.0.0", "2.0.0")
    # Unparseable versions are never compatible.
    for bad in ("banana", "", "0.2", "0.1.0.1", "v0.1.0", None, 42):
        assert not vc(bad, "0.1.0-alpha.12"), bad
        assert not vc("0.1.0-alpha.12", bad), bad
    # Against this implementation's own (pre-release) version the
    # rule collapses to exact matching.
    assert vc(PROFILE_VERSION)
    assert not vc("0.1.0-alpha.11")
    assert not vc("0.1.0")


def t_incompatible_block_version_rejected():
    # 0.1.0-alpha.12 (D): a validly signed block whose version is not
    # compatible with the receiver's is rejected at the version step
    # (the rejection behaviour is the pre-existing one for an
    # unrecognised version; only the criterion changed). A subject
    # marker carrying an incompatible version is rejected even
    # earlier, at subject parsing.
    a, b = fresh_pair()
    req = {"message": {"messageId": "m-ver1", "role": "ROLE_USER",
                       "parts": [{"text": "hi"}]}}
    old = signed_block(a, "SendMessage", nonce="n-ver1", request=req)
    old["version"] = "0.1.0-alpha.11"
    del old["sig"]
    old["sig"] = crypto.sign(a.sign_priv, _canonical(old))
    expect_binding_error(b, envelope.build_subject("SendMessage"),
                         envelope.build_body("x", old),
                         "incompatible profile version")
    garbage = signed_block(a, "SendMessage", nonce="n-ver2", request=req)
    garbage["version"] = "banana"
    del garbage["sig"]
    garbage["sig"] = crypto.sign(a.sign_priv, _canonical(garbage))
    expect_binding_error(b, envelope.build_subject("SendMessage"),
                         envelope.build_body("x", garbage),
                         "incompatible profile version")
    s, body = a.compose_send_message("bob", "hi")
    old_subject = (f"#a2a:v0.1.0-alpha.11 #op:SendMessage "
                   f"#task:- #ctx:-")
    expect_binding_error(b, old_subject, body, "not an a2a-mail")


def t_sealed_subject_hides_task_and_context():
    # 0.1.0-alpha.12 (C): a sealed mail exposes neither the task id nor
    # the context id outside the seal — the subject tags are "-"
    # placeholders and the summary names neither id.
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "secret hello", seal=True,
                                     context_id="ctx-hidden-1")
    assert "#op:Sealed" in s and "#task:-" in s and "#ctx:-" in s, s
    assert "ctx-hidden-1" not in s and "ctx-hidden-1" not in body
    reply = b.receive(s, body)
    assert reply and "#op:Sealed" in reply[0]
    assert "#task:-" in reply[0] and "#ctx:-" in reply[0], reply[0]
    import json as _json
    inner = envelope.parse_body(reply[1])
    opened = _json.loads(crypto.unseal(a.box_priv, inner["sealed"]))
    task_id = opened["task"]["id"]
    # The ids exist only inside the seal: the reply's subject and the
    # whole reply body outside the ciphertext carry neither.
    assert task_id not in reply[0] and task_id not in reply[1]
    assert "ctx-hidden-1" not in reply[0] and "ctx-hidden-1" not in reply[1]
    # A sealed GetTask hides the queried task id the same way.
    s2, body2 = a.compose_get_task("bob", "task-hidden-1", seal=True)
    assert "#op:Sealed" in s2 and "#task:-" in s2 and "#ctx:-" in s2, s2
    assert "task-hidden-1" not in s2 and "task-hidden-1" not in body2


def t_sealed_receive_ignores_subject_task_ctx_tags():
    # 0.1.0-alpha.12 (C), the receiving half: for sealed mail only the
    # op tag binds the subject to the block. The task/ctx tags are
    # NOT checked — wrong values, or no tags at all, are accepted —
    # while every check on the unsealed block itself runs as usual.
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "secret hello", seal=True,
                                     context_id="ctx-hidden-2")
    bogus = envelope.build_subject("Sealed", "some-other-task",
                                   "some-other-ctx")
    reply = b.receive(bogus, body)
    assert reply and "#op:Sealed" in reply[0]
    s2, body2 = a.compose_send_message("bob", "secret again", seal=True)
    bare = f"#a2a:v{PROFILE_VERSION} #op:Sealed"
    reply2 = b.receive(bare, body2)
    assert reply2 and "#op:Sealed" in reply2[0]
    # The op tag still binds: a sealed body under a plain op tag is
    # rejected, exactly as before.
    expect_binding_error(b, envelope.build_subject("SendMessage"), body2,
                         "does not match")
    # And plain (unsealed) mail keeps the full tag check.
    s3, body3 = a.compose_send_message("bob", "plain hello",
                                       context_id="ctx-plain-1")
    expect_binding_error(
        b, envelope.build_subject("SendMessage", "bogus-task", "ctx-plain-1"),
        body3, "does not match")


_CONCURRENT_CHILD = r'''
import json, sys
m = json.load(open(sys.argv[1]))
sys.path.insert(0, m["src"])
from a2a_mail import MailAgent, Ledger

def handler(msg):
    with open(m["counter"], "a") as f:
        f.write("x\n")
    return "done"

agent = MailAgent("bob", m["b_sign"][0], m["b_sign"][1],
                  m["b_box"][0], m["b_box"][1],
                  peers={"alice": {"verify": m["a_verify"],
                                   "box": m["a_box_pub"]}},
                  ledger=Ledger(m["ledger"]), handler=handler)
try:
    reply = agent.receive(m["subject"], m["body"])
except Exception as e:
    print("error", type(e).__name__, e)
    sys.exit(1)
print("replied" if reply else "ignored")
'''

_CRASH_CHILD = r'''
import os, signal, sys
sys.path.insert(0, sys.argv[1])
from a2a_mail import Ledger
led = Ledger(sys.argv[2])
conn = led._connect()
conn.execute("BEGIN IMMEDIATE")
conn.execute(
    "INSERT INTO processed (peer, nonce, entry_json, at)"
    " VALUES ('alice', 'uncommitted-nonce', '{}',"
    " '2026-01-01T00:00:00+00:00')")
os.kill(os.getpid(), signal.SIGKILL)
'''


def t_sqlite_migration_nested_stamped_keeps_backup():
    # 0.1.0-alpha.13: a JSON-era ledger in the stamped nested layout
    # (format 2) is imported into the SQLite store on first open.
    # The original JSON file is kept as "<path>.pre-sqlite.bak",
    # the path itself becomes a database, and a second open does
    # not migrate again.
    import json as _json
    from a2a_mail import Ledger
    path = os.path.join(tempfile.mkdtemp(prefix="a2a-mail-test-"), "ledger.json")
    now = datetime.now(timezone.utc).isoformat()
    task = {"id": "t-nest", "contextId": "ctx-nest",
            "status": {"state": "TASK_STATE_COMPLETED", "timestamp": now},
            "history": [{"messageId": "m-nest", "role": "ROLE_USER",
                         "parts": [{"text": "hi"}]}]}
    nested = {"format": 2,
              "tasks": {"alice": {"t-nest": task}},
              "task_times": {"alice": {"t-nest": now}},
              "processed": {"alice": {"n-nest": {"note": "SendMessage",
                                                 "at": now}}},
              "messages": {"alice": {"m-nest": {"task_id": "t-nest",
                                                "context_id": "ctx-nest",
                                                "request_hash": "h-nest",
                                                "at": now}}},
              "outgoing": {"bob": {"m-out": {"task_id": None,
                                                "context_id": "ctx-nest",
                                                "at": now}}}}
    with open(path, "w", encoding="utf-8") as f:
        _json.dump(nested, f)
    led = Ledger(path)
    # everything is readable through the API, in its own peer scope
    assert led.get_task("t-nest", peer="alice")["id"] == "t-nest"
    assert led.get_task("t-nest", peer="bob") is None
    assert led.seen("alice", "n-nest")
    entry = led.get_message("alice", "m-nest")
    assert entry["task_id"] == "t-nest" and entry["request_hash"] == "h-nest"
    assert led.get_outgoing("bob", "m-out")["context_id"] == "ctx-nest"
    assert led.find_task_by_message("alice", "m-nest")["id"] == "t-nest"
    # the path is a database now, and the JSON original is the backup
    with open(path, "rb") as f:
        assert f.read(16) == b"SQLite format 3\x00"
    backup = path + ".pre-sqlite.bak"
    with open(backup, encoding="utf-8") as f:
        assert _json.load(f) == nested
    # a second open migrates nothing and creates no further backup
    led2 = Ledger(path)
    assert led2.get_task("t-nest", peer="alice") is not None
    assert not os.path.exists(backup + ".1")
    with open(backup, encoding="utf-8") as f:
        assert _json.load(f) == nested


def t_concurrent_receive_no_double_execution():
    # 0.1.0-alpha.13: several PROCESSES receive the same mail against
    # one ledger file. The nonce claim is a single BEGIN IMMEDIATE
    # transaction, so exactly one process dispatches the message:
    # the handler runs once, one reply is produced, and the other
    # receivers ignore the mail as a duplicate.
    import json as _json
    import subprocess
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    a_sign = crypto.generate_signing_key()
    a_box = crypto.generate_box_key()
    b_sign = crypto.generate_signing_key()
    b_box = crypto.generate_box_key()
    a = MailAgent("alice", a_sign[0], a_sign[1], a_box[0], a_box[1],
                  peers={"bob": {"verify": b_sign[1], "box": b_box[1]}},
                  ledger=Ledger(os.path.join(tmp, "alice-ledger.db")))
    subject, body = a.compose_send_message("bob", "concurrent hello")
    material = {"src": os.path.abspath(
                    os.path.join(os.path.dirname(__file__), "..", "src")),
                "b_sign": b_sign, "b_box": b_box,
                "a_verify": a_sign[1], "a_box_pub": a_box[1],
                "ledger": os.path.join(tmp, "bob-ledger.db"),
                "counter": os.path.join(tmp, "count.txt"),
                "subject": subject, "body": body}
    with open(os.path.join(tmp, "material.json"), "w") as f:
        _json.dump(material, f)
    child = os.path.join(tmp, "child.py")
    with open(child, "w") as f:
        f.write(_CONCURRENT_CHILD)
    procs = [subprocess.Popen(
                 [sys.executable, child, os.path.join(tmp, "material.json")],
                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             for _ in range(4)]
    results = [p.communicate(timeout=180) for p in procs]
    for out, err in results:
        assert "error" not in out, (out, err)
    replies = sum(1 for out, _ in results if out.strip() == "replied")
    assert replies == 1, results  # exactly one process dispatched it
    with open(os.path.join(tmp, "count.txt")) as f:
        assert len(f.read().splitlines()) == 1  # handler ran exactly once
    led = Ledger(os.path.join(tmp, "bob-ledger.db"))
    assert len(led.data["tasks"].get("alice", {})) == 1


def t_ledger_crash_mid_transaction():
    # 0.1.0-alpha.13: a process killed in the middle of a ledger
    # transaction leaves the database intact: committed work
    # survives, the uncommitted transaction is rolled back, and the
    # store keeps working afterwards.
    import sqlite3
    import subprocess
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    path = os.path.join(tmp, "ledger.db")
    led = Ledger(path)
    assert led.claim_processed("alice", "committed-nonce", "SendMessage")
    child = os.path.join(tmp, "crash_child.py")
    with open(child, "w") as f:
        f.write(_CRASH_CHILD)
    src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
    proc = subprocess.run([sys.executable, child, src, path],
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode != 0  # it killed itself mid-transaction
    led2 = Ledger(path)
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    conn.close()
    assert led2.seen("alice", "committed-nonce")  # committed work survives
    assert not led2.seen("alice", "uncommitted-nonce")  # killed txn rolled back
    # and the store is fully usable afterwards
    assert led2.claim_processed("alice", "uncommitted-nonce", "SendMessage")


def t_version_leading_zeros_rejected():
    # 0.1.0-alpha.13: version parsing follows SemVer — a numeric
    # component with a leading zero is not a version at all, not a
    # spelling of the version without the zero. "00.1.0-alpha.13"
    # never parses, is never compatible (not even with itself), and
    # a validly signed block or a subject marker carrying it is
    # rejected like any other unparseable version.
    from a2a_mail.envelope import parse_version, versions_compatible as vc
    for bad in ("00.1.0", "0.01.0", "0.1.00", "00.1.0-alpha.13",
                "0.1.0-alpha.013", "0.1.0-alpha.00", "0.1.0-01"):
        assert parse_version(bad) is None, bad
        assert not vc(bad, PROFILE_VERSION), bad
        assert not vc(bad, bad), bad
    # a single zero is a perfectly good numeric identifier
    assert parse_version("0.1.0-0") == (0, 1, 0, "0")
    assert parse_version("0.1.0-alpha.12") == (0, 1, 0, "alpha.12")
    assert parse_version(PROFILE_VERSION) is not None
    # block level: a validly signed block whose version is the
    # leading-zero spelling of this very version is rejected
    a, b = fresh_pair()
    req = {"message": {"messageId": "m-lz", "role": "ROLE_USER",
                       "parts": [{"text": "hi"}]}}
    block = signed_block(a, "SendMessage", nonce="n-lz", request=req)
    block["version"] = "0" + PROFILE_VERSION
    del block["sig"]
    block["sig"] = crypto.sign(a.sign_priv, _canonical(block))
    expect_binding_error(b, envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block),
                         "incompatible profile version")
    # subject level: the version marker is refused outright
    try:
        envelope.parse_subject(
            f"#a2a:v0{PROFILE_VERSION} #op:SendMessage #task:- #ctx:-")
        raise AssertionError("leading-zero subject marker accepted")
    except ValueError:
        pass


# ---------- 0.1.0-alpha.14: key rotation (A) ----------

def _make_keyset(kid):
    return {"kid": kid, "sign": crypto.generate_signing_key(),
            "box": crypto.generate_box_key()}


def _pub_entry(sets, current_kid=None):
    """A peer registry entry holding the given key sets (the set
    named by current_kid, if any, is the sealing target)."""
    return {"keys": [
        {"kid": s["kid"], "verify": s["sign"][1], "box": s["box"][1],
         **({"current": True} if s["kid"] == current_kid else {})}
        for s in sets]}


def _agent_with_keyset(agent_id, keyset, peer_id, peer_entry, tmp,
                       handler=None, retired_box=None):
    """An agent whose own key set is `keyset` (it signs and seals
    under keyset's kid, and still opens mail sealed to the retired
    box keys in retired_box, {kid: box_private})."""
    return MailAgent(
        agent_id, keyset["sign"][0], keyset["sign"][1],
        keyset["box"][0], keyset["box"][1],
        peers={peer_id: peer_entry},
        ledger=Ledger(os.path.join(
            tmp, f"{agent_id}-{keyset['kid']}.db")),
        sign_kid=keyset["kid"], box_kid=keyset["kid"],
        box_keys=retired_box or {},
        **({"handler": handler} if handler else {}))


def t_key_rotation_both_keysets_verify():
    # (A): a peer holding two key sets verifies blocks signed with
    # EITHER set; the block names the set it used in the signed kid
    # field, and the signature must match THAT set's key — naming
    # one set while signing with the other fails verification.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    ck1, ck2 = _make_keyset("alice-k1"), _make_keyset("alice-k2")
    pk = _make_keyset("bob-k1")
    bob = _agent_with_keyset(
        "bob", pk, "alice", _pub_entry([ck1, ck2], "alice-k2"), tmp)
    alice2 = _agent_with_keyset("alice", ck2, "bob", _pub_entry([pk]), tmp)
    alice1 = _agent_with_keyset("alice", ck1, "bob", _pub_entry([pk]), tmp)
    s, body = alice2.compose_send_message("bob", "from the new key")
    assert envelope.parse_body(body)["kid"] == "alice-k2"
    reply = bob.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]
    s, body = alice1.compose_send_message("bob", "from the old key")
    assert envelope.parse_body(body)["kid"] == "alice-k1"
    reply = bob.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]
    req = {"message": {"messageId": "m-kid-swap", "role": "ROLE_USER",
                       "parts": [{"text": "hi"}]}}
    block = signed_block(alice1, "SendMessage", kid="alice-k2",
                         nonce="n-kid-swap", request=req)
    expect_binding_error(bob, envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block), "signature")


def t_unknown_kid_rejected():
    # (A): a block naming a key id the receiver does not hold for
    # that peer is rejected, executes nothing and spends no nonce.
    # A block with NO kid is likewise refused when every registered
    # set of the peer carries an id.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    ck1, pk = _make_keyset("alice-k1"), _make_keyset("bob-k1")
    calls = {"n": 0}

    def counting(msg):
        calls["n"] += 1
        return "done"

    bob = _agent_with_keyset("bob", pk, "alice", _pub_entry([ck1]),
                                tmp, handler=counting)
    alice = _agent_with_keyset("alice", ck1, "bob", _pub_entry([pk]), tmp)
    req = {"message": {"messageId": "m-kid", "role": "ROLE_USER",
                       "parts": [{"text": "hi"}]}}
    block = signed_block(alice, "SendMessage", kid="alice-k9",
                         nonce="n-unknown-kid", request=req)
    expect_binding_error(bob, envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block), "unknown key id")
    block = signed_block(alice, "SendMessage", nonce="n-missing-kid",
                         request=req)
    expect_binding_error(bob, envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block), "no key id")
    assert calls["n"] == 0
    assert not bob.ledger.seen("alice", "n-unknown-kid")
    assert bob.ledger.data["tasks"].get("alice", {}) == {}


def t_revoked_key_rejected():
    # (A): a key set marked revoked verifies NOTHING — even with a
    # valid signature and a sentAt inside its validity window.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    ck1, ck2 = _make_keyset("alice-k1"), _make_keyset("alice-k2")
    pk = _make_keyset("bob-k1")
    now = datetime.now(timezone.utc)
    entry = {"keys": [
        {"kid": "alice-k1", "verify": ck1["sign"][1], "box": ck1["box"][1],
         "not_before": (now - timedelta(days=1)).isoformat(),
         "not_after": (now + timedelta(days=1)).isoformat(),
         "revoked": True},
        {"kid": "alice-k2", "verify": ck2["sign"][1], "box": ck2["box"][1]}]}
    bob = _agent_with_keyset("bob", pk, "alice", entry, tmp)
    alice1 = _agent_with_keyset("alice", ck1, "bob", _pub_entry([pk]), tmp)
    s, body = alice1.compose_send_message("bob", "signed while revoked")
    expect_binding_error(bob, s, body, "revoked")
    assert bob.ledger.data["tasks"].get("alice", {}) == {}


def t_key_validity_window():
    # (A): the signing set's validity window is judged at the
    # block's signed sentAt: a block signed after the window closed
    # or before it opened is rejected; one signed inside it is
    # accepted.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    ck1, ck2 = _make_keyset("alice-k1"), _make_keyset("alice-k2")
    pk = _make_keyset("bob-k1")
    now = datetime.now(timezone.utc)
    entry = {"keys": [
        {"kid": "alice-k1", "verify": ck1["sign"][1], "box": ck1["box"][1],
         "not_after": (now - timedelta(days=1)).isoformat()},
        {"kid": "alice-k2", "verify": ck2["sign"][1], "box": ck2["box"][1],
         "not_before": (now + timedelta(days=1)).isoformat()}]}
    bob = _agent_with_keyset("bob", pk, "alice", entry, tmp)
    alice1 = _agent_with_keyset("alice", ck1, "bob", _pub_entry([pk]), tmp)
    alice2 = _agent_with_keyset("alice", ck2, "bob", _pub_entry([pk]), tmp)
    s, body = alice1.compose_send_message("bob", "after the window")
    expect_binding_error(bob, s, body, "validity window")
    s, body = alice2.compose_send_message("bob", "before the window")
    expect_binding_error(bob, s, body, "validity window")
    bob.peers["alice"] = {"keys": [
        {"kid": "alice-k1", "verify": ck1["sign"][1], "box": ck1["box"][1],
         "not_before": (now - timedelta(hours=1)).isoformat(),
         "not_after": (now + timedelta(hours=1)).isoformat()}]}
    s, body = alice1.compose_send_message("bob", "inside the window")
    reply = bob.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]


def t_sealed_kid_selects_box_key():
    # (A): sealing names the recipient's box key set in the sealed
    # form's outer kid. The recipient opens mail sealed to its
    # current set with its current box key, and mail sealed to a
    # retired set with the retired private key it still holds; a
    # sealed mail naming a key id the recipient does not hold is
    # refused before any decryption.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    ck1, ck2 = _make_keyset("alice-k1"), _make_keyset("alice-k2")
    pk = _make_keyset("bob-k1")
    alice = _agent_with_keyset(
        "alice", ck2, "bob", _pub_entry([pk]), tmp,
        retired_box={"alice-k1": ck1["box"][0]})
    bob = _agent_with_keyset(
        "bob", pk, "alice", _pub_entry([ck1, ck2], "alice-k2"), tmp)
    s, body = bob.compose_send_message("alice", "sealed to the new key",
                                          seal=True)
    assert envelope.parse_body(body)["kid"] == "alice-k2"
    assert alice.receive(s, body) is not None
    bob.peers["alice"] = _pub_entry([ck1, ck2], "alice-k1")
    s, body = bob.compose_send_message("alice", "sealed to the old key",
                                          seal=True)
    assert envelope.parse_body(body)["kid"] == "alice-k1"
    assert alice.receive(s, body) is not None
    s, body = bob.compose_send_message("alice", "sealed to a stranger",
                                          seal=True)
    block = envelope.parse_body(body)
    block["kid"] = "alice-k9"
    expect_binding_error(alice, s, envelope.build_body("sealed", block),
                         "unknown key id")


# ---------- 0.1.0-alpha.14: the two alpha.13 re-verification fixes ----------

def t_receive_single_transaction_rolls_back():
    # Fix (medium): one receive is ONE ledger transaction (SPEC
    # Section 9). A failure AFTER the task write but before the
    # receive commits — simulated by making record_message raise —
    # leaves NOTHING behind: no nonce claim, no task, no message
    # index entry. The same mail can then be delivered again and
    # succeeds. (Before alpha.14 the task commit and the claim
    # survived such a failure, each in its own transaction.)
    a, b = fresh_pair()
    s, body = a.compose_send_message("bob", "atomic hello")
    nonce = envelope.parse_body(body)["nonce"]
    original = Ledger.record_message

    def boom(self, *args, **kwargs):
        raise RuntimeError("simulated failure before the receive commits")

    Ledger.record_message = boom
    try:
        expect_binding_error(b, s, body)
    finally:
        Ledger.record_message = original
    assert not b.ledger.seen("alice", nonce)
    assert b.ledger.data["tasks"].get("alice", {}) == {}
    assert b.ledger.data["messages"].get("alice", {}) == {}
    reply = b.receive(s, body)
    assert reply and "#op:TaskResult" in reply[0]


_MIGRATION_CRASH_CHILD = r'''
import os, signal, sys
sys.path.insert(0, sys.argv[1])
from a2a_mail import Ledger

def die(self, conn, data):
    os.kill(os.getpid(), signal.SIGKILL)

Ledger._import_json = die
Ledger(sys.argv[2])
'''


def t_sqlite_migration_crash_retries():
    # Fix (low): the JSON -> SQLite migration builds the database
    # at a temp path — schema and import in ONE transaction — and
    # swaps it into place only once complete. A process killed in
    # the middle of the import leaves the JSON original untouched,
    # and the next open redoes the migration and completes it. The
    # other crash window — original already renamed to the backup,
    # finished database still at the temp path — is healed by
    # promoting the temp database instead of starting empty.
    import json as _json
    import subprocess
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    path = os.path.join(tmp, "ledger.json")
    now = datetime.now(timezone.utc).isoformat()
    task = {"id": "t-nest", "contextId": "ctx-nest",
            "status": {"state": "TASK_STATE_COMPLETED", "timestamp": now},
            "history": [{"messageId": "m-nest", "role": "ROLE_USER",
                         "parts": [{"text": "hi"}]}]}
    nested = {"format": 2,
              "tasks": {"alice": {"t-nest": task}},
              "task_times": {"alice": {"t-nest": now}},
              "processed": {"alice": {"n-nest": {"note": "SendMessage",
                                                 "at": now}}},
              "messages": {}, "outgoing": {}}
    with open(path, "w", encoding="utf-8") as f:
        _json.dump(nested, f)
    child = os.path.join(tmp, "migration_crash_child.py")
    with open(child, "w") as f:
        f.write(_MIGRATION_CRASH_CHILD)
    src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
    proc = subprocess.run([sys.executable, child, src, path],
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode != 0  # killed in the middle of the import
    # the JSON original is still in place, exactly as written
    with open(path, encoding="utf-8") as f:
        assert _json.load(f) == nested
    # the next open redoes the migration and completes it
    led = Ledger(path)
    assert led.get_task("t-nest", peer="alice")["id"] == "t-nest"
    assert led.seen("alice", "n-nest")
    with open(path, "rb") as f:
        assert f.read(16) == b"SQLite format 3\x00"
    with open(path + ".pre-sqlite.bak", encoding="utf-8") as f:
        assert _json.load(f) == nested
    assert not os.path.exists(path + ".migrate-tmp")
    # second window: craft the state a crash between the two
    # renames leaves — no file at the ledger path, the finished
    # database at the temp path, the original at the backup.
    tmp2 = tempfile.mkdtemp(prefix="a2a-mail-test-")
    src_path = os.path.join(tmp2, "src.json")
    with open(src_path, "w", encoding="utf-8") as f:
        _json.dump(nested, f)
    Ledger(src_path)  # a completed migration to cannibalise
    path2 = os.path.join(tmp2, "ledger.json")
    os.replace(src_path, path2 + ".migrate-tmp")
    os.replace(src_path + ".pre-sqlite.bak", path2 + ".pre-sqlite.bak")
    led2 = Ledger(path2)
    assert led2.get_task("t-nest", peer="alice")["id"] == "t-nest"
    assert led2.seen("alice", "n-nest")
    with open(path2, "rb") as f:
        assert f.read(16) == b"SQLite format 3\x00"
    assert not os.path.exists(path2 + ".migrate-tmp")


# ---------- 0.1.0-alpha.15: the alpha.14 re-verification findings ----------

def t_revoked_kidless_keyset_rejected():
    # Finding 1 (medium): revocation applies to the kid-less set too.
    # SPEC Section 6 says a revoked set verifies NOTHING, but the
    # kid-less branch of key-set selection returned the set without
    # looking at the flag, so a legacy-shape registration
    # {"verify", "box", "revoked": true} still verified kid-less
    # blocks (Bob's alpha.14 re-verification, confirmed in a temp
    # directory). The flag is now honoured on that branch as well.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    a_sign, a_box = crypto.generate_signing_key(), crypto.generate_box_key()
    b_sign, b_box = crypto.generate_signing_key(), crypto.generate_box_key()
    a = MailAgent("alice", a_sign[0], a_sign[1], a_box[0], a_box[1],
                  peers={"bob": {"verify": b_sign[1], "box": b_box[1]}},
                  ledger=Ledger(os.path.join(tmp, "alice.db")))
    b = MailAgent("bob", b_sign[0], b_sign[1], b_box[0], b_box[1],
                  peers={"alice": {"verify": a_sign[1], "box": a_box[1],
                                   "revoked": True}},
                  ledger=Ledger(os.path.join(tmp, "bob.db")))
    s, body = a.compose_send_message("bob", "signed by a revoked key")
    assert "kid" not in envelope.parse_body(body)  # a kid-less block
    expect_binding_error(b, s, body, "revoked")
    assert b.ledger.data["tasks"].get("alice", {}) == {}


def t_keyset_registration_type_checks():
    # Finding 5 (low): registry flags are configuration, read once
    # at load, and must be what they claim to be. `current` and
    # `revoked` accept only actual booleans — a string "false" is
    # truthy in Python and silently selected the set for sealing
    # (Bob's alpha.14 re-verification) — and a window whose
    # not_before is after its not_after is rejected at load with a
    # clear reason instead of rejecting every mail as "not yet
    # valid" at receive time.
    from a2a_mail.binding import _peer_keysets
    sign, box = crypto.generate_signing_key(), crypto.generate_box_key()
    good = {"verify": sign[1], "box": box[1],
            "revoked": False, "current": True}
    assert len(_peer_keysets(good, "alice")) == 1

    def rejected(entry, needle):
        try:
            _peer_keysets(entry, "alice")
        except BindingError as e:
            assert needle in str(e), (needle, e)
            return
        raise AssertionError(f"registration accepted: {entry!r}")

    rejected({"verify": sign[1], "box": box[1], "current": "false"},
             "current")
    rejected({"keys": [{"kid": "k1", "verify": sign[1], "box": box[1],
                        "revoked": "yes"}]}, "revoked")
    rejected({"keys": [{"kid": "k1", "verify": sign[1], "box": box[1],
                        "not_before": "2027-01-01T00:00:00+00:00",
                        "not_after": "2026-01-01T00:00:00+00:00"}]},
             "not_before")


_FIRST_OPEN_CHILD = r'''
import os, sys, time
sys.path.insert(0, sys.argv[1])
from a2a_mail import Ledger
go = sys.argv[3]
while not os.path.exists(go):
    time.sleep(0.005)
led = Ledger(sys.argv[2])
task = led.get_task("t-nest", peer="alice")
assert task is not None and task["id"] == "t-nest"
assert led.seen("alice", "n-nest")
print("ok")
'''


def t_concurrent_first_open_migration_keeps_ledger():
    # Finding 2 (medium): several processes opening a JSON-era ledger
    # for the first time AT THE SAME MOMENT must not race the
    # migration: before alpha.15 the loser of the swap renamed the
    # winner's finished database to the backup name, leaving the
    # ledger missing or an empty SQLite file (Bob's alpha.14
    # re-verification: 36 of 40 two-process trials). Store setup
    # now runs under an flock on "<path>.lock" and the state is
    # judged only once the lock is held, so exactly one process
    # migrates and the rest find the finished database.
    import json as _json
    import subprocess
    import time as _time
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    path = os.path.join(tmp, "ledger.json")
    now = datetime.now(timezone.utc).isoformat()
    task = {"id": "t-nest", "contextId": "ctx-nest",
            "status": {"state": "TASK_STATE_COMPLETED", "timestamp": now},
            "history": [{"messageId": "m-nest", "role": "ROLE_USER",
                         "parts": [{"text": "hi"}]}]}
    nested = {"format": 2,
              "tasks": {"alice": {"t-nest": task}},
              "task_times": {"alice": {"t-nest": now}},
              "processed": {"alice": {"n-nest": {"note": "SendMessage",
                                                 "at": now}}},
              "messages": {}, "outgoing": {}}
    with open(path, "w", encoding="utf-8") as f:
        _json.dump(nested, f)
    child = os.path.join(tmp, "first_open_child.py")
    with open(child, "w") as f:
        f.write(_FIRST_OPEN_CHILD)
    src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
    go = os.path.join(tmp, "go")
    procs = [subprocess.Popen(
                 [sys.executable, child, src, path, go],
                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             for _ in range(6)]
    _time.sleep(2)  # let every child reach the barrier
    with open(go, "w") as f:
        f.write("go")
    results = [p.communicate(timeout=180) for p in procs]
    for out, err in results:
        assert out.strip() == "ok", (out, err)
    # the ledger survived the simultaneous first open, intact
    led = Ledger(path)
    assert led.get_task("t-nest", peer="alice")["id"] == "t-nest"
    assert led.seen("alice", "n-nest")
    with open(path, "rb") as f:
        assert f.read(16) == b"SQLite format 3\x00"
    with open(path + ".pre-sqlite.bak", encoding="utf-8") as f:
        assert _json.load(f) == nested
    assert not os.path.exists(path + ".pre-sqlite.bak.1")
    assert not os.path.exists(path + ".migrate-tmp")


# ---------- 0.1.0-alpha.16: request policies (acceptedOutputModes, extensions) ----------

def t_accepted_output_modes():
    # alpha.16 (1): configuration.acceptedOutputModes is honoured.
    # A list naming "text/plain" (the one mode this profile can
    # produce) — alone or among others — and an absent or empty
    # list are processed normally. A list naming ONLY modes the
    # profile cannot produce is answered ContentTypeNotSupportedError
    # (-32005, not -32004: the operation is supported, the requested
    # output content types are what cannot be met).
    # beta.0 (N1): the refusal now spends the nonce only — no task,
    # no message index — so a re-delivery of the same mail is
    # silently ignored (a spent nonce makes it a replay), while a
    # re-send under a fresh nonce is refused identically.
    calls = {"n": 0}

    def counting(msg):
        calls["n"] += 1
        return "done"

    a, b = fresh_pair(handler=counting)

    def send(mid, nonce, config_marker):
        req = {"message": {"messageId": mid, "role": "ROLE_USER",
                           "parts": [{"text": "hi"}]}}
        if config_marker is not None:
            req["configuration"] = {"acceptedOutputModes": config_marker}
        block = signed_block(a, "SendMessage", nonce=nonce, request=req)
        return b.receive(envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block))

    r = send("m-modes-ok", "n-modes-ok", ["text/plain"])
    assert r and "#op:TaskResult" in r[0]
    r = send("m-modes-mixed", "n-modes-mixed", ["application/json", "text/plain"])
    assert r and "#op:TaskResult" in r[0]
    r = send("m-modes-empty", "n-modes-empty", [])
    assert r and "#op:TaskResult" in r[0]
    r = send("m-modes-absent", "n-modes-absent", None)
    assert r and "#op:TaskResult" in r[0]
    assert calls["n"] == 4

    r = send("m-modes-refused", "n-modes-refused", ["application/json"])
    assert r and "#op:Error" in r[0]
    assert a.receive(*r) is None
    assert a.last_error["code"] == -32005, a.last_error
    assert a.last_error["message"] == "ContentTypeNotSupportedError"
    assert calls["n"] == 4  # the handler never ran for the refusal
    assert b.ledger.find_task_by_message("alice", "m-modes-refused") is None
    # the nonce WAS spent (beta.0, N1): the same mail is now
    # silently ignored as a replay, not refused again
    r2 = send("m-modes-refused", "n-modes-refused", ["application/json"])
    assert r2 is None
    assert calls["n"] == 4
    # a re-send under a fresh nonce is refused identically
    r3 = send("m-modes-refused", "n-modes-refused-2", ["application/json"])
    assert r3 and "#op:Error" in r3[0]
    assert a.receive(*r3) is None
    assert a.last_error["code"] == -32005, a.last_error
    assert calls["n"] == 4


def t_required_extension_support():
    # alpha.16 (2): ExtensionSupportRequiredError (-32008). The
    # agent's extension registry is the local stand-in for the
    # agent card: an extension the registry marks required MUST be
    # declared in the message's extensions (the mail carrier of
    # the A2A-Extensions service parameter), else the request is
    # answered -32008. Declared extensions the agent does not
    # support are ignored (A2A's rule), and with the default
    # (empty) registry nothing changes. beta.0 (N1): the refusal
    # spends the nonce only, so a re-delivery is silently ignored
    # and a fresh-nonce re-send is refused identically.
    EXT = "https://example.com/extensions/echo-metadata/v1"
    calls = {"n": 0}

    def counting(msg):
        calls["n"] += 1
        return "done"

    a, b = fresh_pair(handler=counting)
    b.supported_extensions = (EXT,)
    b.required_extensions = (EXT,)

    def send(mid, nonce, extensions_marker):
        msg = {"messageId": mid, "role": "ROLE_USER", "parts": [{"text": "hi"}]}
        if extensions_marker is not None:
            msg["extensions"] = extensions_marker
        block = signed_block(a, "SendMessage", nonce=nonce,
                             request={"message": msg})
        return b.receive(envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block))

    r = send("m-ext-missing", "n-ext-missing", None)
    assert r and "#op:Error" in r[0]
    assert a.receive(*r) is None
    assert a.last_error["code"] == -32008, a.last_error
    assert a.last_error["message"] == "ExtensionSupportRequiredError"
    assert calls["n"] == 0
    assert b.ledger.find_task_by_message("alice", "m-ext-missing") is None
    # beta.0 (N1): the nonce was spent, so the same mail is now
    # silently ignored as a replay, not refused again
    r2 = send("m-ext-missing", "n-ext-missing", None)
    assert r2 is None
    assert calls["n"] == 0
    # a re-send under a fresh nonce is refused identically
    r3 = send("m-ext-missing", "n-ext-missing-2", None)
    assert r3 and "#op:Error" in r3[0]
    assert a.receive(*r3) is None
    assert a.last_error["code"] == -32008, a.last_error
    assert calls["n"] == 0

    r = send("m-ext-declared", "n-ext-declared", [EXT])
    assert r and "#op:TaskResult" in r[0]
    assert calls["n"] == 1

    # the default registry is empty: a request declaring an
    # extension the agent does not support is processed normally
    # (the declaration is ignored), and one declaring nothing is
    # unaffected
    a2, b2 = fresh_pair(handler=counting)
    block = signed_block(a2, "SendMessage", nonce="n-ext-unknown", request={
        "message": {"messageId": "m-ext-unknown", "role": "ROLE_USER",
                    "parts": [{"text": "hi"}],
                    "extensions": ["https://example.com/extensions/unknown/v9"]}})
    r = b2.receive(envelope.build_subject("SendMessage"),
                   envelope.build_body("x", block))
    assert r and "#op:TaskResult" in r[0]
    block = signed_block(a2, "SendMessage", nonce="n-ext-none", request={
        "message": {"messageId": "m-ext-none", "role": "ROLE_USER",
                    "parts": [{"text": "hi"}]}})
    r = b2.receive(envelope.build_subject("SendMessage"),
                   envelope.build_body("x", block))
    assert r and "#op:TaskResult" in r[0]

    # the registry itself is validated at construction: a required
    # extension the agent does not support can never be satisfied
    try:
        MailAgent("bad", a.sign_priv, a.sign_pub, a.box_priv, a.box_pub,
                  peers={}, ledger=a.ledger, required_extensions=(EXT,))
        raise AssertionError("required-without-supported accepted")
    except BindingError:
        pass


def t_policy_refusal_media_type_matching():
    # beta.0 (N2): acceptedOutputModes is matched on media types
    # after lowercasing and parameter stripping, with "*" as a
    # wildcard in either position — "*/*" and "text/*" both
    # satisfy text/plain, as does "Text/Plain" and "text/plain;
    # charset=utf-8". A bare type name ("text") is not a media
    # type (RFC 6838: type "/" subtype) and satisfies nothing, nor
    # do malformed entries ("text/", "*/plain" names no type this
    # profile produces) or modes of another type.
    calls = {"n": 0}

    def counting(msg):
        calls["n"] += 1
        return "done"

    a, b = fresh_pair(handler=counting)

    def send(mid, nonce, modes):
        req = {"message": {"messageId": mid, "role": "ROLE_USER",
                           "parts": [{"text": "hi"}]},
               "configuration": {"acceptedOutputModes": modes}}
        block = signed_block(a, "SendMessage", nonce=nonce, request=req)
        return b.receive(envelope.build_subject("SendMessage"),
                         envelope.build_body("x", block))

    accepted = [
        ("m-mt-star", "n-mt-star", ["*/*"]),
        ("m-mt-text-star", "n-mt-text-star", ["text/*"]),
        ("m-mt-case", "n-mt-case", ["Text/Plain"]),
        ("m-mt-params", "n-mt-params", ["text/plain; charset=utf-8"]),
        ("m-mt-mixed", "n-mt-mixed", ["application/json", "text/*"]),
        ("m-mt-star-params", "n-mt-star-params", ["*/*; q=0.9"]),
    ]
    for mid, nonce, modes in accepted:
        r = send(mid, nonce, modes)
        assert r and "#op:TaskResult" in r[0], (modes, r)
    assert calls["n"] == len(accepted)

    refused = [
        ("m-mt-bare", "n-mt-bare", ["text"]),
        ("m-mt-json", "n-mt-json", ["application/json"]),
        ("m-mt-html", "n-mt-html", ["text/html"]),
        ("m-mt-empty-sub", "n-mt-empty-sub", ["text/"]),
        ("m-mt-star-sub", "n-mt-star-sub", ["*/plain"]),
        ("m-mt-empty-str", "n-mt-empty-str", [""]),
    ]
    for mid, nonce, modes in refused:
        r = send(mid, nonce, modes)
        assert r and "#op:Error" in r[0], (modes, r)
        assert a.receive(*r) is None
        assert a.last_error["code"] == -32005, (modes, a.last_error)
    assert calls["n"] == len(accepted)  # no handler ran for refusals


def t_extension_registry_arguments():
    # beta.0 (N3): a bare string as a registry is rejected —
    # tuple("https://…") would silently split it into single
    # characters — for both registries, at construction. A
    # registry reassigned after construction is validated when
    # it is next read, so a bad reassignment cannot slip past
    # the required ⊆ supported check.
    EXT = "https://example.com/extensions/echo-metadata/v1"
    a, b = fresh_pair()
    for kwargs in ({"supported_extensions": EXT},
                   {"required_extensions": EXT},
                   {"supported_extensions": (EXT,),
                    "required_extensions": "https://example.com/x"}):
        try:
            MailAgent("bad", a.sign_priv, a.sign_pub, a.box_priv, a.box_pub,
                      peers={}, ledger=a.ledger, **kwargs)
            raise AssertionError(f"string registry accepted: {kwargs}")
        except BindingError:
            pass

    # a required extension reassigned in after construction,
    # without the matching support, is refused at the next use
    b.required_extensions = (EXT,)
    block = signed_block(a, "SendMessage", nonce="n-reg-reassigned",
                         request={"message": {"messageId": "m-reg-reassigned",
                                              "role": "ROLE_USER",
                                              "parts": [{"text": "hi"}]}})
    try:
        b.receive(envelope.build_subject("SendMessage"),
                  envelope.build_body("x", block))
        raise AssertionError("reassigned required-without-supported accepted")
    except BindingError:
        pass

    # a registry reassigned to a bare string is likewise refused
    # at the next use, not silently split into characters
    b.supported_extensions = EXT
    b.required_extensions = ()
    try:
        b.receive(envelope.build_subject("SendMessage"),
                  envelope.build_body("x", block))
        raise AssertionError("reassigned string registry accepted")
    except BindingError:
        pass

    # a valid reassignment still works: declare the extension
    # and the request is processed normally
    b.supported_extensions = (EXT,)
    b.required_extensions = (EXT,)
    block = signed_block(a, "SendMessage", nonce="n-reg-ok",
                         request={"message": {"messageId": "m-reg-ok",
                                              "role": "ROLE_USER",
                                              "parts": [{"text": "hi"}],
                                              "extensions": [EXT]}})
    r = b.receive(envelope.build_subject("SendMessage"),
                  envelope.build_body("x", block))
    assert r and "#op:TaskResult" in r[0]


# ---------- 0.1.0-beta.0: Bob's alpha.15 findings (validation timing,
# setup-lock bound, ledger file permissions) ----------

def t_peer_registry_validated_at_construction():
    # Finding 1 (low): the peer registry is validated when the
    # agent is CONSTRUCTED, not at first use of a peer's keys.
    # SPEC Section 6 and the changelog have always said a
    # malformed registration is refused "at load" (the alpha.15
    # type checks were specified that way), but the normalisation
    # only ran lazily, so a broken registry constructed silently
    # and the agent failed later, mid-conversation. Construction
    # now normalises every entry and refuses a bad one with a
    # BindingError naming the problem.
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    ledger = Ledger(os.path.join(tmp, "agent.db"))
    sign, box = crypto.generate_signing_key(), crypto.generate_box_key()
    own_sign, own_box = crypto.generate_signing_key(), crypto.generate_box_key()

    def construct(peers):
        return MailAgent("alice", own_sign[0], own_sign[1],
                         own_box[0], own_box[1],
                         peers=peers, ledger=ledger)

    # a sound registry — legacy shape and a multi-set one alike —
    # constructs as before
    construct({"bob": {"verify": sign[1], "box": box[1]}})
    construct({"bob": {
        "verify": sign[1], "box": box[1], "current": True,
        "keys": [{"kid": "next", "verify": sign[1], "box": box[1],
                  "not_before": "2026-01-01T00:00:00+00:00",
                  "not_after": "2027-01-01T00:00:00+00:00",
                  "revoked": False}]}})

    def refused(peers, needle):
        try:
            construct(peers)
        except BindingError as e:
            assert needle in str(e), (needle, e)
            return
        raise AssertionError(f"construction accepted: {peers!r}")

    # the alpha.15 type checks now bite at construction already
    refused({"bob": {"verify": sign[1], "box": box[1],
                        "current": "false"}}, "current")
    refused({"bob": {"keys": [{
        "kid": "k1", "verify": sign[1], "box": box[1],
        "not_before": "2027-01-01T00:00:00+00:00",
        "not_after": "2026-01-01T00:00:00+00:00"}]}}, "not_before")
    # and so do the structural rules
    refused({"bob": {"verify": sign[1]}}, "verify")
    refused({"bob": "not-an-object"}, "not an object")
    refused({"bob": {"keys": [
        {"kid": "dup", "verify": sign[1], "box": box[1]},
        {"kid": "dup", "verify": sign[1], "box": box[1]}]}}, "duplicate")
    refused(["bob"], "mapping")


def t_setup_lock_bounded_and_skippable():
    # Finding 2 (low): the store-setup flock had no bound on its
    # wait, and every open took it — while a long handler holds a
    # receive open in one process, ledger opens in others queue
    # behind each other without limit. Two changes: the wait is
    # bounded (SETUP_LOCK_TIMEOUT_SECONDS, the busy timeout's
    # span) and fails with a clear TimeoutError, and a store that
    # is already a finished database of the current format skips
    # the lock entirely — safe because a finished database only
    # reaches the ledger path as a complete, stamped whole.
    import fcntl
    import time as _time
    import a2a_mail.ledger as ledger_mod
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    path = os.path.join(tmp, "ledger.db")
    Ledger(path)  # a finished, stamped store

    lock_fd = os.open(path + ".lock", os.O_RDWR)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    try:
        # the finished store opens WITHOUT the setup lock, even
        # while another holder keeps it
        led = Ledger(path)
        assert led.get_task("nope", peer="alice") is None

        # an unfinished store (nothing at the path) has setup to
        # do, so it needs the lock — and now fails, bounded and
        # loudly, instead of waiting forever
        fresh = os.path.join(tmp, "fresh.db")
        fresh_fd = os.open(fresh + ".lock",
                           os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fresh_fd, fcntl.LOCK_EX)
        try:
            saved = ledger_mod.SETUP_LOCK_TIMEOUT_SECONDS
            ledger_mod.SETUP_LOCK_TIMEOUT_SECONDS = 2.0
            try:
                started = _time.monotonic()
                try:
                    Ledger(fresh)
                    raise AssertionError("setup waited past its bound")
                except TimeoutError as e:
                    assert "setup lock" in str(e), e
                elapsed = _time.monotonic() - started
                assert 1.5 <= elapsed < 20, elapsed
            finally:
                ledger_mod.SETUP_LOCK_TIMEOUT_SECONDS = saved
        finally:
            fcntl.flock(fresh_fd, fcntl.LOCK_UN)
            os.close(fresh_fd)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
    # and with the holder gone, the fresh store sets up normally
    Ledger(fresh)


def t_new_ledger_files_owner_only():
    # Finding 3 (info): a ledger created under a permissive umask
    # kept the umask's permissions (0644 in Bob's environment)
    # — the database and the ".lock" file alike. Files that store
    # setup CREATES are now owner-only (0600) whatever the umask;
    # files that already exist keep the permissions they have.
    import json as _json
    import stat
    tmp = tempfile.mkdtemp(prefix="a2a-mail-test-")
    old_umask = os.umask(0o022)
    try:
        path = os.path.join(tmp, "fresh.db")
        Ledger(path)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(path + ".lock").st_mode) == 0o600
        # an existing database is NOT re-permissioned on open
        os.chmod(path, 0o644)
        Ledger(path)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o644
        # a migrated ledger: the database built by the migration
        # and swapped into place is owner-only too, as is its lock
        jpath = os.path.join(tmp, "legacy.json")
        nested = {"format": 2, "tasks": {}, "task_times": {},
                  "processed": {}, "messages": {}, "outgoing": {}}
        with open(jpath, "w", encoding="utf-8") as f:
            _json.dump(nested, f)
        Ledger(jpath)
        assert stat.S_IMODE(os.stat(jpath).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(jpath + ".lock").st_mode) == 0o600
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    check("roundtrip SendMessage->TaskResult", t_roundtrip)
    check("tampered body rejected by signature", t_tamper_rejected)
    check("unknown signer rejected", t_unknown_signer)
    check("v0.3 dialect rejected by SDK parser", t_v03_dialect_rejected)
    check("missing messageId rejected by app check", t_missing_message_id_rejected)
    check("replay does not execute twice", t_replay_not_executed_twice)
    check("sealed payload roundtrip", t_sealed_roundtrip)
    check("GetTask unknown -> Error -32001", t_get_task_unknown)
    check("forwarded mail rejected by recipient binding", t_forwarded_to_wrong_recipient_rejected)
    check("missing/empty nonce rejected", t_missing_or_empty_nonce_rejected)
    check("malformed inputs raise only BindingError", t_malformed_inputs_raise_only_binding_error)
    check("delimiter strings inside text roundtrip", t_delimiters_inside_text_roundtrip)
    check("ledger scopes tasks per peer", t_ledger_peer_scoping)
    check("handler may return a non-terminal Task", t_handler_may_return_nonterminal_task)
    check("threading headers on compose and reply", t_threading_headers)
    check("nonce retention pruning", t_nonce_retention_pruning)
    check("client-chosen taskId -> TaskNotFoundError -32001", t_client_chosen_task_id_rejected)
    check("continuation of a known task", t_continuation_of_known_task)
    check("messageId idempotency across fresh nonce", t_message_id_idempotency)
    check("sealed subject mismatch rejected both ways", t_sealed_subject_mismatch_rejected)
    check("sentAt freshness window", t_sent_at_freshness_window)
    check("handler failure releases nonce, Error -32603", t_handler_failure_releases_nonce)
    check("terminal state not rolled back", t_terminal_state_not_rolled_back)
    check("unsupported known op -> -32004", t_unsupported_known_op)
    check("v0.3 op name -> MethodNotFoundError -32601", t_v03_op_name_method_not_found)
    check("unknown op -> MethodNotFoundError -32601", t_unknown_op_method_not_found)
    check("SendMessage historyLength trims reply, -32602 on invalid", t_send_message_history_length)
    check("compose APIs validate ids", t_compose_id_validation)
    check("ledger keys nested, no cross-peer collision", t_ledger_nested_keys_no_cross_peer_collision)
    check("messageId reuse with different request -> -32602", t_message_id_reuse_with_different_request_rejected)
    check("task history cap and task pruning", t_task_history_cap_and_task_pruning)
    check("handler existing_task passed by keyword name only", t_handler_existing_task_keyword_rule)
    check("handler UNSPECIFIED state treated as failure", t_handler_unspecified_state_is_failure)
    check("integer-versioned binding rejected", t_old_integer_binding_rejected)
    check("nonce claim is atomic check-and-set", t_nonce_claim_is_atomic_check_and_set)
    check("MIME multipart extraction and charset", t_mime_multipart_and_charset)
    check("size limits enforced", t_size_limits)
    check("JCS canonicalization and strict JSON parsing", t_jcs_canonicalization_and_strict_parsing)
    check("GetTask historyLength trimming and -32602", t_get_task_history_length)
    check("unsolicited TaskResult ignored", t_unsolicited_task_result_ignored)
    check("ledger peer argument is required", t_ledger_peer_is_required)
    check("returnImmediately never causes rejection", t_return_immediately_never_rejected)
    check("continuation merges history and artifacts", t_continuation_merges_history_and_artifacts)
    check("terminal task continuation -> -32004", t_terminal_task_continuation_rejected)
    check("compose message_id enables recovery re-send", t_compose_message_id_recovery)
    check("integer range +/-(2^53-1) enforced", t_integer_range_rejected)
    check("returned FAILED task is final, not re-executed", t_failed_task_result_is_final)
    check("subject task/ctx tags checked against block", t_subject_task_ctx_tags_checked)
    check("INPUT_REQUIRED task resumed by continuation", t_input_required_resume)
    check("AUTH_REQUIRED task resumed by continuation", t_auth_required_resume)
    check("crash recovery by messageId with fresh nonce", t_crash_recovery_semantics)
    check("MIME base64 CTE without charset", t_mime_base64_without_charset)
    check("compose id with trailing newline rejected", t_compose_id_trailing_newline_rejected)
    check("re-send differing only in configuration/metadata is same request", t_resend_differing_only_in_configuration_is_same_request)
    check("crash recovery verifies history content, no unverified index write", t_crash_recovery_verifies_history_content)
    check("INPUT_REQUIRED task survives retention and resumes", t_input_required_task_survives_retention_and_resumes)
    check("ledger format stamp migrates exactly once", t_ledger_format_stamp_migrates_once)
    check("TaskResult with UNSPECIFIED/missing state rejected", t_task_result_unspecified_state_rejected)
    check("binding identifier is the legacy tag URI form", t_binding_identifier_legacy_tag_form)
    check("crash recovery matches default-valued parts after normalization", t_crash_recovery_matches_default_valued_parts)
    check("stampless nested ledger is not migrated", t_ledger_nested_stampless_not_migrated)
    check("re-send with different role -> -32602", t_resend_with_different_role_rejected)
    check("receive-side id cap and historyLength int32 range", t_receive_id_length_and_history_length_range)
    check("re-send with default-valued parts is the same request", t_resend_with_default_valued_parts_is_same_request)
    check("crash recovery rejects a role mismatch", t_crash_recovery_rejects_role_mismatch)
    check("re-send with numeric role spelling is the same request", t_resend_with_numeric_role_is_same_request)
    check("crash recovery accepts a numeric role spelling", t_crash_recovery_accepts_numeric_role_spelling)
    check("re-send with a different contextId is the same request", t_resend_with_different_context_id_is_same_request)
    check("crash recovery with a different contextId answers the stored task", t_crash_recovery_with_different_context_id)
    check("legacy fingerprint entry heals on re-send via history cross-check", t_legacy_fingerprint_entry_heals_on_resend)
    check("legacy fingerprint entry with different content stays -32602", t_legacy_fingerprint_entry_with_different_content_still_rejected)
    check("legacy fingerprint entry with a different taskId stays -32602, no heal", t_legacy_fingerprint_entry_with_different_task_id_rejected)
    check("crash recovery rejects a different taskId", t_crash_recovery_rejects_different_task_id)
    check("version compatibility matrix (SPEC 12 rule)", t_version_compatibility_matrix)
    check("incompatible block version rejected", t_incompatible_block_version_rejected)
    check("sealed subject and summary hide task/context ids", t_sealed_subject_hides_task_and_context)
    check("sealed receive checks only the op subject tag", t_sealed_receive_ignores_subject_task_ctx_tags)
    check("SQLite migration of a stamped nested JSON ledger keeps the backup", t_sqlite_migration_nested_stamped_keeps_backup)
    check("concurrent receive across processes executes exactly once", t_concurrent_receive_no_double_execution)
    check("ledger survives a crash mid-transaction", t_ledger_crash_mid_transaction)
    check("leading-zero version numbers are rejected", t_version_leading_zeros_rejected)
    check("key rotation: both key sets of a peer verify, kid selects the key", t_key_rotation_both_keysets_verify)
    check("unknown or missing key id rejected, nothing executed", t_unknown_kid_rejected)
    check("revoked key set rejected even inside its window", t_revoked_key_rejected)
    check("key validity window judged at sentAt", t_key_validity_window)
    check("sealed kid selects the recipient's box key", t_sealed_kid_selects_box_key)
    check("one receive is one transaction: late failure rolls back everything", t_receive_single_transaction_rolls_back)
    check("interrupted JSON->SQLite migration is redone on next open", t_sqlite_migration_crash_retries)
    check("revoked kid-less key set verifies nothing", t_revoked_kidless_keyset_rejected)
    check("key set registration rejects non-boolean flags and empty windows", t_keyset_registration_type_checks)
    check("concurrent first open migrates exactly once, ledger intact", t_concurrent_first_open_migration_keeps_ledger)
    check("acceptedOutputModes honoured, -32005 when text/plain not accepted", t_accepted_output_modes)
    check("required extension missing -> -32008, undeclared support ignored", t_required_extension_support)
    check("acceptedOutputModes media types: wildcards, case, parameters; bare type rejected", t_policy_refusal_media_type_matching)
    check("extension registry rejects bare strings, validated at every use", t_extension_registry_arguments)
    check("peer registry validated at construction, not first use", t_peer_registry_validated_at_construction)
    check("setup lock wait is bounded, finished store skips the lock", t_setup_lock_bounded_and_skippable)
    check("newly created ledger and lock files are owner-only (0600)", t_new_ledger_files_owner_only)
    print("\n" + ("ALL PASS" if not failures else f"{len(failures)} FAILURE(S): {failures}"))
    sys.exit(1 if failures else 0)
