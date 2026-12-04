"""End-to-end demo: Alice and Bob exchange real .eml messages.
No mail servers: the .eml strings are handed over directly, which is the
only part a real deployment replaces with SMTP or the agents' own mail services."""
import os
import sys
import tempfile
import uuid
from email.message import EmailMessage
from email import policy
from email.parser import BytesParser

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
from a2a_mail import MailAgent, Ledger, crypto, envelope


def make_agent(agent_id, peer_id, tmp, handler=None):
    s_priv, s_pub = crypto.generate_signing_key()
    b_priv, b_pub = crypto.generate_box_key()
    keys = {"sign": (s_priv, s_pub), "box": (b_priv, b_pub)}
    agent = MailAgent(agent_id, s_priv, s_pub, b_priv, b_pub,
                      peers={}, ledger=Ledger(os.path.join(tmp, f"{agent_id}.json")),
                      **({"handler": handler} if handler else {}))
    return agent, keys


def wire(a, a_keys, b, b_keys):
    a.peers[b.agent_id] = {"verify": b_keys["sign"][1], "box": b_keys["box"][1]}
    b.peers[a.agent_id] = {"verify": a_keys["sign"][1], "box": a_keys["box"][1]}


def to_eml(frm, to, subject, body, headers=None, message_id=None):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = to
    m["Subject"] = subject
    # The sending transport always assigns a globally unique Message-ID
    # (SPEC Section 3.3); replies thread onto it via In-Reply-To.
    m["Message-ID"] = message_id or f"<{uuid.uuid4()}@a2a-mail.local>"
    m.set_content(body, charset="utf-8")  # explicit charset, per profile
    for k, v in (headers or {}).items():
        if k.lower() == "content-type":
            continue  # already set by set_content (text/plain; charset=utf-8)
        m[k] = v
    return m.as_string()


def from_eml(raw):
    m = BytesParser(policy=policy.default).parsebytes(raw.encode())
    mid = str(m["Message-ID"]) if m["Message-ID"] else None
    # multipart-aware extraction of the text/plain part (attachments ignored)
    return str(m["Subject"]), envelope.extract_text_body(m), mid


def deliver(raw_eml, agent):
    subject, body, mid = from_eml(raw_eml)
    return agent.receive(subject, body, message_id=mid)


def main():
    tmp = tempfile.mkdtemp(prefix="a2a-mail-demo-")
    alice, ck = make_agent("alice", "bob", tmp)
    bob, pk = make_agent("bob", "alice", tmp)
    wire(alice, ck, bob, pk)

    print("== 1) Alice -> Bob: SendMessage ==")
    subject, body = alice.compose_send_message("bob", "trial ping by mail binding")
    eml = to_eml("alice@example.com", "bob@example.com", subject, body,
                 message_id="<demo-1@a2a-mail.local>")
    print(eml)

    print("== 2) Bob processes it, replies TaskResult ==")
    reply = deliver(eml, bob)
    assert reply is not None
    assert reply.headers.get("In-Reply-To") == "<demo-1@a2a-mail.local>", reply.headers
    r_eml = to_eml("bob@example.com", "alice@example.com", reply[0], reply[1],
                   headers=reply.headers)
    print(r_eml)

    print("== 3) Alice records the result ==")
    out = deliver(r_eml, alice)
    assert out is None
    tasks = [t for scope in alice.ledger.data["tasks"].values()
             for t in scope.values()]
    assert len(tasks) == 1
    task = tasks[0]
    print("task state:", task["status"]["state"])
    print("artifact:", task["artifacts"][0]["parts"][0]["text"])
    assert task["status"]["state"] == "TASK_STATE_COMPLETED"

    print("== 4) Alice -> Bob: GetTask ==")
    subject, body = alice.compose_get_task("bob", task["id"])
    eml = to_eml("alice@example.com", "bob@example.com", subject, body)
    reply = deliver(eml, bob)
    assert reply is not None and "#op:TaskResult" in reply[0]
    print("GetTask answered with TaskResult for", task["id"])

    print("\nDEMO PASS")


if __name__ == "__main__":
    main()
