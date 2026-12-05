"""Replay the a2a-mail binding 0.1.0-alpha.16 test vectors against the
reference implementation and check that every outcome matches
manifest.json.

Uses ONLY the TEST ONLY keys in vectors/keys.json (published test keys
that protect nothing). Each case is delivered with the receiver clock
injected near the block's signed sentAt (receive(now=...)), so the
vectors do not expire with the profile's 30-day freshness window.
Case 02 is a TaskResult answering case 01: before the replay, alice's
ledger is seeded with the outgoing record that composing case 01
would have created, because a TaskResult is only accepted against
such a record (SPEC Section 8.3). Case 12 is delivered to a receiver
whose extension registry the manifest configures with a required
extension for that case alone (restored afterwards).
Run:  python vectors/verify_vectors.py
Exit code 0 = all cases match."""
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from a2a_mail import MailAgent, Ledger, crypto, envelope  # noqa: E402


def load_agents():
    with open(os.path.join(HERE, "keys.json"), encoding="utf-8") as f:
        keys = json.load(f)["agents"]
    tmp = tempfile.mkdtemp(prefix="a2a-mail-vectors-")
    agents = {}
    for agent_id, k in keys.items():
        agents[agent_id] = MailAgent(
            agent_id, k["sign_private"], k["sign_verify"],
            k["box_private"], k["box_public"],
            peers={}, ledger=Ledger(os.path.join(tmp, f"{agent_id}.json")))
    for a_id, agent in agents.items():
        for p_id, k in keys.items():
            if p_id != a_id and p_id != "mallory":  # mallory is never registered
                agent.peers[p_id] = {"verify": k["sign_verify"], "box": k["box_public"]}
    register_key_sets(agents, keys)
    return agents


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


def seed_outgoing_from_case01(agents):
    """Record, in alice's ledger, the outgoing SendMessage of case 01 —
    the state alice would be in after composing it. Case 02 (the
    TaskResult answering it) is accepted against this record."""
    path = os.path.join(HERE, "01-send-message-ok.eml")
    _, body = parse_eml(path)
    block = envelope.parse_body(body)
    msg = block["request"]["message"]
    agents["alice"].ledger.record_outgoing(
        "bob", msg["messageId"], msg.get("contextId", ""))


def parse_eml(path):
    with open(path, "rb") as f:
        m = BytesParser(policy=policy.default).parsebytes(f.read())
    return str(m["Subject"]), envelope.extract_text_body(m)


def case_now(body, agent):
    """Reference time for the freshness check: one minute after the
    block's signed sentAt (unsealing first when needed)."""
    try:
        block = envelope.parse_body(body)
        if "sealed" in block:
            block = envelope.parse_json_strict(
                crypto.unseal(agent.box_priv, block["sealed"]).decode("utf-8"))
        sent_at = datetime.fromisoformat(block["sentAt"].replace("Z", "+00:00"))
        if sent_at.tzinfo is None:
            sent_at = sent_at.replace(tzinfo=timezone.utc)
        return sent_at + timedelta(minutes=1)
    except Exception:
        return None


def main():
    with open(os.path.join(HERE, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    agents = load_agents()
    seed_outgoing_from_case01(agents)
    failures = []
    for case in manifest["cases"]:
        cid, exp = case["id"], case["expected"]
        subject, body = parse_eml(os.path.join(HERE, case["file"]))
        agent = agents[case["deliver_to"]]
        # A case may configure the receiving agent's extension
        # registry (case 12, 0.1.0-alpha.16): the registry is the
        # local stand-in for the agent card. It is restored to the
        # default (empty) after the case, whatever happens.
        saved_registry = None
        if "receiver_required_extensions" in case:
            saved_registry = (agent.supported_extensions,
                              agent.required_extensions)
            agent.supported_extensions = tuple(
                case.get("receiver_supported_extensions", []))
            agent.required_extensions = tuple(
                case["receiver_required_extensions"])
        try:
            reply = agent.receive(subject, body, now=case_now(body, agent))
            if exp["outcome"] == "reject":
                failures.append(cid)
                print(f"FAIL  {cid}: expected reject, got {'reply' if reply else 'accept'}")
            elif exp["outcome"] == "reply":
                ok = bool(reply) and f"#op:{exp['reply_op']}" in reply[0]
                if ok and "reply_error_code" in exp:
                    err = envelope.parse_body(reply[1]).get("error") or {}
                    ok = err.get("code") == exp["reply_error_code"]
                if ok:
                    print(f"PASS  {cid}")
                else:
                    failures.append(cid)
                    print(f"FAIL  {cid}: expected reply {exp['reply_op']}, got {reply[0] if reply else None}")
            elif exp["outcome"] == "none":
                if reply is None:
                    print(f"PASS  {cid}")
                else:
                    failures.append(cid)
                    print(f"FAIL  {cid}: expected no reply, got {reply[0]}")
        except Exception as e:
            if exp["outcome"] == "reject" and exp.get("error_contains", "") in str(e):
                print(f"PASS  {cid}")
            else:
                failures.append(cid)
                print(f"FAIL  {cid}: unexpected {type(e).__name__}: {e}")
        finally:
            if saved_registry is not None:
                agent.supported_extensions, agent.required_extensions = \
                    saved_registry
    print("\n" + ("ALL VECTORS PASS" if not failures else f"{len(failures)} FAILURE(S): {failures}"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
