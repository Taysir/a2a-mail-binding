"""Replay the 0.1.0-alpha.1 test vectors against the reference implementation
and check that every outcome matches manifest.json.

Uses ONLY the TEST ONLY keys in vectors/keys.json (published test keys
that protect nothing). Run:  python vectors/verify_vectors.py
Exit code 0 = all cases match."""
import json
import os
import sys
import tempfile
from email import policy
from email.parser import BytesParser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from a2a_mail import MailAgent, Ledger  # noqa: E402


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
    return agents


def parse_eml(path):
    with open(path, "rb") as f:
        m = BytesParser(policy=policy.default).parsebytes(f.read())
    return str(m["Subject"]), m.get_content()


def main():
    with open(os.path.join(HERE, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    agents = load_agents()
    failures = []
    for case in manifest["cases"]:
        cid, exp = case["id"], case["expected"]
        subject, body = parse_eml(os.path.join(HERE, case["file"]))
        agent = agents[case["deliver_to"]]
        try:
            reply = agent.receive(subject, body)
            if exp["outcome"] == "reject":
                failures.append(cid)
                print(f"FAIL  {cid}: expected reject, got {'reply' if reply else 'accept'}")
            elif exp["outcome"] == "reply":
                if reply and f"#op:{exp['reply_op']}" in reply[0]:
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
    print("\n" + ("ALL VECTORS PASS" if not failures else f"{len(failures)} FAILURE(S): {failures}"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
