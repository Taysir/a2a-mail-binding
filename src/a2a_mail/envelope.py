"""The mail envelope: subject tags + a delimited JSON block in the body.

Subject:  #a2a:v0.1.0-alpha.2 #op:<Op> #task:<taskId|-> #ctx:<contextId|->
Body:
    <human-readable summary, free text>

    ---A2A-JSON---
    { ...payload block (see binding.py for the block schema)... }
    ---END A2A---

The human-readable part is deliberate: the owner can read the mail and see
what the task is, while the machine part stays canonical A2A JSON. (For
sealed mail the summary carries no payload text at all — see binding.py.)
"""
import json
import re

BLOCK_BEGIN = "---A2A-JSON---"
BLOCK_END = "---END A2A---"
_TAG = re.compile(r"#(a2a|op|task|ctx):([^\s]+)")


def build_subject(op: str, task_id: str = "", context_id: str = "") -> str:
    return f"#a2a:v0.1.0-alpha.2 #op:{op} #task:{task_id or '-'} #ctx:{context_id or '-'}"


def parse_subject(subject: str) -> dict:
    tags = dict(_TAG.findall(subject or ""))
    if tags.get("a2a") != "v0.1.0-alpha.2":
        raise ValueError("not an a2a-mail 0.1.0-alpha.2 subject")
    return {"op": tags.get("op", ""), "task": tags.get("task", "-"), "ctx": tags.get("ctx", "-")}


def build_body(summary: str, block: dict) -> str:
    return f"{summary.rstrip()}\n\n{BLOCK_BEGIN}\n{json.dumps(block, ensure_ascii=False, indent=2)}\n{BLOCK_END}\n"


def parse_body(body: str) -> dict:
    """Extract the JSON block. Robust against the delimiter strings
    appearing inside the summary or inside JSON string values: the block
    ends at the LAST end marker, and each begin marker is tried in order
    until one yields valid JSON up to that end marker."""
    if not body:
        raise ValueError("no A2A block in body")
    end = body.rfind(BLOCK_END)
    if end == -1:
        raise ValueError("no A2A block in body")
    pos = 0
    while True:
        start = body.find(BLOCK_BEGIN, pos)
        if start == -1 or start >= end:
            break
        chunk = body[start + len(BLOCK_BEGIN):end].strip()
        try:
            return json.loads(chunk)
        except json.JSONDecodeError:
            pos = start + len(BLOCK_BEGIN)
    raise ValueError("A2A block is not valid JSON")


def threading_headers(in_reply_to: str = None, references=None) -> dict:
    """Optional RFC 5322 threading headers for a composed mail. The mail
    transport (not this binding) turns them into real message headers;
    they are hints for mail clients and play no role in verification."""
    headers = {}
    if in_reply_to:
        headers["In-Reply-To"] = in_reply_to
    refs = references
    if refs is None and in_reply_to:
        refs = in_reply_to
    if refs:
        headers["References"] = " ".join(refs) if isinstance(refs, (list, tuple)) else refs
    return headers
