"""The mail envelope: subject tags + a delimited JSON block in the body.

Subject:  #a2a:v0.1.0-alpha.1 #op:<Op> #task:<taskId|-> #ctx:<contextId|->
Body:
    <human-readable summary, free text>

    ---A2A-JSON---
    { ...payload block (see binding.py for the block schema)... }
    ---END A2A---

The human-readable part is deliberate: the owner can read the mail and see
what the task is, while the machine part stays canonical A2A JSON.
"""
import json
import re

BLOCK_BEGIN = "---A2A-JSON---"
BLOCK_END = "---END A2A---"
_TAG = re.compile(r"#(a2a|op|task|ctx):([^\s]+)")


def build_subject(op: str, task_id: str = "", context_id: str = "") -> str:
    return f"#a2a:v0.1.0-alpha.1 #op:{op} #task:{task_id or '-'} #ctx:{context_id or '-'}"


def parse_subject(subject: str) -> dict:
    tags = dict(_TAG.findall(subject or ""))
    if tags.get("a2a") != "v0.1.0-alpha.1":
        raise ValueError("not an a2a-mail 0.1.0-alpha.1 subject")
    return {"op": tags.get("op", ""), "task": tags.get("task", "-"), "ctx": tags.get("ctx", "-")}


def build_body(summary: str, block: dict) -> str:
    return f"{summary.rstrip()}\n\n{BLOCK_BEGIN}\n{json.dumps(block, ensure_ascii=False, indent=2)}\n{BLOCK_END}\n"


def parse_body(body: str) -> dict:
    if BLOCK_BEGIN not in body or BLOCK_END not in body:
        raise ValueError("no A2A block in body")
    chunk = body.split(BLOCK_BEGIN, 1)[1].split(BLOCK_END, 1)[0].strip()
    try:
        return json.loads(chunk)
    except json.JSONDecodeError as e:
        raise ValueError(f"A2A block is not valid JSON: {e}") from e
