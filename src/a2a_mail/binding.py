"""0.1.0-alpha.1 — a mail binding profile for A2A (unofficial, local profile).

One operation per email. The body carries a signed JSON block whose payloads
are canonical A2A v1.0 objects, validated by the official a2a-sdk types.

Block schema:
  {
    "binding": "0.1.0-alpha.1",
    "op": "SendMessage" | "GetTask" | "TaskResult" | "Error",
    "from": "<agent-id>",
    "nonce": "<uuid>",              // replay protection, covered by signature
    "sentAt": "<ISO-8601 UTC>",
    "request": {...},               // SendMessage: SendMessageRequest JSON
                                    // GetTask: {"id": "<taskId>"}
    "task": {...},                  // TaskResult: Task JSON
    "error": {"code": -32002, "message": "TaskNotFoundError"},
    "sig": "<base64 Ed25519 over canonical JSON of the block without 'sig'>"
  }
Sealed form: {"binding": "0.1.0-alpha.1", "sealed": "<base64 X25519 sealed box
of the whole signed block>"} and the subject op tag becomes "Sealed".

Access control = signature verification against the registered peer keys.
Unsigned or unknown-signer mail is never treated as a task.
"""
import json
import uuid
from datetime import datetime, timezone
from google.protobuf.timestamp_pb2 import Timestamp
import a2a.types as t

from . import codec, crypto, envelope
from .codec import BindingError
from .ledger import Ledger

BINDING_ID = "0.1.0-alpha.1"
OPS = ("SendMessage", "GetTask", "TaskResult", "Error")


def _canonical(block: dict) -> bytes:
    return json.dumps(block, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def echo_handler(message: t.Message) -> str:
    """Default skill: completes the task, echoing the received text."""
    return f"echo: {codec.message_text(message)}"


class MailAgent:
    def __init__(self, agent_id, sign_priv, sign_pub, box_priv, box_pub,
                 peers: dict, ledger: Ledger, handler=echo_handler):
        self.agent_id = agent_id
        self.sign_priv, self.sign_pub = sign_priv, sign_pub
        self.box_priv, self.box_pub = box_priv, box_pub
        self.peers = peers  # {agent_id: {"verify": b64, "box": b64}}
        self.ledger = ledger
        self.handler = handler
        self.last_error = None

    # ---------- composing ----------
    def _block(self, op, payload_key, payload, seal_to=None):
        block = {
            "binding": BINDING_ID,
            "op": op,
            "from": self.agent_id,
            "nonce": str(uuid.uuid4()),
            "sentAt": _now_iso(),
            payload_key: payload,
        }
        block["sig"] = crypto.sign(self.sign_priv, _canonical(block))
        if seal_to:
            sealed = crypto.seal(self.peers[seal_to]["box"], _canonical(block))
            return {"binding": BINDING_ID, "sealed": sealed}
        return block

    def compose_send_message(self, peer_id, text, context_id="", seal=False):
        task_id = str(uuid.uuid4())
        ctx = context_id or str(uuid.uuid4())
        msg = codec.new_text_message(
            text, role=t.Role.ROLE_USER,
            message_id=str(uuid.uuid4()), context_id=ctx, task_id=task_id)
        req = t.SendMessageRequest(message=msg)
        block = self._block("SendMessage", "request", codec.send_request_to_json(req),
                            seal_to=peer_id if seal else None)
        subject = envelope.build_subject("Sealed" if seal else "SendMessage", task_id, ctx)
        summary = f"A2A SendMessage from {self.agent_id} (task {task_id}).\n{text}"
        return subject, envelope.build_body(summary, block)

    def compose_get_task(self, peer_id, task_id, seal=False):
        block = self._block("GetTask", "request", {"id": task_id},
                            seal_to=peer_id if seal else None)
        subject = envelope.build_subject("Sealed" if seal else "GetTask", task_id)
        summary = f"A2A GetTask from {self.agent_id} (task {task_id})."
        return subject, envelope.build_body(summary, block)

    def _reply(self, op, payload_key, payload, task_id="", context_id="", summary=""):
        block = self._block(op, payload_key, payload)
        subject = envelope.build_subject(op, task_id, context_id)
        return subject, envelope.build_body(summary or f"A2A {op} from {self.agent_id}.", block)

    # ---------- receiving ----------
    def receive(self, subject, body):
        """Process one inbound mail. Returns a reply (subject, body) or None.
        Raises BindingError for anything that fails validation or signature
        checks — such mail is ordinary mail, never a task."""
        tags = envelope.parse_subject(subject)
        block = envelope.parse_body(body)
        if "sealed" in block:
            if block.get("binding") != BINDING_ID:
                raise BindingError("unknown binding in sealed block")
            block = json.loads(crypto.unseal(self.box_priv, block["sealed"]))
        if block.get("binding") != BINDING_ID:
            raise BindingError(f"unknown binding: {block.get('binding')!r}")
        op = block.get("op")
        if op not in OPS:
            raise BindingError(f"unknown op: {op!r}")
        sender = block.get("from")
        peer = self.peers.get(sender)
        if peer is None:
            raise BindingError(f"unknown signer: {sender!r}")
        sig = block.pop("sig", None)
        if not sig or not crypto.verify(peer["verify"], _canonical(block), sig):
            raise BindingError("signature verification failed")
        block["sig"] = sig

        dedupe_key = f"{sender}:{block.get('nonce')}"
        if self.ledger.seen(dedupe_key):
            return None  # replay / duplicate delivery: never execute twice
        self.ledger.mark_processed(dedupe_key, op)

        if tags["op"] not in ("Sealed", op):
            raise BindingError("subject op tag does not match block op")

        if op == "SendMessage":
            return self._on_send_message(block)
        if op == "GetTask":
            return self._on_get_task(block)
        if op == "TaskResult":
            task = codec.task_from_json(block["task"])
            self.ledger.put_task(block["task"])
            return None
        if op == "Error":
            self.last_error = block.get("error")
            return None
        return None

    def _on_send_message(self, block):
        req = codec.send_request_from_json(block["request"])
        msg = req.message
        reply_text = self.handler(msg)
        task_id = msg.task_id or str(uuid.uuid4())
        ctx = msg.context_id or str(uuid.uuid4())
        ts = Timestamp()
        ts.FromDatetime(datetime.now(timezone.utc))
        task = t.Task(
            id=task_id,
            context_id=ctx,
            status=t.TaskStatus(state=t.TaskState.TASK_STATE_COMPLETED, timestamp=ts),
            artifacts=[t.Artifact(artifact_id=str(uuid.uuid4()), name="result",
                                  parts=[t.Part(text=reply_text)])],
            history=[msg],
        )
        task_json = codec.task_to_json(task)
        self.ledger.put_task(task_json)
        summary = f"A2A TaskResult from {self.agent_id}: task {task_id} completed.\n{reply_text}"
        return self._reply("TaskResult", "task", task_json, task_id, ctx, summary)

    def _on_get_task(self, block):
        task_id = (block.get("request") or {}).get("id", "")
        task = self.ledger.get_task(task_id)
        if task is None:
            err = {"code": -32002, "message": "TaskNotFoundError"}
            return self._reply("Error", "error", err, task_id,
                               summary=f"A2A Error from {self.agent_id}: task {task_id} not found.")
        summary = f"A2A TaskResult from {self.agent_id}: task {task_id}."
        return self._reply("TaskResult", "task", task, task_id, task.get("contextId", ""), summary)
