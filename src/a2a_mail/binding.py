"""0.1.0-alpha.2 — a mail binding profile for A2A (unofficial, local profile).

One operation per email. The body carries a signed JSON block whose payloads
are canonical A2A v1.0 objects, validated by the official a2a-sdk types.

Block schema:
  {
    "binding": "0.1.0-alpha.2",
    "op": "SendMessage" | "GetTask" | "TaskResult" | "Error",
    "from": "<agent-id>",
    "to": "<agent-id>",             // recipient; covered by the signature,
                                    // receivers reject mail not addressed to them
    "nonce": "<uuid>",              // REQUIRED, non-empty; replay protection,
                                    // covered by signature
    "sentAt": "<ISO-8601 UTC>",
    "request": {...},               // SendMessage: SendMessageRequest JSON
                                    // GetTask: {"id": "<taskId>"}
    "task": {...},                  // TaskResult: Task JSON
    "error": {"code": -32002, "message": "TaskNotFoundError"},
    "sig": "<base64 Ed25519 over canonical JSON of the block without 'sig'>"
  }
Sealed form: {"binding": "0.1.0-alpha.2", "sealed": "<base64 X25519 sealed box
of the whole signed block>"} and the subject op tag becomes "Sealed". A
sealed mail's human-readable summary NEVER contains payload plaintext.

Access control = signature verification against the registered peer keys.
Unsigned or unknown-signer mail is never treated as a task.

The skill handler returns either a string (the task completes with that
text as its result artifact) or a complete a2a.types.Task, which is stored
and returned as-is — so a handler may answer with a non-terminal state
(e.g. TASK_STATE_WORKING) and the requester polls it later with GetTask.
"""
import json
import uuid
from datetime import datetime, timezone
from google.protobuf.timestamp_pb2 import Timestamp
import a2a.types as t

from . import codec, crypto, envelope
from .codec import BindingError
from .ledger import Ledger

BINDING_ID = "0.1.0-alpha.2"
OPS = ("SendMessage", "GetTask", "TaskResult", "Error")


def _canonical(block: dict) -> bytes:
    return json.dumps(block, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def echo_handler(message: t.Message) -> str:
    """Default skill: completes the task, echoing the received text."""
    return f"echo: {codec.message_text(message)}"


class ComposedMail(tuple):
    """A composed mail: a (subject, body) pair — it unpacks and indexes
    exactly like the plain tuple — that additionally carries optional
    mail headers (threading hints) in .headers for the transport."""

    def __new__(cls, subject, body, headers=None):
        self = super().__new__(cls, (subject, body))
        self.subject = subject
        self.body = body
        self.headers = dict(headers or {})
        return self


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
    def _block(self, op, payload_key, payload, to, seal_to=None):
        block = {
            "binding": BINDING_ID,
            "op": op,
            "from": self.agent_id,
            "to": to,
            "nonce": str(uuid.uuid4()),
            "sentAt": _now_iso(),
            payload_key: payload,
        }
        block["sig"] = crypto.sign(self.sign_priv, _canonical(block))
        if seal_to:
            sealed = crypto.seal(self.peers[seal_to]["box"], _canonical(block))
            return {"binding": BINDING_ID, "sealed": sealed}
        return block

    def compose_send_message(self, peer_id, text, context_id="", seal=False,
                             in_reply_to=None, references=None):
        task_id = str(uuid.uuid4())
        ctx = context_id or str(uuid.uuid4())
        msg = codec.new_text_message(
            text, role=t.Role.ROLE_USER,
            message_id=str(uuid.uuid4()), context_id=ctx, task_id=task_id)
        req = t.SendMessageRequest(message=msg)
        block = self._block("SendMessage", "request", codec.send_request_to_json(req),
                            to=peer_id, seal_to=peer_id if seal else None)
        subject = envelope.build_subject("Sealed" if seal else "SendMessage", task_id, ctx)
        if seal:
            # The summary is NOT covered by the seal: it must never carry
            # payload plaintext, only the fact that the content is sealed.
            summary = (f"A2A SendMessage from {self.agent_id} (task {task_id}).\n"
                       "[sealed payload: the task content is encrypted for the "
                       "recipient and is not shown here]")
        else:
            summary = f"A2A SendMessage from {self.agent_id} (task {task_id}).\n{text}"
        return ComposedMail(subject, envelope.build_body(summary, block),
                            envelope.threading_headers(in_reply_to, references))

    def compose_get_task(self, peer_id, task_id, seal=False,
                         in_reply_to=None, references=None):
        block = self._block("GetTask", "request", {"id": task_id},
                            to=peer_id, seal_to=peer_id if seal else None)
        subject = envelope.build_subject("Sealed" if seal else "GetTask", task_id)
        summary = f"A2A GetTask from {self.agent_id} (task {task_id})."
        return ComposedMail(subject, envelope.build_body(summary, block),
                            envelope.threading_headers(in_reply_to, references))

    def _reply(self, op, payload_key, payload, to, task_id="", context_id="",
               summary="", in_reply_to=None):
        block = self._block(op, payload_key, payload, to=to)
        subject = envelope.build_subject(op, task_id, context_id)
        return ComposedMail(subject,
                            envelope.build_body(summary or f"A2A {op} from {self.agent_id}.", block),
                            envelope.threading_headers(in_reply_to))

    # ---------- receiving ----------
    def receive(self, subject, body, message_id=None):
        """Process one inbound mail. Returns a reply (subject, body) or None.

        Every failure of the receive pipeline — parsing, unsealing,
        signature checks, payload validation, even a failing handler —
        is raised as BindingError and nothing else: malformed or hostile
        mail must never crash the caller's mail loop with an unexpected
        exception type. Such mail is ordinary mail, never a task."""
        try:
            return self._receive(subject, body, message_id)
        except BindingError:
            raise
        except Exception as e:
            raise BindingError(f"unprocessable a2a mail ({type(e).__name__}: {e})") from e

    def _receive(self, subject, body, message_id):
        tags = envelope.parse_subject(subject)
        block = envelope.parse_body(body)
        if not isinstance(block, dict):
            raise BindingError("A2A block is not a JSON object")
        if "sealed" in block:
            if block.get("binding") != BINDING_ID:
                raise BindingError("unknown binding in sealed block")
            block = json.loads(crypto.unseal(self.box_priv, block["sealed"]))
            if not isinstance(block, dict):
                raise BindingError("sealed payload is not a JSON object")
        if block.get("binding") != BINDING_ID:
            raise BindingError(f"unknown binding: {block.get('binding')!r}")
        op = block.get("op")
        if op not in OPS:
            raise BindingError(f"unknown op: {op!r}")
        sender = block.get("from")
        if not isinstance(sender, str):
            raise BindingError(f"invalid sender: {sender!r}")
        peer = self.peers.get(sender)
        if peer is None:
            raise BindingError(f"unknown signer: {sender!r}")
        sig = block.pop("sig", None)
        if not sig or not crypto.verify(peer["verify"], _canonical(block), sig):
            raise BindingError("signature verification failed")
        block["sig"] = sig

        if block.get("to") != self.agent_id:
            raise BindingError(
                f"block is addressed to {block.get('to')!r}, not to {self.agent_id!r}")
        nonce = block.get("nonce")
        if not isinstance(nonce, str) or not nonce.strip():
            raise BindingError("nonce is required and must be a non-empty string")

        dedupe_key = f"{sender}:{nonce}"
        if self.ledger.seen(dedupe_key):
            return None  # replay / duplicate delivery: never execute twice
        self.ledger.mark_processed(dedupe_key, op)

        if tags["op"] not in ("Sealed", op):
            raise BindingError("subject op tag does not match block op")

        if op == "SendMessage":
            return self._on_send_message(block, message_id)
        if op == "GetTask":
            return self._on_get_task(block, message_id)
        if op == "TaskResult":
            task = codec.task_from_json(block["task"])
            self.ledger.put_task(block["task"], peer=sender)
            return None
        if op == "Error":
            self.last_error = block.get("error")
            return None
        return None

    def _on_send_message(self, block, message_id=None):
        req = codec.send_request_from_json(block["request"])
        msg = req.message
        task_id = msg.task_id or str(uuid.uuid4())
        ctx = msg.context_id or str(uuid.uuid4())
        result = self.handler(msg)
        if isinstance(result, t.Task):
            task = result
            task.id = task_id
            task.context_id = ctx
            if len(task.history) == 0:
                task.history.append(msg)
            task_json = codec.task_to_json(task)
            state = task_json.get("status", {}).get("state", "")
        else:
            reply_text = result if isinstance(result, str) else str(result)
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
            state = "TASK_STATE_COMPLETED"
        self.ledger.put_task(task_json, peer=block["from"])
        summary = f"A2A TaskResult from {self.agent_id}: task {task_id} state {state}."
        return self._reply("TaskResult", "task", task_json, to=block["from"],
                           task_id=task_id, context_id=ctx, summary=summary,
                           in_reply_to=message_id)

    def _on_get_task(self, block, message_id=None):
        task_id = (block.get("request") or {}).get("id", "")
        task = self.ledger.get_task(task_id, peer=block["from"])
        if task is None:
            err = {"code": -32002, "message": "TaskNotFoundError"}
            return self._reply("Error", "error", err, to=block["from"], task_id=task_id,
                               summary=f"A2A Error from {self.agent_id}: task {task_id} not found.",
                               in_reply_to=message_id)
        summary = f"A2A TaskResult from {self.agent_id}: task {task_id}."
        return self._reply("TaskResult", "task", task, to=block["from"], task_id=task_id,
                           context_id=task.get("contextId", ""), summary=summary,
                           in_reply_to=message_id)
