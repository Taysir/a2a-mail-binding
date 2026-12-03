"""A2A payload codec: JSON <-> a2a-sdk (protobuf) types, plus the small
application-level checks the proto parser does NOT enforce
(messageId must be non-empty in v1.0, role must be set, task id non-empty).
Anything in the v0.3 dialect (e.g. Part {"kind": "text"}) is rejected by the
protobuf parser itself, which is exactly what we want."""
import json
from google.protobuf.json_format import MessageToDict, MessageToJson, ParseDict, ParseError
import a2a.types as t


class BindingError(ValueError):
    pass


def _to_dict(msg) -> dict:
    return json.loads(MessageToJson(msg))


def message_from_json(d: dict) -> t.Message:
    try:
        msg = ParseDict(d, t.Message())
    except ParseError as e:
        raise BindingError(f"invalid Message: {e}") from e
    if not msg.message_id:
        raise BindingError("Message.messageId is required (v1.0) and must be non-empty")
    if msg.role not in (t.Role.ROLE_USER, t.Role.ROLE_AGENT):
        raise BindingError("Message.role must be ROLE_USER or ROLE_AGENT")
    return msg


def message_to_json(msg: t.Message) -> dict:
    message_from_json(_to_dict(msg))  # validate our own output too
    return _to_dict(msg)


def send_request_from_json(d: dict) -> t.SendMessageRequest:
    try:
        req = ParseDict(d, t.SendMessageRequest())
    except ParseError as e:
        raise BindingError(f"invalid SendMessageRequest: {e}") from e
    if not req.HasField("message"):
        raise BindingError("SendMessageRequest.message is required")
    message_from_json(_to_dict(req.message))
    return req


def send_request_to_json(req: t.SendMessageRequest) -> dict:
    send_request_from_json(_to_dict(req))
    return _to_dict(req)


def task_from_json(d: dict) -> t.Task:
    try:
        task = ParseDict(d, t.Task())
    except ParseError as e:
        raise BindingError(f"invalid Task: {e}") from e
    if not task.id:
        raise BindingError("Task.id must be non-empty")
    return task


def task_to_json(task: t.Task) -> dict:
    task_from_json(_to_dict(task))
    return _to_dict(task)


def new_text_message(text: str, *, role, message_id: str, context_id: str = "", task_id: str = "") -> t.Message:
    msg = t.Message(message_id=message_id, role=role, parts=[t.Part(text=text)])
    if context_id:
        msg.context_id = context_id
    if task_id:
        msg.task_id = task_id
    return msg


def message_text(msg: t.Message) -> str:
    return "\n".join(p.text for p in msg.parts if p.WhichOneof("content") == "text")
