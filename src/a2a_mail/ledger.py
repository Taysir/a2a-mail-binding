"""Local task ledger: the canonical record of tasks lives with the agent,
independent of the mail transport (design precondition #1).
Also holds the processed-nonce set used for replay protection and the
message-id index used for SendMessage idempotency.

Storage is one JSON file. Robustness properties:
- Tasks are keyed by "<peer-agent-id>:<taskId>", so two peers can never
  overwrite or read each other's tasks; GetTask only ever looks inside
  the requesting peer's scope. The peer argument is REQUIRED: there is
  no unscoped key and no unscoped fallback.
- Task updates are monotonic: a stored task's status never moves
  backwards. An update whose status.timestamp is older than the stored
  one is dropped, and a task that has reached a terminal state
  (COMPLETED / FAILED / CANCELED / REJECTED) is never overwritten by a
  different or non-terminal state.
- Processed-nonce entries, message-index entries and outgoing records
  all carry a timestamp and are pruned on save once older than
  RETENTION_DAYS. The retention (32 days) deliberately covers the
  sentAt freshness span (30 days into the past plus 1 day of tolerated
  future skew), so a nonce can never be pruned while a mail carrying
  it could still pass the freshness check. Legacy plain-string entries
  (0.1.0-alpha.1) have no timestamp and are kept.
- The nonce check-and-set is a single locked operation
  (claim_processed), so two concurrent receivers cannot both pass the
  replay check for the same nonce. A claim can be released
  (release_processed) when processing fails before any effect, so a
  legitimate retry is not silently swallowed.
- Every mutation reloads the file and writes it back while holding an
  advisory file lock (<path>.lock), and the write is temp-file + fsync
  + rename + directory fsync, so concurrent writers and power loss do
  not silently corrupt or roll back the ledger.
"""
import fcntl
import json
import os
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

RETENTION_DAYS = 32
TERMINAL_STATES = {
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
}


def _status_of(task_json: dict):
    status = task_json.get("status") or {}
    return status.get("state", ""), _parse_ts(status.get("timestamp"))


def _parse_ts(value):
    if not value or not isinstance(value, str):
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


class Ledger:
    def __init__(self, path: str):
        self.path = path
        self.data = {"tasks": {}, "processed": {}, "messages": {}, "outgoing": {}}
        with self._locked():
            self._refresh()

    @contextmanager
    def _locked(self):
        fd = os.open(self.path + ".lock", os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)  # closing the fd releases the flock

    def _refresh(self):
        """Reload from disk. Caller must hold the lock."""
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                self.data = json.load(f)
            self.data.setdefault("tasks", {})
            self.data.setdefault("processed", {})
            self.data.setdefault("messages", {})
            self.data.setdefault("outgoing", {})

    def _save(self):
        """Persist. Caller must hold the lock."""
        self._prune()
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        dir_fd = os.open(os.path.dirname(os.path.abspath(self.path)), os.O_RDONLY)
        try:
            os.fsync(dir_fd)  # make the rename itself durable
        finally:
            os.close(dir_fd)

    def _prune(self):
        cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
        for name in ("processed", "messages", "outgoing"):
            self._prune_map(self.data[name], cutoff)

    @staticmethod
    def _prune_map(mapping, cutoff):
        for key, entry in list(mapping.items()):
            at = entry.get("at") if isinstance(entry, dict) else None
            if not at:
                continue  # legacy entry without timestamp: kept
            try:
                ts = datetime.fromisoformat(at)
            except ValueError:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts < cutoff:
                del mapping[key]

    # tasks, scoped per peer (peer is REQUIRED: no unscoped keys)
    @staticmethod
    def _task_key(task_id: str, peer: str) -> str:
        if not isinstance(peer, str) or not peer:
            raise ValueError("a non-empty peer agent id is required")
        return f"{peer}:{task_id}"

    def put_task(self, task_json: dict, peer: str) -> dict:
        """Store a task, honouring status monotonicity, and return the
        authoritative stored task (which may be the previous version
        when the update is stale or would leave a terminal state)."""
        with self._locked():
            self._refresh()
            key = self._task_key(task_json["id"], peer)
            existing = self.data["tasks"].get(key)
            if existing is not None and not self._update_allowed(existing, task_json):
                return existing
            self.data["tasks"][key] = task_json
            self._save()
            return task_json

    @staticmethod
    def _update_allowed(existing: dict, incoming: dict) -> bool:
        e_state, e_ts = _status_of(existing)
        i_state, i_ts = _status_of(incoming)
        if e_state in TERMINAL_STATES and i_state != e_state:
            return False  # a terminal state is final
        if e_ts is not None and i_ts is not None and i_ts < e_ts:
            return False  # never move the status clock backwards
        if e_ts is not None and i_ts is None and e_state in TERMINAL_STATES:
            return False
        return True

    def get_task(self, task_id: str, peer: str):
        with self._locked():
            self._refresh()
            return self.data["tasks"].get(self._task_key(task_id, peer))

    def find_task_by_message(self, peer: str, message_id: str):
        """Find a stored task in this peer's scope whose history carries
        the given messageId. This is the crash-recovery path behind
        SendMessage idempotency: if a task was committed but the
        message index was not (the process died in between), the task
        itself is still found and re-answered, never re-executed."""
        prefix = self._task_key("", peer)
        with self._locked():
            self._refresh()
            for key, task in self.data["tasks"].items():
                if not key.startswith(prefix):
                    continue
                history = task.get("history") or []
                if any(isinstance(h, dict) and h.get("messageId") == message_id
                       for h in history):
                    return task
            return None

    # SendMessage idempotency: "<from-agent>:<messageId>" -> task ref
    def get_message(self, peer: str, message_id: str):
        with self._locked():
            self._refresh()
            entry = self.data["messages"].get(f"{peer}:{message_id}")
            return dict(entry) if entry else None

    def record_message(self, peer: str, message_id: str, task_id: str, context_id: str = ""):
        with self._locked():
            self._refresh()
            self.data["messages"][f"{peer}:{message_id}"] = {
                "task_id": task_id,
                "context_id": context_id,
                "at": datetime.now(timezone.utc).isoformat(),
            }
            self._save()

    # Outgoing SendMessage record: "<peer-agent>:<messageId>" for every
    # request THIS agent sent. It is what makes an incoming TaskResult
    # acceptable: a result is only taken in when it answers a request
    # recorded here (or names a task already held in that peer's scope).
    def record_outgoing(self, peer: str, message_id: str, context_id: str = "",
                        task_id: str = None):
        with self._locked():
            self._refresh()
            self.data["outgoing"][f"{peer}:{message_id}"] = {
                "task_id": task_id,
                "context_id": context_id,
                "at": datetime.now(timezone.utc).isoformat(),
            }
            self._save()

    def get_outgoing(self, peer: str, message_id: str):
        with self._locked():
            self._refresh()
            entry = self.data["outgoing"].get(f"{peer}:{message_id}")
            return dict(entry) if entry else None

    def set_outgoing_task(self, peer: str, message_id: str, task_id: str):
        with self._locked():
            self._refresh()
            entry = self.data["outgoing"].get(f"{peer}:{message_id}")
            if entry is not None:
                entry["task_id"] = task_id
                self._save()

    # replay protection: key is "<from-agent>:<nonce>"
    def seen(self, key: str) -> bool:
        with self._locked():
            self._refresh()
            return key in self.data["processed"]

    def mark_processed(self, key: str, note: str = ""):
        with self._locked():
            self._refresh()
            self.data["processed"][key] = {
                "note": note,
                "at": datetime.now(timezone.utc).isoformat(),
            }
            self._save()

    def claim_processed(self, key: str, note: str = "") -> bool:
        """Atomic check-and-set under one lock: True when this caller
        claimed the key, False when it was already processed."""
        with self._locked():
            self._refresh()
            if key in self.data["processed"]:
                return False
            self.data["processed"][key] = {
                "note": note,
                "at": datetime.now(timezone.utc).isoformat(),
            }
            self._save()
            return True

    def release_processed(self, key: str):
        """Undo a claim (used when processing failed before any effect,
        so a retry of the same mail is not silently ignored)."""
        with self._locked():
            self._refresh()
            if key in self.data["processed"]:
                del self.data["processed"][key]
                self._save()
