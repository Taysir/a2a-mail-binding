"""Local task ledger: the canonical record of tasks lives with the agent,
independent of the mail transport (design precondition #1).
Also holds the processed-nonce set used for replay protection.

Storage is one JSON file. Robustness properties:
- Tasks are keyed by "<peer-agent-id>:<taskId>", so two peers can never
  overwrite or read each other's tasks; GetTask only ever looks inside
  the requesting peer's scope. (Entries written by 0.1.0-alpha.1 under a
  bare taskId are still readable as a fallback.)
- Processed-nonce entries carry a timestamp and are pruned on save once
  older than RETENTION_DAYS. Legacy plain-string entries (0.1.0-alpha.1)
  have no timestamp and are kept.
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

RETENTION_DAYS = 30


class Ledger:
    def __init__(self, path: str):
        self.path = path
        self.data = {"tasks": {}, "processed": {}}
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
        for key, entry in list(self.data["processed"].items()):
            at = entry.get("at") if isinstance(entry, dict) else None
            if not at:
                continue  # legacy entry without timestamp: kept
            try:
                ts = datetime.fromisoformat(at)
            except ValueError:
                continue
            if ts < cutoff:
                del self.data["processed"][key]

    # tasks, scoped per peer
    @staticmethod
    def _task_key(task_id: str, peer: str = None) -> str:
        return f"{peer}:{task_id}" if peer else task_id

    def put_task(self, task_json: dict, peer: str = None):
        with self._locked():
            self._refresh()
            self.data["tasks"][self._task_key(task_json["id"], peer)] = task_json
            self._save()

    def get_task(self, task_id: str, peer: str = None):
        with self._locked():
            self._refresh()
            task = self.data["tasks"].get(self._task_key(task_id, peer))
            if task is None and peer:
                task = self.data["tasks"].get(task_id)  # legacy unscoped entry
            return task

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
