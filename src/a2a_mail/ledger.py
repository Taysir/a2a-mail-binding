"""Local task ledger: the canonical record of tasks lives with the agent,
independent of the mail transport (design precondition #1).
Also holds the processed-nonce set used for replay protection and the
message-id index used for SendMessage idempotency.

Storage is one JSON file. Robustness properties:
- Every per-peer map is NESTED: tasks, processed nonces, the message
  index and the outgoing record are stored as {peer: {id: entry}}, so
  no key is ever a string concatenation of peer and id. A peer id or
  task/message id containing ":" therefore cannot collide with another
  peer's scope or escape its own: two peers can never overwrite or
  read each other's tasks, and GetTask only ever looks inside the
  requesting peer's scope. The peer argument is REQUIRED: there is no
  unscoped lookup and no unscoped fallback. (Ledger files written by
  earlier iterations, which used flat "<peer>:<id>" keys, are migrated
  to the nested layout the first time they are loaded — the format
  stamp below makes that migration run exactly once.)
- Task updates are monotonic: a stored task's status never moves
  backwards. An update whose status.timestamp is older than the stored
  one is dropped, and a task that has reached a terminal state
  (COMPLETED / FAILED / CANCELED / REJECTED) is never overwritten by a
  different or non-terminal state.
- A stored task's history is capped at MAX_TASK_HISTORY entries: when
  a task is stored, only its most recent entries are kept and the
  oldest are dropped. The cap bounds ledger growth for tasks that are
  continued many times.
- Processed-nonce entries, message-index entries and outgoing
  records carry a timestamp and are pruned on save once older than
  RETENTION_DAYS. Tasks carry a last-update time too, but only a
  task in a TERMINAL state is ever pruned by age: a non-terminal
  task (WORKING, INPUT_REQUIRED, AUTH_REQUIRED, ...) may be resumed
  however late, so pruning it would silently destroy work its owner
  still expects to continue. The retention (32 days) deliberately
  covers the sentAt freshness span (30 days into the past plus 1 day
  of tolerated future skew), so a nonce can never be pruned while a
  mail carrying it could still pass the freshness check. Legacy
  entries without a timestamp are kept.
- The file carries a format stamp ("format": FORMAT_VERSION). The
  migration from the legacy flat "<peer>:<id>" key layout runs ONLY
  when the stamp is absent — exactly once — and the stamp is written
  as part of that same save. A file that already uses the nested
  layout is recognised by its task-update-times map ("task_times",
  which the flat layout never had): for such a file the migration
  is skipped and only the stamp is written. (Shape-sniffing the
  nested maps for legacy entries misread one of them — a peer id
  containing ":" whose message index held an entry under the id
  "at" — and corrupted the index on first load; 0.1.0-alpha.7.)
  Tasks that arrive through the migration (or that predate task
  update times) are given the migration time as the start of their
  retention clock.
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
import copy
import fcntl
import json
import os
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

RETENTION_DAYS = 32
MAX_TASK_HISTORY = 200  # stored history entries kept per task (newest)
FORMAT_VERSION = 2  # ledger file format stamp; migration runs once,
# only while this stamp is absent (see _refresh)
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


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Ledger:
    def __init__(self, path: str):
        self.path = path
        self.data = {"format": FORMAT_VERSION,
                     "tasks": {}, "task_times": {}, "processed": {},
                     "messages": {}, "outgoing": {}}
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
            # A file carrying "task_times" already uses the nested
            # layout — that map was introduced together with it, and
            # the legacy flat layout never had it. Such a file is
            # NOT a migration candidate even while it has no format
            # stamp (files written by the first nested iteration):
            # running the shape-based migration over nested maps
            # corrupted a message index whose peer id contained ":"
            # and whose entry id was "at" (the nested map then has
            # an "at" key, which the legacy-entry heuristic mistook
            # for a flat entry's timestamp field).
            already_nested = "task_times" in self.data
            self.data.setdefault("tasks", {})
            self.data.setdefault("task_times", {})
            self.data.setdefault("processed", {})
            self.data.setdefault("messages", {})
            self.data.setdefault("outgoing", {})
            if self.data.get("format") != FORMAT_VERSION:
                # No format stamp: this file predates the stamp, so
                # the legacy-layout migration runs — this once, and
                # only for a file that is not already nested. The
                # stamp is written in the same save, so no later load
                # ever migrates again (a stamped file is authoritative
                # as-is, even if a key in it happens to contain ":").
                if not already_nested:
                    self._migrate_flat_keys()
                self.data["format"] = FORMAT_VERSION
                self._save()

    def _migrate_flat_keys(self):
        """Move legacy flat "<peer>:<id>" entries into the nested
        {peer: {id: entry}} layout. A value that itself looks like a
        stored entry (a task object, or a record carrying note/at or
        task_id/at fields) under a key containing ":" is a legacy flat
        entry; nested peer maps do not match that shape. The split is
        at the FIRST ":", which recovers the layout written by earlier
        iterations (their peer ids contained no ":")."""
        tasks = self.data["tasks"]
        for key, value in list(tasks.items()):
            if isinstance(value, dict) and ("id" in value or "status" in value) \
                    and ":" in key:
                peer, _, task_id = key.partition(":")
                tasks.setdefault(peer, {})[task_id] = value
                del tasks[key]
        for name in ("messages", "outgoing"):
            mapping = self.data[name]
            for key, value in list(mapping.items()):
                if isinstance(value, dict) \
                        and ("task_id" in value or "at" in value) and ":" in key:
                    peer, _, entry_id = key.partition(":")
                    mapping.setdefault(peer, {})[entry_id] = value
                    del mapping[key]
        processed = self.data["processed"]
        for key, value in list(processed.items()):
            looks_like_entry = isinstance(value, str) or (
                isinstance(value, dict) and ("note" in value or "at" in value))
            if looks_like_entry and ":" in key:
                peer, _, nonce = key.partition(":")
                processed.setdefault(peer, {})[nonce] = value
                del processed[key]
        # Tasks that arrive through this migration — and any stored
        # task that predates task update times — have no retention
        # clock. Give them one, starting at the migration time, so
        # the pruning rule applies to them on the same terms as to
        # every other task (terminal ones age out from here;
        # non-terminal ones are never pruned, stamp or not).
        times = self.data["task_times"]
        for peer, scope in self.data["tasks"].items():
            if not isinstance(scope, dict):
                continue
            peer_times = times.setdefault(peer, {})
            for task_id in scope:
                if task_id not in peer_times:
                    peer_times[task_id] = _now_iso()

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
            mapping = self.data[name]
            for peer in list(mapping):
                self._prune_map(mapping[peer], cutoff)
                if not mapping[peer]:
                    del mapping[peer]
        times = self.data["task_times"]
        tasks = self.data["tasks"]
        for peer in list(times):
            for task_id, at in list(times[peer].items()):
                ts = _parse_ts(at)
                if ts is None or ts >= cutoff:
                    continue
                task = tasks.get(peer, {}).get(task_id)
                if task is not None:
                    state, _ = _status_of(task)
                    if state not in TERMINAL_STATES:
                        # A non-terminal task is never pruned: its
                        # owner may resume it however late (a task
                        # parked in INPUT_REQUIRED for a month is
                        # still continuable). Only finished work
                        # ages out of the ledger.
                        continue
                del times[peer][task_id]
                if peer in tasks:
                    tasks[peer].pop(task_id, None)
            if not times[peer]:
                del times[peer]

    @staticmethod
    def _prune_map(mapping, cutoff):
        for key, entry in list(mapping.items()):
            at = entry.get("at") if isinstance(entry, dict) else None
            if not at:
                continue  # legacy entry without timestamp: kept
            ts = _parse_ts(at)
            if ts is not None and ts < cutoff:
                del mapping[key]

    # tasks, scoped per peer (peer is REQUIRED: no unscoped keys)
    @staticmethod
    def _check_peer(peer: str):
        if not isinstance(peer, str) or not peer:
            raise ValueError("a non-empty peer agent id is required")

    def put_task(self, task_json: dict, peer: str) -> dict:
        """Store a task, honouring status monotonicity, and return the
        authoritative stored task (which may be the previous version
        when the update is stale or would leave a terminal state).
        The stored copy's history is capped at MAX_TASK_HISTORY
        entries, newest kept."""
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            scope = self.data["tasks"].setdefault(peer, {})
            existing = scope.get(task_json["id"])
            if existing is not None and not self._update_allowed(existing, task_json):
                return existing
            stored = task_json
            history = stored.get("history")
            if isinstance(history, list) and len(history) > MAX_TASK_HISTORY:
                stored = copy.deepcopy(stored)
                stored["history"] = history[-MAX_TASK_HISTORY:]
            scope[stored["id"]] = stored
            self.data["task_times"].setdefault(peer, {})[stored["id"]] = _now_iso()
            self._save()
            return stored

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
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            task = self.data["tasks"].get(peer, {}).get(task_id)
            return copy.deepcopy(task) if task is not None else None

    def find_task_by_message(self, peer: str, message_id: str):
        """Find a stored task in this peer's scope whose history carries
        the given messageId. This is the crash-recovery path behind
        SendMessage idempotency: if a task was committed but the
        message index was not (the process died in between), the task
        itself is still found and re-answered, never re-executed."""
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            for task in self.data["tasks"].get(peer, {}).values():
                history = task.get("history") or []
                if any(isinstance(h, dict) and h.get("messageId") == message_id
                       for h in history):
                    return copy.deepcopy(task)
            return None

    # SendMessage idempotency: (peer, messageId) -> task ref. The entry
    # also carries the hash of the request that produced it, so a
    # re-send of the same messageId with a DIFFERENT request can be
    # told apart from a genuine retry (SPEC Section 8.1).
    def get_message(self, peer: str, message_id: str):
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            entry = self.data["messages"].get(peer, {}).get(message_id)
            return dict(entry) if entry else None

    def record_message(self, peer: str, message_id: str, task_id: str,
                       context_id: str = "", request_hash: str = None):
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            entry = {
                "task_id": task_id,
                "context_id": context_id,
                "at": _now_iso(),
            }
            if request_hash is not None:
                entry["request_hash"] = request_hash
            self.data["messages"].setdefault(peer, {})[message_id] = entry
            self._save()

    # Outgoing SendMessage record: (peer, messageId) for every request
    # THIS agent sent. It is what makes an incoming TaskResult
    # acceptable: a result is only taken in when it answers a request
    # recorded here (or names a task already held in that peer's scope).
    def record_outgoing(self, peer: str, message_id: str, context_id: str = "",
                        task_id: str = None):
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            self.data["outgoing"].setdefault(peer, {})[message_id] = {
                "task_id": task_id,
                "context_id": context_id,
                "at": _now_iso(),
            }
            self._save()

    def get_outgoing(self, peer: str, message_id: str):
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            entry = self.data["outgoing"].get(peer, {}).get(message_id)
            return dict(entry) if entry else None

    def set_outgoing_task(self, peer: str, message_id: str, task_id: str):
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            entry = self.data["outgoing"].get(peer, {}).get(message_id)
            if entry is not None:
                entry["task_id"] = task_id
                self._save()

    # replay protection: processed nonces, scoped per sender peer
    def seen(self, peer: str, nonce: str) -> bool:
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            return nonce in self.data["processed"].get(peer, {})

    def mark_processed(self, peer: str, nonce: str, note: str = ""):
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            self.data["processed"].setdefault(peer, {})[nonce] = {
                "note": note,
                "at": _now_iso(),
            }
            self._save()

    def claim_processed(self, peer: str, nonce: str, note: str = "") -> bool:
        """Atomic check-and-set under one lock: True when this caller
        claimed the (peer, nonce) pair, False when it was already
        processed."""
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            scope = self.data["processed"].setdefault(peer, {})
            if nonce in scope:
                return False
            scope[nonce] = {
                "note": note,
                "at": _now_iso(),
            }
            self._save()
            return True

    def release_processed(self, peer: str, nonce: str):
        """Undo a claim (used when processing failed before any effect,
        so a retry of the same mail is not silently ignored)."""
        self._check_peer(peer)
        with self._locked():
            self._refresh()
            scope = self.data["processed"].get(peer, {})
            if nonce in scope:
                del scope[nonce]
                self._save()
