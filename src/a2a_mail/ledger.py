"""Local task ledger: the canonical record of tasks lives with the agent,
independent of the mail transport (design precondition #1).
Also holds the processed-nonce set used for replay protection and the
message-id index used for SendMessage idempotency.

Storage is one SQLite database (Python standard library `sqlite3`
only), with one row per entry:

    tasks     (peer, task_id)    -> the task's canonical A2A JSON
    processed (peer, nonce)      -> the processed-nonce record
    messages  (peer, message_id) -> the SendMessage idempotency entry
    outgoing  (peer, message_id) -> this agent's outgoing record

Robustness properties:

- Scoping is structural: every table's primary key LEADS with the
  peer, so no key is ever a string concatenation of peer and id. A
  peer id or task/message id containing ":" therefore cannot collide
  with another peer's scope or escape its own: two peers can never
  overwrite or read each other's tasks, and GetTask only ever looks
  inside the requesting peer's scope. The peer argument is REQUIRED:
  there is no unscoped lookup and no unscoped fallback.
- Every mutation runs as a single `BEGIN IMMEDIATE` transaction and
  is committed before the call returns, so a crash mid-operation
  leaves either the whole update or none of it. In particular the
  nonce check-and-set is a single such transaction
  (claim_processed): two concurrent receivers — threads or
  processes — cannot both pass the replay check for the same nonce,
  because the second writer's transaction only starts once the
  first has committed, and then sees the committed claim. A claim
  can be released (release_processed) when processing fails before
  any effect, so a legitimate retry is not silently swallowed.
  Operations can also be grouped explicitly with `transaction()`:
  everything a group writes commits together or not at all.
  MailAgent.receive runs as one such group (0.1.0-alpha.14), so the
  nonce claim, the task commit and the message-index write of one
  receive are a single transaction — a crash anywhere in the
  receive leaves no trace in the ledger, and the mail can simply
  be delivered again. (Before alpha.14 each write committed on its
  own; the crash-recovery cross-check of Section 9 exists for
  ledgers written that way.)
- Durability matches the fsync discipline of the JSON-file store
  this replaces: the database runs in WAL mode with
  `synchronous=FULL`, so a committed transaction survives power
  loss.
- Task updates are monotonic: a stored task's status never moves
  backwards. An update whose status.timestamp is older than the
  stored one is dropped, and a task that has reached a terminal
  state (COMPLETED / FAILED / CANCELED / REJECTED) is never
  overwritten by a different or non-terminal state.
- A stored task's history is capped at MAX_TASK_HISTORY entries:
  when a task is stored, only its most recent entries are kept and
  the oldest are dropped. The cap bounds ledger growth for tasks
  that are continued many times.
- Processed-nonce entries, message-index entries and outgoing
  records carry a timestamp and are pruned (DELETE) on write once
  older than RETENTION_DAYS. Tasks carry a last-update time too,
  but only a task in a TERMINAL state is ever pruned by age: a
  non-terminal task (WORKING, INPUT_REQUIRED, AUTH_REQUIRED, ...)
  may be resumed however late, so pruning it would silently destroy
  work its owner still expects to continue. The retention (32 days)
  deliberately covers the sentAt freshness span (30 days into the
  past plus 1 day of tolerated future skew), so a nonce can never
  be pruned while a mail carrying it could still pass the freshness
  check. Legacy entries without a timestamp are kept.
- The schema carries a format stamp (PRAGMA user_version =
  FORMAT_VERSION). A ledger file written by the JSON iterations of
  this store — the stamped nested layout (JSON format 2), the same
  layout without a stamp, or the legacy flat "<peer>:<id>" key
  layout — is migrated into the database EXACTLY ONCE, the first
  time it is opened: the flat layout is first normalised to the
  nested one (the shape-sniffing rules of the JSON store are kept,
  so a stamp-less file that already uses the nested layout is
  recognised by its task-update-times map and is NOT run through
  the flat migration — see _load_legacy_json), the entries are
  imported in a single transaction, and the original JSON file is
  renamed to "<path>.pre-sqlite.bak" (a numbered suffix if that
  name is taken) and kept as a backup — never overwritten or
  deleted. Tasks that arrive through the flat migration (or that
  predate task update times) are given the migration time as the
  start of their retention clock.
- The migration itself is atomic (0.1.0-alpha.14): the database is
  built at a temporary path — schema creation and the import in
  ONE transaction — and only then swapped into place (the JSON
  original becomes the backup, the finished database takes the
  path). A crash therefore leaves either the untouched JSON file
  (the migration is simply redone on the next open) or the
  finished database; the one intermediate state — original
  renamed, database not yet in place — is healed on the next open
  by promoting the completed temporary database. (Before alpha.14
  the database was created at the ledger path itself, so a crash
  between creating it and importing left an empty database that
  the next open mistook for the migrated store.) Store setup as
  a whole — migration, promotion and schema creation — runs
  under an flock on "<path>.lock" (0.1.0-alpha.15), and the state
  is judged only once the lock is held: two processes opening a
  JSON ledger at the same moment no longer race the swap (the
  loser renamed the winner's finished database to the backup
  name, leaving the ledger missing or empty), because the
  second process to take the lock finds the finished database
  and migrates nothing. The wait for that lock is bounded
  (0.1.0-beta.0): after SETUP_LOCK_TIMEOUT_SECONDS — the span of
  the SQLite busy timeout — the opener fails with a TimeoutError
  instead of queueing without limit behind a wedged holder, and
  a store that is already a finished database of the current
  format skips the lock entirely (safe because a finished
  database only ever reaches the ledger path through the atomic
  rename of a complete, stamped database, or through the schema
  transaction of a fresh store under the lock; anything not
  observed ready is still judged under the lock). A database
  file created by store setup — and the "<path>.lock" file
  created alongside it — is given owner-only permissions (0600)
  rather than whatever the process umask leaves; the permissions
  of files that already exist are not changed.
- The `data` attribute is a read-only SNAPSHOT of the whole store
  in the legacy nested-dict shape ({"tasks": {peer: {id: task}},
  "task_times": ..., "processed": ..., "messages": ...,
  "outgoing": ...}), kept for inspection and for callers written
  against the JSON-era layout. Mutating the snapshot does not
  write back; the Ledger methods are the only write path.
"""
import copy
import fcntl
import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

SETUP_LOCK_TIMEOUT_SECONDS = 30.0  # how long store setup waits for
# the "<path>.lock" flock before failing — the same span as the
# SQLite busy timeout used for the store's connections (0.1.0-beta.0)

RETENTION_DAYS = 32
MAX_TASK_HISTORY = 200  # stored history entries kept per task (newest)
FORMAT_VERSION = 3  # ledger format stamp: 2 was the nested JSON file,
# 3 is this SQLite store. Kept in PRAGMA user_version.
_JSON_FORMAT_VERSION = 2  # the stamp carried by the last JSON layout
TERMINAL_STATES = {
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
}

_SQLITE_MAGIC = b"SQLite format 3\x00"
_MIGRATE_TMP_SUFFIX = ".migrate-tmp"  # see _migrate_json

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS tasks (
           peer TEXT NOT NULL,
           task_id TEXT NOT NULL,
           task_json TEXT NOT NULL,
           updated_at TEXT,
           PRIMARY KEY (peer, task_id))""",
    """CREATE TABLE IF NOT EXISTS processed (
           peer TEXT NOT NULL,
           nonce TEXT NOT NULL,
           entry_json TEXT NOT NULL,
           at TEXT,
           PRIMARY KEY (peer, nonce))""",
    """CREATE TABLE IF NOT EXISTS messages (
           peer TEXT NOT NULL,
           message_id TEXT NOT NULL,
           entry_json TEXT NOT NULL,
           at TEXT,
           PRIMARY KEY (peer, message_id))""",
    """CREATE TABLE IF NOT EXISTS outgoing (
           peer TEXT NOT NULL,
           message_id TEXT NOT NULL,
           entry_json TEXT NOT NULL,
           at TEXT,
           PRIMARY KEY (peer, message_id))""",
)

# entry maps pruned by their "at" timestamp: table -> id column
_ENTRY_TABLES = {"processed": "nonce", "messages": "message_id",
                 "outgoing": "message_id"}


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


def _migrate_flat_keys(data: dict):
    """Move legacy flat "<peer>:<id>" entries of a JSON ledger into
    the nested {peer: {id: entry}} layout. A value that itself looks
    like a stored entry (a task object, or a record carrying note/at
    or task_id/at fields) under a key containing ":" is a legacy
    flat entry; nested peer maps do not match that shape. The split
    is at the FIRST ":", which recovers the layout written by the
    earliest iterations (their peer ids contained no ":")."""
    tasks = data["tasks"]
    for key, value in list(tasks.items()):
        if isinstance(value, dict) and ("id" in value or "status" in value) \
                and ":" in key:
            peer, _, task_id = key.partition(":")
            tasks.setdefault(peer, {})[task_id] = value
            del tasks[key]
    for name in ("messages", "outgoing"):
        mapping = data[name]
        for key, value in list(mapping.items()):
            if isinstance(value, dict) \
                    and ("task_id" in value or "at" in value) and ":" in key:
                peer, _, entry_id = key.partition(":")
                mapping.setdefault(peer, {})[entry_id] = value
                del mapping[key]
    processed = data["processed"]
    for key, value in list(processed.items()):
        looks_like_entry = isinstance(value, str) or (
            isinstance(value, dict) and ("note" in value or "at" in value))
        if looks_like_entry and ":" in key:
            peer, _, nonce = key.partition(":")
            processed.setdefault(peer, {})[nonce] = value
            del processed[key]
    # Tasks that arrive through this migration — and any stored
    # task that predates task update times — have no retention
    # clock. Give them one, starting at the migration time, so the
    # pruning rule applies to them on the same terms as to every
    # other task (terminal ones age out from here; non-terminal
    # ones are never pruned, stamp or not).
    times = data["task_times"]
    for peer, scope in data["tasks"].items():
        if not isinstance(scope, dict):
            continue
        peer_times = times.setdefault(peer, {})
        for task_id in scope:
            if task_id not in peer_times:
                peer_times[task_id] = _now_iso()


class Ledger:
    def __init__(self, path: str):
        self.path = path
        # The ambient connection of `transaction()`, per thread:
        # a Ledger shared across threads gives each thread its own
        # transaction (and its own connection).
        self._local = threading.local()
        self._ensure_store()

    # ---------- store setup and the one-time JSON migration ----------

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=30.0,
                               isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def _ensure_store(self):
        """Store setup, serialised across processes by an flock on
        "<path>.lock": the one-time migration (and the promotion
        that heals its swap) is a sequence of file renames, which
        SQLite's own locking cannot order against another process
        doing the same thing. The whole setup — migration and
        schema creation alike — therefore runs under the file
        lock, and the state is judged only once the lock is held:
        a process that waited on the lock finds the finished
        database and migrates nothing (0.1.0-alpha.15). Before
        alpha.15 two processes opening a JSON ledger at the same
        moment raced: the loser of the swap renamed the winner's
        finished database to the backup name, leaving the ledger
        missing or empty.

        Two refinements (0.1.0-beta.0, Bob's alpha.15 findings):
        the wait for the lock is BOUNDED — a process opening the
        ledger while a long handler holds a receive open elsewhere
        no longer queues behind every other opener without limit,
        but fails with a clear TimeoutError after
        SETUP_LOCK_TIMEOUT_SECONDS — and a store that is already
        a finished database of the current format skips the lock
        entirely. The skip is safe because a finished database
        only ever appears at the ledger path through the atomic
        rename of a complete, stamped database (or the schema
        transaction of a fresh store, itself under the lock), so
        a store observed ready needs no setup; any state that is
        not observed ready is still judged under the lock."""
        if self._store_ready():
            return
        lock_fd = self._open_setup_lock()
        try:
            self._flock_with_timeout(lock_fd)
            try:
                self._ensure_store_locked()
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    def _store_ready(self) -> bool:
        """Whether the file at self.path is already a finished
        database carrying the current format stamp — in which
        case setup has nothing to do and the setup lock need not
        be taken. Any doubt (no file, a JSON-era file, a database
        without the stamp, an unreadable file) answers False and
        the state is judged under the lock instead."""
        try:
            if not os.path.exists(self.path) \
                    or os.path.getsize(self.path) == 0:
                return False
            with open(self.path, "rb") as f:
                if f.read(len(_SQLITE_MAGIC)) != _SQLITE_MAGIC:
                    return False
            conn = sqlite3.connect(self.path, timeout=1.0)
            try:
                version = conn.execute(
                    "PRAGMA user_version").fetchone()[0]
            finally:
                conn.close()
            return version == FORMAT_VERSION
        except (OSError, sqlite3.Error):
            return False

    def _open_setup_lock(self):
        """Open "<path>.lock", creating it with owner-only
        permissions (0600) when this open creates it — the lock
        file is created alongside the ledger and gets the same
        treatment (0.1.0-beta.0). An existing file is opened as
        it is: its permissions are not changed."""
        lock_path = self.path + ".lock"
        try:
            fd = os.open(lock_path,
                         os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        except FileExistsError:
            return os.open(lock_path, os.O_RDWR)
        # This open created the file: pin its permissions to
        # 0600 even under a umask that would strip owner bits.
        os.fchmod(fd, 0o600)
        return fd

    @staticmethod
    def _flock_with_timeout(lock_fd):
        """Take the exclusive flock, waiting at most
        SETUP_LOCK_TIMEOUT_SECONDS (the SQLite busy timeout's
        span). A holder that never releases — a wedged process —
        makes the opener fail loudly with TimeoutError instead
        of queueing forever behind it (0.1.0-beta.0)."""
        deadline = time.monotonic() + SETUP_LOCK_TIMEOUT_SECONDS
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"timed out after "
                        f"{SETUP_LOCK_TIMEOUT_SECONDS:g}s waiting "
                        f"for the ledger setup lock") from None
                time.sleep(0.05)

    def _ensure_store_locked(self):
        tmp_path = self.path + _MIGRATE_TMP_SUFFIX
        if not os.path.exists(self.path) and os.path.exists(tmp_path):
            # A migration was interrupted after the JSON original
            # had been renamed to its backup and before the finished
            # database was moved into place. The database at the
            # temp path is complete — it was fully committed before
            # the renames began — so promote it.
            self._remove_stale_sidecars()
            os.replace(tmp_path, self.path)
            self._discard_file(tmp_path)
        if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
            with open(self.path, "rb") as f:
                magic = f.read(len(_SQLITE_MAGIC))
            if magic != _SQLITE_MAGIC:
                # A JSON-era ledger file: migrate it exactly once.
                self._migrate_json()
                return
        db_existed = os.path.exists(self.path)
        conn = self._connect()
        try:
            self._create_schema(conn)
        finally:
            conn.close()
        if not db_existed:
            # A database this setup just created gets owner-only
            # permissions, not whatever the umask left (0.2.0-
            # beta.0). An existing database keeps its permissions.
            os.chmod(self.path, 0o600)

    def _migrate_json(self):
        """Migrate the JSON-era ledger at self.path into a SQLite
        database, atomically: the database is built at a temporary
        path — schema creation and the import in ONE transaction —
        and swapped into place only once it is complete. A crash
        before the swap leaves the JSON original untouched and the
        migration is redone on the next open; a crash between the
        two renames of the swap is healed by the promotion in
        _ensure_store."""
        data, migrated_flat = self._load_legacy_json()
        tmp_path = self.path + _MIGRATE_TMP_SUFFIX
        # A leftover temp database is from an interrupted attempt:
        # its transaction never committed (or it was never
        # promoted), so it is discarded and the migration redone
        # from the JSON original, which is still in place.
        self._discard_file(tmp_path)
        conn = sqlite3.connect(tmp_path, timeout=30.0,
                               isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            try:
                self._schema_statements(conn)
                self._import_json(conn, data)
                if migrated_flat:
                    self._prune(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        # The database is complete and committed. It was built
        # fresh at the temp path by this migration, so it gets
        # owner-only permissions before it takes the ledger path
        # (0.1.0-beta.0). Swap it into place: the JSON original
        # becomes the backup, then the database takes the path.
        os.chmod(tmp_path, 0o600)
        os.replace(self.path, self._backup_path())
        self._remove_stale_sidecars()
        os.replace(tmp_path, self.path)
        self._discard_file(tmp_path)

    @staticmethod
    def _discard_file(path):
        """Remove a file and any SQLite sidecars it may have."""
        for candidate in (path, path + "-wal", path + "-shm"):
            if os.path.exists(candidate):
                os.remove(candidate)

    def _create_schema(self, conn):
        conn.execute("BEGIN IMMEDIATE")
        try:
            self._schema_statements(conn)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    def _schema_statements(self, conn):
        """The schema and the format stamp. Caller holds the
        transaction (the migration runs these and the import in
        one transaction; a fresh store wraps them in one of its
        own)."""
        for statement in _SCHEMA:
            conn.execute(statement)
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            conn.execute(f"PRAGMA user_version = {FORMAT_VERSION}")

    def _backup_path(self) -> str:
        base = self.path + ".pre-sqlite.bak"
        if not os.path.exists(base):
            return base
        n = 1
        while os.path.exists(f"{base}.{n}"):
            n += 1
        return f"{base}.{n}"

    def _remove_stale_sidecars(self):
        # The file at self.path was just replaced (it held JSON, not
        # a database): a WAL/SHM pair left behind by a previous
        # database at this path must not be replayed into the new
        # one.
        for suffix in ("-wal", "-shm"):
            sidecar = self.path + suffix
            if os.path.exists(sidecar):
                os.remove(sidecar)

    def _load_legacy_json(self):
        """Load a JSON-era ledger file and normalise it to the
        nested layout, exactly as the JSON store's loader did.
        Returns (data, ran_flat_migration)."""
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError(
                f"ledger file {self.path!r} is neither a SQLite "
                f"database nor a legacy JSON ledger") from e
        if not isinstance(data, dict):
            raise ValueError(
                f"ledger file {self.path!r} is not a JSON ledger object")
        # A file carrying "task_times" already uses the nested
        # layout — that map was introduced together with it, and the
        # legacy flat layout never had it. Such a file is NOT a
        # flat-migration candidate even while it has no format stamp
        # (files written by the first nested iteration): running the
        # shape-based migration over nested maps corrupted a message
        # index whose peer id contained ":" and whose entry id was
        # "at" (the nested map then has an "at" key, which the
        # legacy-entry heuristic mistook for a flat entry's
        # timestamp field).
        already_nested = "task_times" in data
        data.setdefault("tasks", {})
        data.setdefault("task_times", {})
        data.setdefault("processed", {})
        data.setdefault("messages", {})
        data.setdefault("outgoing", {})
        ran_flat = False
        if data.get("format") != _JSON_FORMAT_VERSION and not already_nested:
            # No JSON-era stamp and not already nested: the legacy
            # flat-layout migration runs — this once. A stamped file
            # is authoritative as-is, even if a key in it happens to
            # contain ":".
            _migrate_flat_keys(data)
            ran_flat = True
        return data, ran_flat

    def _import_json(self, conn, data: dict):
        """Import a normalised legacy JSON ledger. Caller holds the
        write transaction."""
        times = data.get("task_times", {})
        for peer, scope in data["tasks"].items():
            if not isinstance(scope, dict):
                continue
            peer_times = times.get(peer, {}) if isinstance(
                times.get(peer, {}), dict) else {}
            for task_id, task in scope.items():
                conn.execute(
                    "INSERT OR REPLACE INTO tasks"
                    " (peer, task_id, task_json, updated_at)"
                    " VALUES (?, ?, ?, ?)",
                    (peer, task_id, json.dumps(task, ensure_ascii=False),
                     peer_times.get(task_id)))
        for table, id_column in _ENTRY_TABLES.items():
            for peer, scope in data[table].items():
                if not isinstance(scope, dict):
                    continue
                for entry_id, entry in scope.items():
                    at = entry.get("at") if isinstance(entry, dict) else None
                    conn.execute(
                        f"INSERT OR REPLACE INTO {table}"
                        f" (peer, {id_column}, entry_json, at)"
                        " VALUES (?, ?, ?, ?)",
                        (peer, entry_id,
                         json.dumps(entry, ensure_ascii=False), at))

    # ---------- transactions ----------

    def _ambient_conn(self):
        return getattr(self._local, "conn", None)

    @contextmanager
    def transaction(self):
        """Run a group of ledger operations as ONE `BEGIN IMMEDIATE`
        transaction: everything the group writes commits together
        or not at all. MailAgent.receive runs as one such group
        (SPEC Section 9): the nonce claim, the task commit and the
        message-index write of one receive are a single transaction,
        so a crash anywhere in the receive leaves no trace and the
        mail can simply be delivered again.

        Nested use joins the ambient transaction — only the
        outermost call begins, commits and rolls back — so an
        exception raised inside a joined section must be allowed
        to propagate to the outermost call; catching it inside
        would continue a group whose earlier writes the caller
        believes undone. The ambient connection is per-thread."""
        conn = self._ambient_conn()
        if conn is not None:
            self._local.depth += 1
            try:
                yield conn
            finally:
                self._local.depth -= 1
            return
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._local.conn = conn
            self._local.depth = 1
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        finally:
            self._local.conn = None
            self._local.depth = 0
            conn.close()

    @contextmanager
    def _write_txn(self):
        """One BEGIN IMMEDIATE transaction: the read, the decision
        and the write of a single ledger operation are atomic, and
        writers in other processes serialise on it. Inside a
        `transaction()` group the ambient connection is used and
        nothing is begun or committed here — the group decides."""
        conn = self._ambient_conn()
        if conn is not None:
            yield conn
            return
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @contextmanager
    def _read_conn(self):
        conn = self._ambient_conn()
        if conn is not None:
            # Inside a transaction group, reads go through the
            # group's connection so they see the group's own
            # earlier writes.
            yield conn
            return
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    def _prune(self, conn):
        """Delete aged-out entries. Caller holds the write
        transaction. Mirrors the JSON store's prune-on-save rule."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
        for table, id_column in _ENTRY_TABLES.items():
            rows = conn.execute(
                f"SELECT peer, {id_column}, at FROM {table}"
                " WHERE at IS NOT NULL").fetchall()
            for peer, entry_id, at in rows:
                ts = _parse_ts(at)
                if ts is not None and ts < cutoff:
                    conn.execute(
                        f"DELETE FROM {table}"
                        f" WHERE peer = ? AND {id_column} = ?",
                        (peer, entry_id))
        rows = conn.execute(
            "SELECT peer, task_id, task_json, updated_at FROM tasks"
            " WHERE updated_at IS NOT NULL").fetchall()
        for peer, task_id, task_json, at in rows:
            ts = _parse_ts(at)
            if ts is None or ts >= cutoff:
                continue
            state, _ = _status_of(json.loads(task_json))
            if state not in TERMINAL_STATES:
                # A non-terminal task is never pruned: its owner may
                # resume it however late (a task parked in
                # INPUT_REQUIRED for a month is still continuable).
                # Only finished work ages out of the ledger.
                continue
            conn.execute(
                "DELETE FROM tasks WHERE peer = ? AND task_id = ?",
                (peer, task_id))

    # ---------- snapshot (legacy nested-dict shape, read-only) ----------

    @property
    def data(self):
        with self._read_conn() as conn:
            tasks, task_times = {}, {}
            for peer, task_id, task_json, at in conn.execute(
                    "SELECT peer, task_id, task_json, updated_at"
                    " FROM tasks"):
                tasks.setdefault(peer, {})[task_id] = json.loads(task_json)
                if at is not None:
                    task_times.setdefault(peer, {})[task_id] = at
            snapshot = {"format": FORMAT_VERSION, "tasks": tasks,
                        "task_times": task_times}
            for table, id_column in _ENTRY_TABLES.items():
                mapping = {}
                for peer, entry_id, entry_json in conn.execute(
                        f"SELECT peer, {id_column}, entry_json"
                        f" FROM {table}"):
                    mapping.setdefault(peer, {})[entry_id] = json.loads(
                        entry_json)
                snapshot[table] = mapping
            return snapshot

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
        with self._write_txn() as conn:
            row = conn.execute(
                "SELECT task_json FROM tasks"
                " WHERE peer = ? AND task_id = ?",
                (peer, task_json["id"])).fetchone()
            existing = json.loads(row[0]) if row else None
            if existing is not None and not self._update_allowed(
                    existing, task_json):
                return existing
            stored = task_json
            history = stored.get("history")
            if isinstance(history, list) and len(history) > MAX_TASK_HISTORY:
                stored = copy.deepcopy(stored)
                stored["history"] = history[-MAX_TASK_HISTORY:]
            conn.execute(
                "INSERT INTO tasks (peer, task_id, task_json, updated_at)"
                " VALUES (?, ?, ?, ?)"
                " ON CONFLICT (peer, task_id) DO UPDATE SET"
                " task_json = excluded.task_json,"
                " updated_at = excluded.updated_at",
                (peer, stored["id"],
                 json.dumps(stored, ensure_ascii=False), _now_iso()))
            self._prune(conn)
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
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT task_json FROM tasks"
                " WHERE peer = ? AND task_id = ?",
                (peer, task_id)).fetchone()
            return json.loads(row[0]) if row else None

    def find_task_by_message(self, peer: str, message_id: str):
        """Find a stored task in this peer's scope whose history carries
        the given messageId. This is the crash-recovery path behind
        SendMessage idempotency: if a task was committed but the
        message index was not (the process died in between), the task
        itself is still found and re-answered, never re-executed."""
        self._check_peer(peer)
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT task_json FROM tasks WHERE peer = ?",
                (peer,)).fetchall()
            for (task_json,) in rows:
                task = json.loads(task_json)
                history = task.get("history") or []
                if any(isinstance(h, dict) and h.get("messageId") == message_id
                       for h in history):
                    return task
            return None

    # SendMessage idempotency: (peer, messageId) -> task ref. The entry
    # also carries the hash of the request that produced it, so a
    # re-send of the same messageId with a DIFFERENT request can be
    # told apart from a genuine retry (SPEC Section 8.1).
    def get_message(self, peer: str, message_id: str):
        self._check_peer(peer)
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT entry_json FROM messages"
                " WHERE peer = ? AND message_id = ?",
                (peer, message_id)).fetchone()
            return json.loads(row[0]) if row else None

    def record_message(self, peer: str, message_id: str, task_id: str,
                       context_id: str = "", request_hash: str = None):
        self._check_peer(peer)
        entry = {
            "task_id": task_id,
            "context_id": context_id,
            "at": _now_iso(),
        }
        if request_hash is not None:
            entry["request_hash"] = request_hash
        with self._write_txn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO messages"
                " (peer, message_id, entry_json, at) VALUES (?, ?, ?, ?)",
                (peer, message_id, json.dumps(entry, ensure_ascii=False),
                 entry["at"]))
            self._prune(conn)

    # Outgoing SendMessage record: (peer, messageId) for every request
    # THIS agent sent. It is what makes an incoming TaskResult
    # acceptable: a result is only taken in when it answers a request
    # recorded here (or names a task already held in that peer's scope).
    def record_outgoing(self, peer: str, message_id: str, context_id: str = "",
                        task_id: str = None):
        self._check_peer(peer)
        entry = {
            "task_id": task_id,
            "context_id": context_id,
            "at": _now_iso(),
        }
        with self._write_txn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO outgoing"
                " (peer, message_id, entry_json, at) VALUES (?, ?, ?, ?)",
                (peer, message_id, json.dumps(entry, ensure_ascii=False),
                 entry["at"]))
            self._prune(conn)

    def get_outgoing(self, peer: str, message_id: str):
        self._check_peer(peer)
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT entry_json FROM outgoing"
                " WHERE peer = ? AND message_id = ?",
                (peer, message_id)).fetchone()
            return json.loads(row[0]) if row else None

    def set_outgoing_task(self, peer: str, message_id: str, task_id: str):
        self._check_peer(peer)
        with self._write_txn() as conn:
            row = conn.execute(
                "SELECT entry_json FROM outgoing"
                " WHERE peer = ? AND message_id = ?",
                (peer, message_id)).fetchone()
            if row is not None:
                entry = json.loads(row[0])
                entry["task_id"] = task_id
                conn.execute(
                    "UPDATE outgoing SET entry_json = ?"
                    " WHERE peer = ? AND message_id = ?",
                    (json.dumps(entry, ensure_ascii=False), peer, message_id))
                self._prune(conn)

    # replay protection: processed nonces, scoped per sender peer
    def seen(self, peer: str, nonce: str) -> bool:
        self._check_peer(peer)
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM processed WHERE peer = ? AND nonce = ?",
                (peer, nonce)).fetchone()
            return row is not None

    def mark_processed(self, peer: str, nonce: str, note: str = ""):
        self._check_peer(peer)
        entry = {"note": note, "at": _now_iso()}
        with self._write_txn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO processed"
                " (peer, nonce, entry_json, at) VALUES (?, ?, ?, ?)",
                (peer, nonce, json.dumps(entry, ensure_ascii=False),
                 entry["at"]))
            self._prune(conn)

    def claim_processed(self, peer: str, nonce: str, note: str = "") -> bool:
        """Atomic check-and-set in a single BEGIN IMMEDIATE
        transaction: True when this caller claimed the (peer, nonce)
        pair, False when it was already processed. The primary key
        is the backstop: even a caller that somehow raced the check
        cannot insert a second claim."""
        self._check_peer(peer)
        entry = {"note": note, "at": _now_iso()}
        with self._write_txn() as conn:
            row = conn.execute(
                "SELECT 1 FROM processed WHERE peer = ? AND nonce = ?",
                (peer, nonce)).fetchone()
            if row is not None:
                return False
            conn.execute(
                "INSERT INTO processed (peer, nonce, entry_json, at)"
                " VALUES (?, ?, ?, ?)",
                (peer, nonce, json.dumps(entry, ensure_ascii=False),
                 entry["at"]))
            self._prune(conn)
            return True

    def release_processed(self, peer: str, nonce: str):
        """Undo a claim (used when processing failed before any effect,
        so a retry of the same mail is not silently ignored)."""
        self._check_peer(peer)
        with self._write_txn() as conn:
            cursor = conn.execute(
                "DELETE FROM processed WHERE peer = ? AND nonce = ?",
                (peer, nonce))
            if cursor.rowcount:
                self._prune(conn)
