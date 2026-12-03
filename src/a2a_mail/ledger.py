"""Local task ledger: the canonical record of tasks lives with the agent,
independent of the mail transport (design precondition #1).
Also holds the processed-nonce set used for replay protection.
Storage is one JSON file; writes go through a temp file + rename.
"""
import json
import os


class Ledger:
    def __init__(self, path: str):
        self.path = path
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)
        else:
            self.data = {"tasks": {}, "processed": {}}

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)

    # tasks
    def put_task(self, task_json: dict):
        self.data["tasks"][task_json["id"]] = task_json
        self._save()

    def get_task(self, task_id: str):
        return self.data["tasks"].get(task_id)

    # replay protection: key is "<from-agent>:<nonce>"
    def seen(self, key: str) -> bool:
        return key in self.data["processed"]

    def mark_processed(self, key: str, note: str = ""):
        self.data["processed"][key] = note
        self._save()
