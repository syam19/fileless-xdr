"""config.py – handles loading and live-reloading of JSON policy/config."""
import json, os, time

class ConfigWatcher:
    def __init__(self, path):
        self.path = path
        self._mtime = 0
        self.data = {}

    def load(self):
        try:
            mtime = os.path.getmtime(self.path)
            if mtime != self._mtime:
                with open(self.path, "r", encoding="utf-8") as f:
                    self.data = json.load(f)
                self._mtime = mtime
                print(f"[config] reloaded {self.path}")
        except Exception as e:
            print("[config] load error:", e)
        return self.data
