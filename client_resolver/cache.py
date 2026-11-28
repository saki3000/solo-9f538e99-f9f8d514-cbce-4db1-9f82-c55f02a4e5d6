from __future__ import annotations

import os
import threading
from typing import Any

from shared.config import data_path
from shared.storage import load_json, save_json_atomic

DEFAULT_CACHE_PATH = data_path("CLIENT_DATA_DIR", "client", "client-cache.json")


class ClientCache:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or os.environ.get("CLIENT_CACHE_PATH", DEFAULT_CACHE_PATH)
        self.lock = threading.RLock()
        self.data: dict[str, Any] = load_json(self.path, {"dnskey": None, "a": None})
        self.data.setdefault("dnskey", None)
        self.data.setdefault("a", None)
        # Per-kind origin (fetch) TTLs recorded by the last UDP fetch, kept
        # across restarts so a stop-window audit still sees what was received.
        self.data.setdefault("origins", {})

    def get(self, kind: str) -> dict[str, Any] | None:
        with self.lock:
            value = self.data.get(kind)
            return dict(value) if value else None

    def put(self, kind: str, entry: dict[str, Any]) -> None:
        with self.lock:
            self.data[kind] = entry
            self.save()

    def record_origin(self, kind: str, origin: dict[str, Any]) -> None:
        """Store the last fetch's received TTL/signature data with the entry."""
        with self.lock:
            origins = dict(self.data.get("origins") or {})
            origins[kind] = origin
            self.data["origins"] = origins
            self.save()

    def clear(self, kind: str | None = None) -> None:
        with self.lock:
            if kind is None:
                self.data = {"dnskey": None, "a": None, "origins": {}}
            else:
                self.data[kind] = None
                origins = self.data.get("origins") or {}
                origins.pop(kind, None)
            self.save()

    def save(self) -> None:
        save_json_atomic(self.path, self.data)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            import copy

            return copy.deepcopy(self.data)
