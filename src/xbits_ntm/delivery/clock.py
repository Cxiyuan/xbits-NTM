"""Clock injection for deterministic delivery tests and replay evidence."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Protocol


class Clock(Protocol):
    def now_utc(self) -> str: ...

    def sleep(self, seconds: float) -> None: ...


class SystemClock:
    def now_utc(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds)
