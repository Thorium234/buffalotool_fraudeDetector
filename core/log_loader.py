from __future__ import annotations

from pathlib import Path
from typing import Iterable

from core.exceptions import SecurityError


class LogLoader:
    """Load log lines from a file, enforcing a base directory."""

    def __init__(self, base_dir: Path):
        self.base_dir = base_dir.resolve()

    def load(self, log_path: str | Path) -> Iterable[str]:
        path = self._resolve_safe(log_path)
        if not path.exists():
            raise FileNotFoundError(f"Log not found: {path}")
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                yield line

    def _resolve_safe(self, log_path: str | Path) -> Path:
        candidate = (self.base_dir / log_path).resolve()
        if self.base_dir not in candidate.parents and candidate != self.base_dir:
            raise SecurityError(f"Log path escapes base directory: {candidate}")
        return candidate
