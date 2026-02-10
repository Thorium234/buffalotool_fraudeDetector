from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from core.exceptions import ConfigError, SecurityError
from core.models import Rule


class RuleLoader:
    """Load detection rules from JSON or YAML files."""

    def __init__(self, base_dir: Path):
        self.base_dir = base_dir.resolve()

    def load(self, path: str | Path) -> list[Rule]:
        config_path = self._resolve_safe(path)
        data = self._read_config(config_path)
        return self._parse_rules(data)

    def _resolve_safe(self, path: str | Path) -> Path:
        candidate = (self.base_dir / path).resolve()
        if self.base_dir not in candidate.parents and candidate != self.base_dir:
            raise SecurityError(f"Config path escapes base directory: {candidate}")
        return candidate

    def _read_config(self, path: Path) -> dict:
        if not path.exists():
            raise ConfigError(f"Rule config not found: {path}")
        if path.suffix.lower() in {".json"}:
            return json.loads(path.read_text(encoding="utf-8"))
        if path.suffix.lower() in {".yml", ".yaml"}:
            try:
                import yaml  # type: ignore
            except Exception as exc:  # pragma: no cover - optional dependency
                raise ConfigError(
                    "PyYAML is required for YAML rules. Install pyyaml or use JSON."
                ) from exc
            return yaml.safe_load(path.read_text(encoding="utf-8"))
        raise ConfigError(f"Unsupported rule format: {path.suffix}")

    def _parse_rules(self, data: dict) -> list[Rule]:
        if not isinstance(data, dict) or "rules" not in data:
            raise ConfigError("Rule config must be a dict with a 'rules' key")
        rules: Iterable[dict] = data["rules"]
        if not isinstance(rules, list):
            raise ConfigError("'rules' must be a list of rule definitions")
        parsed: list[Rule] = []
        for idx, raw in enumerate(rules):
            if not isinstance(raw, dict):
                raise ConfigError(f"Rule at index {idx} must be an object")
            name = self._require_str(raw, "name", idx)
            indicator = self._require_str(raw, "indicator", idx)
            threshold = self._require_int(raw, "threshold", idx)
            window = raw.get("window_seconds")
            if window is not None and not isinstance(window, int):
                raise ConfigError(f"Rule '{name}' window_seconds must be int")
            severity = raw.get("severity", "medium")
            if not isinstance(severity, str):
                raise ConfigError(f"Rule '{name}' severity must be str")
            parsed.append(
                Rule(
                    name=name,
                    indicator=indicator,
                    threshold=threshold,
                    window_seconds=window,
                    severity=severity,
                )
            )
        return parsed

    @staticmethod
    def _require_str(raw: dict, key: str, idx: int) -> str:
        value = raw.get(key)
        if not isinstance(value, str) or not value:
            raise ConfigError(f"Rule at index {idx} missing or invalid '{key}'")
        return value

    @staticmethod
    def _require_int(raw: dict, key: str, idx: int) -> int:
        value = raw.get(key)
        if not isinstance(value, int) or value < 1:
            raise ConfigError(f"Rule at index {idx} missing or invalid '{key}'")
        return value
