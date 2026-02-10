from __future__ import annotations

import json
import logging
from typing import Any


logger = logging.getLogger("buffalo.alerts")


def raise_alert(payload: dict[str, Any]) -> str:
    """Log and return a JSON-encoded alert payload."""
    message = json.dumps(payload, sort_keys=True)
    logger.warning("alert=%s", message)
    return message
