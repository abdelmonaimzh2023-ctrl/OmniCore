#!/usr/bin/env python3
"""session_guard.py — OmniCore launch session guard.

Provides a lightweight session initialization hook used by main.py
during Phase 1 of the startup pipeline.  This is a minimal, safe
implementation that can be extended later with real session
management (timeout, audit logging, etc.).
"""

from __future__ import annotations

import logging
import time
from typing import Optional

logger = logging.getLogger("omnicore.session_guard")


def start_session(hwid: str, ttl_seconds: Optional[int] = None) -> dict:
    """Initialize and return a launch session record.

    Args:
        hwid: Hardware identifier of the current machine.
        ttl_seconds: Optional session time-to-live in seconds.

    Returns:
        A dict with session metadata (session_id, hwid, started_at, ttl).
    """
    session_id = f"omnicore-{int(time.time())}-{abs(hash(hwid)) % 10000:04d}"
    session = {
        "session_id": session_id,
        "hwid": hwid,
        "started_at": time.time(),
        "ttl_seconds": ttl_seconds,
    }
    logger.info("launch session established: %s (hwid=%s)", session_id, hwid[:8])
    return session


__all__ = ["start_session"]
