"""
Map My Net – Logging Setup
Writes structured logs to both a rotating file and stdout.
"""

import logging
import sys


def setup_logger(name: str = "mapmynet", verbose: bool = False) -> logging.Logger:
    """Configure and return a named logger."""
    from config import LOG_FILE  # local import to avoid circular deps at module level

    logger = logging.getLogger(name)
    if logger.handlers:          # already configured – return as-is
        return logger

    logger.setLevel(logging.DEBUG)

    fmt = logging.Formatter(
        "[%(asctime)s] %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # ── File handler – always captures DEBUG ──────────────────────────────────
    try:
        fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError:
        pass  # non-fatal: continue without file logging

    # ── Console handler – WARNING normally, DEBUG when verbose ────────────────
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.DEBUG if verbose else logging.WARNING)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    return logger


# Module-level singleton used by all sub-modules
log = setup_logger()
