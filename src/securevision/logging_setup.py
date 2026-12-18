"""Application logging: rotating local files, redacted, no network handlers."""

from __future__ import annotations

import logging
import logging.handlers
from pathlib import Path

from .paths import ensure_private_dir, write_private_file_mode
from .redaction import RedactionFilter

LOG_FILE_NAME = "securevision.log"
_MAX_BYTES = 5 * 1024 * 1024
_BACKUPS = 5


def setup_logging(logs_dir: Path, level: int = logging.INFO) -> logging.Logger:
    """Configure the ``securevision`` logger with a redacted, rotating file handler.

    Only local file and console handlers are attached. No remote/syslog/HTTP handler is
    ever configured here, which keeps logs local-first.
    """
    ensure_private_dir(logs_dir)
    log_path = Path(logs_dir) / LOG_FILE_NAME

    logger = logging.getLogger("securevision")
    logger.setLevel(level)
    logger.propagate = False

    # Idempotent: replace handlers if setup is called again.
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    file_handler = logging.handlers.RotatingFileHandler(
        log_path, maxBytes=_MAX_BYTES, backupCount=_BACKUPS, encoding="utf-8"
    )
    file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    file_handler.addFilter(RedactionFilter())

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    console.addFilter(RedactionFilter())

    logger.addHandler(file_handler)
    logger.addHandler(console)
    write_private_file_mode(log_path)
    return logger
