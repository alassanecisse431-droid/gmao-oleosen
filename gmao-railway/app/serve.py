"""Lancement du serveur (utilisé par le service Windows) : python -m app.serve"""
from __future__ import annotations

import logging
import logging.handlers
from pathlib import Path

import uvicorn

from .config import load_settings


def setup_logging(log_dir: str, level: str) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if log_dir:
        Path(log_dir).mkdir(parents=True, exist_ok=True)
        handlers.append(logging.handlers.RotatingFileHandler(Path(log_dir) / "gmao.log", maxBytes=5_000_000, backupCount=10, encoding="utf-8"))
    logging.basicConfig(level=level, handlers=handlers, format="%(asctime)s %(levelname)s %(name)s : %(message)s")


def main() -> None:
    s = load_settings()
    setup_logging(s.log_dir, s.log_level)
    uvicorn.run("app.main:get_app", factory=True, host=s.host, port=s.port, log_config=None, proxy_headers=False, workers=1)


if __name__ == "__main__":
    main()
