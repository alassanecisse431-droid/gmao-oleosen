"""Configuration : fichier gmao.env (clé=valeur) + variables d'environnement."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent


def _read_env_file(p: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out[k.strip()] = v
    return out


@dataclass(frozen=True)
class Settings:
    database_url: str
    host: str = "0.0.0.0"
    port: int = 8000
    cookie_secure: bool = False
    session_hours: int = 12
    remember_days: int = 30
    max_login_failures: int = 5
    lockout_minutes: int = 15
    log_dir: str = ""
    log_level: str = "INFO"
    serverless: bool = False
    max_file_mb: int = 25


def _b(v: str | None, default: bool) -> bool:
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "oui", "on")


def load_settings() -> Settings:
    env: dict[str, str] = {}
    for c in (os.environ.get("GMAO_ENV_FILE"), Path.cwd() / "gmao.env", APP_DIR.parent / "gmao.env", APP_DIR.parent.parent / "gmao.env"):
        if c and Path(c).is_file():
            env.update(_read_env_file(Path(c)))
            break
    env.update({k: v for k, v in os.environ.items() if k.startswith("GMAO_")})
    url = env.get("GMAO_DATABASE_URL", "")
    if not url:
        raise RuntimeError("GMAO_DATABASE_URL manquant (voir gmao.env.example).")
    return Settings(
        database_url=url,
        host=env.get("GMAO_HOST", "0.0.0.0"),
        port=int(env.get("GMAO_PORT", "8000")),
        cookie_secure=_b(env.get("GMAO_COOKIE_SECURE"), False),
        session_hours=int(env.get("GMAO_SESSION_HOURS", "12")),
        remember_days=int(env.get("GMAO_REMEMBER_DAYS", "30")),
        max_login_failures=int(env.get("GMAO_MAX_LOGIN_FAILURES", "5")),
        lockout_minutes=int(env.get("GMAO_LOCKOUT_MINUTES", "15")),
        log_dir=env.get("GMAO_LOG_DIR", ""),
        log_level=env.get("GMAO_LOG_LEVEL", "INFO").upper(),
        serverless=_b(env.get("GMAO_SERVERLESS"), bool(os.environ.get("VERCEL"))),
        max_file_mb=int(env.get("GMAO_MAX_FILE_MB", "25")),
    )
