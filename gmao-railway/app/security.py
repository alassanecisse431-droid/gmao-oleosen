"""Mots de passe (Argon2id), jetons de session, rôles et droits."""
from __future__ import annotations

import hashlib
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_ph = PasswordHasher()
_DUMMY = _ph.hash("mot-de-passe-factice-pour-egaliser-le-temps")

ROLES = ("admin", "responsable", "technicien", "lecteur")
ROLE_LABELS = {"admin": "Administrateur", "responsable": "Responsable maintenance", "technicien": "Technicien", "lecteur": "Lecteur (consultation)"}
COLS = ("ot", "hist", "eqx", "parts", "cfg", "team", "di", "permis", "files", "mv", "acc", "bin", "neq", "ntask")

# Droits d'écriture par rôle : collection -> (peut écrire, peut supprimer)
_ALL = {c: (True, True) for c in COLS}
PERMS: dict[str, dict[str, tuple[bool, bool]]] = {
    "admin": _ALL,
    "responsable": _ALL,
    # technicien : saisit interventions, DI, historique, pièces ; peut rouvrir une intervention (supprimer dans "ot")
    "technicien": {"ot": (True, True), "hist": (True, False), "di": (True, False), "parts": (True, False), "permis": (True, False), "files": (True, False), "mv": (True, False), "acc": (True, False), "neq": (True, False), "ntask": (True, False)},
    "lecteur": {},
}


def can_write(role: str, col: str) -> bool:
    return PERMS.get(role, {}).get(col, (False, False))[0]


def can_delete(role: str, col: str) -> bool:
    return PERMS.get(role, {}).get(col, (False, False))[1]


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, h: str | None) -> bool:
    try:
        return _ph.verify(h or _DUMMY, pw) and h is not None
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(h: str) -> bool:
    return _ph.check_needs_rehash(h)


def password_problem(pw: str) -> str | None:
    if len(pw) < 10:
        return "Le mot de passe doit contenir au moins 10 caractères."
    if len(pw) > 200:
        return "Mot de passe trop long."
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        return "Le mot de passe doit contenir au moins une lettre et un chiffre."
    return None


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()
