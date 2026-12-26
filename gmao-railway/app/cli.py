"""Outils en ligne de commande : python -m app.cli <commande>"""
from __future__ import annotations

import argparse
import getpass
import sys

from . import db, security
from .config import load_settings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="gmao")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="crée/met à jour le schéma de la base")
    cu = sub.add_parser("create-user", help="crée un utilisateur")
    cu.add_argument("username"); cu.add_argument("--name", default=""); cu.add_argument("--role", default="technicien", choices=security.ROLES)
    cu.add_argument("--password-stdin", action="store_true")
    rp = sub.add_parser("reset-password", help="réinitialise le mot de passe d'un utilisateur")
    rp.add_argument("username"); rp.add_argument("--password-stdin", action="store_true")
    sub.add_parser("list-users")
    a = ap.parse_args(argv)

    s = load_settings()
    db.init_pool(s.database_url)
    try:
        if a.cmd == "migrate":
            done = db.migrate()
            print("Migrations appliquées :", ", ".join(done) if done else "aucune (à jour)")
            return 0
        db.migrate()
        if a.cmd == "list-users":
            with db.conn() as c:
                for r in c.execute("SELECT username, full_name, role, active FROM users ORDER BY username").fetchall():
                    print(f"{r['username']:20} {r['role']:12} {'actif' if r['active'] else 'DÉSACTIVÉ':10} {r['full_name']}")
            return 0
        pw = sys.stdin.readline().rstrip("\r\n") if a.password_stdin else getpass.getpass("Mot de passe : ")
        prob = security.password_problem(pw)
        if prob:
            print(prob, file=sys.stderr); return 2
        with db.conn() as c:
            if a.cmd == "create-user":
                c.execute("INSERT INTO users (username, full_name, role, password_hash) VALUES (%s,%s,%s,%s)",
                          (a.username, a.name or a.username, a.role, security.hash_password(pw)))
                print("Utilisateur créé.")
            else:
                n = c.execute("UPDATE users SET password_hash=%s, must_change=false, active=true WHERE lower(username)=lower(%s)",
                              (security.hash_password(pw), a.username)).rowcount
                c.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE lower(username)=lower(%s))", (a.username,))
                print("Mot de passe modifié." if n else "Utilisateur introuvable.")
                return 0 if n else 1
        return 0
    finally:
        db.close_pool()


if __name__ == "__main__":
    raise SystemExit(main())
