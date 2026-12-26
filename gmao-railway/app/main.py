"""Serveur GMAO OLEOSEN : API FastAPI + pages web, données dans PostgreSQL."""

import json
import logging
import re
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from starlette.concurrency import run_in_threadpool

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, db, security
from .config import Settings, load_settings

log = logging.getLogger("gmao")
STATIC = Path(__file__).resolve().parent / "static"
COOKIE = "gmao_sid"
ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,80}$")
USER_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,40}$")
MAX_DOC = 200_000
MAX_FILE = 25 * 1024 * 1024  # remplacé par GMAO_MAX_FILE_MB dans create_app
# extension -> (type MIME, affichable directement dans le navigateur ?)
FILE_TYPES = {
    "pdf": ("application/pdf", True), "png": ("image/png", True), "jpg": ("image/jpeg", True), "jpeg": ("image/jpeg", True),
    "gif": ("image/gif", True), "webp": ("image/webp", True), "txt": ("text/plain; charset=utf-8", True), "csv": ("text/plain; charset=utf-8", True),
    "doc": ("application/msword", False), "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", False),
    "xls": ("application/vnd.ms-excel", False), "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", False),
    "ppt": ("application/vnd.ms-powerpoint", False), "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", False),
    "odt": ("application/vnd.oasis.opendocument.text", False), "ods": ("application/vnd.oasis.opendocument.spreadsheet", False),
    "zip": ("application/zip", False), "dwg": ("application/octet-stream", False), "dxf": ("application/octet-stream", False),
}
MAGIC = {"pdf": [b"%PDF"], "png": [b"\x89PNG"], "jpg": [b"\xff\xd8\xff"], "jpeg": [b"\xff\xd8\xff"], "gif": [b"GIF87a", b"GIF89a"], "webp": [b"RIFF"],
         "docx": [b"PK"], "xlsx": [b"PK"], "pptx": [b"PK"], "odt": [b"PK"], "ods": [b"PK"], "zip": [b"PK"]}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    max_file = cfg.max_file_mb * 1024 * 1024

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db.init_pool(cfg.database_url, cfg.serverless)
        applied = db.migrate()
        if applied:
            log.info("schéma mis à jour : %s", ", ".join(applied))
        yield
        db.close_pool()

    app = FastAPI(title="GMAO OLEOSEN", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.cfg = cfg
    _ready = {"ok": False}

    # ------------------------------------------------------------------ sécurité HTTP
    @app.middleware("http")
    async def protect(request: Request, call_next):
        if cfg.serverless and not _ready["ok"]:
            # démarrage à froid : connexion à la base + migrations (une seule fois par instance)
            def _boot():
                db.init_pool(cfg.database_url, True)
                db.migrate()
            try:
                await run_in_threadpool(_boot)
                _ready["ok"] = True
            except Exception:
                log.exception("base de données injoignable")
                return JSONResponse({"detail": "base de données injoignable"}, status_code=503)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin and urlparse(origin).netloc != request.headers.get("host", ""):
                return JSONResponse({"detail": "origine refusée"}, status_code=403)
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        if request.url.path.startswith("/api/") or request.url.path in ("/", "/compte", "/admin"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------------ utilitaires
    def ip_of(request: Request) -> str:
        if cfg.serverless:
            xf = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
            if xf:
                return xf[:64]
        return (request.client.host if request.client else "?")[:64]

    def audit(c, user, action: str, col: str | None = None, doc_id: str | None = None, detail: str | None = None, ip: str | None = None):
        c.execute("INSERT INTO audit_log (user_id, username, action, col, doc_id, detail, ip) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                  (user["id"] if user else None, user["username"] if user else None, action, col, doc_id, detail, ip))

    def load_session(request: Request):
        tok = request.cookies.get(COOKIE)
        if not tok:
            return None
        with db.conn() as c:
            return c.execute(
                "SELECT u.id, u.username, u.full_name, u.role, u.must_change, s.csrf, s.token_hash FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash = %s AND s.expires_at > now() AND u.active", (security.token_hash(tok),)).fetchone()

    def current(request: Request, allow_must_change: bool = False):
        u = load_session(request)
        if not u:
            raise HTTPException(401, "non connecté")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if request.headers.get("x-csrf", "") != u["csrf"]:
                raise HTTPException(403, "jeton de sécurité invalide")
        if u["must_change"] and not allow_must_change:
            raise HTTPException(403, "must_change")
        return u

    def user_dep(request: Request):
        return current(request)

    def user_dep_mc(request: Request):
        return current(request, allow_must_change=True)

    def admin_dep(request: Request):
        u = current(request)
        if u["role"] != "admin":
            raise HTTPException(403, "réservé à l'administrateur")
        return u

    def page(name: str) -> HTMLResponse:
        html = (STATIC / name).read_text(encoding="utf-8")
        if cfg.max_file_mb != 25:
            html = html.replace("25 Mo maximum", f"{cfg.max_file_mb} Mo maximum")
        return HTMLResponse(html)

    def user_count() -> int:
        with db.conn() as c:
            return c.execute("SELECT count(*) AS n FROM users").fetchone()["n"]

    def start_session(c, user_id: int, request: Request, keep: bool) -> tuple[str, datetime]:
        tok = security.new_token()
        exp = utcnow() + (timedelta(days=cfg.remember_days) if keep else timedelta(hours=cfg.session_hours))
        c.execute("DELETE FROM sessions WHERE expires_at < now()")
        c.execute("INSERT INTO sessions (token_hash, user_id, csrf, expires_at, ip, user_agent) VALUES (%s,%s,%s,%s,%s,%s)",
                  (security.token_hash(tok), user_id, security.new_token(), exp, ip_of(request), (request.headers.get("user-agent") or "")[:200]))
        return tok, exp

    def set_cookie(resp: Response, tok: str, exp: datetime, keep: bool):
        resp.set_cookie(COOKIE, tok, httponly=True, samesite="lax", secure=cfg.cookie_secure, path="/",
                        max_age=int((exp - utcnow()).total_seconds()) if keep else None)

    # ------------------------------------------------------------------ pages
    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        u = load_session(request)
        if not u:
            return page("login.html")
        if u["must_change"]:
            return RedirectResponse("/compte?force=1", status_code=303)
        return page("app.html")

    @app.get("/compte", response_class=HTMLResponse)
    def account_page(request: Request):
        return page("account.html") if load_session(request) else RedirectResponse("/", status_code=303)

    @app.get("/admin", response_class=HTMLResponse)
    def admin_page(request: Request):
        u = load_session(request)
        if not u:
            return RedirectResponse("/", status_code=303)
        if u["role"] != "admin" or u["must_change"]:
            return RedirectResponse("/", status_code=303)
        return page("admin.html")

    @app.get("/api/health")
    def health():
        try:
            with db.conn() as c:
                c.execute("SELECT 1")
            return {"status": "ok", "version": __version__}
        except Exception:
            return JSONResponse({"status": "erreur"}, status_code=503)

    # ------------------------------------------------------------------ authentification
    class LoginIn(BaseModel):
        username: str = Field(max_length=80)
        password: str = Field(max_length=200)
        keep: bool = False

    class SetupIn(BaseModel):
        username: str
        full_name: str = Field(max_length=120)
        password: str = Field(max_length=200)

    @app.get("/api/auth/state")
    def auth_state():
        return {"needs_setup": user_count() == 0, "version": __version__}

    @app.post("/api/auth/setup")
    def setup(body: SetupIn, request: Request):
        """Premier lancement : création du compte administrateur (uniquement s'il n'existe aucun utilisateur)."""
        if not USER_RE.match(body.username):
            raise HTTPException(400, "Identifiant : 3 à 40 caractères (lettres, chiffres, . _ -).")
        prob = security.password_problem(body.password)
        if prob:
            raise HTTPException(400, prob)
        with db.conn() as c:
            c.execute("LOCK TABLE users IN EXCLUSIVE MODE")
            if c.execute("SELECT count(*) AS n FROM users").fetchone()["n"] > 0:
                raise HTTPException(409, "L'installation est déjà configurée.")
            row = c.execute("INSERT INTO users (username, full_name, role, password_hash) VALUES (%s,%s,'admin',%s) RETURNING id, username",
                            (body.username, body.full_name.strip() or body.username, security.hash_password(body.password))).fetchone()
            audit(c, row, "setup", detail="création du compte administrateur", ip=ip_of(request))
        return {"ok": True}

    @app.post("/api/auth/login")
    def login(body: LoginIn, request: Request, response: Response):
        ip, uname = ip_of(request), body.username.strip()[:80]
        since = utcnow() - timedelta(minutes=cfg.lockout_minutes)
        with db.conn() as c:
            c.execute("DELETE FROM login_attempts WHERE ts < now() - interval '2 days'")
            n_pair = c.execute("SELECT count(*) AS n FROM login_attempts WHERE NOT ok AND lower(username)=lower(%s) AND ip=%s AND ts > %s "
                               "AND ts > COALESCE((SELECT max(ts) FROM login_attempts WHERE ok AND lower(username)=lower(%s)), 'epoch')", (uname, ip, since, uname)).fetchone()["n"]
            n_user = c.execute("SELECT count(*) AS n FROM login_attempts WHERE NOT ok AND lower(username)=lower(%s) AND ts > %s "
                               "AND ts > COALESCE((SELECT max(ts) FROM login_attempts WHERE ok AND lower(username)=lower(%s)), 'epoch')", (uname, since, uname)).fetchone()["n"]
            if n_pair >= cfg.max_login_failures or n_user >= cfg.max_login_failures * 3:
                raise HTTPException(429, f"Trop d'essais. Réessayez dans {cfg.lockout_minutes} minutes.")
            row = c.execute("SELECT id, username, full_name, role, password_hash, active, must_change FROM users WHERE lower(username)=lower(%s)", (uname,)).fetchone()
            ok = security.verify_password(body.password, row["password_hash"] if row else None) and bool(row and row["active"])
            c.execute("INSERT INTO login_attempts (username, ip, ok) VALUES (%s,%s,%s)", (uname, ip, ok))
            if not ok:
                audit(c, None, "login_echec", detail=uname, ip=ip)
                c.commit()
                raise HTTPException(401, "Identifiant ou mot de passe incorrect.")
            if security.needs_rehash(row["password_hash"]):
                c.execute("UPDATE users SET password_hash=%s WHERE id=%s", (security.hash_password(body.password), row["id"]))
            c.execute("UPDATE users SET last_login = now() WHERE id=%s", (row["id"],))
            tok, exp = start_session(c, row["id"], request, body.keep)
            audit(c, row, "login", ip=ip)
        set_cookie(response, tok, exp, body.keep)
        return {"ok": True, "must_change": row["must_change"]}

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response):
        tok = request.cookies.get(COOKIE)
        if tok:
            with db.conn() as c:
                c.execute("DELETE FROM sessions WHERE token_hash=%s", (security.token_hash(tok),))
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    @app.get("/logout")
    def logout_get(request: Request):
        tok = request.cookies.get(COOKIE)
        if tok:
            with db.conn() as c:
                c.execute("DELETE FROM sessions WHERE token_hash=%s", (security.token_hash(tok),))
        r = RedirectResponse("/", status_code=303)
        r.delete_cookie(COOKIE, path="/")
        return r

    @app.get("/api/auth/me")
    def me(u=Depends(user_dep_mc)):
        return {"id": u["id"], "username": u["username"], "full_name": u["full_name"], "role": u["role"],
                "role_label": security.ROLE_LABELS[u["role"]], "must_change": u["must_change"], "csrf": u["csrf"],
                "can_write": bool(security.PERMS.get(u["role"])), "version": __version__}

    class VerifyIn(BaseModel):
        password: str = Field(max_length=200)

    @app.post("/api/auth/verify")
    def verify(body: VerifyIn, request: Request, u=Depends(user_dep)):
        """Re-vérifie le mot de passe de l'utilisateur connecté (code demandé à l'ouverture d'une rubrique)."""
        ip = ip_of(request)
        since = utcnow() - timedelta(minutes=cfg.lockout_minutes)
        with db.conn() as c:
            n = c.execute("SELECT count(*) AS n FROM login_attempts WHERE NOT ok AND lower(username)=lower(%s) AND ts > %s", (u["username"], since)).fetchone()["n"]
            if n >= cfg.max_login_failures * 3:
                return {"ok": False, "locked": True}
            row = c.execute("SELECT password_hash FROM users WHERE id=%s", (u["id"],)).fetchone()
            ok = security.verify_password(body.password, row["password_hash"])
            if not ok:
                c.execute("INSERT INTO login_attempts (username, ip, ok) VALUES (%s,%s,false)", (u["username"], ip))
        return {"ok": ok, "locked": False}

    class PwdIn(BaseModel):
        old: str = Field(max_length=200)
        new: str = Field(max_length=200)

    @app.post("/api/auth/password")
    def change_password(body: PwdIn, request: Request, u=Depends(user_dep_mc)):
        prob = security.password_problem(body.new)
        if prob:
            raise HTTPException(400, prob)
        with db.conn() as c:
            row = c.execute("SELECT password_hash FROM users WHERE id=%s", (u["id"],)).fetchone()
            if not security.verify_password(body.old, row["password_hash"]):
                raise HTTPException(400, "Mot de passe actuel incorrect.")
            if body.old == body.new:
                raise HTTPException(400, "Le nouveau mot de passe doit être différent de l'ancien.")
            c.execute("UPDATE users SET password_hash=%s, must_change=false WHERE id=%s", (security.hash_password(body.new), u["id"]))
            c.execute("DELETE FROM sessions WHERE user_id=%s AND token_hash<>%s", (u["id"], u["token_hash"]))
            audit(c, u, "mot_de_passe_change", ip=ip_of(request))
        return {"ok": True}

    # ------------------------------------------------------------------ gestion des utilisateurs (admin)
    class UserIn(BaseModel):
        username: str
        full_name: str = Field(max_length=120)
        role: str
        password: str = Field(max_length=200)

    class UserPatch(BaseModel):
        full_name: str | None = Field(default=None, max_length=120)
        role: str | None = None
        active: bool | None = None
        password: str | None = Field(default=None, max_length=200)

    def public_user(r) -> dict:
        return {"id": r["id"], "username": r["username"], "full_name": r["full_name"], "role": r["role"], "active": r["active"],
                "must_change": r["must_change"], "last_login": r["last_login"].isoformat() if r["last_login"] else None}

    @app.get("/api/users")
    def list_users(u=Depends(admin_dep)):
        with db.conn() as c:
            rows = c.execute("SELECT id, username, full_name, role, active, must_change, last_login FROM users ORDER BY lower(username)").fetchall()
        return {"users": [public_user(r) for r in rows], "roles": [{"id": k, "label": v} for k, v in security.ROLE_LABELS.items()]}

    @app.post("/api/users")
    def create_user(body: UserIn, request: Request, u=Depends(admin_dep)):
        if not USER_RE.match(body.username):
            raise HTTPException(400, "Identifiant : 3 à 40 caractères (lettres, chiffres, . _ -).")
        if body.role not in security.ROLES:
            raise HTTPException(400, "Rôle inconnu.")
        prob = security.password_problem(body.password)
        if prob:
            raise HTTPException(400, prob)
        with db.conn() as c:
            if c.execute("SELECT 1 FROM users WHERE lower(username)=lower(%s)", (body.username,)).fetchone():
                raise HTTPException(409, "Cet identifiant existe déjà.")
            r = c.execute("INSERT INTO users (username, full_name, role, password_hash, must_change) VALUES (%s,%s,%s,%s,true) "
                          "RETURNING id, username, full_name, role, active, must_change, last_login",
                          (body.username, body.full_name.strip() or body.username, body.role, security.hash_password(body.password))).fetchone()
            audit(c, u, "utilisateur_cree", "users", str(r["id"]), f"{body.username} ({body.role})", ip_of(request))
        return public_user(r)

    @app.patch("/api/users/{uid}")
    def patch_user(uid: int, body: UserPatch, request: Request, u=Depends(admin_dep)):
        with db.conn() as c:
            cur = c.execute("SELECT id, username, role, active FROM users WHERE id=%s", (uid,)).fetchone()
            if not cur:
                raise HTTPException(404, "Utilisateur introuvable.")
            new_role = body.role if body.role is not None else cur["role"]
            new_active = body.active if body.active is not None else cur["active"]
            if body.role is not None and body.role not in security.ROLES:
                raise HTTPException(400, "Rôle inconnu.")
            if cur["role"] == "admin" and cur["active"] and (new_role != "admin" or not new_active):
                n_admin = c.execute("SELECT count(*) AS n FROM users WHERE role='admin' AND active AND id<>%s", (uid,)).fetchone()["n"]
                if n_admin == 0:
                    raise HTTPException(400, "Impossible : il doit rester au moins un administrateur actif.")
            sets, vals, notes = [], [], []
            if body.full_name is not None:
                sets.append("full_name=%s"); vals.append(body.full_name.strip()); notes.append("nom")
            if body.role is not None:
                sets.append("role=%s"); vals.append(body.role); notes.append(f"rôle={body.role}")
            if body.active is not None:
                sets.append("active=%s"); vals.append(body.active); notes.append("actif" if body.active else "désactivé")
            if body.password:
                prob = security.password_problem(body.password)
                if prob:
                    raise HTTPException(400, prob)
                sets += ["password_hash=%s", "must_change=true"]; vals.append(security.hash_password(body.password)); notes.append("mot de passe réinitialisé")
            if not sets:
                raise HTTPException(400, "Rien à modifier.")
            c.execute(f"UPDATE users SET {', '.join(sets)} WHERE id=%s", (*vals, uid))
            if body.password or body.active is False or body.role is not None:
                c.execute("DELETE FROM sessions WHERE user_id=%s", (uid,))
            audit(c, u, "utilisateur_modifie", "users", str(uid), f"{cur['username']} : {', '.join(notes)}", ip_of(request))
            r = c.execute("SELECT id, username, full_name, role, active, must_change, last_login FROM users WHERE id=%s", (uid,)).fetchone()
        return public_user(r)

    @app.get("/api/audit")
    def audit_list(limit: int = 200, u=Depends(admin_dep)):
        limit = max(1, min(limit, 1000))
        with db.conn() as c:
            rows = c.execute("SELECT id, ts, username, action, col, doc_id, detail, ip FROM audit_log ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
        for r in rows:
            r["ts"] = r["ts"].isoformat()
        return {"events": rows}

    # ------------------------------------------------------------------ données métier
    @app.get("/api/sync")
    def sync(rev: int = -1, u=Depends(user_dep)):
        with db.conn() as c:
            cur = c.execute("SELECT v FROM meta WHERE k='rev'").fetchone()["v"]
            if rev == cur:
                return {"same": True, "rev": cur}
            out: dict[str, dict] = {k: {} for k in security.COLS}
            for r in c.execute("SELECT col, id, data FROM docs").fetchall():
                if r["col"] in out:
                    out[r["col"]][r["id"]] = r["data"]
        return {"rev": cur, "data": out}

    class DocIn(BaseModel):
        data: dict
        create: bool = False

    def check_ref(col: str, did: str):
        if col not in security.COLS:
            raise HTTPException(400, "collection inconnue")
        if not ID_RE.match(did):
            raise HTTPException(400, "identifiant invalide")

    @app.put("/api/docs/{col}/{did}")
    def put_doc(col: str, did: str, body: DocIn, request: Request, u=Depends(user_dep)):
        check_ref(col, did)
        if not security.can_write(u["role"], col):
            raise HTTPException(403, "droits insuffisants")
        raw = json.dumps(body.data, ensure_ascii=False)
        if len(raw) > MAX_DOC:
            raise HTTPException(413, "document trop volumineux")
        with db.conn() as c:
            c.execute("SELECT 1 FROM meta WHERE k='rev' FOR UPDATE")  # sérialise les écritures (numérotation sans collision)
            final = did
            if body.create:
                n = 0
                while c.execute("SELECT 1 FROM docs WHERE col=%s AND id=%s", (col, final)).fetchone():
                    n += 1
                    final = f"{did}-{n}"
            existed = c.execute("SELECT 1 FROM docs WHERE col=%s AND id=%s", (col, final)).fetchone() is not None
            c.execute("INSERT INTO docs (col, id, data, updated_by) VALUES (%s,%s,%s::jsonb,%s) "
                      "ON CONFLICT (col, id) DO UPDATE SET data=EXCLUDED.data, updated_at=now(), updated_by=EXCLUDED.updated_by",
                      (col, final, raw, u["id"]))
            rev = c.execute("UPDATE meta SET v=v+1 WHERE k='rev' RETURNING v").fetchone()["v"]
            audit(c, u, "modifie" if existed else "cree", col, final, ip=ip_of(request))
        return {"ok": True, "id": final, "rev": rev}

    @app.delete("/api/docs/{col}/{did}")
    def delete_doc(col: str, did: str, request: Request, u=Depends(user_dep)):
        check_ref(col, did)
        if not security.can_delete(u["role"], col):
            raise HTTPException(403, "droits insuffisants")
        with db.conn() as c:
            c.execute("SELECT 1 FROM meta WHERE k='rev' FOR UPDATE")
            c.execute("DELETE FROM docs WHERE col=%s AND id=%s", (col, did))
            rev = c.execute("UPDATE meta SET v=v+1 WHERE k='rev' RETURNING v").fetchone()["v"]
            audit(c, u, "supprime", col, did, ip=ip_of(request))
        return {"ok": True, "rev": rev}

    # ------------------------------------------------------------------ documents joints
    def clean_name(raw: str) -> str:
        n = unquote(raw or "").replace("\\", "/").split("/")[-1]
        n = "".join(ch for ch in n if ch >= " " and ch not in '<>:"|?*\x7f').strip().strip(".")
        return n[:150]

    @app.post("/api/files")
    async def upload_file(request: Request, u=Depends(user_dep)):
        if not security.can_write(u["role"], "files"):
            raise HTTPException(403, "droits insuffisants")
        name = clean_name(request.headers.get("x-filename", ""))
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if not name or ext not in FILE_TYPES:
            raise HTTPException(415, "type de fichier non accepté (PDF, images, Word, Excel, PowerPoint, texte, CSV, zip, dwg/dxf)")
        try:
            if int(request.headers.get("content-length", "0")) > max_file:
                raise HTTPException(413, f"fichier trop volumineux ({cfg.max_file_mb} Mo maximum)")
        except ValueError:
            raise HTTPException(400, "en-tête invalide")
        chunks, size = [], 0
        async for ch in request.stream():
            size += len(ch)
            if size > max_file:
                raise HTTPException(413, f"fichier trop volumineux ({cfg.max_file_mb} Mo maximum)")
            chunks.append(ch)
        data = b"".join(chunks)
        if not data:
            raise HTTPException(400, "fichier vide")
        sig = MAGIC.get(ext)
        if sig and not any(data.startswith(s) for s in sig):
            raise HTTPException(415, "le contenu du fichier ne correspond pas à son extension")
        fid = secrets.token_hex(12)
        mime = FILE_TYPES[ext][0]

        def store():
            with db.conn() as c:
                c.execute("INSERT INTO files (id, name, mime, size, data, uploaded_by) VALUES (%s,%s,%s,%s,%s,%s)", (fid, name, mime, size, data, u["id"]))
                audit(c, u, "fichier_ajoute", "files", fid, detail=f"{name} ({size} o)", ip=ip_of(request))
        await run_in_threadpool(store)
        return {"id": fid, "url": f"/api/files/{fid}", "name": name, "sizeBytes": size, "contentType": mime}

    @app.get("/api/files/{fid}")
    def download_file(fid: str, u=Depends(user_dep)):
        if not re.fullmatch(r"[0-9a-f]{24}", fid):
            raise HTTPException(404, "introuvable")
        with db.conn() as c:
            r = c.execute("SELECT name, mime, data FROM files WHERE id=%s", (fid,)).fetchone()
        if not r:
            raise HTTPException(404, "introuvable")
        ext = r["name"].rsplit(".", 1)[-1].lower()
        inline = FILE_TYPES.get(ext, ("", False))[1]
        headers = {"Content-Disposition": ("inline" if inline else "attachment") + "; filename*=UTF-8''" + quote(r["name"]),
                   "X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=3600"}
        if ext != "pdf":
            headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        return Response(content=bytes(r["data"]), media_type=r["mime"] if inline else "application/octet-stream", headers=headers)

    @app.delete("/api/files/{fid}")
    def delete_file(fid: str, request: Request, u=Depends(user_dep)):
        if not re.fullmatch(r"[0-9a-f]{24}", fid):
            raise HTTPException(404, "introuvable")
        if not security.can_delete(u["role"], "files"):
            raise HTTPException(403, "droits insuffisants")
        with db.conn() as c:
            n = c.execute("DELETE FROM files WHERE id=%s", (fid,)).rowcount
            if n:
                audit(c, u, "fichier_supprime", "files", fid, ip=ip_of(request))
        return {"ok": True}

    app.mount("/assets", StaticFiles(directory=str(STATIC / "assets")), name="assets")
    return app


def get_app() -> FastAPI:  # point d'entrée pour : uvicorn app.main:get_app --factory
    return create_app()
