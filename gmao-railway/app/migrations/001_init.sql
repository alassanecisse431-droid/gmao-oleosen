CREATE TABLE users (
    id            SERIAL PRIMARY KEY,
    username      TEXT NOT NULL,
    full_name     TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL CHECK (role IN ('admin','responsable','technicien','lecteur')),
    password_hash TEXT NOT NULL,
    active        BOOLEAN NOT NULL DEFAULT TRUE,
    must_change   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login    TIMESTAMPTZ
);
CREATE UNIQUE INDEX users_username_lower ON users (lower(username));

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    ip         TEXT,
    user_agent TEXT
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_exp ON sessions (expires_at);

-- Les données métier (ordres de travail, DI, historique, pièces, équipe...) : un document JSON par ligne.
CREATE TABLE docs (
    col        TEXT NOT NULL,
    id         TEXT NOT NULL,
    data       JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by INT REFERENCES users(id) ON DELETE SET NULL,
    PRIMARY KEY (col, id)
);

CREATE TABLE meta (k TEXT PRIMARY KEY, v BIGINT NOT NULL);
INSERT INTO meta (k, v) VALUES ('rev', 1);

CREATE TABLE login_attempts (
    id       BIGSERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    ip       TEXT NOT NULL,
    ts       TIMESTAMPTZ NOT NULL DEFAULT now(),
    ok       BOOLEAN NOT NULL
);
CREATE INDEX login_attempts_ts ON login_attempts (ts);

CREATE TABLE audit_log (
    id       BIGSERIAL PRIMARY KEY,
    ts       TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id  INT,
    username TEXT,
    action   TEXT NOT NULL,
    col      TEXT,
    doc_id   TEXT,
    detail   TEXT,
    ip       TEXT
);
CREATE INDEX audit_log_ts ON audit_log (ts DESC);
