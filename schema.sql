BEGIN;

CREATE TABLE IF NOT EXISTS bunnini_accounts (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(32) NOT NULL UNIQUE,
    email VARCHAR(254) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS bunnini_auth_attempts (
    action TEXT NOT NULL,
    client_key TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts > 0),
    PRIMARY KEY (action, client_key)
);

CREATE INDEX IF NOT EXISTS bunnini_auth_attempts_expiry
    ON bunnini_auth_attempts (expires_at);

COMMIT;
