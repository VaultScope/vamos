-- A name and a password that the ingress asks for before it lets anybody through to an app.
CREATE TABLE service_web_logins (
    service_id UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    username TEXT NOT NULL,
    -- bcrypt, which is what the ingress reads.
    password_hash TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
