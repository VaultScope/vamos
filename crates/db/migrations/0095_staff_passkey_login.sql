-- Signing in to CAMOS with a passkey. A challenge given out for it counts nowhere else.
ALTER TABLE webauthn_challenges DROP CONSTRAINT webauthn_challenges_kind_check;
ALTER TABLE webauthn_challenges ADD CONSTRAINT webauthn_challenges_kind_check CHECK (kind IN ('register', 'login', 'staff_login'));
