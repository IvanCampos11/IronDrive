-- Confirming with the recovery key before removing another device that can
-- open an E2EE account's files (docs/design/e2ee.md §10.4). A signed-in
-- client asks for a challenge and signs it with the recovery key, instead
-- of sending the password. Kept apart from e2ee_recovery_challenges, so a
-- challenge made for one is never accepted by the other. Each is made for
-- one action (`remove_device:<id>` or `sign_out_others`) and used once.
CREATE TABLE e2ee_reauth_challenges (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recovery_id TEXT NOT NULL,
    challenge   BLOB NOT NULL,
    action      TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);
CREATE INDEX e2ee_reauth_challenges_by_user ON e2ee_reauth_challenges (user_id);
