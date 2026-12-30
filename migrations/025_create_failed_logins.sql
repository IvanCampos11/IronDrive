-- Refused sign-ins, shown on the admin overview. `username` is set only when
-- it named an existing account. The server prunes old rows.
CREATE TABLE failed_logins (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    username TEXT,
    ip       TEXT NOT NULL
);
