CREATE TABLE meta(environment TEXT NOT NULL);
CREATE TABLE tokens(
 id TEXT PRIMARY KEY, actor TEXT NOT NULL, digest BLOB NOT NULL UNIQUE,
 limits TEXT NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE changes(
 id TEXT PRIMARY KEY, token TEXT NOT NULL REFERENCES tokens(id), actor TEXT NOT NULL,
 module TEXT NOT NULL, digest TEXT NOT NULL, action TEXT NOT NULL, plan TEXT NOT NULL,
 status TEXT NOT NULL, expires INTEGER NOT NULL DEFAULT 0, receipt TEXT NOT NULL DEFAULT '',
 UNIQUE(token,module,digest,action)
);
CREATE TABLE events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER NOT NULL, request_id TEXT NOT NULL,
 actor TEXT NOT NULL, subject TEXT NOT NULL, token_id TEXT NOT NULL, module TEXT NOT NULL, operation TEXT NOT NULL,
 decision TEXT NOT NULL, code TEXT NOT NULL, change_id TEXT NOT NULL, device TEXT NOT NULL,
 receipt TEXT NOT NULL, duration_ms INTEGER NOT NULL
);
CREATE INDEX events_actor ON events(actor,id);
CREATE INDEX events_device ON events(device,id);
CREATE INDEX events_change ON events(change_id,id);
