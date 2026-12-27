-- The tables as they were in commit d3f17b2, with one made-up email
BEGIN TRANSACTION;
CREATE TABLE intel_cache (
	"key" VARCHAR NOT NULL,
	value JSON,
	expires_at DATETIME NOT NULL,
	PRIMARY KEY ("key")
);
CREATE TABLE poll_state (
	provider VARCHAR NOT NULL,
	cursor VARCHAR NOT NULL,
	updated_at DATETIME NOT NULL,
	PRIMARY KEY (provider)
);
INSERT INTO "poll_state" VALUES('gmail','123','2026-09-01 08:00:00.000000');
CREATE TABLE scanned_emails (
	id INTEGER NOT NULL,
	provider VARCHAR NOT NULL,
	provider_id VARCHAR NOT NULL,
	message_id VARCHAR,
	subject VARCHAR NOT NULL,
	from_addr VARCHAR,
	from_display VARCHAR,
	sender_ip VARCHAR,
	sent_at DATETIME,
	scanned_at DATETIME NOT NULL,
	score INTEGER,
	level VARCHAR(10),
	partial BOOLEAN NOT NULL,
	findings JSON,
	labeled BOOLEAN NOT NULL,
	error VARCHAR,
	rechecks INTEGER NOT NULL,
	PRIMARY KEY (id),
	UNIQUE (provider, provider_id)
);
INSERT INTO "scanned_emails" VALUES(1,'gmail','m1',NULL,'Lunch','ann@example.com',NULL,NULL,NULL,'2026-09-01 08:00:00.000000',0,'CLEAN',0,'[{"signal": "auth.dmarc_pass", "points": 0, "severity": "info", "message": "ok"}]',1,NULL,0);
CREATE INDEX ix_scanned_emails_scanned_at ON scanned_emails (scanned_at);
CREATE INDEX ix_scanned_emails_provider ON scanned_emails (provider);
CREATE INDEX ix_scanned_emails_level ON scanned_emails (level);
CREATE INDEX ix_intel_cache_expires_at ON intel_cache (expires_at);
COMMIT;
