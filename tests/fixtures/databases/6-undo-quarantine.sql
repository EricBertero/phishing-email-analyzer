-- The tables as they were in commit d40a29e, with one made-up email
PRAGMA user_version = 1;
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
CREATE TABLE reports (
	id INTEGER NOT NULL,
	provider VARCHAR NOT NULL,
	provider_id VARCHAR NOT NULL,
	html_path VARCHAR NOT NULL,
	pdf_path VARCHAR,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	level VARCHAR(10) NOT NULL,
	score INTEGER NOT NULL,
	fingerprint VARCHAR NOT NULL,
	ai_status VARCHAR NOT NULL,
	ai_model VARCHAR,
	ai_summary JSON,
	PRIMARY KEY (id),
	UNIQUE (provider, provider_id)
);
CREATE TABLE sandbox_jobs (
	id INTEGER NOT NULL,
	provider VARCHAR NOT NULL,
	provider_id VARCHAR NOT NULL,
	sha256 VARCHAR NOT NULL,
	filename VARCHAR,
	size INTEGER NOT NULL,
	status VARCHAR(17) NOT NULL,
	environment_id INTEGER,
	sandbox_job_id VARCHAR,
	created_at DATETIME NOT NULL,
	submitted_at DATETIME,
	finished_at DATETIME,
	verdict VARCHAR,
	threat_score INTEGER,
	result JSON,
	error VARCHAR,
	applied BOOLEAN NOT NULL,
	PRIMARY KEY (id),
	UNIQUE (provider, provider_id, sha256)
);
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
	restored BOOLEAN NOT NULL,
	quarantined BOOLEAN NOT NULL,
	PRIMARY KEY (id),
	UNIQUE (provider, provider_id)
);
INSERT INTO "scanned_emails" VALUES(1,'gmail','m1',NULL,'Lunch','ann@example.com',NULL,NULL,NULL,'2026-09-01 08:00:00.000000',0,'CLEAN',0,'[{"signal": "auth.dmarc_pass", "points": 0, "severity": "info", "message": "ok"}]',1,NULL,0,0,0);
CREATE TABLE sender_sightings (
	provider VARCHAR NOT NULL,
	provider_id VARCHAR NOT NULL,
	address VARCHAR NOT NULL,
	domain VARCHAR NOT NULL,
	first_seen DATETIME NOT NULL,
	fine BOOLEAN NOT NULL,
	PRIMARY KEY (provider, provider_id)
);
INSERT INTO "sender_sightings" VALUES('gmail','m1','ann@example.com','example.com','2026-09-01 08:00:00.000000',1);
CREATE INDEX ix_scanned_emails_scanned_at ON scanned_emails (scanned_at);
CREATE INDEX ix_scanned_emails_level ON scanned_emails (level);
CREATE INDEX ix_scanned_emails_provider ON scanned_emails (provider);
CREATE INDEX ix_sender_sightings_first_seen ON sender_sightings (first_seen);
CREATE INDEX ix_sender_sightings_address ON sender_sightings (address);
CREATE INDEX ix_sender_sightings_domain ON sender_sightings (domain);
CREATE INDEX ix_sandbox_jobs_provider ON sandbox_jobs (provider);
CREATE INDEX ix_sandbox_jobs_sha256 ON sandbox_jobs (sha256);
CREATE INDEX ix_sandbox_jobs_status ON sandbox_jobs (status);
CREATE INDEX ix_reports_provider ON reports (provider);
CREATE INDEX ix_reports_updated_at ON reports (updated_at);
CREATE INDEX ix_intel_cache_expires_at ON intel_cache (expires_at);
COMMIT;
