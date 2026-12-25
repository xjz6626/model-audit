CREATE TABLE IF NOT EXISTS channels(slug TEXT PRIMARY KEY, config TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL, channel_slug TEXT, model TEXT, bucket TEXT, status INTEGER, completed INTEGER, error_schema TEXT, payload TEXT NOT NULL, import_key TEXT UNIQUE);
CREATE INDEX IF NOT EXISTS audit_tail ON audits(channel_slug,model,id);
CREATE INDEX IF NOT EXISTS audit_date ON audits(ts);
CREATE INDEX IF NOT EXISTS audit_response_layer ON audits(json_extract(payload,'$.responseId'),source,id);
CREATE TABLE IF NOT EXISTS audit_features(audit_id INTEGER PRIMARY KEY REFERENCES audits ON DELETE CASCADE, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS golden_baselines(id INTEGER PRIMARY KEY,bucket TEXT NOT NULL,version INTEGER NOT NULL,ts TEXT NOT NULL,active INTEGER NOT NULL,payload TEXT NOT NULL,UNIQUE(bucket,version));
CREATE UNIQUE INDEX IF NOT EXISTS golden_active ON golden_baselines(bucket) WHERE active=1;
CREATE TABLE IF NOT EXISTS live_baselines(bucket TEXT PRIMARY KEY,ts TEXT NOT NULL,payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS probe_runs(id INTEGER PRIMARY KEY,ts TEXT,source TEXT,channel_slug TEXT,payload TEXT,import_key TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS probe_samples(id INTEGER PRIMARY KEY,run_id INTEGER REFERENCES probe_runs ON DELETE CASCADE,payload TEXT);
CREATE TABLE IF NOT EXISTS artifacts(id INTEGER PRIMARY KEY,ts TEXT,path TEXT,hash TEXT,size_bytes INTEGER);
CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY,ts TEXT,source TEXT,channel_slug TEXT,model TEXT,rule_id TEXT,payload TEXT, import_key TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS health_snapshots(id INTEGER PRIMARY KEY,audit_id INTEGER REFERENCES audits ON DELETE CASCADE,ts TEXT,channel_slug TEXT,model TEXT,payload TEXT);
CREATE INDEX IF NOT EXISTS score_tail ON health_snapshots(channel_slug,id);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, channel_slug TEXT,model TEXT,rule_id TEXT,state TEXT,severity TEXT,ts TEXT,updated_at TEXT,occurrences INTEGER,acked INTEGER DEFAULT 0,message TEXT,clean_streak INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS incident_active ON incidents(ifnull(channel_slug,''),model,rule_id,state) WHERE state='open';
CREATE TABLE IF NOT EXISTS incident_deliveries(
    incident_id INTEGER NOT NULL,
    destination TEXT NOT NULL,
    recipient TEXT NOT NULL,
    delivered_at INTEGER NOT NULL,
    PRIMARY KEY(incident_id,destination,recipient),
    FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS notification_outbox(id INTEGER PRIMARY KEY, destination TEXT, recipient TEXT NOT NULL, dedup_key TEXT, created_at INTEGER, next_attempt INTEGER, attempts INTEGER DEFAULT 0, sent_at INTEGER,payload TEXT);
CREATE INDEX IF NOT EXISTS delivery_due ON notification_outbox(sent_at,next_attempt);
CREATE INDEX IF NOT EXISTS delivery_dedup ON notification_outbox(dedup_key,created_at);
CREATE INDEX IF NOT EXISTS delivery_pending_incident ON notification_outbox(json_extract(payload,'$.incidentId')) WHERE sent_at IS NULL;
CREATE TABLE IF NOT EXISTS channel_breakers(
    channel_slug TEXT PRIMARY KEY, new_api_channel_id INTEGER NOT NULL, base_url TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('Closed','Open','HalfOpen')),
    original_priority INTEGER, original_status INTEGER, applied_priority INTEGER, applied_status INTEGER,
    failure_count INTEGER NOT NULL, successes INTEGER NOT NULL, next_half_open_at INTEGER,
    last_reason TEXT NOT NULL, paused INTEGER NOT NULL, request TEXT, run_id INTEGER
);
CREATE TABLE IF NOT EXISTS control_actions(
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, channel_slug TEXT NOT NULL, action TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS breaker_signals(
    channel_slug TEXT NOT NULL, new_api_channel_id INTEGER NOT NULL, model TEXT NOT NULL,
    mismatch TEXT, confirmations INTEGER DEFAULT 0, low_since INTEGER, low_count INTEGER DEFAULT 0,
    failed_probe TEXT, updated_at INTEGER NOT NULL DEFAULT (unixepoch()), PRIMARY KEY(channel_slug,new_api_channel_id,model)
);
CREATE TABLE IF NOT EXISTS scheduled_jobs(id INTEGER PRIMARY KEY,kind TEXT,next_run INTEGER,payload TEXT);
CREATE INDEX IF NOT EXISTS snapshot_audit ON health_snapshots(audit_id);
CREATE INDEX IF NOT EXISTS samples_run ON probe_samples(run_id);
CREATE INDEX IF NOT EXISTS incident_lookup ON incidents(channel_slug, model, state);
CREATE INDEX IF NOT EXISTS audit_errors ON audits(error_schema) WHERE error_schema IS NOT NULL;
CREATE TABLE IF NOT EXISTS probe_budget(day TEXT PRIMARY KEY,tokens INTEGER NOT NULL,cost REAL NOT NULL);
CREATE TABLE IF NOT EXISTS probe_schedule(name TEXT PRIMARY KEY,next_run INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS probe_evidence ON evidence(channel_slug,model,rule_id,id) WHERE source='probe';
CREATE INDEX IF NOT EXISTS probe_tail ON probe_runs(source,id);
CREATE TABLE IF NOT EXISTS quota_states(
    key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    provider_name TEXT NOT NULL,
    channel_slug TEXT NOT NULL,
    account TEXT NOT NULL,
    window_kind TEXT NOT NULL,
    window_name TEXT NOT NULL,
    alerted INTEGER NOT NULL DEFAULT 0,
    used_pct REAL NOT NULL,
    remaining_pct REAL NOT NULL,
    resets_at TEXT,
    alerted_resets_at TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quota_current(key TEXT PRIMARY KEY);
