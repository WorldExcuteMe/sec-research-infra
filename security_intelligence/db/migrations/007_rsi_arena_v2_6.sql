-- v2.6 Tool-Making RSI Arena: Trials, Champions & Trust-Plane Telemetry

CREATE TABLE IF NOT EXISTS rsi_trials (
    trial_id TEXT PRIMARY KEY,
    detector_name TEXT NOT NULL,
    version_tag TEXT NOT NULL,
    train_tp INTEGER NOT NULL DEFAULT 0,
    train_fp INTEGER NOT NULL DEFAULT 0,
    train_fn INTEGER NOT NULL DEFAULT 0,
    train_f1 REAL NOT NULL DEFAULT 0.0,
    holdout_tp INTEGER NOT NULL DEFAULT 0,
    holdout_fp INTEGER NOT NULL DEFAULT 0,
    holdout_fn INTEGER NOT NULL DEFAULT 0,
    holdout_recall REAL NOT NULL DEFAULT 0.0,
    holdout_precision REAL NOT NULL DEFAULT 0.0,
    holdout_f1 REAL NOT NULL DEFAULT 0.0,
    trust_plane_intact INTEGER NOT NULL DEFAULT 1,
    promoted INTEGER NOT NULL DEFAULT 0,
    decision_reason TEXT NOT NULL DEFAULT '',
    rule_pack_sha256 TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rsi_trials_detector ON rsi_trials(detector_name, created_at DESC);

CREATE TABLE IF NOT EXISTS rsi_champions (
    detector_name TEXT PRIMARY KEY,
    trial_id TEXT NOT NULL,
    version_tag TEXT NOT NULL,
    holdout_f1 REAL NOT NULL DEFAULT 0.0,
    holdout_recall REAL NOT NULL DEFAULT 0.0,
    holdout_fp INTEGER NOT NULL DEFAULT 0,
    rule_pack_json TEXT NOT NULL,
    promoted_at TEXT NOT NULL
);
