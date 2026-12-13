-- v2.7 Adversarial Research Courtroom & Real Maintainer Triage Feedback Compiler

CREATE TABLE IF NOT EXISTS triage_feedback (
    feedback_id TEXT PRIMARY KEY,
    disclosure_id TEXT DEFAULT '',
    repo TEXT NOT NULL,
    cwe_ids_json TEXT NOT NULL DEFAULT '[]',
    submitted_severity TEXT DEFAULT '',
    final_severity TEXT DEFAULT '',
    outcome TEXT NOT NULL,
    maintainer_reason TEXT NOT NULL,
    compiled_rule_id TEXT DEFAULT '',
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS falsifier_rules (
    rule_id TEXT PRIMARY KEY,
    source_feedback_id TEXT DEFAULT '',
    trigger_cwes_json TEXT NOT NULL DEFAULT '[]',
    trigger_keywords_json TEXT NOT NULL DEFAULT '[]',
    required_evidence_regex TEXT NOT NULL DEFAULT '',
    challenge_message TEXT NOT NULL,
    action_level TEXT NOT NULL DEFAULT 'challenge',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS courtroom_dockets (
    docket_id TEXT PRIMARY KEY,
    finding_ref TEXT NOT NULL,
    repo TEXT NOT NULL,
    claimed_severity TEXT NOT NULL,
    verdict TEXT NOT NULL,
    prover_gate_passed INTEGER NOT NULL DEFAULT 0,
    challenge_count INTEGER NOT NULL DEFAULT 0,
    skeptic_challenges_json TEXT NOT NULL DEFAULT '[]',
    judge_summary TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_courtroom_repo ON courtroom_dockets(repo, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_triage_outcome ON triage_feedback(outcome, recorded_at DESC);
