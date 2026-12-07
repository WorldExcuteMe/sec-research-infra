-- ============================================================================
-- Migration 004: Security Automation v2.3
-- - Location-drift-resistant AST symbol fingerprints & Reimport state machine
-- - Coordinated Disclosure & 90-day SLA tracking
-- - Declarative Playbook / Differential Pipeline run ledger
-- ============================================================================

CREATE TABLE IF NOT EXISTS seam_fingerprints (
  fingerprint TEXT PRIMARY KEY,
  repo TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  symbol TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  source_tool TEXT NOT NULL DEFAULT 'ast_guard_matrix',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN (
    'active','falsified_safe','duplicate','mitigated','reopened','risk_accepted'
  )),
  severity TEXT NOT NULL DEFAULT 'medium',
  title TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  last_commit TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_seam_fp_repo_tool ON seam_fingerprints(repo, source_tool, status);

CREATE TABLE IF NOT EXISTS disclosures (
  disclosure_id TEXT PRIMARY KEY,
  project_id TEXT REFERENCES projects(project_id),
  finding_id INTEGER REFERENCES findings(finding_id),
  repo_full_name TEXT NOT NULL,
  local_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'moderate',
  cvss_vector TEXT NOT NULL DEFAULT '',
  cvss_score REAL NOT NULL DEFAULT 0.0,
  cwe_ids_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN (
    'draft','submitted','triaged','cve_assigned','fixed','incomplete_fix','disclosed','wontfix'
  )),
  advisory_id TEXT NOT NULL DEFAULT '',
  cve_id TEXT NOT NULL DEFAULT '',
  portal_url TEXT NOT NULL DEFAULT '',
  target_commit TEXT NOT NULL DEFAULT '',
  fix_commit TEXT NOT NULL DEFAULT '',
  patch_path TEXT NOT NULL DEFAULT '',
  oracle_test_path TEXT NOT NULL DEFAULT '',
  evidence_id TEXT NOT NULL DEFAULT '',
  submitted_at TEXT NOT NULL DEFAULT '',
  sla_deadline_at TEXT NOT NULL DEFAULT '',
  last_recheck_at TEXT NOT NULL DEFAULT '',
  last_recheck_status TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_disclosures_repo_status ON disclosures(repo_full_name, status);

CREATE TABLE IF NOT EXISTS pipeline_runs (
  run_id TEXT PRIMARY KEY,
  playbook_name TEXT NOT NULL,
  repo_path TEXT NOT NULL,
  repo_name TEXT NOT NULL,
  commit_sha TEXT NOT NULL DEFAULT '',
  base_ref TEXT NOT NULL DEFAULT '',
  changed_only INTEGER NOT NULL DEFAULT 0,
  summary_json TEXT NOT NULL DEFAULT '{}',
  sarif_path TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
