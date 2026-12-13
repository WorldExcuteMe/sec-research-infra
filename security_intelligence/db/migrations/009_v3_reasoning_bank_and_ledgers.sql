-- AI Security Research Infrastructure 3.0
-- Migration 009: Flexible ReasoningBank (ACE), Unified Web2+DeFi Audit Ledger, ICP Proof Sheets & Industry Intel

CREATE TABLE IF NOT EXISTS reasoning_strategies (
  strategy_id TEXT PRIMARY KEY,
  domain TEXT NOT NULL,
  abstraction_level TEXT NOT NULL CHECK (abstraction_level IN (
    'meta_question','invariant_template','failure_antipattern','verification_habit'
  )),
  title TEXT NOT NULL,
  principle TEXT NOT NULL,
  when_to_apply TEXT NOT NULL,
  when_NOT_to_apply TEXT NOT NULL,
  proof_obligation TEXT NOT NULL DEFAULT '',
  helpful_count INTEGER NOT NULL DEFAULT 1,
  harmful_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','demoted','archived')),
  source_refs_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rs_domain ON reasoning_strategies(domain);
CREATE INDEX IF NOT EXISTS idx_rs_level ON reasoning_strategies(abstraction_level);
CREATE INDEX IF NOT EXISTS idx_rs_status ON reasoning_strategies(status);

CREATE TABLE IF NOT EXISTS audit_target_ledger (
  target_id TEXT PRIMARY KEY,
  ecosystem TEXT NOT NULL CHECK (ecosystem IN ('web2','defi_evm')),
  repo_or_protocol TEXT NOT NULL,
  canonical_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN (
    'reported_critical','reported_high_med','audited_clean','excluded','active_watch','submitted','archived'
  )),
  highest_cvss REAL,
  findings_summary TEXT NOT NULL DEFAULT '',
  exclusion_reason TEXT NOT NULL DEFAULT '',
  audited_at TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_atl_eco_status ON audit_target_ledger(ecosystem, status);

CREATE TABLE IF NOT EXISTS icp_proof_sheets (
  proof_id TEXT PRIMARY KEY,
  repo TEXT NOT NULL,
  target_commit TEXT NOT NULL DEFAULT '',
  boundary_name TEXT NOT NULL,
  stated_invariant TEXT NOT NULL,
  assumptions_json TEXT NOT NULL DEFAULT '[]',
  proof_steps_json TEXT NOT NULL DEFAULT '[]',
  unproven_claims_json TEXT NOT NULL DEFAULT '[]',
  broken_claim TEXT NOT NULL DEFAULT '',
  counterexample_status TEXT NOT NULL DEFAULT 'open' CHECK (counterexample_status IN (
    'open','proved_sound','counterexample_found','falsified'
  )),
  oracle_integrity_ok INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_icp_repo ON icp_proof_sheets(repo);

CREATE TABLE IF NOT EXISTS industry_intel_items (
  item_id TEXT PRIMARY KEY,
  org TEXT NOT NULL,
  title TEXT NOT NULL,
  url TEXT NOT NULL UNIQUE,
  published_at TEXT NOT NULL DEFAULT '',
  fulltext_status TEXT NOT NULL CHECK (fulltext_status IN ('summary_only','fulltext')),
  domains_json TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL DEFAULT '',
  takeaways_json TEXT NOT NULL DEFAULT '[]',
  imported_to_reasoning_bank INTEGER NOT NULL DEFAULT 0,
  ingested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ii_org ON industry_intel_items(org);

