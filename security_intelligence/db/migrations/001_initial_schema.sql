-- AI Security Research Infrastructure 2.0
-- Migration 001: Unified 15-Module Knowledge Base, Intelligence Center, Research Engine & Evaluation Schema
-- Engine: SQLite 3.49+ (WAL + FTS5) | Structurally compatible with schema_postgres.sql (PostgreSQL + pgvector)

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL
);

-- ============================================================================
-- 13 & 14. Data Sources & Sync Logs
-- ============================================================================
CREATE TABLE IF NOT EXISTS data_sources (
  source_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  source_type TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  auth_mode TEXT NOT NULL DEFAULT 'none',
  rate_limit_rps REAL NOT NULL DEFAULT 1.0,
  sync_frequency TEXT NOT NULL DEFAULT 'daily',
  last_sync_at TEXT,
  last_success_at TEXT,
  cursor_json TEXT NOT NULL DEFAULT '{}',
  failure_count INTEGER NOT NULL DEFAULT 0,
  retry_policy_json TEXT NOT NULL DEFAULT '{"max_retries":3,"backoff_sec":2}',
  data_license TEXT NOT NULL DEFAULT 'public',
  data_version TEXT NOT NULL DEFAULT '1.0',
  quality_tier TEXT NOT NULL CHECK (quality_tier IN (
    'Authoritative','Peer-reviewed','Reproducible','Research-backed','Community-reported','Unverified'
  )),
  reliability_score REAL NOT NULL DEFAULT 0.8,
  enabled INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_runs (
  run_id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL REFERENCES data_sources(source_id),
  mode TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL,
  fetched_count INTEGER NOT NULL DEFAULT 0,
  inserted_count INTEGER NOT NULL DEFAULT 0,
  updated_count INTEGER NOT NULL DEFAULT 0,
  dedup_count INTEGER NOT NULL DEFAULT 0,
  conflict_count INTEGER NOT NULL DEFAULT 0,
  cursor_before TEXT,
  cursor_after TEXT,
  error_message TEXT,
  alert_raised INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS raw_documents (
  raw_id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL REFERENCES data_sources(source_id),
  entity_type TEXT NOT NULL,
  external_id TEXT NOT NULL,
  source_url TEXT,
  file_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  untrusted INTEGER NOT NULL DEFAULT 1,
  published_at TEXT,
  fetched_at TEXT NOT NULL,
  UNIQUE(source_id, external_id, sha256)
);

-- ============================================================================
-- 01. Vulnerability Records & Multi-Source Preservation
-- ============================================================================
CREATE TABLE IF NOT EXISTS vulnerabilities (
  vuln_id TEXT PRIMARY KEY,
  cve_id TEXT UNIQUE,
  ghsa_id TEXT,
  osv_id TEXT,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  component TEXT NOT NULL DEFAULT '',
  tech_stack_json TEXT NOT NULL DEFAULT '[]',
  attack_surface TEXT NOT NULL DEFAULT '',
  cvss_score REAL,
  cvss_vector TEXT,
  severity TEXT NOT NULL DEFAULT 'unknown',
  epss_score REAL,
  epss_percentile REAL,
  is_kev INTEGER NOT NULL DEFAULT 0,
  kev_due_date TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  published_at TEXT,
  modified_at TEXT,
  disclosed_facts_json TEXT NOT NULL DEFAULT '{}',
  ai_analysis_json TEXT NOT NULL DEFAULT '{}',
  unverified_hypotheses_json TEXT NOT NULL DEFAULT '[]',
  quality_tier TEXT NOT NULL DEFAULT 'Authoritative',
  confidence REAL NOT NULL DEFAULT 0.7,
  lifecycle_state TEXT NOT NULL DEFAULT 'raw_ingested' CHECK (lifecycle_state IN (
    'raw_ingested','analyzed','candidate_staged','reviewed','approved_prod','validated','deprecated'
  )),
  version INTEGER NOT NULL DEFAULT 1,
  source_urls_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS vuln_source_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  vuln_id TEXT NOT NULL REFERENCES vulnerabilities(vuln_id) ON DELETE CASCADE,
  source_id TEXT NOT NULL REFERENCES data_sources(source_id),
  external_id TEXT NOT NULL,
  severity TEXT,
  cvss_score REAL,
  status TEXT,
  summary TEXT,
  affected_json TEXT NOT NULL DEFAULT '[]',
  source_url TEXT,
  raw_id TEXT REFERENCES raw_documents(raw_id),
  fetched_at TEXT NOT NULL,
  UNIQUE(vuln_id, source_id, external_id)
);

CREATE TABLE IF NOT EXISTS vuln_affected_packages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  vuln_id TEXT NOT NULL REFERENCES vulnerabilities(vuln_id) ON DELETE CASCADE,
  ecosystem TEXT NOT NULL,
  package_name TEXT NOT NULL,
  affected_versions TEXT NOT NULL DEFAULT '',
  fixed_version TEXT NOT NULL DEFAULT '',
  source_id TEXT NOT NULL,
  UNIQUE(vuln_id, ecosystem, package_name, affected_versions, source_id)
);

CREATE TABLE IF NOT EXISTS cwes (
  cwe_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vuln_cwes (
  vuln_id TEXT NOT NULL REFERENCES vulnerabilities(vuln_id) ON DELETE CASCADE,
  cwe_id TEXT NOT NULL REFERENCES cwes(cwe_id),
  PRIMARY KEY (vuln_id, cwe_id)
);

CREATE TABLE IF NOT EXISTS data_conflicts (
  conflict_id TEXT PRIMARY KEY,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  field_name TEXT NOT NULL,
  source_a TEXT NOT NULL,
  value_a TEXT NOT NULL,
  source_b TEXT NOT NULL,
  value_b TEXT NOT NULL,
  resolution_status TEXT NOT NULL DEFAULT 'open',
  detected_at TEXT NOT NULL
);

-- ============================================================================
-- 03. Patch Intelligence
-- ============================================================================
CREATE TABLE IF NOT EXISTS patches (
  patch_id TEXT PRIMARY KEY,
  vuln_id TEXT REFERENCES vulnerabilities(vuln_id),
  repo_full_name TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  pr_url TEXT,
  commit_url TEXT NOT NULL,
  commit_message TEXT NOT NULL DEFAULT '',
  authored_at TEXT,
  diff_path TEXT,
  changed_files_json TEXT NOT NULL DEFAULT '[]',
  authz_delta TEXT NOT NULL DEFAULT '',
  input_handling_delta TEXT NOT NULL DEFAULT '',
  state_mgmt_delta TEXT NOT NULL DEFAULT '',
  added_constraints_json TEXT NOT NULL DEFAULT '[]',
  added_tests_json TEXT NOT NULL DEFAULT '[]',
  incomplete_patch_risks TEXT NOT NULL DEFAULT '',
  disclosed_facts_json TEXT NOT NULL DEFAULT '{}',
  ai_analysis_json TEXT NOT NULL DEFAULT '{}',
  lifecycle_state TEXT NOT NULL DEFAULT 'raw_ingested',
  confidence REAL NOT NULL DEFAULT 0.6,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(repo_full_name, commit_sha)
);

-- ============================================================================
-- 02. Academic Research Intelligence
-- ============================================================================
CREATE TABLE IF NOT EXISTS papers (
  paper_id TEXT PRIMARY KEY,
  arxiv_id TEXT UNIQUE,
  doi TEXT,
  title TEXT NOT NULL,
  authors_json TEXT NOT NULL DEFAULT '[]',
  published_at TEXT,
  venue TEXT NOT NULL DEFAULT 'arXiv',
  venue_type TEXT NOT NULL DEFAULT 'preprint' CHECK (venue_type IN ('conference','journal','preprint','workshop','report')),
  ccf_rank TEXT NOT NULL DEFAULT 'N/A',
  core_rank TEXT NOT NULL DEFAULT 'N/A',
  research_area TEXT NOT NULL DEFAULT 'cs.CR',
  abstract TEXT NOT NULL DEFAULT '',
  fulltext_status TEXT NOT NULL DEFAULT 'abstract_only' CHECK (fulltext_status IN ('fulltext_analyzed','abstract_only','metadata_only')),
  fulltext_path TEXT,
  source_url TEXT NOT NULL DEFAULT '',
  code_repo TEXT NOT NULL DEFAULT '',
  artifact_url TEXT NOT NULL DEFAULT '',
  has_artifact INTEGER NOT NULL DEFAULT 0,
  research_problem TEXT NOT NULL DEFAULT '',
  motivation TEXT NOT NULL DEFAULT '',
  research_gap TEXT NOT NULL DEFAULT '',
  methodology TEXT NOT NULL DEFAULT '',
  system_architecture TEXT NOT NULL DEFAULT '',
  threat_model TEXT NOT NULL DEFAULT '',
  vuln_class TEXT NOT NULL DEFAULT '',
  experimental_design TEXT NOT NULL DEFAULT '',
  dataset TEXT NOT NULL DEFAULT '',
  results TEXT NOT NULL DEFAULT '',
  contributions TEXT NOT NULL DEFAULT '',
  limitations TEXT NOT NULL DEFAULT '',
  future_work TEXT NOT NULL DEFAULT '',
  related_cves_json TEXT NOT NULL DEFAULT '[]',
  related_patches_json TEXT NOT NULL DEFAULT '[]',
  src_relevance TEXT NOT NULL DEFAULT '',
  paper_to_research_json TEXT NOT NULL DEFAULT '{}',
  relevance_score REAL NOT NULL DEFAULT 0.0,
  quality_tier TEXT NOT NULL DEFAULT 'Unverified',
  lifecycle_state TEXT NOT NULL DEFAULT 'raw_ingested',
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- ============================================================================
-- 04, 05, 06, 07. Security Paradigms, Architectures, Patterns, Invariants, Methods
-- ============================================================================
CREATE TABLE IF NOT EXISTS security_paradigms (
  paradigm_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  description TEXT NOT NULL,
  research_motivation TEXT NOT NULL DEFAULT '',
  architecture_context TEXT NOT NULL DEFAULT '',
  threat_model TEXT NOT NULL DEFAULT '',
  security_invariant TEXT NOT NULL DEFAULT '',
  root_cause TEXT NOT NULL DEFAULT '',
  discovery_signals_json TEXT NOT NULL DEFAULT '[]',
  research_method TEXT NOT NULL DEFAULT '',
  validation_method TEXT NOT NULL DEFAULT '',
  related_papers_json TEXT NOT NULL DEFAULT '[]',
  related_cves_json TEXT NOT NULL DEFAULT '[]',
  related_patches_json TEXT NOT NULL DEFAULT '[]',
  related_frameworks_json TEXT NOT NULL DEFAULT '[]',
  known_limitations TEXT NOT NULL DEFAULT '',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  trust_status TEXT NOT NULL DEFAULT 'Hypothesis' CHECK (trust_status IN (
    'Established','Research-backed','Case-backed','Hypothesis','Independently Validated','Deprecated'
  )),
  confidence REAL NOT NULL DEFAULT 0.5,
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS security_invariants (
  invariant_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  statement TEXT NOT NULL,
  domain TEXT NOT NULL,
  architecture_context TEXT NOT NULL DEFAULT '',
  violation_pattern TEXT NOT NULL DEFAULT '',
  verification_strategy TEXT NOT NULL DEFAULT '',
  source_entity_type TEXT NOT NULL,
  source_entity_id TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '[]',
  confidence REAL NOT NULL DEFAULT 0.7,
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerability_patterns (
  pattern_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  root_cause TEXT NOT NULL,
  security_boundary TEXT NOT NULL DEFAULT '',
  transfer_questions_json TEXT NOT NULL DEFAULT '[]',
  fingerprint_signals_json TEXT NOT NULL DEFAULT '[]',
  validation_criteria TEXT NOT NULL DEFAULT '',
  applicable_architectures_json TEXT NOT NULL DEFAULT '[]',
  related_cves_json TEXT NOT NULL DEFAULT '[]',
  related_invariants_json TEXT NOT NULL DEFAULT '[]',
  trust_status TEXT NOT NULL DEFAULT 'Case-backed',
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS architectures (
  arch_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  components_json TEXT NOT NULL DEFAULT '[]',
  trust_boundaries_json TEXT NOT NULL DEFAULT '[]',
  common_inconsistencies_json TEXT NOT NULL DEFAULT '[]',
  lifecycle_state TEXT NOT NULL DEFAULT 'approved_prod',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_methods (
  method_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  workflow_steps_json TEXT NOT NULL DEFAULT '[]',
  prerequisites TEXT NOT NULL DEFAULT '',
  limitations TEXT NOT NULL DEFAULT '',
  source_paper_id TEXT REFERENCES papers(paper_id),
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  updated_at TEXT NOT NULL
);

-- Cleaned OWASP WSTG & ASVS Base
CREATE TABLE IF NOT EXISTS wstg_checks (
  check_id TEXT PRIMARY KEY,
  wstg_version TEXT NOT NULL,
  domain TEXT NOT NULL,
  domain_name TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  preconditions TEXT NOT NULL DEFAULT '',
  request_template TEXT NOT NULL DEFAULT '',
  verdict_rule TEXT NOT NULL DEFAULT '',
  false_positive TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asvs_requirements (
  req_id TEXT PRIMARY KEY,
  asvs_version TEXT NOT NULL DEFAULT '4.0.3',
  chapter TEXT NOT NULL,
  chapter_name TEXT NOT NULL DEFAULT '',
  section TEXT NOT NULL DEFAULT '',
  level INTEGER NOT NULL,
  text TEXT NOT NULL,
  mapped_wstg_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);

-- ============================================================================
-- 12. Knowledge Graph, Revisions, Full-Text & Vector Retrieval
-- ============================================================================
CREATE TABLE IF NOT EXISTS knowledge_relations (
  src_id TEXT NOT NULL,
  src_type TEXT NOT NULL,
  dst_id TEXT NOT NULL,
  dst_type TEXT NOT NULL,
  rel TEXT NOT NULL,
  source_ref TEXT NOT NULL DEFAULT 'system',
  evidence TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 1.0,
  props_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  PRIMARY KEY (src_id, dst_id, rel)
);
CREATE INDEX IF NOT EXISTS idx_kr_dst ON knowledge_relations(dst_id);
CREATE INDEX IF NOT EXISTS idx_kr_rel ON knowledge_relations(rel);

CREATE TABLE IF NOT EXISTS knowledge_revisions (
  rev_id INTEGER PRIMARY KEY AUTOINCREMENT,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  from_state TEXT,
  to_state TEXT,
  reason TEXT NOT NULL DEFAULT '',
  snapshot_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS embeddings (
  doc_id TEXT NOT NULL,
  doc_type TEXT NOT NULL,
  model_name TEXT NOT NULL,
  dim INTEGER NOT NULL,
  vec_json TEXT NOT NULL,
  text_hash TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (doc_id, doc_type, model_name)
);

CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts USING fts5(
  doc_id UNINDEXED,
  doc_type UNINDEXED,
  title,
  body,
  tags,
  tokenize='unicode61'
);

-- ============================================================================
-- 08, 09, 10, 11. Research Projects, ASM, Hypotheses, Experiments, Findings, Evidence, Failed Cases
-- ============================================================================
CREATE TABLE IF NOT EXISTS projects (
  project_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('local_lab','training_lab','authorized_src')),
  scope_json TEXT NOT NULL,
  budget_json TEXT NOT NULL DEFAULT '{}',
  admission_status TEXT NOT NULL DEFAULT 'ready',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_surfaces (
  project_id TEXT PRIMARY KEY REFERENCES projects(project_id),
  architecture_json TEXT NOT NULL DEFAULT '{}',
  assets_json TEXT NOT NULL DEFAULT '{}',
  endpoints_json TEXT NOT NULL DEFAULT '{}',
  identity_model_json TEXT NOT NULL DEFAULT '{}',
  authz_matrix_json TEXT NOT NULL DEFAULT '[]',
  resource_ownership_json TEXT NOT NULL DEFAULT '[]',
  workflows_json TEXT NOT NULL DEFAULT '[]',
  trust_boundaries_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypotheses (
  hyp_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  feature TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  cls TEXT NOT NULL DEFAULT '',
  skill_id TEXT NOT NULL DEFAULT '',
  security_boundary TEXT NOT NULL DEFAULT '',
  preconditions TEXT NOT NULL DEFAULT '',
  expected_signal TEXT NOT NULL DEFAULT '',
  falsification_criteria TEXT NOT NULL DEFAULT '',
  validation_method TEXT NOT NULL DEFAULT '',
  risk_level TEXT NOT NULL DEFAULT 'medium',
  priority_score INTEGER NOT NULL DEFAULT 50,
  kill_budget INTEGER NOT NULL DEFAULT 15,
  status TEXT NOT NULL DEFAULT 'Proposed' CHECK (status IN (
    'Proposed','Investigating','Supported','Rejected','Inconclusive','Verified'
  )),
  source_knowledge_ids_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS experiments (
  exp_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  hyp_id TEXT REFERENCES hypotheses(hyp_id),
  tool_name TEXT NOT NULL,
  input_json TEXT NOT NULL DEFAULT '{}',
  output_summary TEXT NOT NULL DEFAULT '',
  output_path TEXT,
  identity_context TEXT NOT NULL DEFAULT 'anonymous',
  target TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  error_message TEXT NOT NULL DEFAULT '',
  duration_ms INTEGER NOT NULL DEFAULT 0,
  executed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_records (
  ev_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  sha256 TEXT NOT NULL,
  request_sha256 TEXT NOT NULL,
  response_sha256 TEXT NOT NULL,
  identity_context TEXT NOT NULL DEFAULT '',
  resource_owner TEXT NOT NULL DEFAULT '',
  state_delta TEXT NOT NULL DEFAULT '',
  file_dir TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  integrity_verified INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  hyp_id TEXT REFERENCES hypotheses(hyp_id),
  title TEXT NOT NULL,
  cls TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','candidate','verified','rejected','insufficient','blocked')),
  severity TEXT NOT NULL DEFAULT 'medium',
  verdict TEXT NOT NULL DEFAULT '',
  root_cause TEXT NOT NULL DEFAULT '',
  impact TEXT NOT NULL DEFAULT '',
  evidence_id TEXT REFERENCES evidence_records(ev_id),
  validator_independent INTEGER NOT NULL DEFAULT 0,
  validator_report_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_transitions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER NOT NULL REFERENCES findings(finding_id) ON DELETE CASCADE,
  from_status TEXT,
  to_status TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '',
  evidence_id TEXT,
  at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS failed_cases (
  fail_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  hyp_id TEXT,
  finding_id INTEGER,
  category TEXT NOT NULL CHECK (category IN (
    'target_misunderstanding','attack_surface_missed','wrong_hypothesis','wrong_method',
    'tool_failure','identity_context_error','insufficient_evidence','retrieval_error',
    'model_hallucination','scope_restriction','resource_limit'
  )),
  summary TEXT NOT NULL,
  root_cause TEXT NOT NULL,
  lesson_learned TEXT NOT NULL,
  evidence_ref TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS postmortems (
  pm_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  checks_json TEXT NOT NULL,
  candidate_updates_json TEXT NOT NULL,
  approval_status TEXT NOT NULL DEFAULT 'pending_review',
  created_at TEXT NOT NULL
);

-- ============================================================================
-- 15. Benchmark, Skill Versions & LLM Telemetry
-- ============================================================================
CREATE TABLE IF NOT EXISTS skill_versions (
  skill_id TEXT NOT NULL,
  version TEXT NOT NULL,
  level INTEGER NOT NULL,
  file_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (skill_id, version)
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
  run_id TEXT PRIMARY KEY,
  suite_name TEXT NOT NULL,
  split TEXT NOT NULL CHECK (split IN ('train','val','test')),
  model_name TEXT NOT NULL,
  profile_version TEXT NOT NULL,
  metrics_json TEXT NOT NULL,
  details_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_telemetry (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL,
  model_name TEXT NOT NULL,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0.0,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  retries INTEGER NOT NULL DEFAULT 0,
  success INTEGER NOT NULL DEFAULT 1,
  quality_score REAL,
  created_at TEXT NOT NULL
);
