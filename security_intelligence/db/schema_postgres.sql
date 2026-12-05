-- AI Security Research Infrastructure 2.0
-- PostgreSQL 16+ & pgvector Compatible DDL (Mirrors SQLite 001_initial_schema.sql)
-- Usage: psql -d sec_research -f security_intelligence/db/schema_postgres.sql

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS data_sources (
  source_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  source_type TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  auth_mode TEXT NOT NULL DEFAULT 'none',
  rate_limit_rps DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  sync_frequency TEXT NOT NULL DEFAULT 'daily',
  last_sync_at TIMESTAMPTZ,
  last_success_at TIMESTAMPTZ,
  cursor_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  failure_count INTEGER NOT NULL DEFAULT 0,
  retry_policy_json JSONB NOT NULL DEFAULT '{"max_retries":3,"backoff_sec":2}'::jsonb,
  data_license TEXT NOT NULL DEFAULT 'public',
  data_version TEXT NOT NULL DEFAULT '1.0',
  quality_tier TEXT NOT NULL,
  reliability_score DOUBLE PRECISION NOT NULL DEFAULT 0.8,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
  vuln_id TEXT PRIMARY KEY,
  cve_id TEXT UNIQUE,
  ghsa_id TEXT,
  osv_id TEXT,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  component TEXT NOT NULL DEFAULT '',
  tech_stack_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  attack_surface TEXT NOT NULL DEFAULT '',
  cvss_score DOUBLE PRECISION,
  cvss_vector TEXT,
  severity TEXT NOT NULL DEFAULT 'unknown',
  epss_score DOUBLE PRECISION,
  epss_percentile DOUBLE PRECISION,
  is_kev BOOLEAN NOT NULL DEFAULT FALSE,
  kev_due_date TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  published_at TIMESTAMPTZ,
  modified_at TIMESTAMPTZ,
  disclosed_facts_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  ai_analysis_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  unverified_hypotheses_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  quality_tier TEXT NOT NULL DEFAULT 'Authoritative',
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.7,
  lifecycle_state TEXT NOT NULL DEFAULT 'raw_ingested',
  version INTEGER NOT NULL DEFAULT 1,
  source_urls_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  fts_doc TSVECTOR GENERATED ALWAYS AS (to_tsvector('english', coalesce(title,'') || ' ' || coalesce(summary,'') || ' ' || coalesce(component,''))) STORED,
  embedding VECTOR(256),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_reviewed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_vuln_fts ON vulnerabilities USING GIN (fts_doc);
CREATE INDEX IF NOT EXISTS idx_vuln_vec ON vulnerabilities USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS papers (
  paper_id TEXT PRIMARY KEY,
  arxiv_id TEXT UNIQUE,
  doi TEXT,
  title TEXT NOT NULL,
  authors_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  published_at TIMESTAMPTZ,
  venue TEXT NOT NULL DEFAULT 'arXiv',
  venue_type TEXT NOT NULL DEFAULT 'preprint',
  ccf_rank TEXT NOT NULL DEFAULT 'N/A',
  core_rank TEXT NOT NULL DEFAULT 'N/A',
  research_area TEXT NOT NULL DEFAULT 'cs.CR',
  abstract TEXT NOT NULL DEFAULT '',
  fulltext_status TEXT NOT NULL DEFAULT 'abstract_only',
  fulltext_path TEXT,
  source_url TEXT NOT NULL DEFAULT '',
  code_repo TEXT NOT NULL DEFAULT '',
  artifact_url TEXT NOT NULL DEFAULT '',
  has_artifact BOOLEAN NOT NULL DEFAULT FALSE,
  paper_to_research_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  relevance_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  quality_tier TEXT NOT NULL DEFAULT 'Unverified',
  lifecycle_state TEXT NOT NULL DEFAULT 'raw_ingested',
  version INTEGER NOT NULL DEFAULT 1,
  fts_doc TSVECTOR GENERATED ALWAYS AS (to_tsvector('english', coalesce(title,'') || ' ' || coalesce(abstract,''))) STORED,
  embedding VECTOR(256),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_papers_fts ON papers USING GIN (fts_doc);
CREATE INDEX IF NOT EXISTS idx_papers_vec ON papers USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS patches (
  patch_id TEXT PRIMARY KEY,
  vuln_id TEXT REFERENCES vulnerabilities(vuln_id),
  repo_full_name TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  pr_url TEXT,
  commit_url TEXT NOT NULL,
  commit_message TEXT NOT NULL DEFAULT '',
  authored_at TIMESTAMPTZ,
  diff_path TEXT,
  changed_files_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  added_constraints_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  lifecycle_state TEXT NOT NULL DEFAULT 'raw_ingested',
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.6,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(repo_full_name, commit_sha)
);

CREATE TABLE IF NOT EXISTS security_paradigms (
  paradigm_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  description TEXT NOT NULL,
  architecture_context TEXT NOT NULL DEFAULT '',
  threat_model TEXT NOT NULL DEFAULT '',
  security_invariant TEXT NOT NULL DEFAULT '',
  root_cause TEXT NOT NULL DEFAULT '',
  discovery_signals_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  research_method TEXT NOT NULL DEFAULT '',
  validation_method TEXT NOT NULL DEFAULT '',
  evidence_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  trust_status TEXT NOT NULL DEFAULT 'Hypothesis',
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5,
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  embedding VECTOR(256),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS knowledge_relations (
  src_id TEXT NOT NULL,
  src_type TEXT NOT NULL,
  dst_id TEXT NOT NULL,
  dst_type TEXT NOT NULL,
  rel TEXT NOT NULL,
  source_ref TEXT NOT NULL DEFAULT 'system',
  evidence TEXT NOT NULL DEFAULT '',
  confidence DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  props_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (src_id, dst_id, rel)
);
