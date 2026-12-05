-- PostgreSQL 16+ & pgvector Compatible DDL Extension for Research Frontier Engine 1.0
-- Mirrors security_intelligence/db/migrations/002_frontier_engine.sql

CREATE TABLE IF NOT EXISTS prior_art_maps (
  map_id TEXT PRIMARY KEY,
  research_area TEXT NOT NULL,
  sub_domains_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  related_papers_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  related_cves_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  related_patches_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  covered_conditions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  uncovered_conditions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  potential_gaps_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  coverage_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5,
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS research_contradictions (
  conflict_id TEXT PRIMARY KEY,
  conflict_type TEXT NOT NULL,
  source_a_type TEXT NOT NULL,
  source_a_id TEXT NOT NULL,
  source_b_type TEXT NOT NULL,
  source_b_id TEXT NOT NULL,
  conflicting_claims TEXT NOT NULL,
  different_assumptions TEXT NOT NULL DEFAULT '',
  evidence_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  falsification_conditions TEXT NOT NULL DEFAULT '',
  verification_plan TEXT NOT NULL DEFAULT '',
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.6,
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS novelty_archive (
  archive_id TEXT PRIMARY KEY,
  hyp_id TEXT,
  gap_id TEXT,
  title TEXT NOT NULL,
  exploration_bucket TEXT NOT NULL,
  niche_key TEXT NOT NULL,
  descriptor_json JSONB NOT NULL,
  core_assumption TEXT NOT NULL,
  root_cause TEXT NOT NULL,
  research_method TEXT NOT NULL,
  novelty_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  quality_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  outcome_status TEXT NOT NULL DEFAULT 'proposed',
  embedding VECTOR(256),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS negative_knowledge (
  neg_id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  original_hypothesis TEXT NOT NULL,
  research_context TEXT NOT NULL,
  rejection_reason TEXT NOT NULL,
  tested_conditions_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  applicable_scope TEXT NOT NULL,
  reactivation_conditions TEXT NOT NULL DEFAULT '',
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.75,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS research_gap_cards (
  research_id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  research_area TEXT NOT NULL,
  origin TEXT NOT NULL,
  research_gap TEXT NOT NULL,
  hypothesis TEXT NOT NULL,
  falsification_conditions TEXT NOT NULL,
  metrics_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  is_pareto_optimal BOOLEAN NOT NULL DEFAULT FALSE,
  validation_status TEXT NOT NULL DEFAULT 'Proposed',
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5,
  review_status TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
