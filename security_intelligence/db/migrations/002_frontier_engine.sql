-- AI Security Research Infrastructure 2.0 + Research Frontier Engine 1.0
-- Migration 002: 11 Frontier Engine Tables (Zero duplication with Migration 001)
-- Compatible with schema_postgres_frontier.sql

PRAGMA foreign_keys = ON;

-- 1. Prior Art Mapper (§3)
CREATE TABLE IF NOT EXISTS prior_art_maps (
  map_id TEXT PRIMARY KEY,
  research_area TEXT NOT NULL,
  sub_domains_json TEXT NOT NULL DEFAULT '[]',
  related_papers_json TEXT NOT NULL DEFAULT '[]',
  related_cves_json TEXT NOT NULL DEFAULT '[]',
  related_patches_json TEXT NOT NULL DEFAULT '[]',
  existing_methods_json TEXT NOT NULL DEFAULT '[]',
  existing_tools_json TEXT NOT NULL DEFAULT '[]',
  threat_models_json TEXT NOT NULL DEFAULT '[]',
  covered_conditions_json TEXT NOT NULL DEFAULT '[]',
  uncovered_conditions_json TEXT NOT NULL DEFAULT '[]',
  known_limitations_json TEXT NOT NULL DEFAULT '[]',
  potential_gaps_json TEXT NOT NULL DEFAULT '[]',
  coverage_score REAL NOT NULL DEFAULT 0.0,
  confidence REAL NOT NULL DEFAULT 0.5,
  evidence_sources_json TEXT NOT NULL DEFAULT '[]',
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 2. Contradiction Miner (§4)
CREATE TABLE IF NOT EXISTS research_contradictions (
  conflict_id TEXT PRIMARY KEY,
  conflict_type TEXT NOT NULL CHECK (conflict_type IN (
    'Theoretical Conflict','Implementation Conflict','Architecture Conflict',
    'Threat Model Conflict','Version Conflict','Security Invariant Conflict',
    'Evidence Conflict','Methodology Conflict'
  )),
  source_a_type TEXT NOT NULL,
  source_a_id TEXT NOT NULL,
  source_b_type TEXT NOT NULL,
  source_b_id TEXT NOT NULL,
  conflicting_claims TEXT NOT NULL,
  original_context TEXT NOT NULL DEFAULT '',
  different_assumptions TEXT NOT NULL DEFAULT '',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  possible_explanation TEXT NOT NULL DEFAULT '',
  research_opportunity TEXT NOT NULL DEFAULT '',
  falsification_conditions TEXT NOT NULL DEFAULT '',
  verification_plan TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0.6,
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 3. Cross-domain Synthesizer (§5)
CREATE TABLE IF NOT EXISTS cross_domain_syntheses (
  synth_id TEXT PRIMARY KEY,
  method TEXT NOT NULL CHECK (method IN (
    'Pairwise Synthesis','Multi-domain Synthesis','Mechanism Transfer',
    'Assumption Intersection','Boundary Interaction','Architecture Transfer'
  )),
  domains_json TEXT NOT NULL,
  mechanism_a TEXT NOT NULL,
  mechanism_b TEXT NOT NULL,
  interaction_logic TEXT NOT NULL,
  potential_conflict TEXT NOT NULL,
  security_impact TEXT NOT NULL,
  prior_art_coverage TEXT NOT NULL DEFAULT 'Potential Research Gap (requires multi-source check)',
  verifiable_conditions TEXT NOT NULL,
  source_knowledge_ids_json TEXT NOT NULL DEFAULT '[]',
  confidence REAL NOT NULL DEFAULT 0.55,
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TEXT NOT NULL
);

-- 4. Counterfactual Research Engine (§6)
CREATE TABLE IF NOT EXISTS counterfactual_analyses (
  cf_id TEXT PRIMARY KEY,
  template_type TEXT NOT NULL,
  target_context TEXT NOT NULL,
  baseline_condition TEXT NOT NULL,
  modified_assumption TEXT NOT NULL,
  expected_difference TEXT NOT NULL,
  security_property TEXT NOT NULL,
  counter_evidence TEXT NOT NULL,
  validation_method TEXT NOT NULL,
  test_environment TEXT NOT NULL DEFAULT 'local_lab',
  source_knowledge_ids_json TEXT NOT NULL DEFAULT '[]',
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TEXT NOT NULL
);

-- 5. Novelty Search & Quality-Diversity Archive (§7)
CREATE TABLE IF NOT EXISTS novelty_archive (
  archive_id TEXT PRIMARY KEY,
  hyp_id TEXT,
  gap_id TEXT,
  title TEXT NOT NULL,
  exploration_bucket TEXT NOT NULL CHECK (exploration_bucket IN ('mature','adjacent','high_novelty')),
  niche_key TEXT NOT NULL,
  descriptor_json TEXT NOT NULL,
  core_assumption TEXT NOT NULL,
  root_cause TEXT NOT NULL,
  research_method TEXT NOT NULL,
  novelty_score REAL NOT NULL DEFAULT 0.0,
  quality_score REAL NOT NULL DEFAULT 0.0,
  is_duplicate INTEGER NOT NULL DEFAULT 0,
  duplicate_of TEXT,
  outcome_status TEXT NOT NULL DEFAULT 'proposed' CHECK (outcome_status IN (
    'proposed','verified','falsified','duplicate','covered','inconclusive'
  )),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_novelty_niche ON novelty_archive(niche_key);

-- 6. Negative Knowledge Engine (§11)
CREATE TABLE IF NOT EXISTS negative_knowledge (
  neg_id TEXT PRIMARY KEY,
  category TEXT NOT NULL CHECK (category IN (
    'Previously Studied','Duplicate Research','Rejected Hypothesis','False Positive Pattern',
    'Ineffective Method','Known Limitation','Covered Research Area','Failed Experiment',
    'Insufficient Evidence','Out-of-scope Research'
  )),
  original_hypothesis TEXT NOT NULL,
  research_context TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '[]',
  rejection_reason TEXT NOT NULL,
  tested_conditions_json TEXT NOT NULL DEFAULT '{}',
  limitations TEXT NOT NULL DEFAULT '',
  applicable_scope TEXT NOT NULL,
  reactivation_conditions TEXT NOT NULL DEFAULT '',
  related_research_json TEXT NOT NULL DEFAULT '[]',
  confidence REAL NOT NULL DEFAULT 0.75,
  repeat_count INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 7. Patch Lineage Analyzer (§9)
CREATE TABLE IF NOT EXISTS patch_lineages (
  lineage_id TEXT PRIMARY KEY,
  vuln_family TEXT NOT NULL,
  common_root_cause TEXT NOT NULL,
  security_invariant TEXT NOT NULL,
  cves_json TEXT NOT NULL DEFAULT '[]',
  patches_json TEXT NOT NULL DEFAULT '[]',
  projects_json TEXT NOT NULL DEFAULT '[]',
  fix_evolution_summary TEXT NOT NULL DEFAULT '',
  incomplete_fix_signals_json TEXT NOT NULL DEFAULT '[]',
  potential_gaps_json TEXT NOT NULL DEFAULT '[]',
  verification_caveat TEXT NOT NULL DEFAULT 'Diff-level lineage requires full call-chain context and isolated experiment before asserting exploitability.',
  lifecycle_state TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 8. Research Gap Evaluator & Pareto Frontier Cards (§12)
CREATE TABLE IF NOT EXISTS research_gap_cards (
  research_id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  research_area TEXT NOT NULL,
  origin TEXT NOT NULL,
  related_papers_json TEXT NOT NULL DEFAULT '[]',
  related_cves_json TEXT NOT NULL DEFAULT '[]',
  related_patches_json TEXT NOT NULL DEFAULT '[]',
  prior_art_summary TEXT NOT NULL DEFAULT '',
  research_gap TEXT NOT NULL,
  core_assumptions TEXT NOT NULL,
  hypothesis TEXT NOT NULL,
  novelty_dimensions_json TEXT NOT NULL DEFAULT '{}',
  supporting_evidence_json TEXT NOT NULL DEFAULT '[]',
  counter_evidence_json TEXT NOT NULL DEFAULT '[]',
  falsification_conditions TEXT NOT NULL,
  experiment_plan TEXT NOT NULL DEFAULT '',
  expected_impact TEXT NOT NULL DEFAULT '',
  metrics_json TEXT NOT NULL DEFAULT '{}',
  is_pareto_optimal INTEGER NOT NULL DEFAULT 0,
  validation_status TEXT NOT NULL DEFAULT 'Proposed' CHECK (validation_status IN (
    'Proposed','Prior-Art Review','Candidate Gap','Hypothesis Ready','Experiment Planned',
    'Validating','Supported','Rejected','Inconclusive','Research Completed'
  )),
  confidence REAL NOT NULL DEFAULT 0.5,
  review_status TEXT NOT NULL DEFAULT 'candidate_staged',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 9. Experiment Designer (§14)
CREATE TABLE IF NOT EXISTS experiment_designs (
  design_id TEXT PRIMARY KEY,
  research_id TEXT REFERENCES research_gap_cards(research_id),
  hyp_id TEXT,
  project_id TEXT,
  research_question TEXT NOT NULL,
  hypothesis TEXT NOT NULL,
  threat_model TEXT NOT NULL,
  test_environment TEXT NOT NULL,
  independent_variables_json TEXT NOT NULL DEFAULT '[]',
  dependent_variables_json TEXT NOT NULL DEFAULT '[]',
  control_variables_json TEXT NOT NULL DEFAULT '[]',
  baseline TEXT NOT NULL,
  expected_results TEXT NOT NULL,
  counter_evidence TEXT NOT NULL,
  falsification_conditions TEXT NOT NULL,
  resource_budget_json TEXT NOT NULL DEFAULT '{}',
  evaluation_metrics_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'planned',
  outcome_summary TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 10. Non-Security Architecture, Systems, Protocols & SE Evolution Knowledge (§15)
CREATE TABLE IF NOT EXISTS non_security_knowledge (
  doc_id TEXT PRIMARY KEY,
  domain TEXT NOT NULL CHECK (domain IN (
    'software_architecture','computer_systems','identity_protocols','software_engineering_evolution'
  )),
  sub_topic TEXT NOT NULL,
  title TEXT NOT NULL,
  source_url TEXT NOT NULL DEFAULT '',
  source_type TEXT NOT NULL DEFAULT 'rfc_or_doc',
  summary TEXT NOT NULL,
  design_assumptions_json TEXT NOT NULL DEFAULT '[]',
  security_implications_json TEXT NOT NULL DEFAULT '[]',
  quality_tier TEXT NOT NULL DEFAULT 'Authoritative',
  lifecycle_state TEXT NOT NULL DEFAULT 'approved_prod',
  fetched_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 11. A/B/C Controlled Comparative Benchmark Runs (§18)
CREATE TABLE IF NOT EXISTS abc_benchmark_runs (
  abc_run_id TEXT PRIMARY KEY,
  suite_name TEXT NOT NULL,
  frozen_kb_version TEXT NOT NULL,
  rounds INTEGER NOT NULL DEFAULT 1,
  agent_a_metrics_json TEXT NOT NULL,
  agent_b_metrics_json TEXT NOT NULL,
  agent_c_metrics_json TEXT NOT NULL,
  comparison_summary_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
