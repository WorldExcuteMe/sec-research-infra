-- v2.5 Defensive Critical CNA Structural Pattern Corpus (CVSS >= 9.0)

CREATE TABLE IF NOT EXISTS critical_cna_patterns (
    ghsa_id TEXT PRIMARY KEY,
    cve_id TEXT DEFAULT '',
    repo TEXT NOT NULL,
    html_url TEXT DEFAULT '',
    published_at TEXT DEFAULT '',
    cvss_score REAL NOT NULL DEFAULT 9.0,
    cvss_vector TEXT DEFAULT '',
    cwes_json TEXT NOT NULL DEFAULT '[]',
    title TEXT NOT NULL,
    entry_surface TEXT NOT NULL,
    boundary_crossed TEXT NOT NULL,
    sink_category TEXT NOT NULL,
    defensive_summary TEXT NOT NULL,
    remediation_pattern TEXT NOT NULL,
    imported_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_crit_boundary ON critical_cna_patterns(boundary_crossed, cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_crit_sink ON critical_cna_patterns(sink_category, cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_crit_entry ON critical_cna_patterns(entry_surface);

CREATE VIRTUAL TABLE IF NOT EXISTS critical_cna_patterns_fts USING fts5(
    ghsa_id UNINDEXED,
    repo,
    cwes,
    entry_surface,
    boundary_crossed,
    sink_category,
    title,
    defensive_summary,
    remediation_pattern
);
