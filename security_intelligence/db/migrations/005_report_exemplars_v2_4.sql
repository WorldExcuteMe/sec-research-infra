-- v2.4 Curated Real-World GHSA / CNA Exemplar Bank & Archetype DNA

CREATE TABLE IF NOT EXISTS exemplar_advisories (
    ghsa_id TEXT PRIMARY KEY,
    cve_id TEXT DEFAULT '',
    repo TEXT NOT NULL,
    html_url TEXT DEFAULT '',
    published_at TEXT DEFAULT '',
    severity TEXT DEFAULT '',
    cvss_score REAL,
    cvss_vector TEXT DEFAULT '',
    cwes_json TEXT NOT NULL DEFAULT '[]',
    archetype TEXT NOT NULL,
    title TEXT NOT NULL,
    word_count INTEGER NOT NULL DEFAULT 0,
    section_outline_json TEXT NOT NULL DEFAULT '[]',
    opening_style TEXT DEFAULT '',
    evidence_patterns_json TEXT NOT NULL DEFAULT '[]',
    has_code_block INTEGER NOT NULL DEFAULT 0,
    has_diff INTEGER NOT NULL DEFAULT 0,
    has_table INTEGER NOT NULL DEFAULT 0,
    has_file_anchor INTEGER NOT NULL DEFAULT 0,
    craft_score INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL,
    imported_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exemplar_archetype ON exemplar_advisories(archetype, craft_score DESC);
CREATE INDEX IF NOT EXISTS idx_exemplar_repo ON exemplar_advisories(repo);

CREATE VIRTUAL TABLE IF NOT EXISTS exemplar_advisories_fts USING fts5(
    ghsa_id UNINDEXED,
    repo,
    archetype,
    cwes,
    title,
    description
);
