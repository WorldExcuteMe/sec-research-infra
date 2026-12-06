-- Migration 003: Trust-Plane Hardening (Evidence Provenance & Host Wire Attestation)
-- Fixes C1, C2, C4/F8 audit provenance visibility while preserving backward compatibility.

ALTER TABLE evidence_records ADD COLUMN provenance TEXT NOT NULL DEFAULT 'unattested';
ALTER TABLE evidence_records ADD COLUMN attested_tx_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE evidence_records ADD COLUMN host_tx_sha256 TEXT NOT NULL DEFAULT '';
