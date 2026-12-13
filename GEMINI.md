# Gemini CLI / Gemini Code Assist — Workspace Entry

Read and strictly follow `AGENTS.md` (v3.1) as the primary workspace specification (single-repo deep sequential discovery without subagents, 1 clean-context Adversarial Validator subagent for L3 verification, No-Upward-Claim-Drift ceiling, 10-Dimension Universal Maintainer Rubric, and dual MCP/CLI paths).

- **MCP Server**: Auto-configured in `.gemini/settings.json` via `python scripts/run_mcp.py` (`sec_research`, 72 tools). Verify with `/mcp list`.
- **Skills**: Synced to `.gemini/skills/` (39 5-level security research skills; load on demand).
- **CLI Fallback**: If MCP is unavailable, run `python -m sec_research.cli <cmd>` directly in the terminal.
