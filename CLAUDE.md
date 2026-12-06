# Claude Code — Workspace Entry

Read and strictly follow `AGENTS.md` as the primary workspace specification (workflow, Scope Guard redlines, SHA-256 evidence rules, and dual MCP/CLI paths).

- **MCP Server**: Auto-configured in `.mcp.json` via `python scripts/run_mcp.py` (`sec_research`, 33 tools).
- **Skills**: Synced to `.claude/skills/` (35 5-level security research skills; load on demand).
- **CLI Fallback**: If MCP is unavailable, run `python -m sec_research.cli <cmd>` directly in the terminal.
