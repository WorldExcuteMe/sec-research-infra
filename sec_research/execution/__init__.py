"""Execution-First v2.2 Engine: real AST/control-flow analysis, polyglot executable oracles, and zero-lag seam miners."""
from __future__ import annotations

from sec_research.execution.ast_guard_matrix import ASTGuardMatrixAnalyzer
from sec_research.execution.polyglot_oracle import IsolatedTestOracle, PolyglotParserDifferentialOracle
from sec_research.execution.seam_miner import PatchSiblingExpander, SpecInvariantAuditor

__all__ = [
    "ASTGuardMatrixAnalyzer",
    "PolyglotParserDifferentialOracle",
    "IsolatedTestOracle",
    "PatchSiblingExpander",
    "SpecInvariantAuditor",
]
