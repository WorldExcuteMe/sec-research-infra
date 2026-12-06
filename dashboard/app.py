r"""Lightweight Local Research Dashboard (§17 — 8 Views, Zero Heavy Frontend Build).

Run on demand:
  .venv\Scripts\python.exe -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8788
"""
from __future__ import annotations

import json
from pathlib import Path

from typing import Literal
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from sec_research.config import MODULE_DIRS
from sec_research.env.health_check import run_health_check
from sec_research.kb.hybrid_search import HybridKnowledgeSearch
from sec_research.kb.lifecycle import KnowledgeLifecycleManager
from sec_research.storage.db import ResearchDB

app = FastAPI(title="AI Security Research Infrastructure 2.0", version="2.0.0")
_db = ResearchDB()
_search = HybridKnowledgeSearch(_db)
_lifecycle = KnowledgeLifecycleManager(_db)


def _rows(sql: str, params: tuple = ()) -> list[dict]:
    with _db.tx() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


@app.get("/api/overview")
def api_overview():
    return {
        "db_stats": _db.stats(),
        "sources": _rows("SELECT source_id, name, quality_tier, last_success_at, failure_count FROM data_sources ORDER BY source_id"),
        "latest_vulns": _rows("SELECT vuln_id, title, severity, is_kev, epss_score, published_at FROM vulnerabilities ORDER BY is_kev DESC, updated_at DESC LIMIT 8"),
        "latest_papers": _rows("SELECT paper_id, title, venue, ccf_rank, fulltext_status, relevance_score FROM papers ORDER BY relevance_score DESC LIMIT 8"),
        "recent_benchmarks": _rows("SELECT run_id, suite_name, split, profile_version, metrics_json, created_at FROM benchmark_runs ORDER BY created_at DESC LIMIT 5"),
    }


@app.get("/api/intelligence")
def api_intelligence():
    return {
        "vulnerabilities": _rows("SELECT vuln_id, cve_id, ghsa_id, osv_id, title, component, severity, cvss_score, epss_score, is_kev, lifecycle_state, published_at FROM vulnerabilities ORDER BY is_kev DESC, updated_at DESC LIMIT 60"),
        "patches": _rows("SELECT patch_id, vuln_id, repo_full_name, commit_sha, commit_url, added_constraints_json, lifecycle_state FROM patches ORDER BY created_at DESC LIMIT 30"),
        "sync_runs": _rows("SELECT run_id, source_id, status, fetched_count, inserted_count, updated_count, dedup_count, conflict_count, finished_at, error_message FROM sync_runs ORDER BY started_at DESC LIMIT 25"),
        "conflicts": _lifecycle.list_conflicts(),
    }


@app.get("/api/academic")
def api_academic():
    return {
        "papers": _rows("SELECT paper_id, arxiv_id, doi, title, venue, venue_type, ccf_rank, core_rank, research_area, fulltext_status, relevance_score, code_repo, source_url, lifecycle_state FROM papers ORDER BY relevance_score DESC, published_at DESC LIMIT 60"),
        "methods": _rows("SELECT method_id, name, category, source_paper_id, limitations, lifecycle_state FROM research_methods ORDER BY updated_at DESC LIMIT 30"),
    }


@app.get("/api/paradigms")
def api_paradigms():
    radar_dir = MODULE_DIRS["research_memory"] / "radar"
    radars = sorted([p.name for p in radar_dir.glob("*.md")], reverse=True) if radar_dir.exists() else []
    return {
        "paradigms": _rows("SELECT paradigm_id, name, domain, trust_status, confidence, security_invariant, root_cause, known_limitations, lifecycle_state, updated_at FROM security_paradigms ORDER BY confidence DESC"),
        "radar_reports": radars,
    }


@app.get("/api/kb")
def api_kb(q: str = Query(default="")):
    return {
        "search": _search.hybrid_query(q, limit=12) if q.strip() else None,
        "invariants": _rows("SELECT invariant_id, name, statement, domain, source_entity_id, confidence, lifecycle_state FROM security_invariants ORDER BY updated_at DESC LIMIT 30"),
        "patterns": _rows("SELECT pattern_id, name, category, root_cause, trust_status, lifecycle_state FROM vulnerability_patterns ORDER BY updated_at DESC LIMIT 30"),
        "relations_sample": _rows("SELECT src_id, rel, dst_id, source_ref, confidence FROM knowledge_relations ORDER BY created_at DESC LIMIT 40"),
        "candidates": _lifecycle.list_candidates(),
    }


@app.get("/api/workspace")
def api_workspace():
    return {
        "projects": _rows("SELECT project_id, name, environment, admission_status, updated_at FROM projects ORDER BY updated_at DESC LIMIT 20"),
        "hypotheses": _rows("SELECT hyp_id, project_id, title, cls, endpoint, priority_score, status, falsification_criteria FROM hypotheses ORDER BY priority_score DESC LIMIT 40"),
        "findings": _rows("SELECT finding_id, project_id, title, cls, endpoint, status, severity, evidence_id, validator_independent, updated_at FROM findings ORDER BY finding_id DESC LIMIT 40"),
        "experiments": _rows("SELECT exp_id, project_id, tool_name, target, identity_context, status, output_summary, duration_ms, executed_at FROM experiments ORDER BY executed_at DESC LIMIT 30"),
    }


@app.get("/api/evaluation")
def api_evaluation():
    return {
        "benchmark_runs": _rows("SELECT run_id, suite_name, split, model_name, profile_version, metrics_json, details_json, created_at FROM benchmark_runs ORDER BY created_at DESC LIMIT 15"),
        "failed_cases": _rows("SELECT fail_id, project_id, category, summary, root_cause, lesson_learned, created_at FROM failed_cases ORDER BY created_at DESC LIMIT 30"),
        "postmortems": _rows("SELECT pm_id, project_id, approval_status, created_at FROM postmortems ORDER BY created_at DESC LIMIT 15"),
    }


@app.get("/api/environment")
def api_environment():
    return run_health_check(db=_db, write_report=False)


@app.get("/api/frontier")
def api_frontier():
    return {
        "prior_art_maps": _rows("SELECT map_id, research_area, coverage_score, confidence, lifecycle_state, updated_at FROM prior_art_maps ORDER BY updated_at DESC LIMIT 20"),
        "contradictions": _rows("SELECT conflict_id, conflict_type, source_a_id, source_b_id, conflicting_claims, confidence, lifecycle_state FROM research_contradictions ORDER BY confidence DESC LIMIT 20"),
        "syntheses": _rows("SELECT synth_id, method, domains_json, security_impact, confidence FROM cross_domain_syntheses ORDER BY created_at DESC LIMIT 20"),
        "gap_cards": _rows("SELECT research_id, title, research_area, origin, is_pareto_optimal, validation_status, confidence, metrics_json FROM research_gap_cards ORDER BY is_pareto_optimal DESC, confidence DESC LIMIT 30"),
        "novelty_archive": _rows("SELECT archive_id, title, exploration_bucket, niche_key, novelty_score, quality_score, is_duplicate, outcome_status FROM novelty_archive ORDER BY novelty_score DESC LIMIT 30"),
        "negative_knowledge": _rows("SELECT neg_id, category, original_hypothesis, applicable_scope, rejection_reason, repeat_count FROM negative_knowledge ORDER BY updated_at DESC LIMIT 20"),
        "patch_lineages": _rows("SELECT lineage_id, vuln_family, projects_json, cves_json, security_invariant FROM patch_lineages ORDER BY updated_at DESC LIMIT 15"),
        "abc_benchmarks": _rows("SELECT abc_run_id, suite_name, rounds, agent_a_metrics_json, agent_b_metrics_json, agent_c_metrics_json, created_at FROM abc_benchmark_runs ORDER BY created_at DESC LIMIT 10"),
    }


@app.get("/api/review-queue")
def api_review_queue():
    return {"candidates": _lifecycle.list_candidates()}


@app.post("/api/review-queue/{entity_type}/{entity_id:path}")
def api_review_action(
    entity_type: str,
    entity_id: str,
    action: Literal["approve", "reject"] = Query(default="approve"),
    reason: str = Query(default="Dashboard review"),
):
    from sec_research.kb.lifecycle import TABLE_MAP
    if entity_type not in TABLE_MAP:
        raise HTTPException(status_code=400, detail=f"Unsupported entity_type: {entity_type}")
    table, pk = TABLE_MAP[entity_type]
    with _db.tx() as conn:
        row = conn.execute(f"SELECT lifecycle_state FROM {table} WHERE {pk}=?", (entity_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail=f"{entity_type}:{entity_id} not found")
    cur_state = row["lifecycle_state"]
    try:
        if action == "approve":
            if cur_state == "candidate_staged":
                _lifecycle.transition(entity_type, entity_id, "reviewed", actor="dashboard_reviewer", reason=reason)
            return _lifecycle.transition(entity_type, entity_id, "approved_prod", actor="dashboard_reviewer", reason=reason)
        return _lifecycle.transition(entity_type, entity_id, "deprecated", actor="dashboard_reviewer", reason=reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


HTML_UI = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Security Research Infrastructure 2.0 · Dashboard</title>
<style>
  :root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
  body{margin:0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
  header{display:flex;align-items:center;justify-content:space-between;padding:12px 20px;border-bottom:1px solid var(--border);background:#010409}
  nav{display:flex;flex-wrap:wrap;gap:6px;padding:10px 20px;border-bottom:1px solid var(--border);background:var(--card)}
  nav button{background:transparent;color:var(--muted);border:1px solid var(--border);border-radius:6px;padding:6px 12px;cursor:pointer;font-size:13px}
  nav button.active,nav button:hover{color:var(--text);border-color:var(--accent);background:#1f2937}
  main{padding:20px;max-width:1400px;margin:0 auto}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px;margin-bottom:18px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px}
  .kpi .v{font-size:24px;font-weight:700;color:var(--accent)}
  .kpi .k{font-size:12px;color:var(--muted)}
  table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--border);margin-bottom:18px;font-size:13px}
  th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
  th{color:var(--muted);background:#11161d}
  .badge{display:inline-block;padding:2px 6px;border-radius:4px;font-size:11px;border:1px solid var(--border)}
  .ok{color:var(--ok);border-color:var(--ok)} .warn{color:var(--warn);border-color:var(--warn)} .bad{color:var(--bad);border-color:var(--bad)}
  input{background:var(--card);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:6px;width:360px}
  pre{background:#010409;padding:12px;border-radius:6px;overflow:auto;border:1px solid var(--border);font-size:12px}
</style>
</head>
<body>
<header>
  <div><strong>AI Security Research Infrastructure 2.0</strong> <span style="color:var(--muted)">· Web DSH (127.0.0.1:3080) + MCP</span></div>
  <div id="status" class="badge ok">LOCAL · 127.0.0.1</div>
</header>
<nav id="nav">
  <button data-tab="overview" class="active">1. Overview</button>
  <button data-tab="intelligence">2. Intelligence Center</button>
  <button data-tab="academic">3. Academic Research</button>
  <button data-tab="paradigms">4. Paradigm Radar</button>
  <button data-tab="kb">5. Knowledge Base</button>
  <button data-tab="workspace">6. Research Workspace</button>
  <button data-tab="evaluation">7. Evaluation</button>
  <button data-tab="environment">8. Environment</button>
  <button data-tab="frontier">9. Frontier Engine</button>
</nav>
<main id="app">Loading...</main>
<script>
const app = document.getElementById('app');
const esc = s => String(s ?? '').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
function tbl(cols, rows){
  if(!rows || !rows.length) return '<p style="color:var(--muted)">No records.</p>';
  return '<table><thead><tr>'+cols.map(c=>'<th>'+esc(c)+'</th>').join('')+'</tr></thead><tbody>'+
    rows.map(r=>'<tr>'+cols.map(c=>'<td>'+esc(typeof r[c]==='object'?JSON.stringify(r[c]):r[c])+'</td>').join('')+'</tr>').join('')+'</tbody></table>';
}
async function render(tab, q=''){
  app.innerHTML = '<p style="color:var(--muted)">Loading '+esc(tab)+'...</p>';
  const url = tab==='kb' && q ? '/api/kb?q='+encodeURIComponent(q) : '/api/'+tab;
  const d = await (await fetch(url)).json();
  if(tab==='overview'){
    const s = d.db_stats;
    const keys = ['vulnerabilities','patches','papers','security_paradigms','security_invariants','knowledge_relations','findings','benchmark_runs'];
    app.innerHTML = '<div class="grid">'+keys.map(k=>`<div class="kpi"><div class="v">${s[k]??0}</div><div class="k">${k}</div></div>`).join('')+'</div>'+
      '<h3>Data Sources</h3>'+tbl(['source_id','name','quality_tier','last_success_at','failure_count'], d.sources)+
      '<h3>Priority Vulnerabilities</h3>'+tbl(['vuln_id','severity','is_kev','epss_score','title'], d.latest_vulns)+
      '<h3>Top Ranked Papers</h3>'+tbl(['paper_id','venue','ccf_rank','fulltext_status','relevance_score','title'], d.latest_papers);
  } else if(tab==='intelligence'){
    app.innerHTML = '<h3>Vulnerabilities (CVE/GHSA/OSV/KEV/EPSS)</h3>'+tbl(['vuln_id','severity','cvss_score','epss_score','is_kev','component','lifecycle_state','title'], d.vulnerabilities)+
      '<h3>Patch Intelligence</h3>'+tbl(['patch_id','vuln_id','repo_full_name','added_constraints_json','lifecycle_state'], d.patches)+
      '<h3>Sync Runs</h3>'+tbl(['run_id','source_id','status','fetched_count','inserted_count','dedup_count','conflict_count','finished_at'], d.sync_runs);
  } else if(tab==='academic'){
    app.innerHTML = '<h3>Academic Papers (CCF/CORE & Abstract-only Transparency)</h3>'+tbl(['paper_id','venue','venue_type','ccf_rank','core_rank','fulltext_status','relevance_score','title'], d.papers)+
      '<h3>Extracted Research Methods</h3>'+tbl(['method_id','name','category','source_paper_id','lifecycle_state'], d.methods);
  } else if(tab==='paradigms'){
    app.innerHTML = '<h3>Modern Security Paradigm Cards</h3>'+tbl(['paradigm_id','domain','trust_status','confidence','name','security_invariant','lifecycle_state'], d.paradigms)+
      '<h3>Generated Radar Reports</h3><pre>'+esc(JSON.stringify(d.radar_reports,null,2))+'</pre>';
  } else if(tab==='kb'){
    app.innerHTML = '<div style="margin-bottom:14px"><input id="kbq" placeholder="Hybrid Search (CVE / Paradigm / Invariant / Paper)..." value="'+esc(q)+'"/> <button onclick="render(\'kb\',document.getElementById(\'kbq\').value)">Search</button></div>'+
      (d.search ? '<h3>Hybrid Search Results ('+esc(d.search.mode)+')</h3>'+tbl(['doc_type','doc_id','title','rrf_score','matched_by','trust_status','lifecycle_state'], d.search.results) : '')+
      '<h3>Security Invariants</h3>'+tbl(['invariant_id','domain','statement','source_entity_id','lifecycle_state'], d.invariants)+
      '<h3>Vulnerability Patterns</h3>'+tbl(['pattern_id','category','root_cause','trust_status','lifecycle_state'], d.patterns)+
      '<h3>Knowledge Graph Relations (Sample)</h3>'+tbl(['src_id','rel','dst_id','source_ref','confidence'], d.relations_sample);
  } else if(tab==='workspace'){
    app.innerHTML = '<h3>Projects</h3>'+tbl(['project_id','name','environment','admission_status','updated_at'], d.projects)+
      '<h3>Hypotheses (6-State)</h3>'+tbl(['hyp_id','project_id','cls','endpoint','priority_score','status','title'], d.hypotheses)+
      '<h3>Findings</h3>'+tbl(['finding_id','project_id','cls','endpoint','status','severity','evidence_id','validator_independent'], d.findings)+
      '<h3>Experiment Audit Log</h3>'+tbl(['exp_id','project_id','tool_name','target','identity_context','status','output_summary','duration_ms'], d.experiments);
  } else if(tab==='evaluation'){
    app.innerHTML = '<h3>Benchmark Runs (12 Metrics & Version Regression)</h3>'+tbl(['run_id','suite_name','split','profile_version','metrics_json','created_at'], d.benchmark_runs)+
      '<h3>Failed Cases (11-Category Attribution)</h3>'+tbl(['fail_id','project_id','category','summary','root_cause','lesson_learned'], d.failed_cases)+
      '<h3>14-Point Research Postmortems</h3>'+tbl(['pm_id','project_id','approval_status','created_at'], d.postmortems);
  } else if(tab==='environment'){
    app.innerHTML = '<h3>Services & Health ('+esc(d.overall_status)+')</h3><pre>'+esc(JSON.stringify(d.services,null,2))+'</pre>'+
      '<h3>Tool Registry ('+d.tools_summary.verified+'/'+d.tools_summary.total+' Verified)</h3>'+
      tbl(['tool_id','name','category','health_status','version','scope_restrictions','installation_path'], d.tool_registry);
  } else if(tab==='frontier'){
    app.innerHTML = '<h3>Pareto-Optimal Research Gap Cards</h3>'+tbl(['research_id','is_pareto_optimal','origin','validation_status','confidence','title'], d.gap_cards)+
      '<h3>A/B/C Controlled Benchmarks (Baseline vs Knowledge vs Frontier)</h3>'+tbl(['abc_run_id','suite_name','rounds','agent_a_metrics_json','agent_b_metrics_json','agent_c_metrics_json'], d.abc_benchmarks)+
      '<h3>Contradiction Miner</h3>'+tbl(['conflict_id','conflict_type','source_a_id','source_b_id','confidence','conflicting_claims'], d.contradictions)+
      '<h3>Cross-Domain Syntheses</h3>'+tbl(['synth_id','method','domains_json','security_impact'], d.syntheses)+
      '<h3>Novelty Quality-Diversity Archive</h3>'+tbl(['archive_id','exploration_bucket','niche_key','novelty_score','quality_score','outcome_status','title'], d.novelty_archive)+
      '<h3>Negative Knowledge Engine</h3>'+tbl(['neg_id','category','applicable_scope','repeat_count','original_hypothesis','rejection_reason'], d.negative_knowledge)+
      '<h3>Patch Lineages</h3>'+tbl(['lineage_id','vuln_family','projects_json','cves_json','security_invariant'], d.patch_lineages);
  }
}
document.querySelectorAll('#nav button').forEach(b=>b.addEventListener('click',()=>{
  document.querySelectorAll('#nav button').forEach(x=>x.classList.remove('active'));
  b.classList.add('active'); render(b.dataset.tab);
}));
render('overview');
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_UI
