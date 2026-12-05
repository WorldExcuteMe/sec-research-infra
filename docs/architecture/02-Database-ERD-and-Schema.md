# 02 · Database ERD & Knowledge Base Schema（数据库实体关系与混合检索设计）

> 设计原则：遵循任务书 §7.1–7.6 与 §9，单库优先、关系清晰、来源可溯、冲突保留、读写解耦、兼容 SQLite 3.53 (WAL + FTS5 + 向量索引) 与 PostgreSQL + pgvector 迁移路径。

---

## 1. 逻辑存储布局（`security_intelligence/` 15 大模块）

```text
security_intelligence/
├── db/
│   ├── research.db                  # 主关系 + FTS5 + 图谱 + 向量元数据库 (SQLite WAL; 附 PG DDL)
│   ├── migrations/                  # 版本化 SQL 迁移脚本 (001_init.sql ...)
│   └── backups/                     # 在线一致性备份 (.backup + 校验和)
├── 01_vulnerability_records/        # CVE / GHSA / OSV / Advisory / KEV / EPSS 原始快照
├── 02_academic_research/            # 顶会 / 期刊 / arXiv 元数据与论文 PDF / 正文提取缓存
├── 03_patch_intelligence/           # GitHub Commit / PR / Patch Diff / 关键代码上下文
├── 04_security_paradigms/           # 标准化 Paradigm Card (JSON/MD 镜像 + 审核记录)
├── 05_architecture_knowledge/       # 现代软件架构模式与信任边界模型
├── 06_vulnerability_patterns/       # 抽象漏洞模式与安全不变量 (Security Invariants)
├── 07_research_methods/             # 从论文/案例提取的可复用研究方法与检测范式
├── 08_research_memory/              # 按项目沉淀的研究上下文与经验卡
├── 09_experiment_records/           # 受控实验输入/输出/审计日志
├── 10_failed_cases/                 # 11 类失败归因案例库
├── 11_evidence_records/             # 内容寻址 SHA-256 不可变证据归档
├── 12_knowledge_relations/          # 知识图谱导出与溯源边快照
├── 13_data_sources/                 # Connector 配置、凭据引用与质量等级清单
├── 14_sync_logs/                    # 增量同步游标、断点、重试与异常告警日志
└── 15_benchmark_records/            # Training / Validation / Hidden Test 及版本回归结果
```

---

## 2. 核心实体关系图（Database ERD）

```mermaid
erDiagram
    DATA_SOURCES ||--o{ SYNC_RUNS : executes
    DATA_SOURCES ||--o{ RAW_DOCUMENTS : ingests
    DATA_SOURCES ||--o{ KNOWLEDGE_CLAIMS : attributes

    VULNERABILITIES ||--o{ VULN_AFFECTED_PACKAGES : impacts
    VULNERABILITIES ||--o{ VULN_SOURCE_RECORDS : preserves_multi_source
    VULNERABILITIES }o--o{ CWES : classifies
    VULNERABILITIES ||--o{ PATCHES : fixed_by
    PATCHES ||--o{ SECURITY_INVARIANTS : extracts
    PATCHES ||--o{ VULNERABILITY_PATTERNS : generalizes

    PAPERS ||--o{ PAPER_ANALYSES : analyzed_by
    PAPERS }o--o{ SECURITY_PARADIGMS : introduces
    PAPERS }o--o{ RESEARCH_METHODS : proposes
    PAPERS }o--o{ VULNERABILITIES : references

    SECURITY_PARADIGMS }o--o{ ARCHITECTURES : applies_to
    VULNERABILITY_PATTERNS }o--o{ ARCHITECTURES : occurs_in
    SECURITY_INVARIANTS }o--o{ VULNERABILITY_PATTERNS : guards

    PROJECTS ||--o{ ATTACK_SURFACES : models
    PROJECTS ||--o{ HYPOTHESES : tracks
    HYPOTHESES ||--o{ EXPERIMENTS : tests
    EXPERIMENTS ||--o{ FINDINGS : produces
    FINDINGS ||--o{ EVIDENCE_RECORDS : proved_by
    FINDINGS ||--o{ FAILED_CASES : logs_failure

    KNOWLEDGE_ITEMS ||--o{ KNOWLEDGE_REVISIONS : versions
    KNOWLEDGE_RELATIONS }o--|| KNOWLEDGE_ITEMS : links

    BENCHMARK_SUITES ||--o{ BENCHMARK_TASKS : contains
    BENCHMARK_RUNS ||--o{ BENCHMARK_RESULTS : scores
    SKILL_VERSIONS ||--o{ BENCHMARK_RUNS : evaluated_in

    DATA_SOURCES {
        text source_id PK
        text name
        text source_type
        text endpoint
        text auth_mode
        real rate_limit_rps
        text sync_frequency
        text quality_tier
        text cursor_json
        text last_sync_at
        text last_success_at
        int failure_count
        text license
        text status
    }

    VULNERABILITIES {
        text vuln_id PK
        text cve_id
        text ghsa_id
        text osv_id
        text title
        text summary
        real cvss_score
        text severity
        real epss_score
        int is_kev
        text published_at
        text modified_at
        text status
        text root_cause_fact
        text root_cause_inferred
        text confidence
        text review_status
    }

    PAPERS {
        text paper_id PK
        text arxiv_id
        text doi
        text title
        text authors_json
        text published_at
        text venue
        text venue_type
        text ccf_rank
        text core_rank
        text research_area
        text abstract
        text fulltext_status
        real relevance_score
        text code_repo
        text artifact_url
        text review_status
    }

    PATCHES {
        text patch_id PK
        text vuln_id FK
        text repo_url
        text commit_sha
        text pr_url
        text diff_path
        text changed_files_json
        text root_cause_summary
        text security_check_delta
        text incomplete_patch_notes
        text review_status
    }

    SECURITY_PARADIGMS {
        text paradigm_id PK
        text name
        text domain
        text description
        text architecture_context
        text threat_model
        text security_invariant
        text root_cause
        text discovery_signals_json
        text research_method
        text validation_method
        text limitations
        text evidence_json
        text trust_status
        real confidence
        text review_status
        text updated_at
    }

    HYPOTHESES {
        text hyp_id PK
        text project_id FK
        text title
        text endpoint
        text security_boundary
        text preconditions
        text expected_signal
        text falsification_criteria
        text validation_method
        text risk_level
        int priority_score
        text status
        text source_knowledge_ids_json
    }

    FINDINGS {
        int finding_id PK
        text project_id FK
        text hyp_id FK
        text cls
        text target
        text endpoint
        text status
        text severity
        text verdict
        text evidence_id FK
        text validator_report_json
        text created_at
        text updated_at
    }

    FAILED_CASES {
        text fail_id PK
        text project_id FK
        text hyp_id FK
        text category
        text root_cause
        text lesson
        text evidence_ref
        text created_at
    }
```

---

## 3. 核心设计硬约束落地

### 3.1 多源冲突保留（§7.6）
- `vuln_source_records(vuln_id, source_id, payload_hash, severity, cvss, summary, affected_json, fetched_at)` 按 `(vuln_id, source_id)` 保留全部原始来源视图。
- 当 NVD、GHSA、OSV 或厂商 Advisory 对受影响版本、严重度或撤回状态描述冲突时，系统写入 `data_conflicts` 表并在聚合视图显式标出冲突源，**绝不静默覆盖**。

### 3.2 事实与推论分离 & 摘要标注（§4.1, §5.3, §6.1, §9）
- **论文**：`papers.fulltext_status` 强制为枚举 `fulltext_analyzed | abstract_only | metadata_only`。仅获取摘要时强制标注 `abstract_only`，禁止生成伪装为全文分析的实验结论。
- **漏洞与范式**：强制拆分 `disclosed_facts`（带原始链接/引用位置）、`ai_analysis`（标注模型名与生成时间）、`unverified_hypotheses`；范式可信度强制枚举：`Established | Research-backed | Case-backed | Hypothesis | Independently Validated | Deprecated`。

### 3.3 严格 13 步 Knowledge Lifecycle（§9）
每条进入正式知识库的记录必须具有 `lifecycle_state`：
`raw_ingested → analyzed → candidate_staged → reviewed → approved_prod → validated → revised / deprecated`
- 未经审核的 AI 提取结果仅停留在 `candidate_staged`（候选区），普通研究检索默认只召回 `approved_prod` 与 `validated`（可显式开启 `include_candidates=true` 并在返回中强制带警示标签）。
- 相互矛盾的论文结论保留各自的 `experimental_conditions` 与独立记录，通过 `contradicts` 边关联，禁止单方面裁剪。

### 3.4 五路混合检索体系（§7.5）

| 查询类型 | 路由方式 | 底层实现 |
|---|---|---|
| 精确标识符（`CVE-2026-xxxx`, `GHSA-xxxx`, `CWE-xxx`, `WSTG-xxx`, `arXiv:xxxx`） | Exact Lookup | B-Tree 唯一/复合索引（`< 1ms`） |
| 结构化过滤（时间窗、KEV=1、EPSS≥0.5、CCF-A、技术栈、可信度状态） | Structured SQL | SQLite 复合索引 / PG B-Tree |
| 标题/摘要/根因/补丁关键词检索 | Full-Text Search | SQLite **FTS5** (`bm25` 排序 + unicode61 tokenizer) / PG `tsvector` |
| 相似根因 / 架构边界 / 语义迁移检索 | Vector Similarity | 本地轻量化 TF-IDF/SVD + 可选 Dense Embedding 向量块（延迟批处理，不阻塞入库）存储在 `embeddings` 表（numpy 余弦相似度；迁 PG 时直切 `pgvector` HNSW） |
| 漏洞↔补丁↔不变量↔范式↔论文↔Skill↔Oracle 关联 | Graph Traversal | `knowledge_relations` 邻接表（带 `source_ref`、`confidence`、`evidence`），支持多跳 BFS 与溯源路径解释 |
| 综合研究问题 | Hybrid RRF Fusion | Reciprocal Rank Fusion 融合 SQL + FTS5 + Vector + Graph 1-hop 扩展，返回带出处与可信度的紧凑 Top-K |

### 3.5 PostgreSQL + pgvector 迁移兼容承诺
- 所有表结构避免使用 SQLite 专有语法（主键、外键、JSON 文本字段、ISO-8601 UTC 时间戳、独立 `migrations/`）。
- 同步产出 `security_intelligence/db/schema_postgres.sql`（含 `pgvector` `vector(384)` 列与 `GIN tsvector` 索引）及导出迁移脚本，待本机或远程具备 PostgreSQL 环境后可零数据丢失平滑迁移。
