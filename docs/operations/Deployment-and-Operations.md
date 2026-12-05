# 部署文档、运维手册与备份恢复方案（AI Security Research Infrastructure 2.0）

> 适用环境：Windows 11 家庭版 / 专业版（64 位）+ Web DeepSeek Harness (`http://127.0.0.1:3080/`) + DeepSeek 4.1 Flash

---

## 1. 环境与运行时架构

- **工作区根目录**：`c:\Users\Asus\CodeBuddy\网站漏洞研究`（独立 `.git` 仓库，严格 `.gitignore` 屏蔽 `runs/`、`.venv/`、凭据与原始快照）
- **新基础设施 Python 运行时**：工作区 64 位 `.venv\Scripts\python.exe`（Python 3.12.10, SQLite 3.49.1 + FTS5）
- **既有兼容层 Python 运行时**：`py -3`（保持 `tools/*.py` 与 107 项原有单测 100% 兼容）
- **主数据库**：`security_intelligence/db/research.db`（SQLite WAL + FTS5 + 256 维本地向量表 + 溯源知识图谱）；同步维护 PostgreSQL + pgvector 兼容 Schema（`security_intelligence/db/schema_postgres.sql`）

---

## 2. Web DSH (`http://127.0.0.1:3080/`) 集成与回滚

### 2.1 已完成挂载点
1. **MCP Server**：已在 `C:\Users\Asus\.dsh\profiles\web\cordis.patch.yml` 注册 `mcp-sec-research`（`@deepseek-ai/dsh-mcp-client`, `transport: stdio`, 命名空间 `mcp__sec_research__*`，共 18 个工具）。
   - **配置备份**：`C:\Users\Asus\.dsh\profiles\web\cordis.patch.yml.bak-pre-v2`
2. **专用研究预设**：`C:\Users\Asus\.dsh\.agent-presets\sec-research\`（`preset.yml` + `agent.cordis.yml`），保留原有 `redteam` 与 `dsh-purge` 不删改。
3. **5 层原生 Skills**：已落位工作区 `.dsh/skills/<name>/SKILL.md`（31 个，完全符合 `@deepseek-ai/dsh-skill-filesystem` 规范）。
4. **工作区自动指令**：工作区根目录 `AGENTS.md`（由 `@deepseek-ai/dsh-agent-instructions` 自动加载）。

### 2.2 使 Web DSH 立即生效
重启 Web DSH 进程后打开 `http://127.0.0.1:3080/`：
- 将工作目录切换至 `c:\Users\Asus\CodeBuddy\网站漏洞研究`；
- 在 Preset 下拉框中选择 **`Security Research 2.0`**（或任意会话中直接调用 `mcp__sec_research__*` 与 31 个 `.dsh/skills/` 技能）。

### 2.3 一键回滚方案
若需回退 DSH 配置文件：
```powershell
Copy-Item C:\Users\Asus\.dsh\profiles\web\cordis.patch.yml.bak-pre-v2 C:\Users\Asus\.dsh\profiles\web\cordis.patch.yml -Force
```

---

## 3. 日常运维命令速查

所有命令均在工作区根目录执行：

```powershell
# 1. 增量同步全部 8 个情报与学术源（NVD/KEV/GHSA/OSV/EPSS/GitHub Patches/arXiv/Crossref）+ 增量更新向量索引
.\.venv\Scripts\python.exe -m sec_research.cli sync

# 2. 五路混合检索（精确ID / SQL / FTS5 / 向量 / 知识图谱）
.\.venv\Scripts\python.exe -m sec_research.cli search "multi-tenant token audience authorization"

# 3. 生成可溯源研究雷达（每日 / 每周 / 每月）
.\.venv\Scripts\python.exe -m sec_research.cli radar --period all

# 4. 运行本地隔离变体知识迁移与版本回归 Benchmark
.\.venv\Scripts\python.exe -m sec_research.cli benchmark

# 5. 环境与 20 工具全栈健康检查
.\.venv\Scripts\python.exe -m sec_research.cli health

# 6. 按需启动轻量本地 Research Dashboard（8 大视图，仅监听 127.0.0.1:8788，用完 Ctrl+C 关闭释放内存）
.\.venv\Scripts\python.exe -m sec_research.cli dashboard --port 8788

# 7. 全量自动化测试（v2 pytest + v1 107 项既有单测 + 离线裁决盲测）
.\.venv\Scripts\python.exe -m pytest tests/test_infra_v2.py -v
py -3 -B -m unittest discover -s tools/tests
py -3 -B tools/review_eval.py
```

---

## 4. 备份与灾难恢复方案

### 4.1 一致性在线备份（带 SHA-256 校验和）
```powershell
.\.venv\Scripts\python.exe -m sec_research.cli backup --label daily-20261206
```
产物位于 `security_intelligence/db/backups/research-<label>.db` 及对应的 `.db.json` 校验元数据（采用 SQLite 在线 `backup()` API，无需停服）。

### 4.2 校验并恢复
```powershell
.\.venv\Scripts\python.exe -m sec_research.cli restore security_intelligence\db\backups\research-v2-release.db
```
恢复前自动核对 `.db.json` 中记录的 SHA-256，校验失败直接拒绝恢复以防损坏主库。

### 4.3 凭据与可选外部 Key 管理
- `GITHUB_TOKEN`：默认自动复用已登录的 `gh auth token`（仅内存读取，绝不落盘）。
- `NVD_API_KEY`（可选）：设置环境变量后自动提高 NVD CVE 2.0 速率上限。
- 严禁将任何 Cookie、JWT、API Key 写入代码或提交 Git；所有实验日志与导出报告自动经 `sec_research/security/sanitizer.py` 脱敏。
