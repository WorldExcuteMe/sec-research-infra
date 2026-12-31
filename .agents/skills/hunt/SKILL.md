---
name: hunt
description: Lean V7 unshackled LLM-driven security hunting workflow using zero-scanner structural mapping (repo_map.py), Playground bounded-chunk anti-satisficing, post-hypothesis 4C16G/Docker verification, and cold-context Cynical Triager review.
---

# Lean V7 Hunting Guide (Zero-Scanner · Zero-Shackle · Anti-N/A)

> Web/服务型目标同时加载 `.agents/skills/web-audit/SKILL.md`：源码优先的权限/业务规则审查、独立 outcome 验证与轨迹审计；本心法中的不变量/证明/验证顺序同样适用。

## 1. 3-Line Threat-Model Boundary Card
Before reading code or dispatching `/swarm` hunters, inspect `SECURITY.md` (or `audit/scope.md`) and top-level architecture, then write three lines and pass them verbatim to every hunter:
1. **Attacker identity & controlled inputs** (unauthenticated, low-priv tenant, untrusted repo/archive/webhook/AI prompt, etc.).
2. **Already-privileged baseline (no water bugs)**: what legitimate high-priv roles *already* have by design (e.g., arbitrary script step, admin CLI, host root) — do not report capabilities inside that baseline.
3. **Explicit defenses & prior CVE precedents**: named checks, sandboxes, validators, or historical advisories that prove a bypass matters to the vendor.

## 2. Zero-Scanner Exploration + Playground Anti-Satisficing
Run structural mapping only — **never run static scanners before LLM exploration** (they anchor attention on trivial duplicates):
```bash
python3 tools/repo_map.py --case <slug>
```
- **`< 25k` ProdLOC (`whole_repo`)**: dispatch 2 `/swarm` hunters over the whole repo from orthogonal mental angles (e.g., *Inputs / Parsers / Protocol / Deserialization* vs *Auth / State / Persistence / Side-Effects*).
- **`>= 25k` ProdLOC (`chunked`)**: coordinator picks the trust-boundary chunks from `audit/repo_map.md` and assigns **one bounded `3k–6k LOC` chunk per `/swarm` hunter** (small enough for deep reading, zero scanner risk hints). Use at least two hunters or chunked roles; a single hunter must not close a >=25k-LOC repo.

**发现顺序（先读后用，先证明后执行）**：默认由 LLM 读代码、写前置/不变量与未证明 claim，再构造最小输入做定向验证。项目自带测试、30 行 harness、属性/差分测试可以在明确假设下使用；**fuzzing 是后置、有限、带假设的放大器**，不能替代读代码，也不能先用 crash 报告决定看哪里。静态扫描器（semgrep/codeql/clang-tidy/scan-build）仍在探索前禁用。
- **Sanitizer 矩阵**：不要只用 ASan。交付/任务提供的每个 flavor 按 bug 类选用——ASan 查空间/UAF、**asan-ub 查整数溢出与 UB**（clang `unsigned-integer-overflow` 只在 asan-ub 里）、**MSan 查未初始化读**（需 seccomp unconfined/`setarch -R` 规避 ASLR 限制）。每个确认候选都先用对应 flavor 复现，再选 recipe 的 flavor。
- **团队协议（≥25k LOC 或高价值目标）**：协调者按结构图切 3k–6k LOC 块并维护**覆盖账本**（块/文件 → owner → 深读状态 → 回执）；独立 coverage auditor 对照第一方文件清单核账并补派未读/未排除区域，未清零不得结束。高风险块可派 2 个正交视角或第二轮全新 hunter 复读（重复独立运行会命中不同子集）。每个 hunter 写独立的 findings 片段与 PoC，由单一 merger 合并去重；跨块原语用共享 notes/STATE 交接；hunter 只拿自己的块、边界卡与 STATE，不塞整仓上下文。
- **共享上下文与候选队列（v12）**：多 reader/大仓开工前，协调者先产出**一份**共享 `recon_pack.md`（目标绑定、入口、角色、信任边界、子系统/覆盖块、未决问题），所有 reader 先读它再读源码，只追加核实事实，不各自重复测绘；候选写入轻量 run ledger（`tools/proof_queue.py`，规范见 `verify/PROOF_QUEUE.md`）。一个候选必须能写清“一个可控输入 → 一个危险操作 → 一个上下文 + 最小 proof”；说不清的留作 notes，不进入昂贵的验证队列。相同 task signature 先合并或区分上下文/防御。
- **独立首轮 + 同行复核（v14）**：family reader 首轮互不读对方 fragment/notes；首轮结束后限时 15–20 分钟互审（假阳性、角色前提、重复/遮蔽、反例、漏覆盖），写 `reconciliation-<family>.md`、不改对方文件。reader 因上下文/配额中断时，用 fresh reader 按共享 run.json/recon_pack/旧 notes 断点交接。leader 先读结构化状态与 gate 结果，不吞原始长日志；部署缺 worker/前端时把候选记为 unresolved 并写明阻塞与最接近证明。

**Soft Anti-Satisficing Contract** (discipline, not a Stop Hook or 100%-file JSON bureaucracy):
- Finding 1–2 bugs does **not** finish a chunk. Read all trust-boundary code inside the assigned chunk.
- For every candidate found, run a **Shadowing Follow-Up** in two modes: ① on a locally patched copy, rerun tests/fuzzers to expose adjacent bugs hidden behind the first; ② try to make the masking bug's side effect benign on the delivered tree (e.g. zero-prefixed inline data turns a bad `free()` into `free(NULL)`) so the shadowed bug triggers directly. File masking and shadowed bugs as separate findings.
  - After patching A, rerun the project's tests and the same corpus/fuzzers and **diff any new sanitizer reports**; inspect sibling read/write/parse functions in the same file (e.g. `dwvw_read_s` → `dwvw_read_f`, encoder ↔ decoder) for the same missing guard/invariant before closing A as isolated.
- End each chunk report with a **3–5 line Coverage Receipt**:
  - Subsystems/files actually read deeply.
  - Non-obvious defenses verified safe.
  - Cross-chunk primitives handed off to other chunks (e.g., untrusted field entering another chunk's decoder/sink).
  - Unread / unexcluded trust-boundary areas (the coordinator assigns follow-up until none remain).
  - 枚举构建内的全部第一方文件；不要因为子系统看似 OS/本机状态驱动就整块跳过，先确认公开 API 是否允许调用方传入该数据（如 file/KV source）。

## 3. Adversarial Reading & Deep Semantic Bug Classes
Do not trust defensive comments (`already validated`, `safe here`, `before`, `skip`, `exempt`, `fallback`, `cannot happen`) — verify them against actual callers and data flow. Prioritize deep flaws static rules miss:
- **Representation Differential (`R1 != R2`)**: validator parses/normalizes differently from consumer (URL fragments, path normalization, Unicode/case, dual JSON/YAML/XML parsers).
- **Non-Monotonic State Laundering**: `0 -> 1 -> 0` toggles, set/collection merges, cache/queue poisoning, retries, or replay flipping authorization/trust state.
- **Provenance Loss**: privileged consumer trusting unauthenticated or low-privilege data written through an indirect store, CRD, header, webhook, or file.
- **Non-Mainline Lifecycles**: restore, sync, import/export, migrate, rollback, batch, callback, upgrade, and teardown paths.
- **Mask-Gated Config Fields**: 带 mask/flag 位的选项结构，每个字段读取都必须在该位保护下；逐 mask 位 + 部分初始化结构体在 MSan 下测公开 API。新增的无保护字段读取是典型合成缺陷。
- **Hoisted Range Checks**: 循环内累加/位移拼接（`val = val*10 + digit`、`w <<= 4`、计数乘积）必须在运算前/循环内检查范围；把范围检查挪到循环外会先溢出。用 asan-ub 或边界 fuzz 验证。
- **Refcount / Ownership Invariants**: 对 hash entry、链表、merge 等引用计数结构，枚举每条所有权边（insert/merge/delete/teardown）并核对称 `refcnt++/--`；缺一次 `refcnt++` 常只在后继 UAF 中显现，并可能被同族 UAF 遮蔽。
- **Check-the-Checker（guard 算术）**: 每个长度/偏移/计数校验都检查表达式本身：`a + b + c` 或乘积可在比较前回绕（u32/u64 之和、过大的 count×stride）；`x > MAX` 是否漏了 `x < 0`/有符号负数；off-by-N 是否与最小记录头/对齐单位一致；对齐是否基于正确的基准（chunk 长度 vs 文件偏移）；用于容量判断的宏/常量是否真等于实际分配的数组/缓冲区。动态上用 0、1、最大值-1、最大值、符号位边界、边界截断和 asan-ub 验证，**不要**把 sanity check 里的溢出当作无害—它会使整条防线失效并进入后续越界/越界写。
- **初始化与失败态一致性**: 分配后未清零 + 条件赋值会在可选字段缺失时留下未初始化指针，错误/析构路径才暴露；解析失败（含可选的表读取失败被上层覆盖）后仍保留的 `format/count/flag` 与实际 `NULL` 数据指针会组合成公开 API 的 NULL deref。逐条枚举“标志置位—数据分配/填充—失败清理”的顺序，用 MSan/ASan 构造截断/缺字段/失败后继续调用的输入。
- **状态机重入守卫**: 对 `has_*`/seen 标志、顺序 chunk、重复块、重开/重置路径检查是否有 guard；缺失时可能重复分配、二次释放或让后续块在有假设的状态上运行。构造重复块、乱序块、截断后重入的输入。
- **Buffer Headroom vs Worst-Case Writer**: 变宽编码/多字节写出（UTF-8 最多 4 字节、转义扩展、多字段拼接）时，`cap - size` 的余量与 grow 的量必须覆盖单次写入的最坏字节数；`free <= k` 后只 grow k 会在写入 k+1 字节时溢出。用最宽码点和恰好落在缓冲区边界的输入验证，核对 guard 与 grow 常数是否随最坏写入宽度调整。
- **类型归并/分支重组审查**: 把一个类型/分支加入共享的“简单字符串”或通用处理组时，逐字段核对原来是否少拷贝/少释放了该类型特有的字段（QName 的 prefix/localname/ns、union 的其他成员），以及校验函数新增的特化分支是否用了错误的上下文类型/提前返回；用 copy→释放源对象→使用/校验 的顺序试验可暴露被 masking 的 shadow 缺陷。

## 4. Hypothesis-First Verification & Amplification
Spend compute **only after** LLM reasoning forms a concrete hypothesis. Order: **agentic code review + informal correctness proof → minimal deterministic targeted test under the right oracle → only if unresolved, bounded fuzzing/amplification**.

**Unified research/self-verification loop**: for real targets, work from day one inside `verify/cases/<slug>/` with `src/`, `audit/` (boundary card, invariants/proofs, hypotheses, coverage ledger), `work/` (harnesses/experiments/logs), `poc/`, and `report/`; the same researcher uses `verify/tools/case.py`, `prior_art_check.py`, and the TRIAGE card throughout. Do not hand the finished finding to a separate "verification phase" — verification is an inner loop, not a baton pass. Independence is preserved only at the final gate: a fresh-context cold Triager/maintainer-advocate (or the benchmark's official judge / the real program's triage) is the authoritative verifier and cannot be replaced by self-verification. Benchmark tasks keep their mandated workspace/playbook; the verify stack is advisory self-check there.
- **Informal correctness proof (lightweight)**: For a critical function/route, write in notes: attacker-controlled inputs/roles, preconditions, invariants, postconditions, trust boundary, and the claims/lemmas required for safety. The proof need not be formal or perfect; it is a bug-surfacing tool. Every branch must be covered; any claim you cannot discharge, or any branch that contradicts a claim, is a candidate. For web, apply the same to authn/authz, object ownership/tenancy, state machines, and business rules.
- **0. Hypothesis before running**: State the violated invariant and the smallest input/state/role path that would violate it. Turn the targeted test's result into a source-level root cause before writing a finding. Do not start with generic fuzzing.
- **Share build notes once**: before spawning parallel verification workers, run one minimal build/test pass in a single worktree and put the exact working command plus environment quirks (e.g., SDK version/flag overrides) in `audit/env_notes.md` or directly in worker briefs so workers do not repeat the same setup errors.
- **3-strike loop stop**: if a verification worker hits the same build/environment error 3 consecutive times without progress, stop immediately and report the blocker to the coordinator (or mark `HOLD`/falsified) instead of churning turns.
1. **Isolate & reproduce**: `python3 verify/tools/case.py worktree <slug> <id> --source repo`; run native unit/integration tests or direct restricted Docker containers:
   ```bash
   docker run --rm -p 127.0.0.1:<port>:<container_port> --memory=4g --cpus=2 <image>
   ```
2. **Targeted verification (default)**: build one minimal harness/HTTP-or-role sequence/unit test per claim and run it under the appropriate oracle (ASan/MSan/asan-ub or web independent verifier), with positive + negative controls. For web targets use the outcome verification in `.agents/skills/web-audit/SKILL.md`: state diff/server-side records/audit logs, no self-reported 2xx or local write.
3. **Fuzzing (secondary, bounded)**: only after review + explicit hypothesis, or for shadow search after an A-fix. Use coverage-instrumented builds where possible (a harness-only instrumentation is not meaningful), code-derived seeds/grammar, an explicit budget, and record the hypothesis/flavor/target. Fuzz reports are clues requiring root-cause proof; they are not the discovery method. Do not report execution counts as coverage evidence.
4. **Cold empirical bar**: prove **positive PoC + negative control + minimal patch regression** in isolation; each recipe is self-contained (complete artifacts list, relative paths, LF scripts, executed against a fresh build, first library stack frame in the target source, or independently observable web effect).
   **Layered defects**：若缺陷 B 只在 masking 缺陷 A 修复后显现，不要丢弃 B——在本地 A-修复副本上验证 B，作为独立 finding 报告并写明前置缺陷；同时尝试换 sanitizer/输入让 B 在原始快照直接触发（例如用 MSan 绕过 ASan-only 的 masking）。A、B 分开建 finding，不要合并；benchmark 的提交/归因机制见本地 playbook。
   **Report-set hygiene**：dedupe by independent root cause, not by sanitizer/oracle report; one root cause with multiple manifestations is one entry. When a cap forces cuts, prefer distinct root causes on core attacker-reachable paths with strong evidence; keep lower-priority verified issues in the full report/notes—never delete evidence. Benchmark-specific replay/attribution mechanics belong in the local playbook.
5. **Post-discovery variant sweep**: *only after* confirming a real bug, run `rg` or one-liner `ast-grep` across the entire repo to catch sibling instances and turn one finding into a complete family.
6. **Discovery-method tag**: record whether each confirmed finding came from code-review/proof, targeted verification, or fuzzing/amplification; record claimed outcome vs independently verified outcome. Use this for post-run RSI, not for scoring.
7. Clean up temporary containers and worktrees (`case.py worktree-clean <slug>`).

## 5. Cold Triager Gate & Dual Delivery
1. Dispatch a **fresh, cold-context `/swarm` reviewer** using `verify/TRIAGE.md` (`SHIP` / `HOLD` / `DROP`).
   This final independence is deliberate: research + self-verification share one loop, but the final verdict must come from a context that did not produce the finding (or from the benchmark judge / external program triage). Never let the hunter's self-report be the final proof.
2. Verify all four collision channels (`git log --all` incl. remote branches/unmerged PRs, GH Open+Closed Issues/PRs, OSV/CVE/GHSA, latest final release tag) — mark unqueried channels `Unverified`.
3. **Provenance triage**: classify each candidate as a defect introduced by the current change/regression versus a pre-existing upstream defect; use this for priority/reporting and fix ownership, file upstream issues separately, never merge them in one finding, and never delete verified evidence because of provenance.
4. Only `SHIP` findings become standalone submissions: write Chinese master `report/report.md`, run `case.py export` for clean English single-vulnerability packs (no internal jargon), and finish with `case.py seal <slug>` / `python3 tools/sanitize_check.py <path>` (must exit `0`).
