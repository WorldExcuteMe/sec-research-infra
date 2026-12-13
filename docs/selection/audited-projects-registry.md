# 已审计项目总台账（Web2 开源 + DeFi 合约）

> 汇总截至 2026-12-13，基于历史提交记录、Night-Shift 审计台账、本地报告归档与 DeFi 去重库整理（已录入 `research.db` `audit_target_ledger` 作为 Pre-Audit ROI Gate 强制去重基准）。

---

## 一、开源 Web2 / 基础设施安全审计线

### 1. 已提交披露 / 已产出独立漏洞报告（26）

**Critical 级别**
- `bytebase/bytebase` — Multi-workspace SSO Cross-Tenant ATO (9.9) + SCIM Cross-Workspace IDOR (8.5)
- `activepieces/activepieces` — SAML ACS Fail-Open Cross-Tenant ATO (9.9)
- `TencentCloud/CubeSandbox` — `InjectEnvdPayloadIntoRootfs` Symlink Escape (9.6)
- `opensandbox-group/OpenSandbox` — `/pools` Arbitrary PodTemplate PrivEsc (9.9) + `/internal/init` Auth Bypass (8.8)
- `labring/sealos` — `license-frontend` Pre-Auth Kubeconfig `exec` RCE (10.0 / 9.8，官方确认内部已修复)
- `Dokploy/dokploy` — `compose.update` Unvalidated YAML Host Root Bypass (9.9)
- `ToolJet/ToolJet` — Git SSO Cross-Workspace & SuperAdmin Takeover (9.9，已提交 `submitted`)
- `kubesphere/kubesphere` — `workspacetemplates` PATCH -> `cluster-admin` (9.9，已归档 `archived` — 内部可能已修复，不再跟进)
- `quickwit-oss/quickwit` — Unfiltered VRL Stdlib + gRPC `UpdateSource` (9.3 / 8.2)

**High / Medium / 安全加固级别**
- `MiniMax-AI/minimax-code` — `permission.json` Self-Modification & PrivEsc (7.8)
- `dexidp/dex` — WebAuthn MFA Bypass & Persistent Enrollment (8.1)
- `external-secrets/external-secrets` — Vault IAM/GCP `os.Setenv` Credential Poisoning (8.5–8.7)
- `higress-group/higress` — Wasm Plugin `url.Parse()` Panic Fail-Open (8.2) + `proxy-ssl-secret`
- `kyverno/kyverno` — Namespaced IVPOL Cosign TUF/KMS/SSRF (7.7–9.1)
- `Tencent/AI-Infra-Guard` — `mcpscan` / Techniques Arg Injection RCE
- `boxlite` — Runner Healthcheck Auth Bypass
- `SigNoz/signoz` — Alertmanager v1 Local File Read
- `infiniflow/ragflow` — `BetaAuthMiddleware` Scope Bypass (8.2) / Infinity PSQL RCE
- `infiniflow/infinity` — PSQL RCE
- `directus/directus` — F-01 / F-02 / F-03
- `Infisical/infisical` — Bugcrowd F-01
- `onyx-dot-app/onyx` — Header Override
- `unslothai/unsloth` — API Key Skills Host Write / Linux Confinement & Sandbox Escape
- `umbraco/Umbraco-CMS` — v19.0 Audit
- `open-webui/open-webui` — Security Disclosure
- `pythonWsr/ParkerEasiNote` & `shaobeichen/dsh-pocket` — Indie Security Hardening Issues

### 2. 已审计 / 无大洞切换 / 挂起（74）

- **云原生 / K8s / 网关 / 基础设施**：`argoproj/argo-cd`, `argoproj/argo-workflows`, `goharbor/harbor`, `siderolabs/talos`, `loft-sh/vcluster`, `k0sproject/k0s`, `1Panel-dev/1Panel`, `coollabsio/coolify`, `pomerium/pomerium`, `kgateway-dev/kgateway`, `agentgateway/agentgateway`, `octelium/octelium`, `netbirdio/netbird`, `juanfont/headscale`, `e2b-dev/runtime`, `coder/coder`, `woodpecker-ci/woodpecker`, `semaphoreui/semaphore`, `jumpserver/jumpserver`
- **数据 / 存储 / 可观测 / 流处理**：`seaweedfs/seaweedfs`, `surrealdb/surrealdb`, `meilisearch/meilisearch`, `GreptimeTeam/greptimedb`, `redpanda-data/connect`, `vectordotdev/vector`, `hyperdxio/hyperdx`, `centrifugal/centrifugo`, `cloudreve/Cloudreve`, `cube-js/cube`, `lightdash/lightdash`
- **AI / LLM / Agent / 工作流引擎**：`langgenius/dify`, `labring/FastGPT`, `lobehub/lobe-chat`, `mlflow/mlflow`, `Arize-ai/phoenix`, `maximhq/bifrost`, `langfuse/langfuse`, `OpenHands/OpenHands`, `simstudioai/sim`, `deepseek-ai/deepseek-harness`, `stacklok/toolhive`, `LangBot`, `QuantumNous/new-api`, `DeepAudit`, `Agents`, `SPACE`, `celesto`, `open-connector`, `dagu`, `kestra-io/kestra`, `triggerdotdev/trigger.dev`, `prefecthq/prefect`, `windmill-labs/windmill`, `hatchet-dev/hatchet`, `inngest/inngest`
- **IAM / 认证 / SaaS / 应用平台**：`goauthentik/authentik`, `logto-io/logto`, `zitadel/zitadel`, `flagsmith/flagsmith`, `novuhq/novu`, `medusajs/medusa`, `appwrite/appwrite`, `nocodb/nocodb`, `outline/outline`, `docmost/docmost`, `usememos/memos`, `makeplane/plane`, `go-vikunja/vikunja`, `Budibase/budibase`, `twentyhq/twenty`, `formbricks/formbricks`, `docusealco/docuseal`, `koala73/worldmonitor`, `qm`

### 3. 明确排除（反 AI 政策 / 归档 / 披露策略受限，12）
`casdoor/casdoor`, `openfga/openfga`, `kanidm/kanidm`, `dagger/dagger`, `nats-io/nats-server`, `authelia/authelia`, `ory/hydra`, `qdrant/qdrant`, `tensorzero/tensorzero`, `BerriAI/litellm`, `pocketbase/pocketbase`, `temporalio/temporal`

---

## 二、DeFi / EVM 智能合约审计线

### 1. Robinhood Chain (`4663`) 专项
- **活跃 / 追踪中（4）**：StockRip, Kaskad, TickerSpring, Ravenhood
- **已归档（7）**：AutoRange, BrownFi, OuroLayer, Grove Finance, Lista Lending, Ekubo, KPK

### 2. BSC Wild Radar & Global EVM Wave 1（8）
- **BSC**：SVault, RewardRegisterUpgradeableProxy, Zora1155Factory / FourGachaTokenMachine, NxUSDProtocol *(closed)*
- **Global EVM Wave 1 *(closed)***：Berafarm (Berachain), DeltaUSD (BSC/X Layer), FWA V2 (Eth), SomniaX Perps (Somnia)

### 3. EVM DeFi 已审计去重库（50）
- **早期批次（30）**：Nerve Finance, Shell Protocol, MojitoSwap, iZiSwap / iZUMi, Pearl V1, Honeyswap (1Hive), SwapX, Timeswap V2, PEAKDEFI, JetSwap, MochiFi, Premia V2, Premia V3, Idle Finance, PieDAO, Nested, Hegic, PowerPool, Clipper DEX, Teahouse Finance, GammaSwap V1, SMARDEX, Wombat Exchange V1, BlazeSwap, Chronos Exchange, Ramses V3, Swaap V2, Carbon DeFi, Gyroscope, Mangrove DEX
- **Batch 6（4）**：WAGMI, Elk Finance, Raindex (`[RAI-H01]`), OTSea (`[OTS-C01]`)
- **Batch 7（4）**：Kromatika, AutoRange, Basin Exchange (`[BAS-H01]`), Tokenlon AMM
- **Batch 8（4）**：Panoptic V2 (`[PAN-H01]`), IPOR Derivatives, Supernova CL (`[SUP-H01/H02]`), Interest Protocol
- **Batch 9（4）**：Opyn Convexity (`[OPY-C01/H01/H02]`), 9inch V2 (`[9IN-H01]`), Wasabi Perps, Siren
- **Batch 10（4）**：Ammalgam DLEX (`[AMM-C01/H01]`), Fyde Protocol (`[FYD-H01/H02/H03]`), Coffer Protocol, Button Tranche (`[BUT-H01]`)

### 4. 明确跳过 / 排除（21）
Maverick, KyberSwap, Valantis, Fluid, WOOFi, Grove Finance, Lista Lending, Ekubo, KPK, BrownFi, OuroLayer, Saddle, Bunni V2, Swerve, MooniSwap, MCDEX, Defi Swap, BaseSwap, lpETH, Hanji, Ryze

