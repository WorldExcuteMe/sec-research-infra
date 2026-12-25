# backlog/

此目录用于存放本地研究账本与雷达输出。以下文件包含未提交漏洞线索或动态扫描结果，已被 `.gitignore` 严格排除，不会进入 Git 历史：

- `TRACKER.md` — 活跃存货、待提交状态与撞车归因账本
- `radar-latest.md` — 最新一轮 Fresh-Commit 雷达榜单
- `radar-diffs-latest.md` — 最新一轮导出的 Top N 精简后端 diff 包
- `screen-shortlist.md` / `screen-shortlist.json` — H1/Bugcrowd 开源赏金项目筛选结果
- `active-audit.json` — 当前激活的 V5 深耕审计指针（驱动 `.agents/hooks.json` 的 Stop Hook）
- `env-capabilities.json` — `tools/bootstrap_remote.sh` 探测出的远端硬件/Docker/工具链清单
- `.stop-hook-state.json` — Stop Hook 防死循环计数状态（备用回退路径）
