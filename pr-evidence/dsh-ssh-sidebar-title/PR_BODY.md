## 摘要（Summary）

修复 `dsh-ssh` 会话行元数据挤压标题的问题：会话标题保留 `min(50%, 112px)` 的最小宽度，侧栏空间不足时先收缩分支等元数据并通过悬停提示保留完整值。提交：https://github.com/bin-bash-dev/dsh-web/commit/6ff86089dcf65714b766148f34bf290812212ece

## 涉及包（Affected Packages）

- [ ] 任务看板 `packages/dsh-task-board`（及 `github` / `team` / `remote` / `ssh` 扩展）
- [ ] 梁神模式 / 智能体小队 / 实时浏览器视图 `packages/dsh-liangshen` / `dsh-agents` / `dsh-browser-view`
- [x] SSH 远程运维 / 手机远程桥接 `packages/dsh-ssh` / `dsh-remote-bridge`
- [ ] 宠物（dsh-pet 仓）
- [ ] 预设中心（dsh-presets 仓）
- [ ] 皮肤 / 皮肤中心（dsh-skins 仓）
- [ ] 聚合包 / 设置 `packages/dsh-web-all` / `packages/dsh-web-settings`
- [ ] 其他（请说明）

## PR 类别（PR Category）

- [ ] 皮肤 / 皮肤中心（新皮肤收录、皮肤样式）
- [x] 插件功能（任务看板 / 右侧面板 / 远程 Web UI / SSH / 设置 / 聚合包）
- [ ] 社区插件索引
- [ ] 预设 / 预设中心
- [ ] 维护 / 其他

## PR 类型（PR Type）

- [ ] 面向用户的功能或行为变更
- [x] Bug 修复
- [x] 视觉修复（UI / 视觉类问题的修复）
- [ ] 增强 / 优化（现有功能的改进、性能 / 体验优化）
- [ ] 新皮肤收录
- [ ] 新宠物收录
- [ ] 新预设收录
- [ ] 维护 / 重构

## 最新代码确认（Latest Codebase Confirmation）

- [x] 我已基于最新 `dev` 分支开发，或在提交前已 rebase / 合并最新 `dev`。

## 测试证据与上游同步（Test Evidence & Upstream Sync）

- [x] 我提供了自己本地测试的证据（执行的命令 / 测试结果 / 运行截图）。
- [x] 我已同步上游最新 `dev` 分支（`git fetch origin && git rebase origin/dev`），并附上同步后重新测试通过的证据（视觉 / 用户可见变更附截图）。

开发前 `HEAD` 与 `origin/dev` 一致（`0019bd928`），本次提交在其上新增一个 commit；提交后复跑 `tests/session-meta-ui.spec.tsx`，14/14 通过。

## 视觉修复要求（Visual Fix Requirements）

- [x] 我提供了修复完成后的截图（完成态或修复前后对比）。
- [x] 修复使用的 AI 模型支持图像输入（多模态模型）；未使用 AI 编码时此项视为满足。

## AI 编码披露（AI Coding Disclosure）

- [x] 完全 AI 编码：全部编程改动由 AI 产出，并由贡献者接受 / 审查。
- [ ] 部分 AI 辅助：AI 帮助编写或修改了部分编程改动。
- [ ] 未使用 AI 编码辅助。

使用的 AI 模型：DeepSeek V4.1 Flash

使用的编码 Agent 工具：DeepSeek Harness

## 仓库规范检查（Repo Rules）

- [x] 未修改 DSH 官方源码，仅基于官方 NPM SDK（`@deepseek-ai/*`）开发。
- [x] 未新增指向 DSH 源码 checkout 的 tsconfig `extends` / `paths` / `references`。
- [x] 新增包目录以 `dsh-` 前缀命名（本次未新增包目录）。
- [x] 所有新增 / 修改文件不含任何 emoji 字符。
- [x] 改动包 README 时同步维护中英双语三件套（`README.md` / `README.zh.md` / `README.i18n.yaml`）并运行 `pnpm docs:check`。

## 贡献者版权声明（Contributor Copyright）

不适用，本次未新增版权声明。

## 新预设收录（New Agent Preset）

不适用，本次未新增预设。

## 本地验证（Local Validation）

执行的命令：
```bash
pnpm --filter @linxin666/dsh-ssh exec vitest run tests/session-meta-ui.spec.tsx
pnpm typecheck
pnpm --filter @linxin666/dsh-ssh build
pnpm lint
pnpm test:scripts
pnpm docs:check
pnpm i18n:check
pnpm emoji:check
pnpm runtime-deps:check
```

结果摘要：聚焦 UI 测试 14/14 通过；typecheck、dsh-ssh 包构建、lint、test:scripts、docs:check、i18n:check、emoji:check、runtime-deps:check 全部通过。未通过项均不在本次改动文件：`pnpm --filter @linxin666/dsh-ssh test` 为 799/800（失败于 `tests/pbt-store-and-summarize-wave.spec.ts:1497` 的 vault 失败磁盘字节断言）；全仓 `pnpm test` 在 `dsh-usage` 的 `usage-ledger.json` 缺失处失败；`pnpm test:standards` 失败于 `dsh-agents` 既有测试规范基线项。

## 用户可见变更证据（Local Feature Evidence）

在隔离的真实 DSH GUI（`DSH_HOME=/tmp/dsh-verify-sidebar`，系统 Chromium + Playwright）中验证：

- 280px 侧栏：标题宽度由 83.6px（最窄行 36.4px）提升至 112px，分支元数据宽度由 91.6px 收缩至 63.2px。
- 233px 侧栏：标题宽度由 53.9px（最窄行 6.7px）提升至 96.5px，分支元数据宽度由 73.3px 收缩至 30.7px。
- 标题与元数据无重叠，控制台 0 错误；窄侧栏下分支只显示图标/省略文本，悬停保留完整分支名。

修复前（233px 侧栏）：
![修复前窄侧栏](https://raw.githubusercontent.com/bin-bash-dev/dsh-web/a2d657c59ad756b75219a7e8dd12f1cac5b95d91/pr-evidence/dsh-ssh-sidebar-title/before-narrow.png)

修复后（233px 侧栏）：
![修复后窄侧栏](https://raw.githubusercontent.com/bin-bash-dev/dsh-web/a2d657c59ad756b75219a7e8dd12f1cac5b95d91/pr-evidence/dsh-ssh-sidebar-title/after-narrow.png)

修复前（280px 侧栏）：
![修复前默认侧栏](https://raw.githubusercontent.com/bin-bash-dev/dsh-web/a2d657c59ad756b75219a7e8dd12f1cac5b95d91/pr-evidence/dsh-ssh-sidebar-title/before-default.png)

修复后（280px 侧栏）：
![修复后默认侧栏](https://raw.githubusercontent.com/bin-bash-dev/dsh-web/a2d657c59ad756b75219a7e8dd12f1cac5b95d91/pr-evidence/dsh-ssh-sidebar-title/after-default.png)
