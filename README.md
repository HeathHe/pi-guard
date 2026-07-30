# @heathehe/pi-guard

Pi 的 session-scoped 执行护栏：`safe`、`full-auto`、`yolo` 三种运行模式，加上由 `@anthropic-ai/sandbox-runtime` 提供的 Bash OS sandbox。运行时不依赖 `@gotgenes/pi-permission-system`。

## 安装与启动

```bash
npm install
pi -e ./extensions/pi-guard.ts --safe
# 或使用 wrapper（安装包后）
pi-guard --full-auto [...pi args]
```

CLI flag `--safe`、`--full-auto`、`--yolo` 互斥。extension 也注册同名 Pi flags，因此显式加载 extension 时可使用 `pi --yolo`。初始 mode 按 Pi flag → `PI_GUARD_MODE` → 全局 `defaultMode` 解析。

> 从其他权限扩展迁移时，请在同一 Pi 进程中禁用旧扩展。多个权限扩展会各自收到事件，旧扩展仍可能弹窗或阻断；pi-guard 不会修改或接管它们的配置。

## 配置

唯一持久配置是 `~/.pi/agent/pi-guard.json`。文件不存在时使用默认值；`/guard settings` 可以验证后原子写入该文件。运行时 mode 切换不会改写 `defaultMode`，也不会写 Pi session entry。

```json
{
  "defaultMode": "full-auto",
  "allowDomains": ["github.com", "*.github.com"],
  "allowCommands": ["git", "echo"],
  "denyCommands": ["curl"],
  "sensitiveDirectories": ["~/.ssh", "~/.aws", "~/.gnupg"],
  "writableDirectories": ["~/scratch"]
}
```

字段语义：

- `defaultMode`：`safe`、`full-auto` 或 `yolo`；默认 `full-auto`。
- `allowDomains`：sandbox-runtime 网络 allowlist；默认 `[]`，即默认网络全禁。
- `allowCommands`：仅在 `safe` 下减少普通 Bash 确认的命令表；默认 `[]`。
- `denyCommands`：在 `safe` 和 `full-auto` 下都拒绝的命令表；默认 `[]`。
- `sensitiveDirectories`：完整的敏感读写保护目录表。guarded mode 下这些目录既加入 sandbox `denyRead` / `denyWrite`，也由 tool policy 硬拒绝；session 写根审批不能覆盖。**省略字段**时默认为 `~/.ssh`、`~/.aws`、`~/.gnupg`；显式 `[]` 会保持为空，不会恢复默认值。settings UI 保存空表前会单独警告并再次确认。
- `writableDirectories`：额外可写根目录；默认 `[]`。启动 workspace 与 OS 临时目录始终是隐式可写根。

所有 list 必须是 non-empty string 数组。目录支持 `~/`，并在发布策略前通过 realpath/最近存在祖先方式 canonicalize；workspace、OS 临时目录和额外可写目录形成初始 canonical write roots。这份 roots 同时用于 sandbox `allowWrite`、Bash 明显 mutation/redirect 检查、built-in `write`/`edit` 和带 path 字段的未知工具。因此临时目录写入在这些入口中行为一致。

canonical `writableDirectories` 若包含 filesystem root、home 目录或 home 的祖先，会被诊断为 dangerously broad：root session 启动和 `/guard status` 显示 warning，settings UI 保存前要求额外确认。手工 JSON 配置不会被静默改写或拒绝；hard deny 与敏感目录保护仍生效，但这些 root 会显著扩大 sandbox 写边界和 `full-auto` 自动放行范围。

`safe` 和 `full-auto` 遇到初始 roots 外的可识别写入时不会直接扩大权限：root UI 会显示 requester、工具/Bash 摘要、canonical directory 和“仅当前 session”提示，并提供“允许该目录在本 session 使用”或“拒绝”。批准的 root 只保存在进程内存中；pi-guard 会先把它加入运行态 policy，再串行执行 sandbox `reset()` + `initialize()`，全部成功后才放行原操作。拒绝、无 UI 或重初始化失败都 fail-closed；相同 root 在同一 session 不重复询问，且不会写入 `pi-guard.json`。即使批准的目录是敏感目录的祖先，敏感目录自身仍保持不可读写。

## 模式与热切换

- **safe**：普通 `bash` / `write` / `edit` 以及 workspace 外 `read` 要求交互确认；无 UI 时阻断。若 Bash AST 中**每一个** effective command 都在 `allowCommands` 中，则只跳过这次普通确认。hard deny、用户 deny、敏感读写和 canonical 写边界仍执行；只有“越出当前 write roots 的非敏感写入”可通过上述 session 审批扩展，Bash 仍在 OS sandbox 中运行。
- **full-auto**：root 内普通操作免确认；`denyCommands`、hard deny、敏感读写和 canonical 写边界仍执行；可审批的越界写仍要求 root 用户确认，Bash 在 OS sandbox 中运行。`allowCommands` 在此模式无效。
- **yolo**：关闭审批、pi-guard policy、hard deny 和 sandbox，使用本地 Bash 与 unrestricted tools。状态栏会持续显示醒目警告。

### 统一决策优先级

以下结果按表格从上到下匹配，先命中者生效：

- **allow**：不显示 pi-guard 用户提示；guarded Bash 仍受 OS sandbox 和网络 allowlist 约束。
- **confirm**：仅确认本次调用；取消、无交互 UI 或提示失败均拒绝。
- **session-approve**：由 root 审批 canonical write root；批准后仅在当前 session 内复用，拒绝或协议失败均不扩权。
- **deny**：直接拒绝且 fail closed；后续 allowlist、普通确认或 session 审批都不能覆盖。

| 条件或入口 | `safe` | `full-auto` | `yolo` |
|---|---|---|---|
| parser、policy、sandbox 或 lifecycle 无法证明安全 | **deny** | **deny** | policy/sandbox 不运行 |
| built-in hard deny（如 `sudo`、recursive forced `rm`） | **deny** | **deny** | allow |
| 命中 `denyCommands` | **deny** | **deny** | allow |
| 命中 `sensitiveDirectories` 的读写 | **deny** | **deny** | allow |
| 可识别的非敏感写入越出当前 write roots | **session-approve** | **session-approve** | allow |
| Bash 未触发敏感/越界写检查，且每个 effective command 都在 `allowCommands` | **allow** | **allow**（该字段不参与判断） | allow |
| 其他未触发敏感/越界写检查的 Bash | **confirm** | **allow** | allow |
| 非敏感 `read` 越出 workspace | **confirm** | **allow** | allow |
| 非敏感 `read` 位于 workspace 内 | **allow** | **allow** | allow |
| 非敏感 `write` / `edit` 位于 write roots 内 | **confirm** | **allow** | allow |
| 其他工具的已识别 path 位于 write roots 内，或没有可识别 path | **allow** | **allow** | allow |

这里的“不可覆盖”指 guarded mode 内的优先级：`allowCommands`、普通确认和 session approval 永远不能推翻 hard deny、`denyCommands`、敏感路径拒绝或 fail-closed 错误。显式切换到 `yolo` 会关闭整个 pi-guard 边界，而不是覆盖某一条拒绝规则。

根 session 可使用：

```text
/guard status
/guard explain
/guard settings
/guard safe
/guard full-auto
/guard yolo
```

`/guard status` 会列出当前 session 已批准的 write roots；无授权时显示 `none`。这些授权只存在于内存，session 结束后清空。若配置包含 dangerously broad `writableDirectories`，status 同时列出 warning 并使用 warning 级别通知。

`Ctrl+Shift+Y` 快速进入/退出 YOLO；退出时回到内存中记住的最后一个 guarded mode（没有可用记录时回退到配置的 guarded default，再回退到 `full-auto`）。每次从 guarded mode 进入 YOLO 都必须经过交互确认；无 UI 或取消确认都是 no-op。

所有 mode 和配置生命周期操作共享同一个串行队列：

- `safe` ↔ `full-auto` 只更新运行态和 owned environment，不重启 sandbox。
- guarded → YOLO 先发布 `not ready`，等待 sandbox reset 成功后才发布 YOLO mode/env。
- YOLO → guarded 先发布目标 guarded mode/env 与 `not ready`，再初始化 parser 和 sandbox；全部成功后才变为 ready。
- guarded 状态下 filesystem policy 变化使用 sandbox `reset()` + `initialize()`；只有 network 变化才使用 runtime 支持的 network hot update；command-only 变化不重启 sandbox。
- 配置先验证并完成所需 runtime 准备，再使用同目录临时文件 + rename 原子持久化，最后发布到内存。reinitialize、network update 或持久化导致 runtime 一致性无法证明时保持 fail-closed，不降级到本地 Bash。

`/guard settings` 仅在交互 UI 中可用。它通过 select 选择 runtime mode 或 list 字段，通过逐行 editor 编辑 `allowDomains`、`allowCommands`、`denyCommands`、`sensitiveDirectories`、`writableDirectories`。每行会 trim，空分隔行会丢弃；取消 select/editor/确认不会修改磁盘、runtime 或 lifecycle。

## Command policy 顺序与匹配

Bash 必须先由 Tree-sitter Bash grammar 成功解析。每条 guarded Bash 的顺序固定为：

1. parser 与 built-in AST hard deny；
2. `denyCommands`；
3. 明显 mutation/redirect path checks，以及 linked-worktree 写类 Git 子命令的外部 metadata/common-dir 检查；若唯一问题是越出 write roots，则进入 session 审批；
4. 仅在 `safe` 下检查是否所有 effective commands 都属于 `allowCommands`；
5. safe 普通确认或 full-auto 普通放行。

Command entry 按 AST 中 effective command 的**basename 精确、大小写敏感**匹配；`/usr/bin/git` 的 effective basename 是 `git`。解析会穿透支持的常见 wrapper（例如 `command`、`exec`、`env`、`nohup`、`xargs`）。多命令、pipeline、compound/nested Bash 中只要有一个 command 不在 allowlist，safe 仍需确认；任一命中 denylist 则拒绝。

`allowCommands` 只是 convenience filter，**不是完整 Bash 安全边界**。它永远不能绕过 `sudo`/`doas`、`shutdown`/`reboot`、`mount`/`umount`、recursive forced `rm` 等 built-in hard deny，不能绕过路径和敏感目录检查，也不能关闭 sandbox。AST hard deny 与 command extraction 都不是完备的行为分析；实际 Bash filesystem/network 行为边界来自 OS sandbox。

`!command` / `!!command` (`user_bash`) 复用相同 parser、policy、safe 确认和 sandbox operations。parser、policy、sandbox 初始化或执行失败均 fail closed。

## Tool gate

`tool_call` 检查 `bash`、`read`、`write`、`edit`。read 在 `safe` 下读取 workspace 外路径需确认，并在两个 guarded mode 中拒绝配置的 sensitive roots。write/edit 使用统一 allowed write roots，非敏感越界写入进入 session 写目录审批；敏感写入始终拒绝。带明确 filesystem path 字段的未知工具也使用同一审批与敏感路径规则；没有 path 字段的普通工具不受影响。hard deny、recursive forced `rm`、`denyCommands`、敏感读写和 parser/policy/lifecycle 错误不可被此审批覆盖。

## Root 与 child

`session_start` 为 root 生成随机 `PI_GUARD_SESSION_ID`，并拥有 `PI_GUARD_MODE` / id 环境值。热切换更新 owned `PI_GUARD_MODE`，因此**切换后新 spawn 的 child**继承新 mode；已运行 child 保持原 mode。owner shutdown 只在环境值仍由当前 session 拥有时恢复原值，不覆盖后来的外部 owner。

`PI_SUBAGENT_CHILD=1` 时 extension 只接受继承的 `PI_GUARD_MODE` / `PI_GUARD_SESSION_ID`，忽略 child flags/default。child 不能热切换 mode，也不能用 settings 修改 policy；必须从 root 操作。

越界写审批只支持一跳 `child → root`。root 在 guard 已允许的 OS 临时目录建立 session-scoped inbox；child 使用原子 request/response 文件、随机 request ID 和 guard session ID 转发，root UI 作出决定后，只有 child 扩展自己的运行态 roots 并重建自己的 sandbox。headless child 不会自行批准；root 不可达、超时、协议/IO 错误或嵌套 child 都拒绝。双方 shutdown 都清理自身协议资源，root shutdown 同时移除该 session inbox。

linked Git worktree 启动时通过读取 `.git` 与 `commondir` 文件（不执行 shell）识别 workspace 外的 common metadata root。`commit`、`merge`、`rebase`、`cherry-pick`、`revert`、`reset`、`checkout`、`switch`、`add`、`rm`、`mv`、`stash`、`branch`、`tag`、`clean`、`apply`、`am` 等写类 Git 子命令会在执行前审批该 root；`status`、`diff`、`log` 等普通只读子命令不会因此无条件弹窗。未可靠分类的实际写入仍由 OS sandbox 拒绝。

Pi 的 ambient extension 可能被显式 `extensions` / `denyExtensions` 配置剥离，pi-guard **不声称保证所有 child 强制加载**。使用 `pi-subagents` 时，应把本包 extension 的绝对路径加入其 `subagentOnlyExtensions`（并确保没有相冲突的 deny 配置），例如：

```json
{
  "subagentOnlyExtensions": ["/absolute/path/to/pi-guard/extensions/pi-guard.ts"]
}
```

环境继承只有在 child 实际加载 extension 时才会执行 gate。

## 安全边界

- OS sandbox 当前只覆盖 built-in `bash` override 与 `user_bash`。
- `write` / `edit` 依赖最终 `tool_call` gate，不是完整 filesystem broker。
- 其他 extension、MCP、直接 Node API 或未经过该 gate 的执行路径可以绕过这些控制。
- 未知工具只对谨慎识别出的 path 字段做边界检查。
- YOLO 明确绕过全部 pi-guard 控制；确认只降低误触风险，不改变其能力。
- 这不是最终的 Codex 安全等价实现；sandbox-runtime 本身仍是 research preview，Linux 还需其平台依赖（如 bubblewrap）。

## 开发验证

```bash
git diff --check
npm run check
npm test
npm run pack:check
```
