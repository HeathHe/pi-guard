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
- `sensitiveDirectories`：完整的敏感读写保护目录表。guarded mode 下这些目录既加入 sandbox `denyRead` / `denyWrite`，也由 tool policy 硬拒绝；once/session 写根审批不能覆盖。**省略字段**时默认为 `~/.ssh`、`~/.aws`、`~/.gnupg`；显式 `[]` 会保持为空，不会恢复默认值。settings UI 保存空表前会单独警告并再次确认。
- `writableDirectories`：额外可写根目录；默认 `[]`。启动 workspace 与 OS 临时目录始终是隐式可写根。

所有 list 必须是 non-empty string 数组。目录支持 `~/`，并在发布策略前通过 realpath/最近存在祖先方式 canonicalize；workspace、OS 临时目录和额外可写目录形成初始 canonical write roots。这份 roots 同时用于 sandbox `allowWrite`、Bash 明显 mutation/redirect 检查、built-in `write`/`edit` 和带 path 字段的未知工具。因此临时目录写入在这些入口中行为一致。

canonical `writableDirectories` 若包含 filesystem root、home 目录或 home 的祖先，会被诊断为 dangerously broad：root session 启动和 `/guard status` 显示 warning，settings UI 保存前要求额外确认。手工 JSON 配置不会被静默改写或拒绝；hard deny 与敏感目录保护仍生效，但这些 root 会显著扩大 sandbox 写边界和 `full-auto` 自动放行范围。

`safe` 和 `full-auto` 遇到初始 roots 外的可识别写入时不会修改全局 roots：root UI 逐项显示 requester、工具名、当前操作 summary、检测到的 canonical paths，以及真实授权边界的 canonical root patterns（例如 `/outside/**`）。选择恰好有三种：**单次授权**（仅当前调用）、**整个会话授权**或**拒绝**；取消按拒绝处理。多 root 请求会逐项展示全部 pattern，不把目录授权描述成 file-exact。

整个会话授权只保存在当前进程内存中，cache key 是 `(toolName, canonical root)`。后续请求必须是同一工具，并且本次全部 roots 都被该工具的 session grants 覆盖，才会免提示；例如 `write` 的 `/outside/**` grant 不会授权 `edit`、`bash` 或 `user_bash`。单次授权不写 cache，下一次相同请求仍会询问。两种批准都不会写入 `pi-guard.json`、不会加入共享 `allowedWriteRoots`，也不会触发全局 sandbox `reset()` / `initialize()`。敏感路径、hard deny 与 `denyCommands` 在审批前决定，任何授权 scope 都不能覆盖。

`safe` 的普通确认同样提供且只提供 **单次授权**、**整个会话授权**和**拒绝**。普通 session grants 使用与 write-root grants 分离的内存 cache：Bash 按工具名与完整原命令的 SHA-256 精确匹配，`bash` 和 `user_bash` 互不复用；workspace 外 `read` 按 canonical exact path；root 内 `write` / `edit` 按工具名与 canonical exact path，正文变化不会扩大或缩小该路径授权。提示显示 requester、工具、受限长度的操作摘要和授权 target；write/edit 只显示行数、字符数等统计，Bash 会对常见 secret-like 参数做尽力脱敏。root 本地取消、提示异常或无 UI 均 fail closed；一跳 child 即使自身有 UI 也不会本地提示，而是使用下文的签名转发，root 不可达或协议失败同样拒绝。

## 模式与热切换

- **safe**：普通 `bash` / `write` / `edit` 以及 workspace 外 `read` 使用上述 exact-target once/session/deny 授权；root 本地无 UI 时阻断，一跳 child 则必须转发给可用的交互 root。若 Bash AST 中**每一个** effective command 都在 `allowCommands` 中，则只跳过这次普通授权。hard deny、用户 deny、敏感读写和 canonical 写边界仍执行；“越出 baseline write roots 的非敏感写入”使用独立的 write-root once/session/deny 审批，Bash 仍在 OS sandbox 中运行。
- **full-auto**：root 内普通操作免确认；`denyCommands`、hard deny、敏感读写和 canonical 写边界仍执行；可审批的越界写仍要求 root 用户确认，Bash 在 OS sandbox 中运行。`allowCommands` 在此模式无效。
- **yolo**：关闭审批、pi-guard policy、hard deny 和 sandbox，使用本地 Bash 与 unrestricted tools。状态栏会持续显示醒目警告。

### 统一决策优先级

以下结果按表格从上到下匹配，先命中者生效：

- **allow**：不显示 pi-guard 用户提示；guarded Bash 仍受 OS sandbox 和网络 allowlist 约束。
- **confirm**：由用户选择 exact target 的 once / session / deny；session 仅按同工具与 exact grant key 复用，取消、无交互 UI 或提示失败均拒绝。
- **write-root-approve**：由 root 对 canonical write root 选择 once / session / deny；只有同工具的 session scope 可在当前 session 复用，拒绝或协议失败均不扩权。
- **deny**：直接拒绝且 fail closed；后续 allowlist、普通确认或 session 审批都不能覆盖。

| 条件或入口 | `safe` | `full-auto` | `yolo` |
|---|---|---|---|
| parser、policy、sandbox 或 lifecycle 无法证明安全 | **deny** | **deny** | policy/sandbox 不运行 |
| built-in hard deny（如 `sudo`、recursive forced `rm`） | **deny** | **deny** | allow |
| 命中 `denyCommands` | **deny** | **deny** | allow |
| 命中 `sensitiveDirectories` 的读写 | **deny** | **deny** | allow |
| 可识别的非敏感写入越出当前 write roots | **write-root-approve（once/session/deny）** | **write-root-approve（once/session/deny）** | allow |
| Bash 未触发敏感/越界写检查，且每个 effective command 都在 `allowCommands` | **allow** | **allow**（该字段不参与判断） | allow |
| 其他未触发敏感/越界写检查的 Bash | **confirm** | **allow** | allow |
| 非敏感 `read` 越出 workspace | **confirm** | **allow** | allow |
| 非敏感 `read` 位于 workspace 内 | **allow** | **allow** | allow |
| 非敏感 `write` / `edit` 位于 write roots 内 | **confirm** | **allow** | allow |
| 其他工具的已识别 path 位于 write roots 内，或没有可识别 path | **allow** | **allow** | allow |

这里的“不可覆盖”指 guarded mode 内的优先级：`allowCommands`、普通确认和 write-root once/session approval 永远不能推翻 hard deny、`denyCommands`、敏感路径拒绝或 fail-closed 错误。显式切换到 `yolo` 会关闭整个 pi-guard 边界，而不是覆盖某一条拒绝规则。

根 session 可使用：

```text
/guard status
/guard explain
/guard settings
/guard safe
/guard full-auto
/guard yolo
```

`/guard status` 分区按工具列出当前 session 已批准的 ordinary exact targets 与 write root patterns；不会显示内部命令 hash，过长 target 会截断，条目过多时会显示省略数量。两类授权只存在于内存，session 结束后清空；mode/settings 重初始化不会把它们并入 baseline，也不会把它们持久化。若配置包含 dangerously broad `writableDirectories`，status 同时列出 warning 并使用 warning 级别通知。

`Ctrl+Shift+Y` 快速进入/退出 YOLO；退出时回到内存中记住的最后一个 guarded mode（没有可用记录时回退到配置的 guarded default，再回退到 `full-auto`）。每次从 guarded mode 进入 YOLO 都必须经过交互确认；无 UI 或取消确认都是 no-op。

所有 mode 和配置生命周期操作共享同一个串行队列：

- `safe` ↔ `full-auto` 只更新运行态和 owned environment，不重启 sandbox。
- guarded → YOLO 先发布 `not ready`，等待 sandbox reset 成功后才发布 YOLO mode/env。
- YOLO → guarded 先发布目标 guarded mode/env 与 `not ready`，再初始化 parser 和 sandbox；全部成功后才变为 ready。
- guarded 状态下**配置的 baseline** filesystem policy 变化使用 sandbox `reset()` + `initialize()`；交互式 once/session grants 不触碰共享 sandbox。只有 network 变化才使用 runtime 支持的 network hot update；command-only 变化不重启 sandbox。
- 配置先验证并完成所需 runtime 准备，再使用同目录临时文件 + rename 原子持久化，最后发布到内存。reinitialize、network update 或持久化导致 runtime 一致性无法证明时保持 fail-closed，不降级到本地 Bash。

`/guard settings` 仅在交互 UI 中可用。它通过 select 选择 runtime mode 或 list 字段，通过逐行 editor 编辑 `allowDomains`、`allowCommands`、`denyCommands`、`sensitiveDirectories`、`writableDirectories`。每行会 trim，空分隔行会丢弃；取消 select/editor/确认不会修改磁盘、runtime 或 lifecycle。

## Command policy 顺序与匹配

Bash 必须先由 Tree-sitter Bash grammar 成功解析。每条 guarded Bash 的顺序固定为：

1. parser 与 built-in AST hard deny；
2. `denyCommands`；
3. 明显 mutation/redirect path checks，以及 workspace 位于祖先仓库子目录或 linked worktree 时写类 Git 子命令的外部仓库根/metadata 检查；若唯一问题是越出 write roots，则进入 once/session/deny 写根审批；
4. 仅在 `safe` 下检查是否所有 effective commands 都属于 `allowCommands`；
5. safe 普通确认或 full-auto 普通放行。

Command entry 按 AST 中 effective command 的**basename 精确、大小写敏感**匹配；`/usr/bin/git` 的 effective basename 是 `git`。解析会穿透支持的常见 wrapper（例如 `command`、`exec`、`env`、`nohup`、`xargs`）。多命令、pipeline、compound/nested Bash 中只要有一个 command 不在 allowlist，safe 仍需确认；任一命中 denylist 则拒绝。

`allowCommands` 只是 convenience filter，**不是完整 Bash 安全边界**。它永远不能绕过 `sudo`/`doas`、`shutdown`/`reboot`、`mount`/`umount`、recursive forced `rm` 等 built-in hard deny，不能绕过路径和敏感目录检查，也不能关闭 sandbox。AST hard deny 与 command extraction 都不是完备的行为分析；实际 Bash filesystem/network 行为边界来自 OS sandbox。

`!command` / `!!command` (`user_bash`) 复用相同 parser、policy、safe 授权和 sandbox operations，但 ordinary session grant 与 built-in `bash` 按工具名隔离。parser、policy、sandbox 初始化或执行失败均 fail closed。

## Tool gate

`tool_call` 检查 `bash`、`read`、`write`、`edit`。read 在 `safe` 下读取 workspace 外路径进入 canonical exact-path 授权，并在两个 guarded mode 中拒绝配置的 sensitive roots。write/edit 使用 baseline allowed write roots：root 内 safe 调用按同工具的 canonical exact path 授权，非敏感越界写入进入独立的精细写根审批。带明确 filesystem path 字段的未知工具也使用写根审批与敏感路径规则，但提示不会序列化任意 input；没有 path 字段的普通工具不受影响。hard deny、recursive forced `rm`、`denyCommands`、敏感读写和 parser/policy/lifecycle 错误不可被任何审批覆盖。

## Root 与 child

`session_start` 为 root 生成随机 `PI_GUARD_SESSION_ID`，并拥有 `PI_GUARD_MODE` / id 环境值。热切换更新 owned `PI_GUARD_MODE`，因此**切换后新 spawn 的 child**继承新 mode；已运行 child 保持原 mode。owner shutdown 只在环境值仍由当前 session 拥有时恢复原值，不覆盖后来的外部 owner。

`PI_SUBAGENT_CHILD=1` 时 extension 只接受继承的 `PI_GUARD_MODE` / `PI_GUARD_SESSION_ID`，忽略 child flags/default。child 不能热切换 mode，也不能用 settings 修改 policy；必须从 root 操作。

一跳 `child → root` 使用统一的 **v4** 签名审批协议转发 `write-root` 与 safe 普通 `exact-target`。request 是严格 discriminated union；全部公共字段与类型字段都进入 request digest，root 的 Ed25519 signed response 同时绑定 request hash 和批准 scope（`once` 或 `session`）。未知字段、跨 kind 字段、旧版本、缺字段、scope 篡改、伪造、响应重放、marker mismatch、root 不可达、超时、协议/IO 错误或嵌套 child 都 fail closed。协议 session 目录要求当前用户拥有的真实 `0700` 目录，请求、响应和 ready marker 使用原子 `0600` 文件；预创建或符号链接异常拒绝启动/转发。

child 在 exact 转发前执行完整本地 policy 与 canonical/sensitive validation，验签批准后再次验证，只有发起 child 会把 `session` scope 写入自身 `(toolName, grantKey)` 内存 cache；root 不记录 child exact grant，`once` 不缓存。相同 child/tool/grantKey 的并发请求合并成一次 root prompt，但各调用仍独立执行；不同 target 不批量授权。同一 child 达到第 10 个不同 forwarded exact prompt 时，root 只警告一次，绝不会自动切换 mode 或扩大 scope。

Bash 的完整原命令仅在 child 本地用于 SHA-256 grant key；转发与 root UI 只携带 policy 生成的脱敏、截断 summary/authorization targets，内部 hash 不显示在 prompt、status 或普通日志。regex 脱敏是 best-effort：需要精确人工审查的高风险 Bash 应保持命令简短，稳定的常用安全命令优先加入 `allowCommands`。forwarded write-root session grant 同样只记录在发起 child，并按工具/root 隔离；双方 shutdown 都清理自身协议资源，root shutdown 同时移除该 session inbox。本阶段不提供 spawn-time preauthorization。

Git write root 只在启动时检测一次且不执行 shell：workspace 自身的 `.git` 是目录时无需额外写根；`.git` 是指针文件时读取 `gitdir`/`commondir`，识别 workspace 外的 common metadata root；workspace 没有 `.git` 时则向上查找最近的祖先 `.git`，普通仓库返回 canonical 祖先仓库根，linked worktree 返回 canonical common metadata root。`commit`、`merge`、`rebase`、`cherry-pick`、`revert`、`reset`、`checkout`、`switch`、`add`、`rm`、`mv`、`stash`、`branch`、`tag`、`clean`、`apply`、`am` 等写类 Git 子命令会在执行前审批该 root；选择“本会话允许相同目标”后，该 root 加入本会话的额外写根。`status`、`diff`、`log` 等普通只读子命令不会因此无条件弹窗。祖先回溯遇到异常时按 best-effort 停止；未可靠分类或漏检的实际写入仍由 OS sandbox 拒绝。

Pi 的 ambient extension 可能被显式 `extensions` / `denyExtensions` 配置剥离，pi-guard **不声称保证所有 child 强制加载**。使用 `pi-subagents` 时，应把本包 extension 的绝对路径加入其 `subagentOnlyExtensions`（并确保没有相冲突的 deny 配置），例如：

```json
{
  "subagentOnlyExtensions": ["/absolute/path/to/pi-guard/extensions/pi-guard.ts"]
}
```

环境继承只有在 child 实际加载 extension 时才会执行 gate。

## 安全边界

- OS sandbox 当前只覆盖 built-in `bash` override 与 `user_bash`。越界 Bash 批准通过每次执行的 filesystem `customConfig` 生效：它在执行时读取当前 baseline roots，加入该调用的 extra roots，并保留当前 sensitive `denyRead` / `denyWrite`；共享 `SandboxManager` config 不会扩大。registered `bash` 的 extra roots 以 `toolCallId` delete-on-read，turn/session 结束清理残留，重试不能复用；`user_bash` 返回的 operations 闭包直接捕获本次 roots。
- per-execution filesystem policy 当前只在 sandbox-runtime 支持且 `wrapWithSandbox(..., customConfig)` 可用的 macOS/Linux 路径启用；不支持的平台明确拒绝越界 Bash，不会回退到共享临时扩权。Linux 仍需 sandbox-runtime 的平台依赖（如 bubblewrap）。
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
