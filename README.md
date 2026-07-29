# @heathehe/pi-guard

Pi 的 session-scoped 执行护栏：`safe`、`full-auto`、`yolo` 三种固定模式，加上由 `@anthropic-ai/sandbox-runtime` 提供的 Bash OS sandbox。运行时不依赖 `@gotgenes/pi-permission-system`。

## 安装与启动

```bash
npm install
pi -e ./extensions/pi-guard.ts --safe
# 或使用 wrapper（安装包后）
pi-guard --full-auto [...pi args]
```

CLI flag `--safe`、`--full-auto`、`--yolo` 互斥。extension 也注册同名 Pi flags，因此显式加载 extension 时可使用 `pi --yolo`。`yolo` 会显示醒目警告，只通过当前根进程及其后代继承的环境生效，不写 session 文件。

全局静态配置只从 `~/.pi/agent/pi-guard.json` 读取；包不会创建或修改它：

```json
{
  "defaultMode": "full-auto",
  "allowDomains": ["github.com", "*.github.com"]
}
```

默认 `defaultMode` 是 `full-auto`，默认网络全禁。`safe` / `full-auto` 的 Bash filesystem `allowWrite` 为启动时 workspace 和 OS 临时目录，`denyRead` 包含 `~/.ssh`、`~/.aws`、`~/.gnupg`。

> 从其他权限扩展迁移时，请在同一 Pi 进程中禁用旧扩展。多个权限扩展会各自收到事件，旧扩展仍可能弹窗或阻断；pi-guard 不会修改或接管它们的配置。

## 模式

- **safe**：普通 `bash` / `write` / `edit` 以及工作区外 `read` 要求交互 UI 确认；无 UI 时阻断。hard deny、写入越界始终阻断；Bash 在 OS sandbox 中执行。
- **full-auto**：普通操作免确认；hard deny、越界仍阻断；Bash 在 OS sandbox 中执行。
- **yolo**：关闭审批、sandbox 与 hard deny，真正使用本地 Bash 和 unrestricted tools。只应用于当前根进程树。

根进程按 Pi flag → `PI_GUARD_MODE` → 全局 default 解析。`session_start` 生成随机 `PI_GUARD_SESSION_ID`，并把 mode/id 放入 `process.env` 供 spawn 的 child 继承；owner `session_shutdown` 恢复环境。`PI_SUBAGENT_CHILD=1` 时只接受继承的 `PI_GUARD_MODE` / `PI_GUARD_SESSION_ID`，忽略 child flags/default。运行态仅在内存/env，不调用 `pi.appendEntry`，不修改 session 文件。

`/guard status` 与 `/guard explain` 显示模式、workspace、sandbox 状态、session id 和可见的 `PI_SUBAGENT_*` lineage；不能切换模式。

## Policy gate

`tool_call` 检查 `bash`、`read`、`write`、`edit`。write/edit 经过 realpath/最近存在祖先 canonicalization，防止 `..` 与 symlink 逃出 session-start workspace。read 阻断敏感目录。带明确 filesystem path 字段的未知工具在非-yolo 下越界会 fail closed；没有 path 字段的普通工具不受影响。

Bash 在执行前必须由 Tree-sitter Bash grammar 成功解析。AST 用于语法验证和命令枚举，并对 `sudo`/`doas`、`shutdown`/`reboot`、`mount`/`umount`、recursive forced `rm`、常见 wrapper 和明显路径越界执行 best-effort 拒绝。parser、policy 或 sandbox 初始化/执行失败都不会降级到本地执行。**AST hard deny 不是完备的行为分析**；实际 Bash 行为边界来自 OS sandbox。

`!command` / `!!command` (`user_bash`) 复用相同 parser、policy、safe 确认和 sandbox operations。

## Child coverage

Pi 的 ambient extension 可能被显式 `extensions` / `denyExtensions` 配置剥离，pi-guard **不声称保证所有 child 强制加载**。使用 `pi-subagents` 时，应把本包 extension 的绝对路径加入其 `subagentOnlyExtensions`（并确保没有相冲突的 deny 配置），例如概念配置：

```json
{
  "subagentOnlyExtensions": ["/absolute/path/to/pi-guard/extensions/pi-guard.ts"]
}
```

环境继承只有在 child 实际加载 extension 时才会执行 gate。

## v0.1 安全边界

- OS sandbox 当前只覆盖 built-in `bash` override 与 `user_bash`。
- `write` / `edit` 依赖最终 `tool_call` gate，不是完整 filesystem broker。
- 其他 extension、MCP、直接 Node API 或未经过该 gate 的执行路径可以绕过这些控制。
- 未知工具只对谨慎识别出的 path 字段做边界检查。
- 这不是最终的 Codex 安全等价实现；sandbox-runtime 本身仍是 research preview，Linux 还需其平台依赖（如 bubblewrap）。

## 开发验证

```bash
npm run check
npm test
npm run pack:check
```
