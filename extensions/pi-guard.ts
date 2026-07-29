import { createBashTool, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import { loadConfig, type GuardConfig } from "../src/config.ts";
import { resolveMode, type GuardMode } from "../src/mode.ts";
import { decideBash, decideTool, type PolicyDecision } from "../src/policy.ts";
import { isSubagentChild, startGuardSession, type GuardSession } from "../src/session.ts";
import { resolveWorkspace } from "../src/paths.ts";
import { createDeniedBashOperations, createSandboxedBashOperations, initializeSandbox, resetSandbox } from "../src/sandbox.ts";
import { initializeBashParser } from "../src/bash-parser.ts";

interface State { mode: GuardMode; workspace: string; config: GuardConfig; session?: GuardSession; ready: boolean; error?: string; }
const initialState = (): State => ({ mode: "full-auto", workspace: process.cwd(), config: { defaultMode: "full-auto", allowDomains: [] }, ready: false });

async function approve(decision: PolicyDecision, ctx: ExtensionContext): Promise<boolean> {
  if (decision.action === "allow") return true;
  if (decision.action === "deny") return false;
  if (!ctx.hasUI) return false;
  return ctx.ui.confirm("pi-guard safe mode", decision.reason);
}

export default function piGuard(pi: ExtensionAPI): void {
  for (const [name, description] of [["safe", "Require UI approval for Bash/write/edit"], ["full-auto", "Auto-approve within policy and sandbox Bash"], ["yolo", "Disable all pi-guard controls for this process tree"]] as const) {
    pi.registerFlag(name, { type: "boolean", default: false, description });
  }
  let state = initialState();
  const toolShape = createBashTool(process.cwd());
  pi.registerTool({
    ...toolShape,
    label: "bash (pi-guard)",
    async execute(id, params, signal, onUpdate) {
      if (state.mode === "yolo") return createBashTool(state.workspace).execute(id, params, signal, onUpdate);
      if (!state.ready) throw new Error(`pi-guard fail-closed: ${state.error ?? "sandbox is not initialized"}`);
      return createBashTool(state.workspace, { operations: createSandboxedBashOperations() }).execute(id, params, signal, onUpdate);
    },
  });

  pi.on("session_start", async (_event, ctx) => {
    state = initialState();
    try {
      state.config = await loadConfig();
      const child = isSubagentChild();
      state.mode = resolveMode({ child, envMode: process.env.PI_GUARD_MODE, defaultMode: state.config.defaultMode, flags: child ? {} : {
        safe: pi.getFlag("safe") === true, "full-auto": pi.getFlag("full-auto") === true, yolo: pi.getFlag("yolo") === true,
      }});
      state.session = startGuardSession(state.mode);
      state.workspace = await resolveWorkspace(ctx.cwd);
      if (state.mode !== "yolo") {
        await initializeBashParser();
        await initializeSandbox(state.workspace, state.config.allowDomains);
      }
      state.ready = true;
      const label = state.mode === "yolo" ? "⚠ YOLO (unguarded)" : `Guard: ${state.mode}`;
      ctx.ui.setStatus("pi-guard", ctx.ui.theme.fg(state.mode === "yolo" ? "error" : "accent", label));
      if (state.mode === "yolo") ctx.ui.notify("⚠ PI-GUARD YOLO: approvals, policy, and sandbox are disabled for this root process tree", "warning");
    } catch (error) {
      state.error = error instanceof Error ? error.message : String(error);
      state.ready = false;
      ctx.ui.setStatus("pi-guard", ctx.ui.theme.fg("error", "Guard: FAIL-CLOSED"));
      ctx.ui.notify(`pi-guard initialization failed; protected operations are blocked: ${state.error}`, "error");
    }
  });

  pi.on("tool_call", async (event, ctx) => {
    if (state.mode !== "yolo" && !state.ready) return { block: true, reason: `pi-guard fail-closed: ${state.error ?? "not initialized"}` };
    let decision: PolicyDecision;
    try { decision = await decideTool({ toolName: event.toolName, input: event.input as Record<string, unknown>, mode: state.mode, cwd: ctx.cwd, workspace: state.workspace }); }
    catch (error) { return { block: true, reason: `pi-guard policy failed closed: ${error instanceof Error ? error.message : String(error)}` }; }
    if (decision.action === "deny") return { block: true, reason: decision.reason };
    if (decision.action === "confirm" && !(await approve(decision, ctx))) return { block: true, reason: ctx.hasUI ? "user denied pi-guard approval" : "safe mode requires an interactive UI" };
  });

  pi.on("user_bash", async (event, ctx) => {
    if (state.mode === "yolo") return;
    if (!state.ready) return { operations: createDeniedBashOperations(state.error ?? "sandbox is not initialized") };
    const decision = await decideBash(event.command, state.mode, state.workspace);
    if (!(await approve(decision, ctx))) return { operations: createDeniedBashOperations(decision.action === "confirm" && !ctx.hasUI ? "safe mode requires an interactive UI" : decision.reason) };
    return { operations: createSandboxedBashOperations() };
  });

  pi.on("session_shutdown", async () => {
    try { if (state.mode !== "yolo") await resetSandbox(); } finally { state.session?.cleanup(); state = initialState(); }
  });

  pi.registerCommand("guard", {
    description: "Show pi-guard status or explain its fixed session mode",
    handler: async (args, ctx) => {
      const action = args.trim() || "status";
      if (action !== "status" && action !== "explain") { ctx.ui.notify("Usage: /guard [status|explain] (mode cannot be changed in-session)", "warning"); return; }
      const lineage = state.session?.lineage ?? {};
      const lines = [
        `pi-guard mode: ${state.mode}`, `session id: ${state.session?.sessionId ?? "unavailable"}`, `workspace: ${state.workspace}`,
        `sandbox: ${state.mode === "yolo" ? "disabled" : state.ready ? "enabled for bash/user_bash" : `failed closed (${state.error})`}`,
        `lineage: ${Object.keys(lineage).length ? Object.entries(lineage).map(([key, value]) => `${key}=${value}`).join(", ") : "root"}`,
      ];
      if (action === "explain") lines.push("Mode is fixed for this session. safe confirms Bash/write/edit; full-auto auto-approves inside policy; yolo disables every pi-guard control.");
      ctx.ui.notify(lines.join("\n"), state.mode === "yolo" ? "warning" : "info");
    },
  });
}
