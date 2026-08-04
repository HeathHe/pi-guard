import { randomUUID } from "node:crypto";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import type { SandboxRuntimeConfig } from "@anthropic-ai/sandbox-runtime";

interface PendingExecution {
  onData(data: Buffer): void;
  stderrTail: string;
  resolve(value: SandboxExecutionResult): void;
  reject(error: Error): void;
}

export interface SandboxExecutionResult {
  exitCode: number | null;
  stderrTail: string;
}

export interface SandboxExecution {
  command: string;
  cwd: string;
  env?: NodeJS.ProcessEnv;
  timeout?: number;
  signal?: AbortSignal;
  onData(data: Buffer): void;
  customConfig?: Partial<SandboxRuntimeConfig>;
}

export class SessionSandboxWorker {
  readonly sessionId: string;
  readonly #child: ChildProcessWithoutNullStreams;
  readonly #pending = new Map<string, PendingExecution>();
  #ready: Promise<void>;
  #resolveReady!: () => void;
  #rejectReady!: (error: Error) => void;
  #closed = false;

  private constructor(sessionId: string, child: ChildProcessWithoutNullStreams) {
    this.sessionId = sessionId;
    this.#child = child;
    this.#ready = new Promise<void>((resolve, reject) => { this.#resolveReady = resolve; this.#rejectReady = reject; });
    const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
    lines.on("line", (line) => this.#handleLine(line));
    let stderr = "";
    child.stderr.on("data", (chunk) => { stderr = `${stderr}${String(chunk)}`.slice(-8192); });
    child.once("error", (error) => this.#failAll(error));
    child.once("exit", (code, signal) => {
      if (!this.#closed) this.#failAll(new Error(`sandbox worker exited unexpectedly (${signal ?? code ?? "unknown"})${stderr ? `: ${stderr.trim()}` : ""}`));
    });
  }

  static async start(sessionId: string, config: SandboxRuntimeConfig): Promise<SessionSandboxWorker> {
    const workerPath = fileURLToPath(new URL("../bin/pi-guard-sandbox-worker.mjs", import.meta.url));
    const child = spawn(process.execPath, [workerPath], { stdio: ["pipe", "pipe", "pipe"], env: process.env });
    const worker = new SessionSandboxWorker(sessionId, child);
    worker.#send({ type: "init", config });
    try {
      await worker.#ready;
      return worker;
    } catch (error) {
      child.kill("SIGKILL");
      throw error;
    }
  }

  async execute(input: SandboxExecution): Promise<SandboxExecutionResult> {
    await this.#ready;
    if (this.#closed) throw new Error("sandbox worker is closed");
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (operation: () => void) => {
        if (settled) return;
        settled = true;
        input.signal?.removeEventListener("abort", abort);
        operation();
      };
      const abort = () => {
        this.#pending.delete(id);
        this.#send({ type: "abort", id });
        finish(() => reject(new Error("aborted")));
      };
      this.#pending.set(id, {
        onData: input.onData,
        stderrTail: "",
        resolve: (value) => finish(() => resolve(value)),
        reject: (error) => finish(() => reject(error)),
      });
      if (input.signal?.aborted) { abort(); return; }
      input.signal?.addEventListener("abort", abort, { once: true });
      this.#send({
        type: "exec", id, command: input.command, cwd: input.cwd,
        env: input.env ?? process.env, timeout: input.timeout, customConfig: input.customConfig,
      });
    });
  }

  async stop(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    const stopped = new Promise<void>((resolve) => {
      const timer = setTimeout(() => { this.#child.kill("SIGKILL"); resolve(); }, 3000);
      timer.unref();
      this.#child.once("exit", () => { clearTimeout(timer); resolve(); });
    });
    this.#send({ type: "shutdown" });
    await stopped;
    this.#failAll(new Error("sandbox worker stopped"));
  }

  #send(message: unknown): void {
    if (!this.#child.stdin.destroyed) this.#child.stdin.write(`${JSON.stringify(message)}\n`);
  }

  #handleLine(line: string): void {
    let message: any;
    try { message = JSON.parse(line); } catch { this.#failAll(new Error("sandbox worker returned invalid JSON")); return; }
    if (message.type === "ready") { this.#resolveReady(); return; }
    if (message.type === "error" && !message.id) { this.#rejectReady(new Error(message.error)); return; }
    const pending = typeof message.id === "string" ? this.#pending.get(message.id) : undefined;
    if (!pending) return;
    if (message.type === "data") {
      const data = Buffer.from(message.data, "base64");
      if (message.stream === "stderr") pending.stderrTail = `${pending.stderrTail}${data.toString("utf8")}`.slice(-8192);
      pending.onData(data);
    }
    if (message.type === "error" || message.type === "result") {
      this.#pending.delete(message.id);
      if (message.type === "error" || message.error) pending.reject(new Error(message.error));
      else if (message.timedOut) pending.reject(new Error("sandbox command timed out"));
      else pending.resolve({ exitCode: message.exitCode ?? null, stderrTail: pending.stderrTail });
    }
  }

  #failAll(error: Error): void {
    this.#rejectReady(error);
    for (const pending of this.#pending.values()) pending.reject(error);
    this.#pending.clear();
  }
}
