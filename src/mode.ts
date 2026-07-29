export const GUARD_MODES = ["safe", "full-auto", "yolo"] as const;
export type GuardMode = (typeof GUARD_MODES)[number];

export function parseMode(value: unknown): GuardMode | undefined {
  return typeof value === "string" && (GUARD_MODES as readonly string[]).includes(value)
    ? (value as GuardMode)
    : undefined;
}

export interface ModeInputs {
  child: boolean;
  envMode?: string;
  defaultMode?: GuardMode;
  flags?: Partial<Record<GuardMode, boolean>>;
}

export function resolveMode(input: ModeInputs): GuardMode {
  if (input.child) {
    const inherited = parseMode(input.envMode);
    if (!inherited) throw new Error("child process is missing a valid inherited PI_GUARD_MODE");
    return inherited;
  }
  const selected = GUARD_MODES.filter((mode) => input.flags?.[mode]);
  if (selected.length > 1) throw new Error(`guard mode flags are mutually exclusive: ${selected.join(", ")}`);
  if (selected[0]) return selected[0];
  if (input.envMode !== undefined) {
    const fromEnv = parseMode(input.envMode);
    if (!fromEnv) throw new Error(`invalid PI_GUARD_MODE: ${input.envMode}`);
    return fromEnv;
  }
  return input.defaultMode ?? "full-auto";
}
