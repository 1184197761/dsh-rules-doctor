/**
 * rules-doctor — give the measurable parts of your rule file an exit code.
 *
 * Why this exists: an AGENTS.md-style rule file grows by accretion. Half of
 * what gets added is machine-checkable — "don't let this file balloon", "every
 * declared plugin must actually be installed", "never paste a key in here",
 * "don't let a launcher script creep back into autostart". Written as prose
 * those are wishes. Written as a script they are exit codes.
 *
 * All checking logic lives in `doctor.py` (stdlib only, runnable standalone).
 * This file is a thin adapter that exposes it to a session as two tools and
 * runs a sweep on startup. If you disable the plugin, the script still works.
 */
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const name = "dsh-rules-doctor";
export const inject = ["tools"];

/** Delay before the first sweep, and the daily cadence after that. */
const STARTUP_DELAY_MS = 60_000;
const DAILY_MS = 24 * 60 * 60 * 1000;

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DOCTOR = path.join(HERE, "doctor.py");

/** Prefer `python` on Windows, `python3` elsewhere; honour an explicit override. */
function pythonCommand() {
  return process.env.DOCTOR_PYTHON || (process.platform === "win32" ? "python" : "python3");
}

function runDoctor(extraArgs = [], timeoutMs = 60_000) {
  return new Promise((resolve) => {
    const child = spawn(pythonCommand(), [DOCTOR, ...extraArgs], {
      windowsHide: true,
      env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" },
    });
    let out = "";
    let err = "";
    const timer = setTimeout(() => child.kill(), timeoutMs);
    child.stdout?.on("data", (chunk) => {
      out += String(chunk);
    });
    child.stderr?.on("data", (chunk) => {
      err += String(chunk);
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      resolve({ ok: false, code: -1, stdout: out, stderr: String(error?.message ?? error) });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ ok: code === 0, code: code ?? -1, stdout: out, stderr: err });
    });
  });
}

export function apply(ctx, config = {}) {
  const profile = config.profile ? String(config.profile) : "";
  const agentsFile = config.agentsFile ? String(config.agentsFile) : "";
  const configFile = config.configFile ? String(config.configFile) : "";

  const baseArgs = () => {
    const a = [];
    if (profile) a.push("--profile", profile);
    if (agentsFile) a.push("--agents", agentsFile);
    if (configFile) a.push("--config", configFile);
    return a;
  };

  const params = {
    type: "object",
    properties: {
      agents: { type: "string", description: "Rule file to audit (default: discovered automatically)" },
      profile: { type: "string", description: "DSH profile whose plugin declarations to verify" },
    },
    additionalProperties: false,
  };

  ctx.tools?.register?.({
    name: "rules_doctor",
    description:
      "Audit a rule file and its host machine: size vs. declared injection cap, key-shaped strings, "
      + "wholesale forwarding anti-pattern, presence of executable commands, and that every declared "
      + "plugin profile bundle exists in deps and node_modules. Config-gated checks (patch self-heal "
      + "registration, ledger, bin size, declared background services, autostart launchers) run only "
      + "when a config file names them, and SKIP cleanly otherwise.",
    parameters: params,
    output: {
      schema: { type: "string" },
      render: (_args, value) => [{ type: "text", text: String(value) }],
    },
    async execute(args) {
      const extra = baseArgs();
      if (args?.agents) extra.push("--agents", String(args.agents));
      if (args?.profile) extra.push("--profile", String(args.profile));
      const r = await runDoctor(extra);
      const body = (r.stdout || "").trim() || (r.stderr || "").trim() || "(no output)";
      return `${r.ok ? "all green" : "has FAIL"} (exit ${r.code})\n${body}`;
    },
  });

  ctx.tools?.register?.({
    name: "rules_doctor_json",
    description:
      "Same as rules_doctor but returns structured JSON (file / results / fails / warns / skips), "
      + "for automation or another script to consume.",
    parameters: params,
    output: {
      schema: { type: "string" },
      render: (_args, value) => [{ type: "text", text: String(value) }],
    },
    async execute(args) {
      const extra = ["--json", ...baseArgs()];
      if (args?.agents) extra.push("--agents", String(args.agents));
      if (args?.profile) extra.push("--profile", String(args.profile));
      const r = await runDoctor(extra);
      return (r.stdout || r.stderr || "").trim();
    },
  });

  // Sweep on startup and daily while the host is alive. Deliberately not a
  // cron job: when DSH is not running, neither is anything worth auditing.
  if (config.sweep === false) return;
  const logFile = config.logFile
    ? String(config.logFile)
    : path.join(process.env.USERPROFILE || process.env.HOME || ".", "rules-doctor.log");

  const sweep = async (tag) => {
    const r = await runDoctor([...baseArgs(), "--alert", "--log", logFile]);
    if (!r.ok) console.warn(`[rules-doctor] ${tag} sweep found FAILs (exit ${r.code})`);
  };
  const first = setTimeout(() => { sweep("startup"); }, STARTUP_DELAY_MS);
  first.unref?.();
  const daily = setInterval(() => { sweep("daily"); }, DAILY_MS);
  daily.unref?.();
}
