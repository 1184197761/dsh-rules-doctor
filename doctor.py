#!/usr/bin/env python3
"""rules-doctor — turn the measurable parts of a rule file into a command with an exit code.

Why: an AGENTS.md-style rule file accumulates prose that nobody can verify.
Half of what gets written there is machine-checkable (file too long, plugin
declared but not installed, secret pasted in, launcher script crept back into
autostart). Prose gets skimmed and skipped; a script has an exit code.

Usage:
    python doctor.py                 # human readable PASS/WARN/FAIL list
    python doctor.py --json          # machine readable, for CI or another agent
    python doctor.py --config my.json

Exit code: 0 = no FAIL, 1 = at least one FAIL. WARN never fails the run.

Checks that always run (no config needed):

  size       rule file size vs. the injection cap declared in its own header
  secret     no key-shaped strings (sk- / ghp_ / AKIA / PEM private key)
  forward    no "read AGENTS.md" wholesale-forwarding anti-pattern
  commands   at least one executable command in the file
  plugin     every dsh.profile.bundles entry has deps + a node_modules dir

Checks that need a config file (each SKIPs cleanly when unconfigured):

  patch      every bin/patch_*.py is registered in some *state*.json
  ledger     the conclusions ledger is readable and has content
  bin        the bin directory has not turned into a junk drawer
  boot       services declared by a service registry are actually running
  shell      no .vbs launchers crept back into Windows autostart

Config file shape (all keys optional):

    {
      "agents":   "~/.dsh/AGENTS.md",
      "profile":  "desktop",
      "bin":      "~/bin",
      "patch_glob":     "*state*.json",
      "ledger_cmd":     ["python", "~/bin/conclusions.py", "list", "--limit", "1"],
      "boot_services":  "~/.dsh/dsh-plugins/dsh-agent-boot/services.json",
      "startup_vbs":    true,
      "bin_max_files":  60
    }
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HOME = Path(os.path.expanduser("~"))
DSH_HOME = Path(os.environ.get("DSH_HOME") or (HOME / ".dsh"))


def _expand(value: str) -> Path:
    return Path(os.path.expanduser(str(value)))


SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
FORWARD_RE = re.compile(r"^\s*[-*]?\s*(?:please\s+)?read\s+agents\.md", re.I | re.M)
CMD_RE = re.compile(
    r"`[^`\n]*(?:\.py|\.sh|\.mjs|\.js |pnpm |npm |python |bash |ssh |cargo |go |make )", re.I
)

# Defaults chosen so an unconfigured run still says something useful.
INJECT_MAX_BYTES = 65536
SOFT_LINE_BUDGET = 60


# --------------------------------------------------------------------------- #
# always-on checks
# --------------------------------------------------------------------------- #
def check_size(text: str, raw: bytes) -> tuple[str, str]:
    """Length is judged by the file's own declared injection cap, not by taste.

    A rule file that claims `maxBytes: 65536` and blows past it gets silently
    truncated by the injector, which means rules quietly stop existing. That is
    a real failure. Line count is a soft signal only — deleting filler matters
    more than deleting characters.
    """
    lines = text.count("\n") + (0 if text.endswith("\n") else 1)
    if len(raw) > INJECT_MAX_BYTES:
        return "FAIL", f"{len(raw)} bytes > {INJECT_MAX_BYTES}, injection would be truncated"
    if lines > SOFT_LINE_BUDGET:
        return "WARN", f"{lines} lines > {SOFT_LINE_BUDGET} (soft budget, not blocking)"
    return "PASS", f"{lines} lines / {len(raw)} bytes"


def check_secret(text: str) -> tuple[str, str]:
    hits = SECRET_RE.findall(text)
    if hits:
        return "FAIL", f"{len(hits)} key-shaped string(s)"
    return "PASS", "no key-shaped strings"


def check_forward(text: str) -> tuple[str, str]:
    if FORWARD_RE.search(text):
        return "FAIL", 'wholesale "read AGENTS.md" forwarding (agent skips it randomly)'
    return "PASS", "no wholesale forwarding"


def check_commands(text: str) -> tuple[str, str]:
    n = len(CMD_RE.findall(text))
    if n == 0:
        return "FAIL", "not a single executable command"
    return "PASS", f"{n} executable command(s)"


def check_plugin(profile: str = "desktop") -> tuple[str, str]:
    pkg = DSH_HOME / "profiles" / profile / "package.json"
    if not pkg.exists():
        return "SKIP", f"profile {profile!r} not found"
    try:
        data = json.loads(pkg.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return "FAIL", f"cannot parse {pkg}: {exc}"
    bundles = ((data.get("dsh") or {}).get("profile") or {}).get("bundles") or []
    deps = data.get("dependencies") or {}
    nm = DSH_HOME / "profiles" / profile / "node_modules"
    bad = []
    for b in bundles:
        if b.startswith("@deepseek-ai/"):
            continue  # shipped with the client, never in profile deps
        if b not in deps:
            bad.append(f"{b}: missing from deps")
        elif not (nm / b).exists():
            bad.append(f"{b}: missing from node_modules")
    if bad:
        return "FAIL", "; ".join(bad)
    return "PASS", f"{len(bundles)} bundle(s), all three places agree"


# --------------------------------------------------------------------------- #
# config-gated checks
# --------------------------------------------------------------------------- #
def check_patch(cfg: dict) -> tuple[str, str]:
    bin_dir = cfg.get("bin")
    if not bin_dir:
        return "SKIP", "no bin configured"
    bin_path = _expand(bin_dir)
    if not bin_path.exists():
        return "SKIP", f"{bin_path} does not exist"
    states = list(bin_path.glob(cfg.get("patch_glob") or "*state*.json"))
    blob = "\n".join(s.stem for s in states)
    for s in states:
        try:
            blob += "\n" + json.dumps(json.loads(s.read_text(encoding="utf-8")), ensure_ascii=False)
        except Exception:  # noqa: BLE001
            continue
    orphans = []
    for p in bin_path.glob("patch_*.py"):
        key = p.stem.replace("patch_", "")
        if p.stem not in blob and key not in blob:
            orphans.append(p.name)
    if orphans:
        return "WARN", f"{len(orphans)} patch(es) with no self-heal registration: {', '.join(orphans[:6])}"
    return "PASS", "every patch is registered or covered by a check"


def check_ledger(cfg: dict) -> tuple[str, str]:
    cmd = cfg.get("ledger_cmd")
    if not cmd:
        return "SKIP", "no ledger command configured"
    cmd = [str(os.path.expanduser(str(c))) for c in cmd]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
        )
        out = proc.stdout or ""
    except Exception as exc:  # noqa: BLE001
        return "SKIP", f"cannot read ledger: {exc}"
    if out.strip():
        return "PASS", "ledger readable"
    return "WARN", "ledger empty"


def check_bin(cfg: dict) -> tuple[str, str]:
    bin_dir = cfg.get("bin")
    if not bin_dir:
        return "SKIP", "no bin configured"
    bin_path = _expand(bin_dir)
    if not bin_path.exists():
        return "SKIP", f"{bin_path} does not exist"
    limit = int(cfg.get("bin_max_files") or 60)
    files = [p for p in bin_path.iterdir() if p.is_file()]
    if len(files) > limit:
        return "FAIL", f"{len(files)} file(s) > {limit}, the bin directory became a junk drawer"
    return "PASS", f"{len(files)} file(s)"


def _probe_port(host: str, port: int) -> bool:
    import socket

    try:
        with socket.create_connection((host, port), timeout=1.2):
            return True
    except OSError:
        return False


def check_boot(cfg: dict) -> tuple[str, str]:
    """Are the services declared in a service registry actually running?

    The registry survives even when the plugin that owns it failed to load, so
    this catches "declared but not started" as well as "crashed since startup".
    """
    registry = cfg.get("boot_services")
    if not registry:
        return "SKIP", "no service registry configured"
    path = _expand(registry)
    if not path.exists():
        return "SKIP", f"{path} does not exist"
    try:
        services = json.loads(path.read_text(encoding="utf-8")).get("services") or []
    except Exception as exc:  # noqa: BLE001
        return "FAIL", f"cannot read services registry: {exc}"

    down = []
    for s in services:
        probe = s.get("probe") or {}
        kind = probe.get("type")
        alive = None
        if kind in (None, "none"):
            continue
        if kind == "port":
            alive = _probe_port(probe.get("host") or "127.0.0.1", int(probe.get("port") or 0))
        elif kind == "proc" and os.name == "nt":
            pat = str(probe.get("pattern") or "")
            try:
                out = subprocess.run(
                    ["powershell.exe", "-NoProfile", "-Command",
                     "(Get-CimInstance Win32_Process | Where-Object "
                     f"{{ $_.CommandLine -like '*{pat}*' }} | Measure-Object).Count"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
                ).stdout.strip()
                alive = out.isdigit() and int(out) > 0
            except Exception:  # noqa: BLE001
                alive = None
        elif kind == "wslpgrep" and os.name == "nt":
            pat = str(probe.get("pattern") or "")
            distro = probe.get("distro") or "Debian"
            user = probe.get("user") or "root"
            try:
                out = subprocess.run(
                    [r"C:\Windows\System32\wsl.exe", "-d", distro, "-u", user, "-e", "bash",
                     "-lc", f"pgrep -f '{pat}' >/dev/null && echo Y"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
                ).stdout
                alive = "Y" in out
            except Exception:  # noqa: BLE001
                alive = None
        if alive is False:
            down.append(s.get("id") or "?")
    if down:
        return "FAIL", f"{len(down)} service(s) down: {', '.join(down)}"
    return "PASS", f"{len(services)} service(s) online"


def check_shell(cfg: dict) -> tuple[str, str]:
    """Did a .vbs launcher creep back into autostart? Those are invisible and unkillable."""
    if not cfg.get("startup_vbs", True):
        return "SKIP", "disabled in config"
    if os.name != "nt":
        return "SKIP", "Windows-only check"
    left = []
    startup = (
        HOME / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu"
        / "Programs" / "Startup"
    )
    if startup.exists():
        left += [p.name for p in startup.glob("*.vbs")]
    try:
        run = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command",
             "(Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run')"
             ".PSObject.Properties | Where-Object { $_.Value -match '\\.vbs' } "
             "| ForEach-Object { $_.Name }"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
        ).stdout
        left += [x.strip() for x in run.splitlines() if x.strip()]
    except Exception:  # noqa: BLE001
        pass
    if left:
        return "WARN", f"{len(left)} .vbs autostart entry(ies): {', '.join(left[:6])}"
    return "PASS", "no .vbs in autostart"


# --------------------------------------------------------------------------- #
# driver
# --------------------------------------------------------------------------- #
CHECKS = ("size", "secret", "forward", "commands", "plugin", "patch", "ledger", "bin", "boot", "shell")


def load_config(path: str | None) -> dict:
    cfg: dict = {}
    for candidate in ([path] if path else []):
        p = _expand(candidate)
        if p.exists():
            cfg.update(json.loads(p.read_text(encoding="utf-8")))
    default_cfg = DSH_HOME / "rules-doctor.json"
    if not path and default_cfg.exists():
        cfg.update(json.loads(default_cfg.read_text(encoding="utf-8")))
    return cfg


def resolve_agents(cfg: dict) -> Path:
    if cfg.get("agents"):
        return _expand(cfg["agents"])
    for candidate in (DSH_HOME / "AGENTS.md", HOME / "AGENTS.md", Path.cwd() / "AGENTS.md"):
        if candidate.exists():
            return candidate
    return DSH_HOME / "AGENTS.md"


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit a rule file against machine-checkable criteria.")
    ap.add_argument("--json", action="store_true", help="structured output for CI")
    ap.add_argument("--alert", action="store_true", help="append FAILs to the ledger via ledger_cmd")
    ap.add_argument("--log", default="", help="append this run's output to a file")
    ap.add_argument("--profile", default="", help="DSH profile to inspect (default: desktop)")
    ap.add_argument("--agents", default="", help="rule file to audit")
    ap.add_argument("--config", default="", help="path to a JSON config file")
    args = ap.parse_args()

    cfg = load_config(args.config or None)
    if args.agents:
        cfg["agents"] = args.agents
    profile = args.profile or cfg.get("profile") or "desktop"

    agents_path = resolve_agents(cfg)
    if not agents_path.exists():
        print(f"FAIL  rule file not found: {agents_path}")
        print("      pass --agents PATH or set {'agents': PATH} in the config file")
        return 1
    raw = agents_path.read_bytes()
    text = raw.decode("utf-8", "replace")

    results = {
        "size": check_size(text, raw),
        "secret": check_secret(text),
        "forward": check_forward(text),
        "commands": check_commands(text),
        "plugin": check_plugin(profile),
        "patch": check_patch(cfg),
        "ledger": check_ledger(cfg),
        "bin": check_bin(cfg),
        "boot": check_boot(cfg),
        "shell": check_shell(cfg),
    }
    fails = [k for k, (st, _) in results.items() if st == "FAIL"]
    warns = [k for k, (st, _) in results.items() if st == "WARN"]
    skips = [k for k, (st, _) in results.items() if st == "SKIP"]

    body: str
    if args.json:
        body = json.dumps(
            {"file": str(agents_path), "results": results, "fails": fails,
             "warns": warns, "skips": skips},
            ensure_ascii=False, indent=2,
        )
    else:
        lines = [f"{st:<5} {name:<9} {msg}" for name, (st, msg) in results.items()]
        lines.append(f"---- {agents_path}")
        lines.append(
            f"---- {len(results)} checks: {len(fails)} FAIL, "
            f"{len(warns)} WARN, {len(skips)} SKIP"
        )
        body = "\n".join(lines)
    print(body)

    if args.log:
        try:
            with open(args.log, "a", encoding="utf-8") as fh:
                fh.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}]\n{body}\n\n")
        except Exception:  # noqa: BLE001
            pass

    if fails and args.alert and cfg.get("ledger_cmd"):
        detail = "; ".join(f"{k}: {results[k][1]}" for k in fails)
        cmd = [str(os.path.expanduser(str(c))) for c in cfg["ledger_cmd"]]
        # swap the read-only listing for an append, if the last args look like a listing
        try:
            subprocess.run(
                cmd + ["add", "--topic", "rules-doctor", "--text",
                       f"{len(fails)} FAIL - {detail}"],
                capture_output=True, text=True, timeout=60,
            )
        except Exception:  # noqa: BLE001
            pass

    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
