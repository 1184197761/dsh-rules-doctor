# dsh-rules-doctor

Turn the measurable parts of your rule file into a command with an exit code.

An `AGENTS.md`-style rule file grows by accretion. Half of what lands there is
machine-checkable — "don't let this file balloon", "every plugin you declare
must actually be installed", "never paste a key in here", "don't let a launcher
script creep back into autostart". Written as prose those are wishes. Written as
a script they are exit codes that CI and agents can act on.

## What it checks

Five checks need no configuration at all:

| Check | Criterion | The prose rule it replaces |
|---|---|---|
| `size` | file bytes ≤ its own declared injection cap; line count over budget is a soft WARN | keep the rule file lean |
| `secret` | no `sk-` / `ghp_` / `AKIA` / PEM private key | never commit a key |
| `forward` | no "please read AGENTS.md" wholesale forwarding | agents skip forwarded rules at random |
| `commands` | at least one executable command present | a rule file's most useful part is the commands |
| `plugin` | every `dsh.profile.bundles` entry exists in both `dependencies` and `node_modules` | a declared plugin that is not installed is a lie |

Five more run when a config file names their targets, and `SKIP` cleanly
otherwise — so an unconfigured run is still useful and never noisy:

| Check | Criterion |
|---|---|
| `patch` | every `bin/patch_*.py` is registered in some `*state*.json` (otherwise the next upgrade silently reverts it) |
| `ledger` | the conclusions ledger is readable and non-empty |
| `bin` | the `bin` directory has not become a junk drawer |
| `boot` | services in a declared registry are actually listening |
| `shell` | no `.vbs` launchers crept into Windows autostart |

## Usage

Standalone (Python 3.10+, standard library only):

```bash
python doctor.py                  # human-readable PASS/WARN/FAIL list
python doctor.py --json           # machine-readable, for CI or another agent
python doctor.py --agents ./AGENTS.md
python doctor.py --config ./rules-doctor.json
```

Exit code `0` means no FAIL. `WARN` and `SKIP` never fail the run. That
distinction is deliberate: a soft budget being exceeded should not break your
build, and an unconfigured optional check must not look like a problem.

## Configuration

All keys are optional. Defaults are resolved so that a bare `doctor.py` run
finds `~/.dsh/AGENTS.md` and the `desktop` profile by itself.

```json
{
  "agents": "~/.dsh/AGENTS.md",
  "profile": "desktop",
  "bin": "~/bin",
  "patch_glob": "*state*.json",
  "ledger_cmd": ["python", "~/bin/conclusions.py", "list", "--limit", "1"],
  "boot_services": "~/.dsh/dsh-plugins/dsh-agent-boot/services.json",
  "startup_vbs": true,
  "bin_max_files": 60
}
```

`ledger_cmd` and `boot_services` are the two places this tool would otherwise
have to guess at your private tooling, so both are left empty by default rather
than pointing at a path that probably does not exist on your machine.

A config file at `~/.dsh/rules-doctor.json` is picked up automatically.

## As a plugin

`index.js` exposes the checker to a session as `rules_doctor` (readable) and
`rules_doctor_json` (structured), and sweeps once at startup plus daily while
the host is alive.

All checking logic stays in `doctor.py`. Disabling the plugin does not lose the
check — you can still run the script. That separation is the point: the audit
should outlive the adapter.

Config accepted by `apply()`:

```js
{ profile, agentsFile, configFile, logFile, sweep: false }
```

## Why a script and not more prose

Prose rules are unverifiable by construction. A rule file that says "keep this
under 60 lines" while sitting at 79 lines teaches every reader that the rules
are aspirational. A script that says the same thing returns `WARN 79 lines`,
and the discrepancy is visible without anyone remembering to look.

The checks here are deliberately narrow: each one has an objective criterion
that a machine can evaluate before work starts. A rule that cannot be evaluated
does not belong in this tool — it belongs in a document a human reads.

## Relationship to other tools

- [`dsh-ruleset`](https://github.com/cengcengcai-creator/dsh-ruleset) audits
  whether an agent *follows* your rules during a session (predicate types over
  native DSH events, pre-execute approval gates). This tool audits the rule
  file and its host *state* — a different layer, and the two compose.
- `dsh-context-budget` audits how a turn's context budget is spent across
  AGENTS.md, the skill catalog, and tool schemas. Also a different layer.

## License

MIT
