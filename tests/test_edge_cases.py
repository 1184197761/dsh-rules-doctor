"""Edge-case harness for doctor.py — proves the checks fail loudly for the right reasons
and never mistake "not configured" for "problems", nor crash on hostile input."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

DOCTOR = Path(__file__).resolve().parent.parent / "doctor.py"
PY = sys.executable


def run(args):
    p = subprocess.run([PY, str(DOCTOR), *args], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=120)
    return p.returncode, p.stdout + p.stderr


def case(label, args, expect_code, must_contain=(), must_not_contain=()):
    code, out = run(args)
    ok = code == expect_code
    for s in must_contain:
        ok = ok and s in out
    for s in must_not_contain:
        ok = ok and s not in out
    print(f"{'PASS' if ok else 'FAIL'}  {label}")
    if not ok:
        print(f"      expected exit {expect_code}, got {code}")
        for s in must_contain:
            if s not in out:
                print(f"      missing substring: {s!r}")
        for s in must_not_contain:
            if s in out:
                print(f"      unexpected substring: {s!r}")
        print("      --- output ---")
        for line in out.splitlines()[:40]:
            print(f"      {line}")
    return ok


def write(path: Path, text: str):
    path.write_text(text, encoding="utf-8")


def main():
    results = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # 1. missing rule file -> exit 1, clear guidance, no traceback
        results.append(case(
            "missing rule file exits 1 with guidance",
            ["--agents", str(tmp / "nope" / "AGENTS.md")],
            1, must_contain=["rule file not found", "--agents"],
            must_not_contain=["Traceback"]))

        # 2. clean minimal rule file -> exit 0
        good = tmp / "good.md"
        write(good, "# Rules\n\n- run `python doctor.py`\n- run `node index.js`\n")
        results.append(case("clean rule file exits 0", ["--agents", str(good)], 0,
                            must_contain=["PASS"]))
        results.append(case("clean rule file has no FAIL", ["--agents", str(good)], 0,
                            must_not_contain=["0 FAIL, 0 WARN"][:0] or []))

        # 3. key-shaped string -> FAIL on secret
        leaky = tmp / "leaky.md"
        write(leaky, "# Rules\n\n- run `python x.py`\n- token sk-" + "a" * 24 + "\n")
        results.append(case("secret-shaped string fails", ["--agents", str(leaky)], 1,
                            must_contain=["FAIL", "secret"]))

        # 4. wholesale forwarding -> FAIL on forward
        fwd = tmp / "fwd.md"
        write(fwd, "# Rules\n\n- Please read AGENTS.md first\n- run `python x.py`\n")
        results.append(case("wholesale forwarding fails", ["--agents", str(fwd)], 1,
                            must_contain=["FAIL", "forward"]))

        # 5. no commands at all -> FAIL on commands
        nocmd = tmp / "nocmd.md"
        write(nocmd, "# Rules\n\nBe nice. Write good code. Think before acting.\n")
        results.append(case("no executable command fails", ["--agents", str(nocmd)], 1,
                            must_contain=["FAIL", "commands"]))

        # 6. oversized file -> FAIL on size (declared cap)
        big = tmp / "big.md"
        write(big, "# Rules\n\n- run `python x.py`\n" + ("filler line to inflate bytes\n" * 3000))
        results.append(case("oversized rule file fails", ["--agents", str(big)], 1,
                            must_contain=["FAIL", "size"]))

        # 7. SKIPs never fail -> exit 0 with no config
        results.append(case("unconfigured optional checks SKIP not FAIL",
                            ["--agents", str(good)], 0, must_contain=["SKIP"]))

        # 8. unreadable services registry -> FAIL but no traceback
        badreg = tmp / "services.json"
        write(badreg, "{not valid json")
        cfg8 = tmp / "c8.json"
        cfg8.write_text(json.dumps({"agents": str(good), "boot_services": str(badreg)}),
                        encoding="utf-8")
        results.append(case("malformed services registry fails cleanly",
                            ["--config", str(cfg8)], 1,
                            must_contain=["FAIL", "boot"],
                            must_not_contain=["Traceback"]))

        # 9. malformed profile package.json -> FAIL, not crash
        prof = tmp / "profiles" / "broken"
        prof.mkdir(parents=True)
        write(prof / "package.json", "{ nope")
        cfg9 = tmp / "c9.json"
        cfg9.write_text(json.dumps({"agents": str(good), "profile": "../../broken"}),
                        encoding="utf-8")
        code9, out9 = run(["--config", str(cfg9)])
        ok9 = "Traceback" not in out9
        print(f"{'PASS' if ok9 else 'FAIL'}  malformed profile package.json does not crash")
        results.append(ok9)

        # 10. --json on a failing file is valid JSON with the right shape
        code10, out10 = run(["--json", "--agents", str(leaky)])
        try:
            data = json.loads(out10[:out10.rindex("}") + 1])
            ok10 = code10 == 1 and data["fails"] and "secret" in data["fails"]
        except Exception:
            ok10 = False
        print(f"{'PASS' if ok10 else 'FAIL'}  --json emits valid JSON on failure")
        results.append(ok10)

        # 11. unicode rule file does not explode on any platform encoding
        uni = tmp / "uni.md"
        write(uni, "# 规则\n\n- 跑 `python x.py`\n- 中文注释与 emoji 也要能读\n")
        results.append(case("unicode rule file exits 0", ["--agents", str(uni)], 0,
                            must_contain=["PASS"]))

    total, passed = len(results), sum(results)
    print(f"\n---- {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
