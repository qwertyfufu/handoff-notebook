"""Tiny line-coverage plugin for pytest using Python 3.12's sys.monitoring (standard library only; nothing is installed).

    PYTHONPATH=tools python -m pytest -p covplug tests/...      -> writes audit/coverage-report.txt

Counts only handoff/*.py in the process pytest runs (subprocess servers and handoffctl runs are NOT counted).
The "0" in a file's missing list is the module's synthetic first line: ignore it.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "handoff") + os.sep
mon = sys.monitoring
TOOL = mon.COVERAGE_ID
hits = {}


def _line(code, lineno):
    fn = code.co_filename
    if fn.startswith(PKG):
        hits.setdefault(fn, set()).add(lineno)
    return mon.DISABLE


mon.use_tool_id(TOOL, "handoff-cov")
mon.register_callback(TOOL, mon.events.LINE, _line)
mon.set_events(TOOL, mon.events.LINE)


def _executable(path):
    src = open(path, encoding="utf-8").read()
    lines, stack = set(), [compile(src, path, "exec")]
    while stack:
        co = stack.pop()
        for _s, _e, ln in co.co_lines():
            if ln is not None:
                lines.add(ln)
        stack += [c for c in co.co_consts if hasattr(c, "co_lines")]
    return lines


def _ranges(nums):
    out, nums = [], sorted(nums)
    i = 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        out.append(str(nums[i]) if i == j else f"{nums[i]}-{nums[j]}")
        i = j + 1
    return ", ".join(out)


def pytest_sessionfinish(session, exitstatus):
    mon.set_events(TOOL, 0)
    report, total_got, total = [], 0, 0
    for name in sorted(os.listdir(PKG)):
        if not name.endswith(".py") or name == "__init__.py":
            continue
        path = PKG + name
        want = _executable(path)
        got = hits.get(path, set()) & want
        total_got, total = total_got + len(got), total + len(want)
        report.append(f"{name}: {len(got)}/{len(want)} lines ({100 * len(got) // max(1, len(want))}%)\n    missing: {_ranges(want - got) or '-'}")
    report.append(f"\nTOTAL {total_got}/{total} ({100 * total_got // max(1, total)}%)")
    os.makedirs(os.path.join(ROOT, "audit"), exist_ok=True)
    with open(os.path.join(ROOT, "audit", "coverage-report.txt"), "w") as fh:
        fh.write("\n".join(report) + "\n")
