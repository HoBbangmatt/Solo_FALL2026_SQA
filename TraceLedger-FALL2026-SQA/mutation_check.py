"""Check that ordinary parser regressions are caught in temporary copies."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from forensics import verify


REGRESSIONS = (
    (
        "Depth leaks into later siblings",
        "            getKeyRecursively(value, list2hold, depth_ + 1)",
        "            depth_ += 1\n            getKeyRecursively(value, list2hold, depth_)",
        "parser.getKeyRecursively",
    ),
    (
        "Indented comments stop counting",
        "if line.lstrip().startswith('#'):",
        "if line.startswith('#'):",
        "parser.count_initial_comment_line",
    ),
)


def check_regression(project, change):
    label, original, replacement, method = change
    with TemporaryDirectory(prefix="traceledger-mutation-") as folder:
        work = Path(folder)
        for name in ("fuzz.py", "forensics.py", "constants.py", "graphtaint.py"):
            shutil.copyfile(project / name, work / name)
        parser = (project / "parser.py").read_text(encoding="utf-8")
        if parser.count(original) != 1:
            raise ValueError(f"Could not locate the statement for {label}")
        (work / "parser.py").write_text(parser.replace(original, replacement), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "fuzz.py", "--cases", "12", "--output", "result"],
            cwd=work, capture_output=True, text=True, encoding="utf-8",
        )
        summary = work / "result" / "fuzz-results.json"
        if not summary.is_file():
            raise RuntimeError(result.stdout + result.stderr)
        failures = json.loads(summary.read_text(encoding="utf-8"))["failures"]
        expected = [case for case in failures if case["case"].startswith(method + "/")
                    and case["outcome"] == "assertion"]
        if result.returncode != 1 or not expected or len(failures) != len(expected):
            raise ValueError(f"Unexpected mutation result for {label}")
        print(f"Killed: {label} | {len(expected)} failed assertions | first: {expected[0]['case']}")


def check_altered_record(output):
    lines = (output / "forensics.jsonl").read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["input_sha256"] = "0" * 64
    lines[1] = json.dumps(record)
    with TemporaryDirectory(prefix="traceledger-journal-") as folder:
        altered = Path(folder) / "altered.jsonl"
        altered.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            verify(altered, output / "forensics.receipt.json")
        except ValueError as error:
            if str(error) != "journal mismatch at record 2":
                raise
            print(f"Altered record rejected: {error}")
        else:
            raise ValueError("Verifier accepted the altered record")


if __name__ == "__main__":
    project = Path(__file__).resolve().parent
    for regression in REGRESSIONS:
        check_regression(project, regression)
    print(f"Mutation checks: {len(REGRESSIONS)}/{len(REGRESSIONS)} detected")
    check_altered_record(Path(sys.argv[1]))
