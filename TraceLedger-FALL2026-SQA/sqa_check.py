"""Run the same SQA checks locally and in GitHub Actions."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from forensics import verify
from fuzz import TARGETS


def verify_method_coverage(output):
    journal = output / "forensics.jsonl"
    receipt = output / "forensics.receipt.json"
    count, head = verify(journal, receipt)
    print(f"Verified {count:,} records against receipt SHA-256 {head}", flush=True)

    with journal.open(encoding="utf-8") as stream:
        records = [json.loads(line) for line in stream]
    starts = {entry["sequence"]: entry for entry in records if entry["event"] == "call_started"}
    finishes = {entry["span"]: entry for entry in records if entry["event"] == "call_finished"}
    finish_count = sum(entry["event"] == "call_finished" for entry in records)
    if starts.keys() != finishes.keys() or len(finishes) != finish_count:
        raise ValueError("method start and finish records do not pair")
    roots = {}
    for span, entry in starts.items():
        finish = finishes[span]
        if (span >= finish["sequence"]
                or (entry["method"], entry["case"]) != (finish["method"], finish["case"])):
            raise ValueError(f"span {span} identifies different calls")
        if entry["parent"] is None:
            if entry["case"] in roots:
                raise ValueError(f"more than one top-level call for {entry['case']}")
            roots[entry["case"]] = entry["method"]
        elif (entry["parent"] not in starts
              or starts[entry["parent"]]["case"] != entry["case"]
              or not entry["parent"] < span < finish["sequence"] < finishes[entry["parent"]]["sequence"]):
            raise ValueError(f"span {span} has an invalid parent")
    cases = {entry["case"] for entry in records if entry["event"] == "case_finished"}
    if roots.keys() != cases or any(case.rsplit("/", 1)[0] != method for case, method in roots.items()):
        raise ValueError("each completed case must reach its requested method")
    if set(roots.values()) != set(TARGETS):
        raise ValueError("journal does not cover all 10 methods")
    print(f"Matched {len(starts):,} call spans and {len(cases):,} cases across {len(TARGETS)} methods.",
          flush=True)


def run_logged(label, command, path):
    print(f"\n== {label} ==", flush=True)
    with path.open("w", encoding="utf-8") as log:
        with subprocess.Popen(
            [sys.executable, *command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", env={**os.environ, "PYTHONUTF8": "1"},
        ) as process:
            for line in process.stdout:
                print(line, end="", flush=True)
                log.write(line)
            return process.wait()


def main(output):
    output.mkdir(parents=True, exist_ok=True)
    coverage_file = output / ".coverage"
    coverage = ["-m", "coverage"]
    modules = ("parser.py", "graphtaint.py", "forensics.py", "fuzz.py")
    includes = ",".join((Path(__file__).resolve().parent / name).as_posix() for name in modules)
    measure = [*coverage, "run", "--branch", f"--data-file={coverage_file}", f"--include={includes}"]
    statuses = {
        "Parser unit tests": run_logged("Parser unit tests",
                                        [*measure, "-m", "unittest", "-v", "TEST_PARSING"],
                                        output / "parser-tests.log"),
        "Fuzzing": run_logged("Fuzzing", [*measure, "--append", "fuzz.py", "--output", str(output)],
                              output / "fuzz.log"),
        "Forensic verification": run_logged(
            "Forensic verification", [*measure, "--append", "sqa_check.py", "--verify-only",
                                      "--output", str(output)],
            output / "forensics.log",
        ),
        "Branch coverage": run_logged(
            "Branch coverage", [*coverage, "report", f"--data-file={coverage_file}", "-m"],
            output / "coverage.log",
        ),
        "Regression and journal checks": run_logged(
            "Regression and journal checks", ["mutation_check.py", str(output)],
            output / "mutation.log",
        ),
    }
    result = "\n".join(f"{label}: {'PASS' if status == 0 else 'FAIL'}"
                       for label, status in statuses.items())
    print(f"\n{result}")
    (output / "ci-summary.log").write_text(result + "\n", encoding="utf-8")
    if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
        summary = "## TraceLedger SQA\n\n" + "\n".join(f"- {line}" for line in result.splitlines())
        with Path(summary_path).open("a", encoding="utf-8") as summary_file:
            summary_file.write(summary + "\n")
    return int(any(statuses.values()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", type=Path, default=Path("sqa-output"))
    cli.add_argument("--verify-only", action="store_true")
    args = cli.parse_args()
    if args.verify_only:
        verify_method_coverage(args.output)
    else:
        raise SystemExit(main(args.output))
