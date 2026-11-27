"""Seeded, offline property checks for ten Slikube helpers."""

import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
from platform import python_version
from random import Random
from tempfile import TemporaryDirectory

import constants
from forensics import capture, case_scope, digest
import graphtaint
import parser

DEFAULT_SEED = 47106710
DEFAULT_CASES = 96


def equal(actual, expected):
    if actual != expected:
        raise AssertionError(f"expected {expected!r}, got {actual!r}")


def test_key_miner(root, data):
    value = data["token"]
    tree = {"box": [{"label": value}, {"label": value}]}
    query = value if data["present"] else "missing"
    expected = ["box", "0", "label", value] if data["present"] else None
    equal(parser.keyMiner(tree, query), expected)


def test_depth(root, data):
    start = data["number"]
    tree = {"alpha": {"child": data["token"]}, "omega": "leaf"}
    expected = [("alpha", start), ("child", start + 1), ("omega", start)]
    if data["present"]:
        tree["row"] = [{"id": 1}, {"id": 2}]
        expected += [("row", start), ("id", start + 1)] * 2
    actual = []
    parser.getKeyRecursively(tree, actual, start)
    equal(actual, expected)


def test_values(root, data):
    leaves = [data["token"], data["number"], data["present"], None, ""]
    tree = {"top": [leaves[:2], {"more": leaves[2:]}], "empty": []}
    equal(list(parser.getValuesRecursively(tree)), leaves)


def test_lookup(root, data):
    values = list(range(data["size"]))
    tree = {"branches": [{"label": value} for value in values], "other": data["token"]}
    actual = ["existing"]
    key = "label" if data["present"] else "missing"
    parser.getValsFromKey(tree, key, actual)
    equal(actual, ["existing"] + (values if data["present"] else []))


def test_read(root, data):
    original = "\n".join(["label: " + data["token"]] * data["size"])
    newline = "\r\n" if data["present"] else "\n"
    path = root / "read.yaml"
    path.write_bytes(original.replace("\n", newline).encode("ascii"))
    equal(parser.readYAMLAsStr(path), original)


def test_comments(root, data):
    before = ["---", ""][:data["size"] % 3]
    comments = [" " * data["indent"] + "# " + data["token"]]
    if data["present"]:
        comments += ["  # second"]
    content = "\n".join([*before, *comments, "label: sample", "# later", ""])
    path = root / "comments.yaml"
    path.write_text(content, encoding="ascii")
    equal(parser.count_initial_comment_line(path), len(before) + len(comments))


def test_paths(root, data):
    tail = f'.{data["token"]}[{data["number"]}]'
    lead = f'[{data["number"]}]'
    if data["present"]:
        lead = "/" + lead
    equal(parser.update_json_paths([lead + tail, lead, tail]), [tail, tail])


def test_merge(root, data):
    token = data["token"]
    first = {"label": token}
    second = {"label": "second", "size": data["size"]}
    documents = [first, None, [second] if data["present"] else second]
    suffix = constants.DOT_SYMBOL + constants.YAML_DOC_KW + "1"
    equal(parser.getSingleDict4MultiDocs(documents),
          {"label": token, "label" + suffix: "second", "size": data["size"]})


def check_directory(root, data, method, wanted):
    suffixes = [".yaml", ".yml", ".sh", ".txt", ".YAML", ""]
    index = data["number"] % len(suffixes)
    selected = suffixes[index:] + suffixes[:index]
    entries = selected[:data["size"]]
    expected = set()
    for position, suffix in enumerate(entries):
        folder = root / ("nested" if position % 2 else "top")
        folder.mkdir(exist_ok=True)
        filename = folder / (data["token"] + str(position) + suffix)
        filename.touch()
        if suffix in wanted:
            expected.add(filename.relative_to(root).as_posix())
    actual = {Path(path).relative_to(root).as_posix() for path in method(root)}
    equal(sorted(actual), sorted(expected))


def test_yaml_files(root, data):
    check_directory(root, data, graphtaint.getYAMLFiles, {".yaml", ".yml"})


def test_shell_files(root, data):
    check_directory(root, data, graphtaint.getSHFiles, {".sh"})


TARGETS = {
    "parser.keyMiner": test_key_miner,
    "parser.getKeyRecursively": test_depth,
    "parser.getValuesRecursively": test_values,
    "parser.getValsFromKey": test_lookup,
    "parser.readYAMLAsStr": test_read,
    "parser.count_initial_comment_line": test_comments,
    "parser.update_json_paths": test_paths,
    "parser.getSingleDict4MultiDocs": test_merge,
    "graphtaint.getYAMLFiles": test_yaml_files,
    "graphtaint.getSHFiles": test_shell_files,
}


def generate(seed, count):
    rng = Random(seed)
    for index in range(count):
        yield {
            "token": rng.choice(("blue", "north-7", "quarter_2", "label", "z" * 40)),
            "number": rng.randrange(1000),
            "size": rng.randrange(7),
            "present": rng.choice((True, False)),
            "indent": (0, 1, 2, 4)[index % 4],
        }


def run(seed, count, output):
    output.mkdir(parents=True, exist_ok=True)
    failures = []
    totals = Counter()
    inputs = list(generate(seed, count))
    with capture(output / "forensics.jsonl", seed=seed) as journal:
        for (name, check), (index, data) in product(TARGETS.items(), enumerate(inputs)):
            case = f"{name}/{index:03d}"
            journal.record("case_started", case=case, input_sha256=digest(data))
            with case_scope(case), TemporaryDirectory(prefix="slikube-sqa-") as temporary:
                try:
                    check(Path(temporary), data)
                except Exception as error:
                    outcome = "assertion" if isinstance(error, AssertionError) else "exception"
                    failures.append({
                        "case": case, "input": data, "outcome": outcome,
                        "error_type": type(error).__name__,
                        "detail": str(error) if outcome == "assertion" else "",
                    })
                else:
                    outcome = "passed"
            totals[name, outcome] += 1
            journal.record("case_finished", case=case, outcome=outcome)

    methods = {
        name: {outcome: totals[name, outcome] for outcome in ("passed", "assertion", "exception")}
        for name in TARGETS
    }
    summary = {
        "seed": seed, "cases_per_method": count, "total": len(TARGETS) * count,
        "python": python_version(), "methods": methods, "failures": failures,
    }
    (output / "fuzz-results.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"TraceLedger fuzz | Python {summary['python']} | seed {seed} | {summary['total']} cases")
    for name, counts in methods.items():
        print(f"{name:<37} {counts['passed']:>3} passed  "
              f"{counts['assertion']:>3} mismatches  {counts['exception']:>3} exceptions")
    print(f"Total failures: {len(failures)}")
    return bool(failures)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--seed", type=int, default=DEFAULT_SEED)
    cli.add_argument("--cases", type=int, default=DEFAULT_CASES, help="cases per method")
    cli.add_argument("--output", type=Path, default=Path("sqa-output"))
    args = cli.parse_args()
    if not 1 <= args.cases <= 10_000:
        cli.error("--cases must be between 1 and 10000")
    raise SystemExit(run(args.seed, args.cases, args.output))
