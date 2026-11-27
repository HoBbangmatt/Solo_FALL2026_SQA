# TraceLedger SQA project report

- **Team:** TraceLedger
- **Member:** Matthew Hwang
- **Course:** COMP 5710/6710, Fall 2026
- **Project:** Slikube / KubeSec

## What changed

I focused on the part of Slikube that walks YAML data and discovers local files. That made it possible to test real project code using small synthetic inputs, temporary directories, and expected results that I could calculate independently. A shared case ID connects each fuzz check to the corresponding calls in the forensic journal.

## 1. Automated fuzzing

`fuzz.py` generates seeded variations of small nested dictionaries and lists, YAML header comments, document paths, document collections, and temporary file trees. The default seed is `47106710`. It executes every generated case against a check for each of the ten selected methods. The checks detect incorrect return values, incorrect changes to a caller-provided list, and unexpected exceptions. The runner records failures with their case ID and synthetic input parameters. Any failure produces exit code 1.

| Instrumented and fuzzed method | Behavior checked |
| --- | --- |
| `parser.keyMiner` | First matching path or an absent value |
| `parser.getKeyRecursively` | Stable depth across sibling keys and multiple list entries |
| `parser.getValuesRecursively` | Leaf order through nested dictionaries and lists |
| `parser.getValsFromKey` | Matching values appended without disturbing existing entries |
| `parser.readYAMLAsStr` | Text round-trip for LF and CRLF input, including empty files |
| `parser.count_initial_comment_line` | Leading comments with optional indentation and document markers |
| `parser.update_json_paths` | Document prefix removal with later path components intact |
| `parser.getSingleDict4MultiDocs` | Keys retained from two documents with a duplicate key |
| `graphtaint.getYAMLFiles` | Recursive selection of `.yaml` and `.yml` files |
| `graphtaint.getSHFiles` | Recursive selection of `.sh` files |

### Bugs found

| Bug | Baseline evidence | Fix | Retest |
| --- | --- | --- | --- |
| TL-01. Sibling keys inherited a deeper level | 96 of 96 baseline cases failed. For example, in a dictionary with `alpha.child` and a top-level `omega`, the baseline returned the child depth for `omega`. | Compute `depth_ + 1` at each recursive call so the enclosing depth stays fixed during iteration. | 96 of 96 passed. |
| TL-02. Indented leading comments were missed | 82 of 96 baseline cases failed. A leading line such as `  # note` ended the header scan before it counted the comment. | Ignore leading whitespace when recognizing a comment line. | 96 of 96 passed. |

The baseline ran the same fuzz harness against the supplied versions of `parser.py`, `graphtaint.py`, and `constants.py` before applying either fix. The same seed produced **178 mismatches and zero exceptions before the fixes** and **zero mismatches and zero exceptions afterward**. To repeat the comparison, copy `fuzz.py` and `forensics.py` beside the three original modules from the course ZIP and run `python fuzz.py --seed 47106710 --cases 96` there.

## 2. Software forensics

The ten existing methods use the `@audited` decorator. Within an active capture, the decorator writes paired call events with a method name, case ID, parent call, UTC time, elapsed time, and outcome. It records exception types and re-raises the original exception. For the generator, it traces actual iteration while preserving lazy consumption. The journal omits raw method arguments, return values, file paths, and exception messages. The fuzzer records a SHA-256 digest of its synthetic case parameters separately in each case-start event.

Each JSONL entry includes the previous entry's SHA-256 digest. The receipt stores the final digest and record count. A reviewer who retains the original receipt can detect edits, deletions, or reordering. Someone who can replace both files can regenerate a matching pair, so the receipt should be retained with the original run artifacts.

On the default run the verifier matched **2,782 call spans** and **960 cases** across all ten methods, with **7,486 verified journal records**. Changing record 2 in a temporary copy caused the verifier to reject that record.

## 3. Continuous integration

The [GitHub Actions workflow](.github/workflows/python.build.yml) runs on pushes, pull requests, and manual dispatch. It installs the dependencies and runs `sqa_check.py` on Python 3.11 and 3.12. The workflow uploads its evidence directory even if a check fails.

I ran the workflow command in the VS Code PowerShell terminal on Windows with Python 3.13.1. All five stages passed. The GitHub Actions jobs are configured for Python 3.11 and 3.12. A hosted execution and screenshot are pending the repository upload.

### Coverage and mutation checks

My Windows run passed 23 parser tests and 960 generated cases with zero failures. The branch-enabled coverage report for the four measured modules showed 67% combined statement and branch coverage. Many functions in the graph module are outside the ten selected methods.

Two mutation checks changed a temporary copy of the parser one statement at a time. The depth mutation triggered 12 assertions in its target check, and the indented-comment mutation triggered 11. Both changes were detected. The script also changed a temporary journal record and verified that the original receipt could still be used to reject the altered journal.

| Evidence | File |
| --- | --- |
| Windows setup and parser tests | [Local setup screenshot](evidence/local-setup-and-tests.png) |
| Fuzzing, forensics, coverage, mutations, and final status | [Local results screenshot](evidence/local-results.png) |
| Full Windows test execution | [VS Code terminal log](evidence/my-run-session.log) |

## 4. Lessons learned

- A test that checks only for exceptions can miss incorrect results. The depth bug returned a normal-looking list, and an independent expected result exposed the error.
- A fixed seed makes a retest comparable. A second seed adds variety, while the input generator still limits the range of behaviors covered.
- A forensic log needs enough detail to reconstruct what happened. Case IDs and parent spans provide that detail without copying YAML values or paths into the evidence.
- Running the same verification command locally and in CI makes failures easier to reproduce and leaves useful logs even when one stage fails.
- A mutation check showed whether the assertions caught the same behavior when a defect was deliberately reintroduced. The coverage report showed where the tests went, and the mutation results showed what they caught.
