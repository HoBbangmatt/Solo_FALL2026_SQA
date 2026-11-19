# TraceLedger SQA Report

- Team name — TraceLedger
- Team member — Matthew Hwang
- Course — COMP 5710/6710, Fall 2026

## Fuzzing

[Describe what `fuzz.py` tests and how it generates inputs for the 10 methods.]

- Fuzz cases run — [count from your run]
- Passed and failed — [counts from your run]
- Bugs found — [describe any bugs you observed, what inputs exposed them, and what happened after a fix or rerun. If your run found none, record that.]

[Local fuzzing log](evidence/local/fuzz.log)

## Forensics

[Explain what the 10 instrumented methods record, how the case IDs connect the journal to the fuzzing results, and what the verification command reported.]

[Forensic verification log](evidence/local/forensics.log) · [Local run screenshot](evidence/local-run.png)

## Continuous integration

[Describe when the workflow runs, which checks it runs, and the result of your GitHub Actions run.]

[GitHub Actions screenshot](evidence/github-actions.png)

## Lessons learned

[Give one or two specific examples of what you learned from running, reading, or debugging the checks.]
