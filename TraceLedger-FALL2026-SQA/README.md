# TraceLedger-FALL2026-SQA

Team TraceLedger  
Matthew Hwang  
COMP 5710/6710, Fall 2026

TraceLedger adds fuzzing and forensics to the instructor-provided Slikube project. A shared case ID connects each generated fuzz input to the calls it produces in a SHA-256-linked journal.

## Run in VS Code on Windows

Open the folder containing `sqa_check.py`. In the PowerShell terminal, run:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-sqa.txt
.\.venv\Scripts\python.exe sqa_check.py --output sqa-output
```

The runner saves test logs, fuzz results, the forensic journal and receipt, coverage, and mutation results. Use `sqa_check.py --verify-only --output sqa-output` with the same Python executable to verify the saved journal. This package includes the fixtures for the 23 parser tests run by the SQA workflow.

## Results

- [Project report](SQA-REPO.md)
- [Windows run log](evidence/my-run-session.log)
- [VS Code setup and parser tests](evidence/local-setup-and-tests.png)
- [VS Code fuzzing and forensic results](evidence/local-results.png)

## GitHub Actions

Place the project contents at the root of the public repository. Keep the workflow at `.github/workflows/python.build.yml`. After pushing, open **Actions → TraceLedger SQA**, capture the completed Python jobs, and save the screenshot as `evidence/github-actions.png`. Link it in the report. Submit the public repository URL on Canvas.

## Upstream

[Slikube / KubeSec](https://github.com/paser-group/KubeSec) by Akond Rahman, Rahul Pandita, and Shazibul Islam Shamim.
