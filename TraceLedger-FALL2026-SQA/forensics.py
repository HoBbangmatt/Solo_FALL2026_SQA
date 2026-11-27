"""Opt-in JSON Lines evidence for local diagnostic runs."""

import argparse
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
from hashlib import sha256
from inspect import isgeneratorfunction
import json
from pathlib import Path
from time import perf_counter_ns

_active = ContextVar("audit_session", default=None)
_case = ContextVar("audit_case", default=None)
_parent = ContextVar("audit_parent", default=None)
GENESIS = "0" * 64


def digest(record):
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return sha256(canonical.encode("utf-8")).hexdigest()


class Journal:
    def __init__(self, stream):
        self.stream = stream
        self.sequence = 0
        self.head = GENESIS

    def record(self, event, **fields):
        self.sequence += 1
        body = {
            "sequence": self.sequence,
            "previous_sha256": self.head,
            "utc": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "event": event,
            **fields,
        }
        self.head = digest(body)
        self.stream.write(json.dumps({**body, "sha256": self.head}) + "\n")
        return self.sequence


@contextmanager
def capture(path, *, seed):
    """Write one journal and a separate receipt for its final digest."""
    receipt = path.with_suffix(".receipt.json")
    receipt.unlink(missing_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        journal = Journal(stream)
        token = _active.set(journal)
        status = "completed"
        try:
            journal.record("run_started", seed=seed)
            yield journal
        except BaseException:
            status = "interrupted"
            raise
        finally:
            _active.reset(token)
            journal.record("run_finished", status=status)
    receipt.write_text(
        json.dumps({"records": journal.sequence, "head": journal.head}, indent=2) + "\n",
        encoding="utf-8",
    )


@contextmanager
def case_scope(case_id):
    token = _case.set(case_id)
    try:
        yield
    finally:
        _case.reset(token)


@contextmanager
def _span(journal, method):
    start = perf_counter_ns()
    parent = _parent.get()
    span = journal.record("call_started", method=method, case=_case.get(), parent=parent)
    token = _parent.set(span)
    outcome = {"status": "returned"}
    try:
        yield
    except BaseException as error:
        outcome = {"status": "error", "error_type": type(error).__name__}
        raise
    finally:
        _parent.reset(token)
        journal.record(
            "call_finished", method=method, case=_case.get(), span=span,
            elapsed_ns=perf_counter_ns() - start, **outcome,
        )


def audited(function):
    """Record call boundaries without serializing arguments or results."""
    method = f"{function.__module__}.{function.__name__}"

    if isgeneratorfunction(function):
        @wraps(function)
        def generator_wrapper(*args, **kwargs):
            journal = _active.get()
            if journal is None:
                yield from function(*args, **kwargs)
            else:
                yield from _record_iteration(journal, method, function(*args, **kwargs))

        return generator_wrapper

    @wraps(function)
    def wrapper(*args, **kwargs):
        journal = _active.get()
        if journal is None:
            return function(*args, **kwargs)
        with _span(journal, method):
            return function(*args, **kwargs)

    return wrapper


def _record_iteration(journal, method, iterator):
    start = perf_counter_ns()
    case = _case.get()
    span = journal.record("call_started", method=method, case=case, parent=_parent.get())
    outcome = {"status": "returned"}
    try:
        while True:
            token = _parent.set(span)
            try:
                value = next(iterator)
            except StopIteration:
                break
            finally:
                _parent.reset(token)
            yield value
    except GeneratorExit:
        outcome = {"status": "closed"}
        iterator.close()
        raise
    except BaseException as error:
        outcome = {"status": "error", "error_type": type(error).__name__}
        raise
    finally:
        journal.record(
            "call_finished", method=method, case=case, span=span,
            elapsed_ns=perf_counter_ns() - start, **outcome,
        )


def verify(path, receipt):
    previous = GENESIS
    count = 0
    with path.open(encoding="utf-8") as stream:
        for count, line in enumerate(stream, 1):
            record = json.loads(line)
            recorded = record.pop("sha256")
            if (record["sequence"] != count or record["previous_sha256"] != previous
                    or digest(record) != recorded):
                raise ValueError(f"journal mismatch at record {count}")
            previous = recorded
    expected = json.loads(receipt.read_text(encoding="utf-8"))
    if count == 0 or expected != {"records": count, "head": previous}:
        raise ValueError("final journal digest or record count differs from the receipt")
    return count, previous


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description="Verify a TraceLedger forensic journal")
    cli.add_argument("journal", type=Path)
    cli.add_argument("receipt", type=Path)
    args = cli.parse_args()
    try:
        count, head = verify(args.journal, args.receipt)
    except (ValueError, OSError, KeyError, TypeError) as error:
        cli.exit(1, f"Verification failed: {error}\n")
    print(f"Verified {count:,} records against receipt SHA-256 {head}")
