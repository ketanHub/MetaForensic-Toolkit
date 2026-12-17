# Contributing

## Development setup

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements-dev.txt

Install ExifTool separately for deep metadata tests:

    sudo apt-get install libimage-exiftool-perl

## Before opening a pull request

    python -m compileall -q main.py app.py modules tests
    ruff check main.py app.py modules tests
    python -m pytest -q
    pip-audit

Add regression tests for parser failures, malformed metadata, unusual
filenames, evidence-integrity behavior, and false-positive risk. Never add
real case evidence, private reports, credentials, virtual environments, or
compiled artifacts to the repository.

## Design constraints

- Never mutate evidence files during analysis.
- Do not treat missing metadata as proof of manipulation.
- Keep timezone uncertainty explicit.
- Keep output HTML-escaped and dashboard routes CSRF-protected.
- Add new heuristics with a documented limitation and a test for a benign case.
- Avoid network lookups during evidence examination unless explicitly enabled
  and approved by the examiner.
