# PDF PII Redactor

A CLI tool that detects and redacts Personally Identifiable Information (PII) from PDF files using [Microsoft Presidio](https://microsoft.github.io/presidio/). Redacted regions are replaced with black boxes and the underlying text is removed.

## Detected PII Types

Names, email addresses, phone numbers, credit card numbers, US SSNs, locations, organizations, dates, and all other [default Presidio entity types](https://microsoft.github.io/presidio/supported_entities/).

## Setup

Requires Python 3.13 (3.14 has compatibility issues with spaCy).

```bash
/opt/homebrew/bin/python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m spacy download en_core_web_lg
```

## Usage

```bash
source .venv/bin/activate

# Output defaults to <input>_redacted.pdf
python redact.py input.pdf

# Custom output path
python redact.py input.pdf -o output.pdf
```
