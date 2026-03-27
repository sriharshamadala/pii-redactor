# PDF PII Redactor

A CLI tool that detects and redacts Personally Identifiable Information (PII) from PDF files using [Microsoft Presidio](https://microsoft.github.io/presidio/). Redacted regions are replaced with black boxes and the underlying text is removed.

## Detected PII Types

| Entity Type | Description |
|---|---|
| `PERSON` | Person names |
| `EMAIL_ADDRESS` | Email addresses |
| `PHONE_NUMBER` | Phone numbers |
| `US_SSN` | US Social Security Numbers |
| `CREDIT_CARD` | Credit card numbers |
| `ADDRESS` | US street addresses |
| `DATE_TIME` | Dates and times |
| `URL` | URLs |
| `IP_ADDRESS` | IP addresses |
| `LOCATION` | Locations (cities, countries, landmarks) |
| `ORGANIZATION` | Organization names |
| `US_BANK_NUMBER` | US bank account numbers |
| `US_DRIVER_LICENSE` | US driver's license numbers |
| `US_PASSPORT` | US passport numbers |
| `US_ITIN` | US Individual Taxpayer Identification Numbers |
| `IBAN_CODE` | IBAN bank codes |
| `CRYPTO` | Cryptocurrency wallet addresses |
| `MEDICAL_LICENSE` | Medical license numbers |
| `NRP` | Nationality, religion, or political group |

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

# Skip specific entity types
python redact.py input.pdf --exclude DATE_TIME
python redact.py input.pdf --exclude DATE_TIME,LOCATION

# List all options
python redact.py --help
```
