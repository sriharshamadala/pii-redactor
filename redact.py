"""PDF PII Redactor — Detects and redacts PII from PDF files using Microsoft Presidio."""

import argparse
import sys
from pathlib import Path

import fitz  # PyMuPDF
from pdfminer.high_level import extract_pages
from pdfminer.layout import LTChar, LTTextContainer, LTTextLine
from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern

# All entity types this script can detect and redact.
ENTITIES = [
    ("PERSON",              "Person names"),
    ("EMAIL_ADDRESS",       "Email addresses"),
    ("PHONE_NUMBER",        "Phone numbers"),
    ("US_SSN",              "US Social Security Numbers"),
    ("CREDIT_CARD",         "Credit card numbers"),
    ("ADDRESS",             "US street addresses (custom recognizer)"),
    ("DATE_TIME",           "Dates and times"),
    ("URL",                 "URLs"),
    ("IP_ADDRESS",          "IP addresses"),
    ("LOCATION",            "Locations (cities, countries, landmarks)"),
    ("ORGANIZATION",        "Organization names"),
    ("US_BANK_NUMBER",      "US bank account numbers"),
    ("US_DRIVER_LICENSE",   "US driver's license numbers"),
    ("US_PASSPORT",         "US passport numbers"),
    ("US_ITIN",             "US Individual Taxpayer Identification Numbers"),
    ("IBAN_CODE",           "IBAN bank codes"),
    ("CRYPTO",              "Cryptocurrency wallet addresses"),
    ("MEDICAL_LICENSE",     "Medical license numbers"),
    ("NRP",                 "Nationality, religion, or political group"),
]

ENTITY_NAMES = {name for name, _ in ENTITIES}


def extract_text_with_positions(pdf_path):
    """Extract text and character-level bounding boxes from each page using pdfminer.

    Builds a mapping from text offset to LTChar, accounting for characters
    like newlines that appear in get_text() but have no corresponding LTChar.
    """
    pages_data = []
    for page_num, page_layout in enumerate(extract_pages(pdf_path)):
        for text_container in page_layout:
            if not isinstance(text_container, LTTextContainer):
                continue

            text = text_container.get_text()
            if text.isspace():
                continue

            # Collect all LTChar objects in order
            lt_chars = []
            for text_line in filter(lambda t: isinstance(t, LTTextLine), text_container):
                for character in filter(lambda t: isinstance(t, LTChar), text_line):
                    lt_chars.append(character)

            # Map each text offset to its LTChar (if one exists).
            # get_text() includes newlines and other non-rendered chars that
            # have no LTChar, so we align by matching character values.
            char_map = {}
            char_idx = 0
            for text_idx, ch in enumerate(text):
                if char_idx < len(lt_chars) and lt_chars[char_idx].get_text() == ch:
                    char_map[text_idx] = lt_chars[char_idx]
                    char_idx += 1

            pages_data.append({
                "page_num": page_num,
                "text": text,
                "char_map": char_map,
            })
    return pages_data


def analyze_pii(analyzer, text, entities=None):
    """Run Presidio analyzer on text, return recognized PII entities.

    Also analyzes a title-cased version of the text so that all-caps names
    (common in financial documents) are recognized by spaCy's NER model.
    Offsets are preserved since title-casing doesn't change string length.
    """
    results = analyzer.analyze(text=text, language="en", entities=entities or None)

    title_text = text.title()
    if title_text != text:
        title_results = analyzer.analyze(text=title_text, language="en", entities=entities or None)
        # Merge, preferring higher scores for overlapping spans
        existing = {(r.start, r.end): r for r in results}
        for r in title_results:
            key = (r.start, r.end)
            if key not in existing or r.score > existing[key].score:
                existing[key] = r
        results = list(existing.values())

    return results


def combine_bboxes(bbox_a, bbox_b):
    """Combine two bounding boxes into one that covers both."""
    return (
        min(bbox_a[0], bbox_b[0]),
        min(bbox_a[1], bbox_b[1]),
        max(bbox_a[2], bbox_b[2]),
        max(bbox_a[3], bbox_b[3]),
    )


def map_pii_to_bounding_boxes(char_map, analyzer_results):
    """Map PII results to bounding boxes using the text-offset-to-LTChar mapping."""
    bounding_boxes = []
    for result in analyzer_results:
        chars = [char_map[i] for i in range(result.start, result.end) if i in char_map]
        if not chars:
            continue
        bbox = chars[0].bbox
        for char in chars[1:]:
            bbox = combine_bboxes(bbox, char.bbox)
        bounding_boxes.append({
            "bbox": bbox,
            "entity_type": result.entity_type,
            "score": result.score,
        })
    return bounding_boxes


def redact_pdf(input_path, output_path, bboxes_by_page):
    """Apply redaction annotations to the PDF and save."""
    doc = fitz.open(input_path)

    for page_num, bboxes in bboxes_by_page.items():
        if page_num >= len(doc):
            continue
        page = doc[page_num]
        page_height = page.rect.height

        for entry in bboxes:
            # pdfminer uses bottom-left origin; PyMuPDF uses top-left origin
            x0, y0_pdf, x1, y1_pdf = entry["bbox"]
            rect = fitz.Rect(x0, page_height - y1_pdf, x1, page_height - y0_pdf)
            page.add_redact_annot(rect, fill=(0, 0, 0))

        page.apply_redactions()

    doc.save(output_path)
    doc.close()


def main():
    entity_list = "\n".join(f"  {name:<22}{desc}" for name, desc in ENTITIES)
    parser = argparse.ArgumentParser(
        description="Redact PII from a PDF file.",
        epilog=f"Detected entity types:\n{entity_list}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("input", help="Path to the input PDF file")
    parser.add_argument(
        "-o", "--output", help="Path for the redacted output PDF (default: <input>_redacted.pdf)"
    )
    parser.add_argument(
        "--exclude",
        metavar="TYPES",
        help="Comma-separated entity types to skip (e.g. DATE_TIME,LOCATION)",
    )
    args = parser.parse_args()

    excluded = set()
    if args.exclude:
        for e in args.exclude.split(","):
            name = e.strip().upper()
            if name not in ENTITY_NAMES:
                print(f"Warning: unknown entity type '{name}'", file=sys.stderr)
            else:
                excluded.add(name)

    active_entities = [name for name, _ in ENTITIES if name not in excluded] if excluded else None

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: File not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    if args.output:
        output_path = Path(args.output)
    else:
        output_path = input_path.with_stem(input_path.stem + "_redacted")

    print(f"Analyzing {input_path} for PII...")
    analyzer = AnalyzerEngine()

    # Presidio doesn't detect full US addresses out of the box.
    # Add a custom recognizer for common US address patterns.
    address_recognizer = PatternRecognizer(
        supported_entity="ADDRESS",
        patterns=[
            # Full address with commas: 123 Main St, Springfield, IL 62704
            Pattern(
                "US_ADDRESS_FULL",
                r"\d{1,5}\s+[\w\s\.]+,\s*[\w\s]+,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?",
                0.7,
            ),
            # Street line only: 2806 194TH PL SE  (house number + street + suffix/directional)
            Pattern(
                "US_STREET",
                r"\b\d{1,5}\s+(?:[A-Z0-9]+\s+){1,5}(?:ST|AVE|DR|RD|BLVD|LN|CT|PL|WAY|PKWY|HWY|SE|NE|NW|SW|APT|STE)\b",
                0.6,
            ),
        ],
    )
    analyzer.registry.add_recognizer(address_recognizer)

    pages_data = extract_text_with_positions(str(input_path))
    bboxes_by_page = {}

    for block in pages_data:
        results = analyze_pii(analyzer, block["text"], active_entities)
        if not results:
            continue
        bboxes = map_pii_to_bounding_boxes(block["char_map"], results)
        if bboxes:
            bboxes_by_page.setdefault(block["page_num"], []).extend(bboxes)

    total = sum(len(b) for b in bboxes_by_page.values())
    if total == 0:
        print("No PII detected.")
        sys.exit(0)

    print(f"Found {total} PII entities across {len(bboxes_by_page)} page(s). Redacting...")
    redact_pdf(str(input_path), str(output_path), bboxes_by_page)
    print(f"Redacted PDF saved to: {output_path}")


if __name__ == "__main__":
    main()
