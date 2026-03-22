"""PDF PII Redactor — Detects and redacts PII from PDF files using Microsoft Presidio."""

import argparse
import sys
from pathlib import Path

import fitz  # PyMuPDF
from pdfminer.high_level import extract_pages
from pdfminer.layout import LTChar, LTTextContainer, LTTextLine
from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern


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


def analyze_pii(analyzer, text):
    """Run Presidio analyzer on text, return recognized PII entities."""
    return analyzer.analyze(text=text, language="en")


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
    parser = argparse.ArgumentParser(description="Redact PII from a PDF file.")
    parser.add_argument("input", help="Path to the input PDF file")
    parser.add_argument(
        "-o", "--output", help="Path for the redacted output PDF (default: <input>_redacted.pdf)"
    )
    args = parser.parse_args()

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
            Pattern(
                "US_ADDRESS",
                r"\d{1,5}\s+[\w\s\.]+,\s*[\w\s]+,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?",
                0.7,
            ),
        ],
    )
    analyzer.registry.add_recognizer(address_recognizer)

    pages_data = extract_text_with_positions(str(input_path))
    bboxes_by_page = {}

    for block in pages_data:
        results = analyze_pii(analyzer, block["text"])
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
