#!/usr/bin/env bash
# Build the PDF: Chrome prints the HTML, then page numbers are stamped on.
set -euo pipefail
cd "$(dirname "$0")"
google-chrome --headless=new --no-pdf-header-footer --print-to-pdf=raw.pdf "file://$PWD/fhe-from-the-ground-up.html" 2>/dev/null
python3 number_pages.py raw.pdf fhe-from-the-ground-up.pdf
rm raw.pdf
