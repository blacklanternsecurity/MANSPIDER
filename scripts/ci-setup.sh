#!/usr/bin/env bash
# System packages the extraction tests need (OCR and office documents). Run by the shared python-tests workflow before uv sync.
set -euo pipefail
sudo apt-get update
sudo apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng libreoffice
