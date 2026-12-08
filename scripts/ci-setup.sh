#!/usr/bin/env bash
# System packages the extraction tests need (OCR and office documents). Run by the shared python-tests workflow before uv sync.
# A slow archive mirror once held this step for 48 minutes: retry each download, time out a stalled one, and cap the step,
# so a stall fails the job instead of holding the tests check (and a release run) for hours.
set -euo pipefail
APT=(-o Acquire::Retries=3 -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60)
sudo timeout 5m apt-get "${APT[@]}" update
sudo timeout 20m apt-get "${APT[@]}" install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng libreoffice
