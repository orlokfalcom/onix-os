#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "${ROOT}/onix-disk-creator.pyz" ]; then
    exec python3 "${ROOT}/onix-disk-creator.pyz" --source "${ROOT}" "$@"
else
    exec python3 "${ROOT}/onix-disk-creator/onix_disk_creator.py" --source "${ROOT}" "$@"
fi
