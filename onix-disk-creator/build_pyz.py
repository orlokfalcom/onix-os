"""Empacota onix_disk_creator.py no executavel portatil onix-disk-creator.pyz."""

import os
import shutil
import tempfile
import zipapp

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT_PYZ = os.path.join(ROOT, "onix-disk-creator.pyz")


def build() -> str:
    staging = tempfile.mkdtemp(prefix="onix_pyz_stage_")
    try:
        shutil.copy2(
            os.path.join(HERE, "onix_disk_creator.py"),
            os.path.join(staging, "__main__.py"),
        )
        zipapp.create_archive(
            staging,
            target=OUT_PYZ,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )
        if os.name == "posix":
            os.chmod(OUT_PYZ, 0o755)
        return OUT_PYZ
    finally:
        shutil.rmtree(staging, ignore_errors=True)


if __name__ == "__main__":
    out = build()
    print("[OK] Executavel portatil gerado: %s (%d bytes)" % (out, os.path.getsize(out)))
