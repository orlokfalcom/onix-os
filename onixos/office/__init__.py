"""Onix Office Suite - pacote exclusivo de produtividade Zero-Trust do Onix OS."""

from onixos.office.engine import (
    DOC_TEMPLATES,
    DECK_TEMPLATES,
    SHEET_TEMPLATES,
    FormulaEngine,
    OnixCalcSheet,
    OnixSlidesDeck,
    OnixWriterDoc,
    export_docx,
    export_xlsx,
)

__all__ = [
    "DOC_TEMPLATES",
    "SHEET_TEMPLATES",
    "DECK_TEMPLATES",
    "FormulaEngine",
    "OnixWriterDoc",
    "OnixCalcSheet",
    "OnixSlidesDeck",
    "export_docx",
    "export_xlsx",
]
