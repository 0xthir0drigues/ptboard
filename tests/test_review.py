"""Fila de revisão do fork ptboard. Não precisa de fcntl."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from pttools.models import Finding  # noqa: E402
from pttools.pdfexport import build_pdf  # noqa: E402
from pttools.review import ReviewStore, publishable  # noqa: E402


def _finding(title="LDAP signing", command="nxc smb 10.0.0.10"):
    return Finding(
        id="F-0001", track="interno-ad", title=title, severity="Alta",
        command=command,
    )


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.reviews = ReviewStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_review_is_draft(self):
        finding = _finding()
        self.assertEqual(self.reviews.effective(finding), "rascunho")
        self.assertEqual(publishable([finding], self.reviews), [])

    def test_publish_then_edit_returns_to_draft(self):
        finding = _finding()
        self.reviews.set(finding, "publicado")
        self.assertEqual(publishable([finding], self.reviews), [finding])
        finding.title = "título novo"
        self.assertTrue(self.reviews.describe(finding)["stale"])
        self.assertEqual(self.reviews.effective(finding), "rascunho")
        self.assertEqual(publishable([finding], self.reviews), [])

    def test_discard_is_not_publishable(self):
        finding = _finding()
        self.reviews.set(finding, "descartado")
        self.assertEqual(self.reviews.effective(finding), "descartado")
        self.assertEqual(publishable([finding], self.reviews), [])

    def test_pdf_contains_title_and_accent(self):
        data = build_pdf("MODELO — 2026-12", "## F-0001 — Kerberoasting\n\n**Descrição.**\nAção no domínio.")
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertIn(b"Kerberoasting", data)
        self.assertIn("Ação".encode("cp1252"), data)

    def test_invalid_decision(self):
        with self.assertRaises(ValueError):
            self.reviews.set(_finding(), "enviar")
