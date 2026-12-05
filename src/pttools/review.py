"""Fila de revisão no notebook, antes de qualquer envio ao Notion.

O arquivo `.sync/review.json` fica na cópia local do engagement. O dreno não
o sobrescreve. A decisão só vale para o hash do achado naquele momento: se o
Kali alterar o conteúdo, o item volta a `rascunho`.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Dict, Optional

from .models import Finding, now_iso

DECISIONS = ("rascunho", "revisado", "publicado", "descartado")

SECRET_RE = re.compile(
    r"(?i)(?:(?:^|[\s\"'=])(?:-p|--password|--pass)\b|"
    r"--hashes\b|\bntlm:|\bsecret_[A-Za-z0-9]|"
    r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*)"
)


def command_has_secret(text: str) -> bool:
    return bool(text and SECRET_RE.search(text))


def _atomic_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class ReviewStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.path = self.root / ".sync" / "review.json"

    def load(self) -> Dict[str, dict]:
        if not self.path.is_file():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}

    def describe(self, finding: Finding) -> dict:
        rec = self.load().get(finding.id) or {}
        current = finding.content_hash()
        saved = rec.get("decision") or ""
        stale = bool(saved) and rec.get("hash") != current
        decision = "rascunho" if (not saved or stale) else saved
        if decision not in DECISIONS:
            decision = "rascunho"
        return {
            "decision": decision,
            "stale": stale,
            "saved": saved,
            "hash": current,
            "updated_at": rec.get("updated_at", ""),
            "note": rec.get("note", ""),
        }

    def effective(self, finding: Finding) -> str:
        return self.describe(finding)["decision"]

    def set(self, finding: Finding, decision: str, note: Optional[str] = None) -> dict:
        if decision not in DECISIONS:
            raise ValueError(f"decisão inválida: {decision}")
        data = self.load()
        prev = data.get(finding.id) or {}
        data[finding.id] = {
            "decision": decision,
            "hash": finding.content_hash(),
            "updated_at": now_iso(),
            "note": prev.get("note", "") if note is None else note,
        }
        _atomic_json(self.path, data)
        return self.describe(finding)


def publishable(findings, reviews: ReviewStore):
    """Achados cuja decisão vigente é publicar."""
    return [f for f in findings if reviews.effective(f) == "publicado"]
