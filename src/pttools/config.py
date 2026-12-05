"""Resolução de paths do engagement e leitura de segredos.

Layout em disco (por engagement):
    ~/pentest/<coop>-<ciclo>/
        engagement.json      metadados (fonte da verdade dos metadados)
        findings.jsonl        append-only, uma linha por versão de achado
        hosts.jsonl           append-only
        todo.jsonl            append-only
        state.json            projeção (snapshot) — regenerável
        artifacts/            evidências (nxc, ldeep, bloodhound, ...)
        .sync/
            notion_map.json   finding_id/__engagement__ -> notion_page_id
            journal.jsonl     auditoria das operações de sync
            dirty             marcador: há mudanças não sincronizadas

Segredos ficam FORA do repositório, em ~/.config/pt/secrets.env.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Optional


def pt_home() -> Path:
    return Path(os.environ.get("PT_HOME", str(Path.home() / ".config" / "pt")))


def workdir() -> Path:
    return Path(os.environ.get("PT_WORKDIR", str(Path.home() / "pentest")))


def secrets_file() -> Path:
    return Path(os.environ.get("PT_SECRETS", str(pt_home() / "secrets.env")))


def active_pointer() -> Path:
    return pt_home() / "active"


# ---------------------------------------------------------------------------
# Segredos
# ---------------------------------------------------------------------------

def load_secrets() -> Dict[str, str]:
    """Lê ~/.config/pt/secrets.env no formato KEY=VALUE (estilo dotenv).

    Variáveis de ambiente têm precedência sobre o arquivo.
    """
    data: Dict[str, str] = {}
    f = secrets_file()
    if f.is_file():
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            data[key] = val
    # ambiente vence
    for key in list(data) + ["PT_NOTION_TOKEN", "PT_NOTION_PENTESTS_DB",
                             "PT_NOTION_VERSION", "PT_SYNC_GIT_REMOTE"]:
        if key in os.environ:
            data[key] = os.environ[key]
    return data


def secret(key: str, default: str = "") -> str:
    return load_secrets().get(key, default)


# ---------------------------------------------------------------------------
# Resolução do engagement ativo
# ---------------------------------------------------------------------------

def resolve_engagement_root(explicit: Optional[str] = None) -> Path:
    """Ordem: argumento explícito > $PT_ENGAGEMENT > ~/.config/pt/active."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    env = os.environ.get("PT_ENGAGEMENT")
    if env:
        return Path(env).expanduser().resolve()
    ptr = active_pointer()
    if ptr.is_file():
        val = ptr.read_text(encoding="utf-8").strip()
        if val:
            return Path(val).expanduser().resolve()
    raise SystemExit(
        "Nenhum engagement ativo. Rode 'ptstate init ...' ou defina $PT_ENGAGEMENT."
    )


def set_active(root: Path) -> None:
    pt_home().mkdir(parents=True, exist_ok=True)
    active_pointer().write_text(str(root), encoding="utf-8")


class Paths:
    """Conjunto de caminhos derivados da raiz de um engagement."""

    def __init__(self, root: Path):
        self.root = root
        self.engagement = root / "engagement.json"
        self.findings = root / "findings.jsonl"
        self.hosts = root / "hosts.jsonl"
        self.todo = root / "todo.jsonl"
        self.state = root / "state.json"
        self.report = root / "relatorio.md"
        self.artifacts = root / "artifacts"
        self.sync = root / ".sync"
        self.notion_map = self.sync / "notion_map.json"
        self.journal = self.sync / "journal.jsonl"
        self.dirty = self.sync / "dirty"
        self.review = self.sync / "review.json"

    def ensure(self) -> "Paths":
        self.root.mkdir(parents=True, exist_ok=True)
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.sync.mkdir(parents=True, exist_ok=True)
        return self
