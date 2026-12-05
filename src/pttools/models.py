"""Schemas do estado do pentest.

Os campos de Finding espelham o formato de relatório padrão (PTES):
Severidade, CVSS v4.0, CWE, MITRE ATT&CK, Descrição, Evidência, Impacto,
Recomendação e Referências.

Implementado com dataclasses da stdlib (sem pydantic) para que a instalação
em um Kali novo não dependa de alcançar o PyPI.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import List, Optional

# ---------------------------------------------------------------------------
# Vocabulários controlados
# ---------------------------------------------------------------------------

SEVERITIES = ["Crítica", "Alta", "Média", "Baixa", "Informativa"]

# severidade -> rótulo curto para contadores e ordenação (Crítica primeiro)
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}

FINDING_STATUS = ["hipótese", "em análise", "confirmado", "falso-positivo", "corrigido"]

TODO_STATUS = ["aberto", "em andamento", "concluído", "descartado"]

TRACKS = ["interno-ad", "web-apis"]

# Status do engagement — espelha o fluxo da database "Pentests" no Notion.
ENGAGEMENT_STATUS = ["Planejamento", "Em execução", "Relatório", "Concluído"]

# Versão do engagement.json. Sobe quando o formato deixar de ser lido por esta cópia.
SCHEMA_VERSION = 1

_CWE_RE = re.compile(r"^CWE-\d+$")
_CVSS4_RE = re.compile(
    r"^CVSS:4\.0"
    r"/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]"
    r"/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]"
    r"(/[A-Z]+:[A-Za-z]+)*$"
)


def now_iso() -> str:
    """Timestamp ISO-8601 no fuso horário local do sistema."""
    return datetime.now(timezone.utc).astimezone().replace(microsecond=0).isoformat()


class ValidationError(ValueError):
    """Erro de validação de schema com mensagem orientada ao operador."""


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValidationError(msg)


def _norm_mitre(items: List[str]) -> List[str]:
    """Normaliza técnicas MITRE: aceita 'T1557.001' ou 'TA0006/T1557.001'."""
    out = []
    for raw in items:
        v = raw.strip()
        if not v:
            continue
        out.append(v)
    return out


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    id: str
    track: str
    title: str
    severity: str
    status: str = "hipótese"
    cvss_v4: str = ""
    cwe: str = ""
    mitre: List[str] = field(default_factory=list)
    host: str = ""                 # ex.: 10.0.0.10:636
    test_step: str = ""            # Etapa do Teste
    affected_points: List[str] = field(default_factory=list)  # Pontos Afetados
    command: str = ""              # Comando usado
    description: str = ""
    evidence_ref: str = ""         # caminho relativo em artifacts/
    impact: str = ""
    recommendation: str = ""
    references: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    def validate(self) -> "Finding":
        _require(bool(self.id), "finding.id vazio")
        _require(self.track in TRACKS, f"track inválida: {self.track!r} (use {TRACKS})")
        _require(bool(self.title.strip()), "finding.title vazio")
        _require(self.severity in SEVERITIES,
                 f"severidade inválida: {self.severity!r} (use {SEVERITIES})")
        _require(self.status in FINDING_STATUS,
                 f"status inválido: {self.status!r} (use {FINDING_STATUS})")
        if self.cvss_v4:
            _require(bool(_CVSS4_RE.match(self.cvss_v4)),
                     "cvss_v4 inválido: informe o vetor CVSS 4.0 completo "
                     "(AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA)")
        if self.cwe:
            _require(bool(_CWE_RE.match(self.cwe)),
                     "cwe deve ter o formato 'CWE-<número>'")
        self.mitre = _norm_mitre(self.mitre)
        return self

    def touch(self) -> None:
        self.updated_at = now_iso()

    def content_hash(self) -> str:
        """Hash estável do conteúdo sincronizável (ignora timestamps)."""
        import hashlib
        import json
        payload = {k: v for k, v in asdict(self).items()
                   if k not in ("created_at", "updated_at")}
        blob = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def from_dict(d: dict) -> "Finding":
        known = {f for f in Finding.__dataclass_fields__}  # noqa
        return Finding(**{k: v for k, v in d.items() if k in known})


# ---------------------------------------------------------------------------
# Host
# ---------------------------------------------------------------------------

@dataclass
class Host:
    ip: str
    hostname: str = ""
    os: str = ""
    roles: List[str] = field(default_factory=list)   # ex.: ["DC", "MSSQL"]
    notes: str = ""
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    def validate(self) -> "Host":
        _require(bool(self.ip.strip()), "host.ip vazio")
        return self

    def touch(self) -> None:
        self.updated_at = now_iso()

    @staticmethod
    def from_dict(d: dict) -> "Host":
        known = {f for f in Host.__dataclass_fields__}  # noqa
        return Host(**{k: v for k, v in d.items() if k in known})


# ---------------------------------------------------------------------------
# Todo (fato a investigar)
# ---------------------------------------------------------------------------

@dataclass
class Todo:
    id: str
    track: str
    text: str
    status: str = "aberto"
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    def validate(self) -> "Todo":
        _require(bool(self.id), "todo.id vazio")
        _require(self.track in TRACKS, f"track inválida: {self.track!r}")
        _require(bool(self.text.strip()), "todo.text vazio")
        _require(self.status in TODO_STATUS,
                 f"status inválido: {self.status!r} (use {TODO_STATUS})")
        return self

    def touch(self) -> None:
        self.updated_at = now_iso()

    @staticmethod
    def from_dict(d: dict) -> "Todo":
        known = {f for f in Todo.__dataclass_fields__}  # noqa
        return Todo(**{k: v for k, v in d.items() if k in known})


# ---------------------------------------------------------------------------
# Engagement (metadados + snapshot projetado)
# ---------------------------------------------------------------------------

@dataclass
class Engagement:
    coop: str
    ciclo: str                     # ex.: 2026-11
    tracks: List[str] = field(default_factory=lambda: list(TRACKS))
    status: str = "Planejamento"
    scope: List[str] = field(default_factory=list)       # alvos autorizados
    exclusions: List[str] = field(default_factory=list)
    window: str = ""               # janela de testes
    contact: str = ""              # contato de referência
    notion_page_id: str = ""       # preenchido pelo ptsync
    schema: int = SCHEMA_VERSION
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    @property
    def slug(self) -> str:
        return f"{self.coop}-{self.ciclo}"

    @property
    def name(self) -> str:
        return f"{self.coop} — {self.ciclo}"

    def validate(self) -> "Engagement":
        _require(bool(self.coop.strip()), "engagement.coop vazio")
        _require(bool(self.ciclo.strip()), "engagement.ciclo vazio")
        _require(self.status in ENGAGEMENT_STATUS,
                 f"status inválido: {self.status!r} (use {ENGAGEMENT_STATUS})")
        for t in self.tracks:
            _require(t in TRACKS, f"track inválida: {t!r}")
        _require(isinstance(self.schema, int) and 1 <= self.schema <= SCHEMA_VERSION,
                 f"schema {self.schema!r} não é suportado (esta versão lê até {SCHEMA_VERSION})")
        return self

    def touch(self) -> None:
        self.updated_at = now_iso()

    @staticmethod
    def from_dict(d: dict) -> "Engagement":
        known = {f for f in Engagement.__dataclass_fields__}  # noqa
        return Engagement(**{k: v for k, v in d.items() if k in known})
