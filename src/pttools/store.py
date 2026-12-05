"""Persistência append-only (JSONL) e projeção do snapshot (state.json).

Princípio: os arquivos *.jsonl são append-only. A escrita com O_APPEND é
atômica no Linux para linhas pequenas, então os dois agentes (interno-ad e
web-apis) podem gravar concorrentemente sem lock. O state.json é uma projeção
derivada — reconstruível relendo os *.jsonl — e nunca é editado à mão.
"""
from __future__ import annotations

import fcntl
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, List, Optional

from .config import Paths
from .models import (Engagement, Finding, Host, Todo, SEVERITIES,
                     SEVERITY_ORDER, SCHEMA_VERSION, now_iso)


# ---------------------------------------------------------------------------
# Primitivas JSONL
# ---------------------------------------------------------------------------

def append_jsonl(path: Path, obj: dict) -> None:
    """Append atômico de uma linha JSON (O_APPEND)."""
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def read_jsonl(path: Path) -> List[dict]:
    if not path.is_file():
        return []
    out = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            print(f"aviso: {path.name}:{lineno} linha JSONL corrompida ignorada",
                  file=sys.stderr)
            continue
    return out


def _write_text_atomic(path: Path, text: str) -> None:
    """Escrita atômica com tmp único para evitar corrida entre processos."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, str(path))   # troca atômica
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_json(path: Path, obj) -> None:
    """Escrita atômica de JSON com tmp único."""
    _write_text_atomic(path, json.dumps(obj, ensure_ascii=False, indent=2))


def _reduce_latest(records: List[dict], key: str = "id") -> Dict[str, dict]:
    """Colapsa o log append-only: a última versão de cada id vence."""
    latest: Dict[str, dict] = {}
    for rec in records:
        k = rec.get(key)
        if k is None:
            continue
        latest[k] = rec
    return latest


# ---------------------------------------------------------------------------
# Store do engagement
# ---------------------------------------------------------------------------

class Store:
    def __init__(self, paths: Paths):
        self.p = paths

    @contextmanager
    def _id_lock(self):
        """Trava exclusiva: aloca ID e grava como seção crítica atômica."""
        self.p.sync.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.p.sync / "ids.lock"), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # -- engagement -----------------------------------------------------
    def load_engagement(self) -> Engagement:
        if not self.p.engagement.is_file():
            raise SystemExit(f"engagement.json não encontrado em {self.p.root}")
        eng = Engagement.from_dict(
            json.loads(self.p.engagement.read_text(encoding="utf-8")))
        if not isinstance(eng.schema, int) or eng.schema < 1 or eng.schema > SCHEMA_VERSION:
            raise SystemExit(
                f"engagement.json usa schema {eng.schema!r}; este pttools lê até "
                f"{SCHEMA_VERSION}. Atualize o pttools antes de continuar."
            )
        return eng

    def save_engagement(self, eng: Engagement) -> None:
        eng.touch()
        _write_json(self.p.engagement, _dc(eng))

    # -- findings -------------------------------------------------------
    def findings(self) -> List[Finding]:
        latest = _reduce_latest(read_jsonl(self.p.findings))
        items = [Finding.from_dict(d) for d in latest.values()]
        items.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.id))
        return items

    def add_finding(self, f: Finding) -> Finding:
        with self._id_lock():
            if not f.id:
                f.id = self.next_finding_id()
            f.validate()
            append_jsonl(self.p.findings, _dc(f))
        self.note_change()
        return f

    def update_finding(self, fid: str, **changes) -> Finding:
        current = {f.id: f for f in self.findings()}
        if fid not in current:
            raise SystemExit(f"finding {fid} inexistente")
        f = current[fid]
        for k, v in changes.items():
            if v is not None and hasattr(f, k):
                setattr(f, k, v)
        f.touch()
        f.validate()
        append_jsonl(self.p.findings, _dc(f))
        self.note_change()
        return f

    def next_finding_id(self) -> str:
        return _next_id("F", [f.id for f in self.findings()])

    # -- hosts ----------------------------------------------------------
    def hosts(self) -> List[Host]:
        latest = _reduce_latest(read_jsonl(self.p.hosts), key="ip")
        items = [Host.from_dict(d) for d in latest.values()]
        items.sort(key=lambda h: _ip_key(h.ip))
        return items

    def upsert_host(self, ip: str, *, hostname: Optional[str] = None,
                    operating_system: Optional[str] = None,
                    roles: Optional[List[str]] = None,
                    notes: Optional[str] = None) -> Host:
        """Cria ou atualiza um host. Campo omitido (None) preserva o valor anterior."""
        current = {h.ip: h for h in self.hosts()}
        if ip in current:
            h = current[ip]
            if hostname is not None:
                h.hostname = hostname
            if operating_system is not None:
                h.os = operating_system
            if roles is not None:
                h.roles = roles
            if notes is not None:
                h.notes = notes
            h.touch()
        else:
            h = Host(ip=ip, hostname=hostname or "", os=operating_system or "",
                     roles=list(roles or []), notes=notes or "")
        h.validate()
        append_jsonl(self.p.hosts, _dc(h))
        self.note_change()
        return h

    # -- todos ----------------------------------------------------------
    def todos(self) -> List[Todo]:
        latest = _reduce_latest(read_jsonl(self.p.todo))
        items = [Todo.from_dict(d) for d in latest.values()]
        items.sort(key=lambda t: t.id)
        return items

    def add_todo(self, t: Todo) -> Todo:
        with self._id_lock():
            if not t.id:
                t.id = self.next_todo_id()
            t.validate()
            append_jsonl(self.p.todo, _dc(t))
        self.note_change()
        return t

    def update_todo(self, tid: str, **changes) -> Todo:
        current = {t.id: t for t in self.todos()}
        if tid not in current:
            raise SystemExit(f"todo {tid} inexistente")
        t = current[tid]
        for k, v in changes.items():
            if v is not None and hasattr(t, k):
                setattr(t, k, v)
        t.touch()
        t.validate()
        append_jsonl(self.p.todo, _dc(t))
        self.note_change()
        return t

    def next_todo_id(self) -> str:
        return _next_id("T", [t.id for t in self.todos()])

    # -- snapshot -------------------------------------------------------
    def snapshot(self) -> dict:
        """Projeta state.json a partir dos metadados + logs append-only."""
        eng = self.load_engagement()
        findings = self.findings()
        hosts = self.hosts()
        todos = self.todos()

        by_sev = {s: 0 for s in SEVERITIES}
        for f in findings:
            if f.status in ("confirmado", "corrigido"):
                by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_track = {}
        for f in findings:
            by_track.setdefault(f.track, {"total": 0, "confirmado": 0})
            by_track[f.track]["total"] += 1
            if f.status == "confirmado":
                by_track[f.track]["confirmado"] += 1

        snap = {
            "engagement": _dc(eng),
            "updated_at": now_iso(),
            "counts": {
                "findings_total": len(findings),
                "findings_confirmados": sum(
                    1 for f in findings if f.status == "confirmado"),
                "por_severidade": by_sev,
                "por_trilha": by_track,
                "hosts": len(hosts),
                "todos_abertos": sum(
                    1 for t in todos if t.status in ("aberto", "em andamento")),
            },
            "findings": [_dc(f) for f in findings],
            "hosts": [_dc(h) for h in hosts],
            "todos": [_dc(t) for t in todos],
        }
        _write_json(self.p.state, snap)
        from .report import render_report_md
        _write_text_atomic(self.p.report, render_report_md(snap))
        return snap

    def note_change(self) -> dict:
        """Regenera state.json e relatorio.md e marca pendência de sync.

        save_engagement não chama este método: o ptsync grava notion_page_id
        durante a reconciliação e não pode reabrir a pendência que ele mesmo limpa.
        """
        snap = self.snapshot()
        self.mark_dirty()
        return snap

    # -- controle de sync ----------------------------------------------
    def mark_dirty(self) -> None:
        self.p.sync.mkdir(parents=True, exist_ok=True)
        self.p.dirty.write_text(now_iso(), encoding="utf-8")

    def clear_dirty(self) -> None:
        if self.p.dirty.exists():
            self.p.dirty.unlink()

    def is_dirty(self) -> bool:
        return self.p.dirty.exists()

    def dirty_mtime(self):
        try:
            return self.p.dirty.stat().st_mtime_ns
        except FileNotFoundError:
            return None

    def load_notion_map(self) -> Dict[str, str]:
        if self.p.notion_map.is_file():
            return json.loads(self.p.notion_map.read_text(encoding="utf-8"))
        return {}

    def save_notion_map(self, m: Dict[str, str]) -> None:
        self.p.sync.mkdir(parents=True, exist_ok=True)
        _write_json(self.p.notion_map, m)

    def journal(self, op: str, detail: dict) -> None:
        self.p.sync.mkdir(parents=True, exist_ok=True)
        append_jsonl(self.p.journal,
                     {"ts": now_iso(), "op": op, "detail": detail})


# ---------------------------------------------------------------------------
# Auxiliares
# ---------------------------------------------------------------------------

def _dc(obj) -> dict:
    from dataclasses import asdict, is_dataclass
    return asdict(obj) if is_dataclass(obj) else dict(obj)


def _next_id(prefix: str, existing: List[str]) -> str:
    nums = []
    for e in existing:
        if e and e.startswith(prefix + "-"):
            try:
                nums.append(int(e.split("-", 1)[1]))
            except ValueError:
                pass
    nxt = (max(nums) + 1) if nums else 1
    return f"{prefix}-{nxt:04d}"


def _ip_key(ip: str):
    base = ip.split(":", 1)[0]
    parts = base.split(".")
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return (999, base)
