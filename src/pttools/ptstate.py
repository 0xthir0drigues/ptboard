"""ptstate — interface de estado do pentest invocada pelos agentes.

Verbos determinísticos para registrar achados, hosts e fatos a investigar.
Cada escrita faz append no log local e marca o engagement como "dirty" para
o ptsync. Com PT_AUTOSYNC=1, dispara um 'ptsync --once' em segundo plano
(não bloqueia a execução do agente).

Exemplos:
    ptstate init --coop CREDIALP --ciclo 2026-11 --tracks interno-ad,web-apis
    ptstate finding add --track interno-ad --sev Alta \
        --title "LDAP channel binding não aplicado" --cwe CWE-287 \
        --mitre T1557.001 --host 10.0.0.10:636 --evidence artifacts/ldeep_cb.txt
    ptstate finding set F-0007 --status confirmado
    ptstate host add 10.0.0.10 --os "Windows Server 2019" --roles DC
    ptstate todo add --track web-apis "Testar SSTI no parâmetro redirect de /login"
    ptstate todo done T-0003
    ptstate snapshot
    ptstate sync --once
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from . import config
from .cvss4 import score_or_none
from .models import (Engagement, Finding, Todo, SEVERITIES,
                     FINDING_STATUS, TODO_STATUS, TRACKS, ENGAGEMENT_STATUS)
from .store import Store


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _store(args) -> Store:
    root = config.resolve_engagement_root(getattr(args, "engagement", None))
    return Store(config.Paths(root))


def _csv(val: str):
    return [x.strip() for x in val.split(",") if x.strip()] if val else []


def _maybe_autosync(root: Path) -> None:
    """Dispara ptsync --once em segundo plano quando PT_AUTOSYNC está ativo."""
    if os.environ.get("PT_AUTOSYNC", "").lower() not in ("1", "true", "yes", "on"):
        return
    try:
        subprocess.Popen(
            [sys.executable, "-m", "pttools.ptsync", "--once",
             "--engagement", str(root)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception:
        pass  # autosync é best-effort; nunca derruba o comando do agente


def _ok(msg: str) -> None:
    print(msg)


_SECRET_RE = re.compile(
    r"(?i)(?:(?:^|[\s\"'=])(?:-p|--password|--pass)\b|"
    r"--hashes\b|\bntlm:|\bsecret_[A-Za-z0-9]|"
    r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*)"
)


def _warn_secret(label: str, text: str) -> None:
    """Avisa, sem bloquear, quando o comando parece carregar credencial."""
    if text and _SECRET_RE.search(text):
        print(
            f"aviso: possível segredo em {label}; o texto vai para o relatório "
            "e para o Notion. Remova senha, hash ou token.",
            file=sys.stderr,
        )


def _wants_json(args) -> bool:
    return bool(getattr(args, "json", False))


def _emit(args, lines, payload) -> None:
    if _wants_json(args):
        print(json.dumps(payload, ensure_ascii=False))
    else:
        for line in lines:
            print(line)


def _finding_payload(f: Finding) -> dict:
    data = asdict(f)
    data["cvss_score"] = score_or_none(f.cvss_v4)
    return data


def _add_json(parser) -> None:
    parser.add_argument("--json", action="store_true", help="saída em JSON")


# ---------------------------------------------------------------------------
# Comandos
# ---------------------------------------------------------------------------

def cmd_init(args):
    tracks = _csv(args.tracks) or list(TRACKS)
    eng = Engagement(
        coop=args.coop, ciclo=args.ciclo, tracks=tracks,
        status=args.status, scope=_csv(args.scope),
        exclusions=_csv(args.exclusions), window=args.window or "",
        contact=args.contact or "",
    ).validate()
    root = config.workdir() / eng.slug
    paths = config.Paths(root)
    regravando = paths.engagement.is_file()
    if regravando and not args.force:
        raise SystemExit(
            f"engagement já existe em {root}. "
            "Use 'ptstate use' para ativá-lo, ou 'ptstate init --force' "
            "para regravar só os metadados (achados, hosts e todos são preservados)."
        )
    paths.ensure()
    store = Store(paths)
    if regravando:
        old = store.load_engagement()
        eng.notion_page_id = old.notion_page_id
        eng.created_at = old.created_at
    store.save_engagement(eng)
    config.set_active(root)
    store.note_change()
    verb = "regravado" if regravando else "criado"
    _emit(
        args,
        [
            f"Engagement '{eng.name}' {verb} em {root}",
            f"Trilhas: {', '.join(tracks)} | Status: {eng.status}",
            "Definido como engagement ativo.",
        ],
        {"name": eng.name, "path": str(root), "status": eng.status,
         "tracks": tracks, "rewritten": regravando},
    )
    _maybe_autosync(root)


def cmd_use(args):
    root = Path(args.path).expanduser().resolve()
    if not (root / "engagement.json").is_file():
        raise SystemExit(f"{root} não contém um engagement (engagement.json ausente)")
    config.set_active(root)
    _ok(f"Engagement ativo: {root}")


def cmd_phase(args):
    store = _store(args)
    eng = store.load_engagement()
    if args.set not in ENGAGEMENT_STATUS:
        raise SystemExit(f"status inválido (use {ENGAGEMENT_STATUS})")
    eng.status = args.set
    store.save_engagement(eng)
    store.note_change()
    _ok(f"Fase do engagement: {eng.status}")
    _maybe_autosync(store.p.root)


def cmd_finding_add(args):
    store = _store(args)
    f = Finding(
        id="", track=args.track, title=args.title, severity=args.sev,
        status=args.status, cvss_v4=args.cvss or "", cwe=args.cwe or "",
        mitre=_csv(args.mitre), host=args.host or "",
        test_step=args.etapa or "", affected_points=_csv(args.pontos),
        command=args.comando or "",
        description=args.description or "", evidence_ref=args.evidence or "",
        impact=args.impact or "", recommendation=args.recommendation or "",
        references=_csv(args.references),
    )
    _warn_secret("--comando", f.command)
    f = store.add_finding(f)
    _emit(args, [f"{f.id}  [{f.severity}/{f.status}]  {f.title}"], _finding_payload(f))
    _maybe_autosync(store.p.root)


def cmd_finding_set(args):
    store = _store(args)
    _warn_secret("--comando", args.comando or "")
    f = store.update_finding(
        args.id, status=args.status, severity=args.sev, title=args.title,
        cvss_v4=args.cvss, cwe=args.cwe, host=args.host,
        description=args.description, impact=args.impact,
        recommendation=args.recommendation, evidence_ref=args.evidence,
        test_step=args.etapa, command=args.comando,
        affected_points=_csv(args.pontos) if args.pontos is not None else None,
        mitre=_csv(args.mitre) if args.mitre is not None else None,
        references=_csv(args.references) if args.references is not None else None,
    )
    _emit(args, [f"{f.id}  [{f.severity}/{f.status}]  {f.title}"], _finding_payload(f))
    _maybe_autosync(store.p.root)


def cmd_finding_list(args):
    store = _store(args)
    findings = store.findings()
    if _wants_json(args):
        print(json.dumps([_finding_payload(f) for f in findings], ensure_ascii=False))
        return
    for f in findings:
        mitre = ",".join(f.mitre)
        print(f"{f.id}  {f.severity:<11} {f.status:<13} {f.track:<11} "
              f"{f.cwe:<10} {mitre:<16} {f.title}")


def cmd_finding_show(args):
    store = _store(args)
    found = [f for f in store.findings() if f.id == args.id]
    if not found:
        raise SystemExit(f"finding {args.id} inexistente")
    f = found[0]
    if _wants_json(args):
        print(json.dumps(_finding_payload(f), ensure_ascii=False, indent=2))
        return
    from .report import render_finding_export
    print(render_finding_export(asdict(f)), end="")


def cmd_host_add(args):
    store = _store(args)
    roles = _csv(args.roles) if args.roles is not None else None
    h = store.upsert_host(
        args.ip,
        hostname=args.hostname,
        operating_system=getattr(args, "os", None),
        roles=roles,
        notes=args.notes,
    )
    _emit(
        args,
        [f"host {h.ip}  {h.hostname}  {h.os}  [{', '.join(h.roles)}]"],
        asdict(h),
    )
    _maybe_autosync(store.p.root)


def cmd_host_list(args):
    store = _store(args)
    hosts = store.hosts()
    if _wants_json(args):
        print(json.dumps([asdict(h) for h in hosts], ensure_ascii=False))
        return
    for h in hosts:
        print(f"{h.ip:<18} {h.hostname:<24} {h.os:<22} {', '.join(h.roles)}")


def cmd_todo_add(args):
    store = _store(args)
    t = Todo(id="", track=args.track, text=args.text)
    t = store.add_todo(t)
    _emit(args, [f"{t.id}  [{t.track}]  {t.text}"], asdict(t))
    _maybe_autosync(store.p.root)


def cmd_todo_done(args):
    store = _store(args)
    t = store.update_todo(args.id, status="concluído")
    _emit(args, [f"{t.id}  concluído"], asdict(t))
    _maybe_autosync(store.p.root)


def cmd_todo_set(args):
    store = _store(args)
    t = store.update_todo(args.id, status=args.status)
    _emit(args, [f"{t.id}  {t.status}"], asdict(t))
    _maybe_autosync(store.p.root)


def cmd_todo_list(args):
    store = _store(args)
    todos = store.todos()
    if _wants_json(args):
        print(json.dumps([asdict(t) for t in todos], ensure_ascii=False))
        return
    for t in todos:
        print(f"{t.id}  {t.status:<12} [{t.track:<11}] {t.text}")


def _print_snapshot(snap: dict) -> None:
    c = snap["counts"]
    sev = c["por_severidade"]
    print(f"Engagement: {snap['engagement']['coop']} — "
          f"{snap['engagement']['ciclo']} ({snap['engagement']['status']})")
    print(f"Achados: {c['findings_total']} "
          f"(confirmados: {c['findings_confirmados']})")
    print("  " + " | ".join(f"{s}: {sev.get(s, 0)}" for s in SEVERITIES))
    print(f"Hosts: {c['hosts']} | A investigar (abertos): {c['todos_abertos']}")
    for track, v in c["por_trilha"].items():
        print(f"  trilha {track}: {v['total']} achados "
              f"({v['confirmado']} confirmados)")


def cmd_snapshot(args):
    store = _store(args)
    snap = store.snapshot()
    if _wants_json(args):
        print(json.dumps(snap, ensure_ascii=False))
        return
    _print_snapshot(snap)


def cmd_export(args):
    """Bloco de achado no formato de redação do relatório."""
    store = _store(args)
    findings = store.findings()
    if args.finding:
        findings = [f for f in findings if f.id == args.finding]
        if not findings:
            raise SystemExit(f"finding {args.finding} inexistente")
    if _wants_json(args):
        payload = [_finding_payload(f) for f in findings]
        print(json.dumps(payload[0] if args.finding else payload,
                         ensure_ascii=False, indent=2))
        return
    from .report import render_finding_export
    print("".join(render_finding_export(asdict(f)) for f in findings), end="")


def cmd_engagements(args):
    """Lista os engagements em PT_WORKDIR e marca o ativo."""
    root = config.workdir()
    active = ""
    ptr = config.active_pointer()
    if ptr.is_file():
        raw = ptr.read_text(encoding="utf-8").strip()
        if raw:
            active = str(Path(raw).expanduser().resolve())
    rows = []
    if root.is_dir():
        for path in sorted(p for p in root.iterdir() if p.is_dir()):
            meta = path / "engagement.json"
            if not meta.is_file():
                continue
            try:
                eng = Engagement.from_dict(
                    json.loads(meta.read_text(encoding="utf-8")))
            except (json.JSONDecodeError, TypeError) as exc:
                print(f"aviso: {meta} ilegível ({exc})", file=sys.stderr)
                continue
            resolved = str(path.resolve())
            rows.append({
                "slug": eng.slug,
                "coop": eng.coop,
                "ciclo": eng.ciclo,
                "status": eng.status,
                "path": resolved,
                "active": resolved == active,
            })
    if _wants_json(args):
        print(json.dumps(rows, ensure_ascii=False))
        return
    if not rows:
        print(f"nenhum engagement em {root}")
        return
    for row in rows:
        mark = "*" if row["active"] else " "
        print(f"{mark} {row['slug']:<24} {row['status']:<14} {row['path']}")


def cmd_sync(args):
    # delega ao ptsync no mesmo processo
    from . import ptsync
    rc = ptsync.run(loop=False,
                    engagement=getattr(args, "engagement", None),
                    verbose=True)
    sys.exit(rc)


def cmd_status(args):
    """Resumo rápido: fase, contadores e estado de sincronização."""
    store = _store(args)
    snap = store.snapshot()
    dirty = store.is_dirty()
    linked = "__engagement__" in store.load_notion_map()
    if _wants_json(args):
        print(json.dumps(
            {"snapshot": snap, "dirty": dirty, "notion_linked": linked},
            ensure_ascii=False,
        ))
        return
    _print_snapshot(snap)
    print(f"Pendente de sync: {'SIM' if dirty else 'não'} | "
          f"Página Notion vinculada: {'sim' if linked else 'não'}")


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ptstate",
        description="Estado local do pentest (achados, hosts, fatos a investigar).")
    p.add_argument("--engagement", help="raiz do engagement (sobrepõe o ativo)")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init", help="cria um novo engagement e o torna ativo")
    pi.add_argument("--coop", required=True)
    pi.add_argument("--ciclo", required=True, help="ex.: 2026-11")
    pi.add_argument("--tracks", default="", help="csv; padrão: interno-ad,web-apis")
    pi.add_argument("--status", default="Planejamento", choices=ENGAGEMENT_STATUS)
    pi.add_argument("--scope", default="", help="csv de alvos autorizados")
    pi.add_argument("--exclusions", default="", help="csv de exclusões")
    pi.add_argument("--window", default="", help="janela de testes")
    pi.add_argument("--contact", default="", help="contato de referência")
    pi.add_argument("--force", action="store_true",
                    help="regrava os metadados se o slug já existe; "
                         "preserva achados, hosts e todos")
    _add_json(pi)
    pi.set_defaults(func=cmd_init)

    pu = sub.add_parser("use", help="define o engagement ativo por caminho")
    pu.add_argument("path")
    pu.set_defaults(func=cmd_use)

    pp = sub.add_parser("phase", help="altera a fase do engagement")
    pp.add_argument("--set", required=True, choices=ENGAGEMENT_STATUS)
    pp.set_defaults(func=cmd_phase)

    pf = sub.add_parser("finding", help="gerencia achados")
    fsub = pf.add_subparsers(dest="fcmd", required=True)

    fa = fsub.add_parser("add", help="adiciona um achado")
    fa.add_argument("--track", required=True, choices=TRACKS)
    fa.add_argument("--title", required=True)
    fa.add_argument("--sev", required=True, choices=SEVERITIES)
    fa.add_argument("--status", default="hipótese", choices=FINDING_STATUS)
    fa.add_argument("--cvss", help="vetor CVSS:4.0/...")
    fa.add_argument("--cwe", help="CWE-<n>")
    fa.add_argument("--mitre", default="", help="csv de técnicas (ex.: T1557.001)")
    fa.add_argument("--host", help="ex.: 10.0.0.10:636")
    fa.add_argument("--description")
    fa.add_argument("--impact")
    fa.add_argument("--recommendation")
    fa.add_argument("--evidence", help="caminho relativo em artifacts/")
    fa.add_argument("--etapa", help="Etapa do Teste")
    fa.add_argument("--pontos", default="", help="csv de pontos afetados")
    fa.add_argument("--comando", help="comando usado")
    fa.add_argument("--references", default="", help="csv de referências")
    _add_json(fa)
    fa.set_defaults(func=cmd_finding_add)

    fs = fsub.add_parser("set", help="atualiza um achado existente")
    fs.add_argument("id")
    fs.add_argument("--status", choices=FINDING_STATUS)
    fs.add_argument("--sev", choices=SEVERITIES)
    fs.add_argument("--title")
    fs.add_argument("--cvss")
    fs.add_argument("--cwe")
    fs.add_argument("--mitre", default=None)
    fs.add_argument("--host")
    fs.add_argument("--description")
    fs.add_argument("--impact")
    fs.add_argument("--recommendation")
    fs.add_argument("--evidence")
    fs.add_argument("--etapa")
    fs.add_argument("--pontos", default=None)
    fs.add_argument("--comando")
    fs.add_argument("--references", default=None)
    _add_json(fs)
    fs.set_defaults(func=cmd_finding_set)

    fl = fsub.add_parser("list", help="lista achados (ordenados por severidade)")
    _add_json(fl)
    fl.set_defaults(func=cmd_finding_list)

    fshow = fsub.add_parser("show", help="mostra um achado no formato do relatório")
    fshow.add_argument("id")
    _add_json(fshow)
    fshow.set_defaults(func=cmd_finding_show)

    ph = sub.add_parser("host", help="gerencia hosts")
    hsub = ph.add_subparsers(dest="hcmd", required=True)
    ha = hsub.add_parser(
        "add",
        help="adiciona ou atualiza um host; campos omitidos são preservados")
    ha.add_argument("ip")
    ha.add_argument("--hostname")
    ha.add_argument("--os")
    ha.add_argument("--roles", default=None, help="csv (ex.: DC,MSSQL)")
    ha.add_argument("--notes")
    _add_json(ha)
    ha.set_defaults(func=cmd_host_add)
    hl = hsub.add_parser("list", help="lista hosts")
    _add_json(hl)
    hl.set_defaults(func=cmd_host_list)

    pt = sub.add_parser("todo", help="gerencia fatos a investigar")
    tsub = pt.add_subparsers(dest="tcmd", required=True)
    ta = tsub.add_parser("add", help="adiciona um item a investigar")
    ta.add_argument("--track", required=True, choices=TRACKS)
    ta.add_argument("text")
    _add_json(ta)
    ta.set_defaults(func=cmd_todo_add)
    td = tsub.add_parser("done", help="marca um item como concluído")
    td.add_argument("id")
    _add_json(td)
    td.set_defaults(func=cmd_todo_done)
    ts = tsub.add_parser("set", help="altera o status de um item")
    ts.add_argument("id")
    ts.add_argument("--status", required=True, choices=TODO_STATUS)
    _add_json(ts)
    ts.set_defaults(func=cmd_todo_set)
    tl = tsub.add_parser("list", help="lista itens a investigar")
    _add_json(tl)
    tl.set_defaults(func=cmd_todo_list)

    ps = sub.add_parser("snapshot", help="regenera state.json e mostra o resumo")
    _add_json(ps)
    ps.set_defaults(func=cmd_snapshot)

    pe = sub.add_parser("export", help="achado no formato de redação do relatório")
    pe.add_argument("--finding", help="um ID (ex.: F-0001); omite para exportar todos")
    _add_json(pe)
    pe.set_defaults(func=cmd_export)

    pg = sub.add_parser("engagements", help="lista os engagements locais")
    _add_json(pg)
    pg.set_defaults(func=cmd_engagements)

    pst = sub.add_parser("status", help="resumo + estado de sincronização")
    _add_json(pst)
    pst.set_defaults(func=cmd_status)

    py = sub.add_parser("sync", help="sincroniza com o Notion (delega ao ptsync)")
    py.add_argument("--once", action="store_true",
                    help="uma passada e sai (comportamento padrão)")
    py.set_defaults(func=cmd_sync)

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as exc:  # mensagem limpa para o operador/agente
        print(f"erro: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
