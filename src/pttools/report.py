"""Projeção do estado local em um rascunho de relatório PTES (relatorio.md).

Rascunho vivo, regenerado a cada snapshot, para leitura do analista e dos
agentes e como base do relatório formal. Segue as convenções de redação:
cabeçalhos de seção com inicial maiúscula, seções tematicamente isoladas e
listas exaustivas. Não substitui o relatório formal — é o insumo dele.
"""
from __future__ import annotations

from typing import Dict, List

from .cvss4 import format_cvss
from .models import SEVERITIES, SEVERITY_ORDER, TRACKS


def _fmt_list(values: List[str]) -> str:
    return ", ".join(v for v in values if v) if values else "—"


def _finding_block(f: Dict) -> List[str]:
    out = [f"#### {f['id']} — {f['title']}  [{f['severity']} · {f['status']}]", "",
           f"- Trilha: {f.get('track', '')}",
           f"- CWE: {f.get('cwe', '') or '—'}",
           f"- MITRE ATT&CK: {_fmt_list(f.get('mitre', []))}", ""]
    pontos = f.get("affected_points") or ([f["host"]] if f.get("host") else [])
    exploracao = "\n".join(x for x in [f.get("evidence_ref", ""), f.get("command", "")] if x)
    secoes = [
        ("Cálculo CVSS 4.0", format_cvss(f.get("cvss_v4", ""))),
        ("Descrição", f.get("description", "")),
        ("Etapa do Teste", f.get("test_step", "")),
        ("Pontos Afetados", "\n".join(pontos)),
        ("Impactos", f.get("impact", "")),
        ("Recomendações", f.get("recommendation", "")),
        ("Referências", "\n".join(f.get("references", []))),
        ("Exploração e evidências / Comando usado", exploracao),
    ]
    for titulo, corpo in secoes:
        out.append(f"**{titulo}.**")
        if corpo:
            for linha in corpo.split("\n"):
                out.append(linha)
        out.append("")
    return out


def render_report_md(snap: Dict) -> str:
    eng = snap["engagement"]
    c = snap["counts"]
    sev = c["por_severidade"]
    L: List[str] = []

    L.append(f"# Relatório de pentest — {eng['coop']} ({eng['ciclo']})")
    L.append("")
    L.append(f"_Projeção automática do estado local em {snap['updated_at']}. "
             f"Rascunho de trabalho; não substitui o relatório formal._")
    L.append("")

    # Resumo
    L.append("## Resumo")
    L.append("")
    L.append(f"- Status do engagement: {eng['status']}")
    L.append(f"- Achados: {c['findings_total']} "
             f"(confirmados: {c['findings_confirmados']})")
    L.append("- Por severidade: "
             + " · ".join(f"{s}: {sev.get(s, 0)}" for s in SEVERITIES))
    L.append(f"- Hosts mapeados: {c['hosts']}")
    L.append(f"- Itens a investigar (abertos): {c['todos_abertos']}")
    L.append("")

    # Escopo autorizado
    L.append("## Escopo autorizado")
    L.append("")
    alvos = eng.get("scope") or []
    exclusoes = eng.get("exclusions") or []
    L.append("- Alvos:")
    L.extend(f"  - {item}" for item in alvos) if alvos else L.append("  - —")
    L.append("- Exclusões:")
    L.extend(f"  - {item}" for item in exclusoes) if exclusoes else L.append("  - —")
    L.append(f"- Janela de testes: {eng.get('window', '') or '—'}")
    L.append(f"- Contato de referência: {eng.get('contact', '') or '—'}")
    L.append("")

    # Achados por trilha, ordenados por severidade
    L.append("## Achados")
    L.append("")
    findings = snap.get("findings", [])
    tracks_presentes = [t for t in TRACKS if any(f["track"] == t for f in findings)]
    for track in tracks_presentes:
        L.append(f"### Trilha {track}")
        L.append("")
        itens = sorted(
            [f for f in findings if f["track"] == track],
            key=lambda f: (SEVERITY_ORDER.get(f["severity"], 99), f["id"]))
        for f in itens:
            L.extend(_finding_block(f))
    if not findings:
        L.append("_Nenhum achado registrado até o momento._")
        L.append("")

    # Hosts
    L.append("## Hosts")
    L.append("")
    hosts = snap.get("hosts", [])
    if hosts:
        for h in hosts:
            nome = h.get("hostname", "") or "—"
            so = h.get("os", "") or "—"
            papeis = _fmt_list(h.get("roles", []))
            L.append(f"- {h['ip']} ({nome}) — {so} [{papeis}]")
    else:
        L.append("_Nenhum host mapeado até o momento._")
    L.append("")

    # A investigar
    L.append("## A investigar")
    L.append("")
    abertos = [t for t in snap.get("todos", [])
               if t["status"] in ("aberto", "em andamento")]
    if abertos:
        for t in abertos:
            L.append(f"- [{t['status']}] ({t['track']}) {t['text']}")
    else:
        L.append("_Nenhum item em aberto._")
    L.append("")

    return "\n".join(L)


def render_finding_export(f: Dict) -> str:
    """Um achado no formato de redação do relatório (Sicoob)."""
    pontos = f.get("affected_points") or ([f["host"]] if f.get("host") else [])
    comando = f.get("command", "")
    bloco_cmd = f"```bash\n{comando}\n```" if comando else "—"
    linhas = [
        f"## {f.get('id', '')} — {f.get('title', '')}",
        "",
        f"**Severidade.** {f.get('severity', '') or '—'}",
        f"**Status.** {f.get('status', '') or '—'}",
        f"**Trilha.** {f.get('track', '') or '—'}",
        f"**CVSS v4.0.** {format_cvss(f.get('cvss_v4', '')) or '—'}",
        f"**CWE.** {f.get('cwe', '') or '—'}",
        f"**MITRE ATT&CK.** {_fmt_list(f.get('mitre', []))}",
        "",
        "**Descrição.**",
        f.get("description", "") or "—",
        "",
        "**Evidência.**",
        f.get("evidence_ref", "") or "—",
        "",
        "**Comando usado.**",
        bloco_cmd,
        "",
        "**Etapa do Teste.**",
        f.get("test_step", "") or "—",
        "",
        "**Pontos Afetados.**",
        "\n".join(pontos) or "—",
        "",
        "**Impacto.**",
        f.get("impact", "") or "—",
        "",
        "**Recomendação.**",
        f.get("recommendation", "") or "—",
        "",
        "**Referências.**",
        "\n".join(f.get("references", [])) or "—",
        "",
    ]
    return "\n".join(linhas)
