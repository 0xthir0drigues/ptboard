"""PDF simples, só com a biblioteca padrão.

Fontes Type1 do PDF (Helvetica, WinAnsi). Cobre o português: acentos e cedilha.
Não é o relatório diagramado; é o achado para ler e imprimir fora do dashboard.
"""
from __future__ import annotations

from typing import List


def markdown_to_plain(text: str) -> str:
    linhas = []
    for line in text.splitlines():
        if line.startswith("```"):
            continue
        line = line.replace("**", "")
        if line.startswith("#### "):
            line = line[5:]
        elif line.startswith("### "):
            line = line[4:]
        elif line.startswith("## "):
            line = line[3:]
        elif line.startswith("# "):
            line = line[2:]
        linhas.append(line.rstrip())
    return "\n".join(linhas).strip() + "\n"


def _wrap(text: str, width: int = 92) -> List[str]:
    saida: List[str] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line:
            saida.append("")
            continue
        while len(line) > width:
            corte = line.rfind(" ", 0, width)
            if corte < 24:
                corte = width
            saida.append(line[:corte].rstrip())
            line = line[corte:].lstrip()
        saida.append(line)
    return saida


def _tj(text: str) -> bytes:
    text = (text.replace("\u2014", " - ").replace("\u2013", "-")
            .replace("\u201c", '"').replace("\u201d", '"')
            .replace("\u2018", "'").replace("\u2019", "'"))
    data = text.encode("cp1252", errors="replace")
    data = data.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
    return b"(" + data + b") Tj"


def _page_stream(lines: List[str], header: str) -> bytes:
    partes = [
        b"BT",
        b"/F2 11 Tf",
        b"46 800 Td",
        b"14 TL",
        _tj(header),
        b"T*",
        b"/F1 10 Tf",
        b"13 TL",
    ]
    for line in lines:
        partes.append(_tj(line))
        partes.append(b"T*")
    partes.append(b"ET")
    return b"\n".join(partes)


def build_pdf(title: str, body: str) -> bytes:
    """Gera um PDF de texto. `body` pode ser o Markdown do achado."""
    linhas = _wrap(markdown_to_plain(body))
    paginas: List[List[str]] = []
    bloco: List[str] = []
    for line in linhas:
        bloco.append(line)
        if len(bloco) >= 52:
            paginas.append(bloco)
            bloco = []
    if bloco or not paginas:
        paginas.append(bloco)

    cabecalho = title.strip() or "Achados"
    fontes = {
        "F1": b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        "F2": b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
    }
    # objetos: 1 catalog, 2 pages, depois pares page/content, por fim as fontes
    n_pages = len(paginas)
    font_ids = (3 + n_pages * 2, 4 + n_pages * 2)
    kids = []
    page_objs = []
    content_objs = []
    for i, bloco in enumerate(paginas):
        page_id = 3 + i * 2
        content_id = page_id + 1
        kids.append(f"{page_id} 0 R".encode())
        stream = _page_stream(bloco, f"{cabecalho}  ·  {i + 1}/{n_pages}")
        content_objs.append(
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"
        )
        page_objs.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Contents " + str(content_id).encode() + b" 0 R "
            b"/Resources << /Font << /F1 " + str(font_ids[0]).encode() + b" 0 R /F2 "
            + str(font_ids[1]).encode() + b" 0 R >> >> >>"
        )

    objetos: List[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count " + str(n_pages).encode() + b" /Kids [" + b" ".join(kids) + b"] >>",
    ]
    for page, content in zip(page_objs, content_objs):
        objetos.append(page)
        objetos.append(content)
    objetos.append(fontes["F1"])
    objetos.append(fontes["F2"])

    saida = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objetos, 1):
        offsets.append(len(saida))
        saida += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(saida)
    saida += f"xref\n0 {len(objetos) + 1}\n".encode()
    saida += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        saida += f"{off:010d} 00000 n \n".encode()
    saida += (
        f"trailer << /Size {len(objetos) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    ).encode()
    return bytes(saida)
