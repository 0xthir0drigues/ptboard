"""Cliente Notion (REST via urllib) + sonda de conectividade.

Sem dependências externas. A sonda distingue "alcançável", "bloqueado" e
"offline" para que o ptsync decida entre sincronizar direto ou aguardar/drenar.

Contexto operacional: o agente (Opencode) roda no Kali da cooperativa, cujo
egress HTTPS para SaaS comprovadamente funciona (a API da DeepSeek é alcançada
de lá). Logo, o caminho esperado é sync direto. Se houver interceptação TLS
corporativa, a CA já está no trust store do Kali (do contrário a DeepSeek não
funcionaria), então o TLS valida e o que distingue "liberado" de "bloqueado"
é a resposta HTTP, não o erro de certificado.

Variáveis em ~/.config/pt/secrets.env:
    PT_NOTION_TOKEN         token de integração interna do Notion (secret_...)
    PT_NOTION_PENTESTS_DB   database_id da base "Pentests"
    PT_NOTION_VERSION       opcional; padrão 2022-06-28
"""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import List, Optional, Tuple

API = "https://api.notion.com/v1"
HOST = "api.notion.com"
DEFAULT_VERSION = "2022-06-28"

# Estados de conectividade
ONLINE = "ONLINE"            # alcançável; pode sincronizar
BLOCKED = "BLOCKED"          # filtrado por domínio/proxy (HTTP 403/407 sem corpo da API, reset)
BLOCKED_TLS = "BLOCKED_TLS"  # certificado não confiável (interceptação sem CA)
OFFLINE = "OFFLINE"          # sem rota / DNS / timeout
AUTH_ERROR = "AUTH_ERROR"    # alcançável, token inválido (HTTP 401)
FORBIDDEN = "FORBIDDEN"      # alcançável, integração sem acesso à database (HTTP 403 com corpo da API)


class NotionError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Sonda de conectividade
# ---------------------------------------------------------------------------

def probe(timeout: float = 6.0) -> Tuple[str, str]:
    """Retorna (estado, detalhe).

    Fase 1 — handshake TLS direto com o trust store do sistema:
        erro de certificado          -> BLOCKED_TLS (interceptação sem CA confiável)
        sem rota / DNS / timeout      -> OFFLINE
        reset durante o handshake     -> BLOCKED (provável filtro por SNI)
        sucesso                       -> segue para a fase 2
    Fase 2 — se há token, confirma a API em /users/me:
        200                           -> ONLINE
        401                           -> AUTH_ERROR
        403 com corpo {"object":"error"} -> FORBIDDEN (integração sem acesso)
        403 sem corpo da API, ou 407  -> BLOCKED (filtro de proxy/domínio)
        demais                        -> ONLINE (alcançável, com aviso)
    Sem token, um handshake TLS bem-sucedido já indica alcance -> ONLINE.
    """
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((HOST, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=HOST) as ss:
                issuer = dict(x[0] for x in ss.getpeercert().get("issuer", ()))
                org = issuer.get("organizationName", "")
    except ssl.SSLCertVerificationError as e:
        return BLOCKED_TLS, f"certificado não confiável (interceptação TLS sem CA no trust store): {e}"
    except ConnectionResetError as e:
        return BLOCKED, f"conexão reiniciada no handshake (provável filtro por SNI): {e}"
    except (socket.timeout, socket.gaierror) as e:
        return OFFLINE, f"sem rota/DNS para {HOST}: {e}"
    except OSError as e:
        return OFFLINE, f"falha de conexão com {HOST}: {e}"

    ca = org or "pública"
    if not _token():
        return ONLINE, f"TLS íntegro (CA: {ca}); token ausente — alcance presumido"
    try:
        _request("GET", "/users/me", timeout=timeout, max_attempts=1)
        return ONLINE, f"API alcançável (CA: {ca})"
    except NotionError as e:
        msg = str(e)
        state = classify_api_failure(msg)
        if state == AUTH_ERROR:
            return AUTH_ERROR, msg
        if state == FORBIDDEN:
            return FORBIDDEN, (
                "API alcançável; a integração não tem acesso ao recurso. "
                f"Compartilhe a database Pentests com ela. {msg}"
            )
        if state == BLOCKED:
            return BLOCKED, f"API filtrada por proxy/domínio: {msg}"
        return ONLINE, f"TLS íntegro; aviso: {msg}"


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def _notion_error_body(msg: str) -> bool:
    """True quando o corpo é um erro JSON da API do Notion, não uma página de proxy."""
    start = msg.find("{")
    if start < 0:
        return False
    try:
        body = json.loads(msg[start:])
    except json.JSONDecodeError:
        return False
    return isinstance(body, dict) and body.get("object") == "error"


def classify_api_failure(msg: str) -> str:
    """Classifica a mensagem de NotionError da fase HTTP da sonda."""
    match = re.search(r"HTTP (\d+)", msg or "")
    code = int(match.group(1)) if match else 0
    if code == 401:
        return AUTH_ERROR
    if code == 407:
        return BLOCKED
    if code == 403:
        if _notion_error_body(msg):
            return FORBIDDEN
        return BLOCKED
    return ONLINE


def _token() -> str:
    from .config import secret
    return secret("PT_NOTION_TOKEN", "")


def _version() -> str:
    from .config import secret
    return secret("PT_NOTION_VERSION", DEFAULT_VERSION)


_MAX_ATTEMPTS = 4


def _retry_wait(err: urllib.error.HTTPError, attempt: int) -> float:
    """Espera antes da retentativa: honra Retry-After; senão, backoff exponencial."""
    retry_after = err.headers.get("Retry-After") if err.headers else None
    if retry_after:
        try:
            return max(0.0, min(float(retry_after), 60.0))
        except ValueError:
            pass
    return min(2.0 ** attempt, 15.0)


def _request(method: str, path: str, body: Optional[dict] = None,
             timeout: float = 30.0, max_attempts: int = _MAX_ATTEMPTS) -> dict:
    url = API + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {_token()}")
    req.add_header("Notion-Version", _version())
    req.add_header("Content-Type", "application/json")
    attempts = max(1, max_attempts)
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            # 429 (rate limit ~3 req/s) e 5xx merecem retentativa com backoff;
            # demais códigos são erros definitivos
            if (e.code == 429 or e.code >= 500) and attempt < attempts:
                wait = _retry_wait(e, attempt)
                e.close()
                time.sleep(wait)
                continue
            detail = e.read().decode("utf-8", "replace")
            e.close()
            raise NotionError(f"HTTP {e.code} em {method} {path}: {detail}") from e
        except urllib.error.URLError as e:
            if attempt < attempts:
                time.sleep(min(2.0 ** attempt, 15.0))
                continue
            raise NotionError(f"falha de rede em {method} {path}: {e.reason}") from e
    raise NotionError(f"falha em {method} {path} após {attempts} tentativas")


# ---------------------------------------------------------------------------
# Blocos de apoio
# ---------------------------------------------------------------------------

def _rt(text: str) -> List[dict]:
    """rich_text dividido em runs de até 2000 caracteres (limite do Notion)."""
    s = text or ""
    if len(s) <= 2000:
        return [{"type": "text", "text": {"content": s}}]
    return [{"type": "text", "text": {"content": s[i:i + 2000]}}
            for i in range(0, len(s), 2000)]


def _select(name: str) -> Optional[dict]:
    return {"name": name} if name else None


def _multi(names: List[str]) -> List[dict]:
    return [{"name": n[:100]} for n in names if n]


def _heading(text: str) -> dict:
    return {"object": "block", "type": "heading_3",
            "heading_3": {"rich_text": _rt(text)}}


def _para(text: str) -> dict:
    return {"object": "block", "type": "paragraph",
            "paragraph": {"rich_text": _rt(text)}}


def _heading2(text: str) -> dict:
    return {"object": "block", "type": "heading_2",
            "heading_2": {"rich_text": _rt(text)}}


def _code(text: str, lang: str = "bash") -> dict:
    return {"object": "block", "type": "code",
            "code": {"rich_text": _rt(text), "language": lang}}


_MITRE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _mitre_ids(items: List[str]) -> List[str]:
    """Extrai o ID da técnica (T####[.###]) para o multi_select; mantém o original se não casar."""
    out = []
    for it in items:
        m = _MITRE_RE.search(it or "")
        out.append(m.group(0) if m else it)
    return out


# ---------------------------------------------------------------------------
# Operações de alto nível usadas pelo reconcile
# ---------------------------------------------------------------------------

class Notion:
    def __init__(self, pentests_db: str = ""):
        from .config import secret
        self.pentests_db = pentests_db or secret("PT_NOTION_PENTESTS_DB", "")

    # -- engagement (linha na database Pentests) ------------------------
    def create_engagement_page(self, name: str, status: str) -> str:
        if not self.pentests_db:
            raise NotionError("PT_NOTION_PENTESTS_DB não configurado")
        body = {
            "parent": {"database_id": self.pentests_db},
            "properties": {
                "Nome": {"title": _rt(name)},
                "Status": {"status": _select(status)},
            },
        }
        res = _request("POST", "/pages", body)
        return res["id"]

    def set_engagement_status(self, page_id: str, status: str) -> None:
        _request("PATCH", f"/pages/{page_id}",
                 {"properties": {"Status": {"status": _select(status)}}})

    # -- sub-database de findings sob a página do engagement ------------
    def create_findings_db(self, parent_page_id: str) -> str:
        body = {
            "parent": {"type": "page_id", "page_id": parent_page_id},
            "title": _rt("Achados"),
            "properties": {
                "Nome": {"title": {}},
                "Severidade": {"select": {"options": [
                    {"name": "Crítica", "color": "red"},
                    {"name": "Alta", "color": "orange"},
                    {"name": "Média", "color": "yellow"},
                    {"name": "Baixa", "color": "blue"},
                    {"name": "Informativa", "color": "gray"},
                ]}},
                "Status": {"select": {"options": [
                    {"name": "hipótese", "color": "gray"},
                    {"name": "em análise", "color": "yellow"},
                    {"name": "confirmado", "color": "green"},
                    {"name": "falso-positivo", "color": "brown"},
                    {"name": "corrigido", "color": "blue"},
                ]}},
                "Trilha": {"select": {"options": [
                    {"name": "interno-ad", "color": "purple"},
                    {"name": "web-apis", "color": "pink"},
                ]}},
                "CVSS": {"rich_text": {}},
                "CWE": {"rich_text": {}},
                "MITRE": {"multi_select": {}},
                "Host": {"rich_text": {}},
            },
        }
        res = _request("POST", "/databases", body)
        return res["id"]

    def _finding_props(self, f: dict) -> dict:
        return {
            "Nome": {"title": _rt(f.get("title", ""))},
            "Severidade": {"select": _select(f.get("severity", ""))},
            "Status": {"select": _select(f.get("status", ""))},
            "Trilha": {"select": _select(f.get("track", ""))},
            "CVSS": {"rich_text": _rt(f.get("cvss_v4", ""))},
            "CWE": {"rich_text": _rt(f.get("cwe", ""))},
            "MITRE": {"multi_select": _multi(_mitre_ids(f.get("mitre", [])))},
            "Host": {"rich_text": _rt(f.get("host", ""))},
        }

    def _cvss_line(self, vector: str) -> str:
        from .cvss4 import format_cvss
        return format_cvss(vector)

    def _finding_blocks(self, f: dict) -> List[dict]:
        """Corpo do achado seguindo o template de falha (8 seções fixas)."""
        pontos = f.get("affected_points") or ([f["host"]] if f.get("host") else [])
        secoes = [
            ("Cálculo CVSS 4.0", self._cvss_line(f.get("cvss_v4", ""))),
            ("Descrição", f.get("description", "")),
            ("Etapa do Teste", f.get("test_step", "")),
            ("Pontos Afetados", "\n".join(pontos)),
            ("Impactos", f.get("impact", "")),
            ("Recomendações", f.get("recommendation", "")),
            ("Referências", "\n".join(f.get("references", []))),
        ]
        blocks = []
        for titulo, corpo in secoes:
            blocks.append(_heading2(titulo))
            if corpo:
                # um único parágrafo por seção (rich_text aceita \n): evita
                # estourar o limite de 100 blocos por requisição do Notion
                # e reduz o número de chamadas na reescrita do corpo
                blocks.append(_para(corpo))
        # Seção final: evidência (parágrafo) + comando (bloco de código)
        blocks.append(_heading2("Exploração e evidências / Comando usado"))
        if f.get("evidence_ref"):
            blocks.append(_para(f["evidence_ref"]))
        if f.get("command"):
            blocks.append(_code(f["command"]))
        return blocks

    def create_finding_page(self, findings_db: str, f: dict) -> str:
        body = {
            "parent": {"database_id": findings_db},
            "properties": self._finding_props(f),
            "children": self._finding_blocks(f),
        }
        res = _request("POST", "/pages", body)
        return res["id"]

    def update_finding_page(self, page_id: str, f: dict) -> None:
        _request("PATCH", f"/pages/{page_id}",
                 {"properties": self._finding_props(f)})
        # reescreve o corpo para refletir mudanças de texto das 8 seções
        self._replace_children(page_id, self._finding_blocks(f))

    def _list_child_ids(self, block_id: str) -> List[str]:
        ids, cursor = [], None
        while True:
            path = f"/blocks/{block_id}/children?page_size=100"
            if cursor:
                path += f"&start_cursor={cursor}"
            res = _request("GET", path)
            ids.extend(b["id"] for b in res.get("results", []))
            if not res.get("has_more"):
                break
            cursor = res.get("next_cursor")
        return ids

    def _replace_children(self, block_id: str, children: List[dict]) -> None:
        for cid in self._list_child_ids(block_id):
            _request("DELETE", f"/blocks/{cid}")
        if children:
            _request("PATCH", f"/blocks/{block_id}/children",
                     {"children": children})

    # -- bloco de resumo no topo da página do engagement ----------------
    def append_summary_block(self, page_id: str, text: str) -> str:
        res = _request("PATCH", f"/blocks/{page_id}/children", {
            "children": [{
                "object": "block", "type": "callout",
                "callout": {
                    "icon": {"type": "emoji", "emoji": "📊"},
                    "rich_text": _rt(text),
                },
            }],
        })
        return res["results"][0]["id"]

    def update_summary_block(self, block_id: str, text: str) -> None:
        _request("PATCH", f"/blocks/{block_id}", {
            "callout": {"icon": {"type": "emoji", "emoji": "📊"},
                        "rich_text": _rt(text)},
        })
