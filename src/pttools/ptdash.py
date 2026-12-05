"""ptdash — dashboard local de revisão, no notebook.

Sobe só em 127.0.0.1. O Kali continua a fonte da verdade; esta cópia é a mesa
de revisão. Nada entra no Notion sem a decisão `publicado`.

    python3 -m pttools.ptdash
    python3 -m pttools.ptdash --port 8731

Credenciais do dreno, se quiser o botão "Puxar do Kali":
    ~/.config/pt/drain.env
        PT_DRAIN_SSH=kali@10.0.0.5
        PT_DRAIN_REMOTE_DIR=/home/kali/pentest/COOP-2026-12
        PT_DRAIN_LOCAL_DIR=/home/voce/pentest-drain/COOP-2026-12
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from . import config
from .cvss4 import score_or_none
from .models import ENGAGEMENT_STATUS, FINDING_STATUS, SEVERITIES, TRACKS
from .pdfexport import build_pdf
from .report import render_finding_export
from .review import DECISIONS, ReviewStore, command_has_secret
from .store import Store

VERSION = "0.2.0"
PAGE = Path(__file__).resolve().parent / "dash_static" / "index.html"
MAX_BODY = 1_000_000
MAX_ARTIFACT = 8 * 1024 * 1024


def _drain_env() -> dict:
    data = {}
    path = config.pt_home() / "drain.env"
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            data[key.strip()] = val.strip().strip('"').strip("'")
    for key in ("PT_DRAIN_SSH", "PT_DRAIN_REMOTE_DIR", "PT_DRAIN_LOCAL_DIR"):
        if os.environ.get(key):
            data[key] = os.environ[key]
    return data


def _candidate_roots() -> list:
    env = _drain_env()
    bases = []
    if env.get("PT_DRAIN_LOCAL_DIR"):
        bases.append(Path(env["PT_DRAIN_LOCAL_DIR"]).expanduser())
    extra = os.environ.get("PT_DASH_DIRS", "")
    for piece in extra.split(os.pathsep):
        if piece.strip():
            bases.append(Path(piece.strip()).expanduser())
    home = Path.home()
    bases.extend([home / "pentest-drain", home / "pentest", config.workdir()])
    found = []
    seen = set()
    for base in bases:
        if not base.exists():
            continue
        queue = [base]
        if base.is_dir():
            try:
                queue.extend(p for p in base.iterdir() if p.is_dir())
            except OSError:
                continue
        for path in queue:
            marker = path / "engagement.json"
            if not marker.is_file():
                continue
            resolved = str(path.resolve())
            if resolved in seen:
                continue
            seen.add(resolved)
            found.append(path.resolve())
    return found


def _engagement_brief(root: Path) -> dict:
    store = Store(config.Paths(root))
    eng = store.load_engagement()
    return {
        "path": str(root),
        "name": eng.name,
        "slug": eng.slug,
        "status": eng.status,
        "coop": eng.coop,
        "ciclo": eng.ciclo,
    }


def _safe_root(raw: str) -> Path:
    if not raw:
        raise ValueError("engagement ausente")
    root = Path(raw).expanduser().resolve()
    if not (root / "engagement.json").is_file():
        raise ValueError("pasta sem engagement.json")
    return root


def _state(root: Path) -> dict:
    paths = config.Paths(root)
    store = Store(paths)
    eng = store.load_engagement()
    reviews = ReviewStore(root)
    findings = []
    for finding in store.findings():
        info = reviews.describe(finding)
        payload = asdict(finding)
        payload["cvss_score"] = score_or_none(finding.cvss_v4)
        payload["decision"] = info["decision"]
        payload["stale"] = info["stale"]
        payload["review_note"] = info["note"]
        payload["secret"] = command_has_secret(finding.command)
        findings.append(payload)
    published = sum(1 for f in findings if f["decision"] == "publicado")
    secrets = sum(1 for f in findings if f["secret"])
    env = _drain_env()
    local = env.get("PT_DRAIN_LOCAL_DIR", "")
    return {
        "engagement": {**asdict(eng), "name": eng.name, "slug": eng.slug, "path": str(root)},
        "findings": findings,
        "hosts": [asdict(h) for h in store.hosts()],
        "todos": [asdict(t) for t in store.todos()],
        "counts": {
            "findings": len(findings),
            "published": published,
            "secrets": secrets,
            "open_todos": sum(1 for t in store.todos() if t.status in ("aberto", "em andamento")),
            "hosts": len(store.hosts()),
        },
        "dirty": store.is_dirty(),
        "notion_linked": "__engagement__" in store.load_notion_map(),
        "drain_target": bool(local) and Path(local).expanduser().resolve() == root,
    }


def _sh_quote(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _ssh(remote_cmd: str) -> subprocess.CompletedProcess:
    env = _drain_env()
    target = env.get("PT_DRAIN_SSH", "")
    if not target:
        raise RuntimeError("PT_DRAIN_SSH ausente em ~/.config/pt/drain.env")
    wrapped = "bash -lc " + _sh_quote(remote_cmd)
    return subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", target, wrapped],
        capture_output=True, text=True, timeout=60,
    )


def _push_remote(kind: str, args: str) -> dict:
    env = _drain_env()
    remote = env.get("PT_DRAIN_REMOTE_DIR", "")
    if not env.get("PT_DRAIN_SSH") or not remote:
        return {"remote": False, "detail": "dreno não configurado; alteração só na cópia local"}
    # --engagement fica antes do subcomando: é argumento do parser pai.
    cmd = f"ptstate --engagement {_sh_quote(remote)} {kind} {args}"
    proc = _ssh(cmd)
    ok = proc.returncode == 0
    return {
        "remote": ok,
        "detail": (proc.stdout or proc.stderr or "").strip()[:800],
    }


def _apply_status(root: Path, fid: str, status: str) -> dict:
    if status not in FINDING_STATUS:
        raise ValueError("status inválido")
    store = Store(config.Paths(root))
    finding = store.update_finding(fid, status=status)
    remote = {"remote": False, "detail": ""}
    env = _drain_env()
    local = env.get("PT_DRAIN_LOCAL_DIR", "")
    if local and Path(local).expanduser().resolve() == root:
        remote = _push_remote("finding set", f"{_sh_quote(fid)} --status {_sh_quote(status)}")
    return {"finding": finding.id, "status": finding.status, **remote}


def _apply_phase(root: Path, status: str) -> dict:
    if status not in ENGAGEMENT_STATUS:
        raise ValueError("fase inválida")
    store = Store(config.Paths(root))
    eng = store.load_engagement()
    eng.status = status
    store.save_engagement(eng)
    store.note_change()
    remote = {"remote": False, "detail": ""}
    env = _drain_env()
    local = env.get("PT_DRAIN_LOCAL_DIR", "")
    if local and Path(local).expanduser().resolve() == root:
        remote = _push_remote("phase", f"--set {_sh_quote(status)}")
    return {"status": status, **remote}


def _set_decision(root: Path, fid: str, decision: str, note: str = "") -> dict:
    store = Store(config.Paths(root))
    found = [f for f in store.findings() if f.id == fid]
    if not found:
        raise ValueError(f"finding {fid} inexistente")
    info = ReviewStore(root).set(found[0], decision, note=note)
    return {"id": fid, **info}


def _publish(root: Path, ids: list) -> dict:
    if not ids:
        raise ValueError("nenhum achado selecionado")
    store = Store(config.Paths(root))
    by_id = {f.id: f for f in store.findings()}
    for fid in ids:
        finding = by_id.get(fid)
        if finding is None:
            raise ValueError(f"finding {fid} inexistente")
    for fid in ids:
        _set_decision(root, fid, "publicado")
    from .ptsync import run
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = run(loop=False, engagement=str(root), verbose=True, force=True)
    pushed = {"remote": False, "detail": ""}
    env = _drain_env()
    local = env.get("PT_DRAIN_LOCAL_DIR", "")
    mapa = root / ".sync" / "notion_map.json"
    if rc == 0 and mapa.is_file() and local and Path(local).expanduser().resolve() == root:
        remote = env.get("PT_DRAIN_REMOTE_DIR", "")
        target = env.get("PT_DRAIN_SSH", "")
        if target and remote:
            proc = subprocess.run(
                ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                 str(mapa), f"{target}:{remote}/.sync/notion_map.json"],
                capture_output=True, text=True, timeout=60,
            )
            pushed = {"remote": proc.returncode == 0, "detail": (proc.stderr or proc.stdout).strip()[:400]}
    return {"rc": rc, "log": buf.getvalue()[-4000:], "map": pushed}


def _pull() -> dict:
    env = _drain_env()
    if not env.get("PT_DRAIN_SSH") or not env.get("PT_DRAIN_REMOTE_DIR"):
        raise ValueError("defina PT_DRAIN_SSH e PT_DRAIN_REMOTE_DIR em ~/.config/pt/drain.env")
    script = Path(__file__).resolve().parents[2] / "pt-drain.sh"
    if not script.is_file():
        raise ValueError(f"pt-drain.sh não encontrado em {script}")
    run_env = os.environ.copy()
    run_env.update(env)
    if os.name == "nt":
        drive = script.drive.rstrip(":").lower()
        rest = script.resolve().as_posix().split(":", 1)[-1]
        wsl_script = f"/mnt/{drive}{rest}"
        cmd = ["wsl", "bash", wsl_script]
    else:
        cmd = ["bash", str(script)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=run_env)
    return {
        "rc": proc.returncode,
        "log": ((proc.stdout or "") + (proc.stderr or ""))[-4000:],
    }


def _artifact(root: Path, rel: str) -> tuple:
    if not rel or rel.startswith(("/", "\\")) or ".." in Path(rel).parts:
        raise ValueError("caminho de evidência inválido")
    base = (root / "artifacts").resolve()
    # o achado guarda "artifacts/arquivo"; aceita com ou sem o prefixo
    cleaned = rel[10:] if rel.startswith("artifacts/") else rel
    target = (base / cleaned).resolve()
    if base != target and base not in target.parents:
        raise ValueError("caminho fora de artifacts/")
    if not target.is_file():
        raise ValueError("evidência não está nesta cópia (os arquivos pesados ficam no Kali)")
    data = target.read_bytes()
    if len(data) > MAX_ARTIFACT:
        raise ValueError("arquivo grande demais para o preview (limite 8 MiB)")
    return target.name, data


class DashServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, bind, port, token):
        self.token = token
        super().__init__((bind, port), DashHandler)


class DashHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[ptdash] " + (fmt % args) + "\n")

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method):
        try:
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            if method == "GET" and path == "/":
                self._page()
                return
            if method == "GET" and path == "/favicon.ico":
                self.send_error(404)
                return
            if method == "GET" and path.startswith("/static/"):
                self._static(path)
                return
            if not self._authorized():
                return
            qs = parse_qs(parsed.query)
            if method == "GET" and path == "/api/meta":
                self._json(200, self._meta())
            elif method == "GET" and path == "/api/state":
                root = _safe_root((qs.get("root") or [""])[0])
                self._json(200, _state(root))
            elif method == "GET" and path == "/api/export":
                root = _safe_root((qs.get("root") or [""])[0])
                self._export(root, qs)
            elif method == "GET" and path == "/api/artifact":
                root = _safe_root((qs.get("root") or [""])[0])
                name, data = _artifact(root, (qs.get("rel") or [""])[0])
                self._bytes(name, data)
            elif method == "POST" and path == "/api/review":
                body = self._body()
                root = _safe_root(body.get("root", ""))
                info = _set_decision(root, body.get("id", ""), body.get("decision", ""), body.get("note", ""))
                self._json(200, info)
            elif method == "POST" and path == "/api/status":
                body = self._body()
                root = _safe_root(body.get("root", ""))
                self._json(200, _apply_status(root, body.get("id", ""), body.get("status", "")))
            elif method == "POST" and path == "/api/phase":
                body = self._body()
                root = _safe_root(body.get("root", ""))
                self._json(200, _apply_phase(root, body.get("status", "")))
            elif method == "POST" and path == "/api/publish":
                body = self._body()
                root = _safe_root(body.get("root", ""))
                ids = body.get("ids") or []
                self._json(200, _publish(root, ids))
            elif method == "POST" and path == "/api/pull":
                self._json(200, _pull())
            else:
                self._json(404, {"error": "rota inexistente"})
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
        except SystemExit as exc:
            self._json(400, {"error": str(exc)})
        except Exception as exc:  # o operador vê a falha na UI, o processo segue
            self._json(500, {"error": str(exc)})

    def _authorized(self) -> bool:
        if self.headers.get("X-PT-Token", "") == self.server.token:
            return True
        self._json(401, {"error": "token inválido"})
        return False

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("corpo grande demais")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON inválido")
        return data

    def _page(self):
        html = PAGE.read_text(encoding="utf-8").replace("%%PT_TOKEN%%", self.server.token)
        body = html.encode("utf-8")
        self._send(200, "text/html; charset=utf-8", body)

    def _meta(self) -> dict:
        env = _drain_env()
        items = []
        for root in _candidate_roots():
            try:
                items.append(_engagement_brief(root))
            except Exception as exc:
                items.append({"path": str(root), "name": root.name, "error": str(exc)})
        return {
            "version": VERSION,
            "engagements": items,
            "decisions": list(DECISIONS),
            "statuses": list(FINDING_STATUS),
            "phases": list(ENGAGEMENT_STATUS),
            "severities": list(SEVERITIES),
            "tracks": list(TRACKS),
            "drain": {
                "ready": bool(env.get("PT_DRAIN_SSH") and env.get("PT_DRAIN_REMOTE_DIR")),
                "ssh": env.get("PT_DRAIN_SSH", ""),
                "remote": env.get("PT_DRAIN_REMOTE_DIR", ""),
                "local": env.get("PT_DRAIN_LOCAL_DIR", ""),
            },
        }

    def _static(self, path: str):
        rel = path[len("/static/"):]
        if not rel or ".." in rel.split("/"):
            self.send_error(404)
            return
        base = (PAGE.parent).resolve()
        target = (base / rel).resolve()
        if target != base and base not in target.parents:
            self.send_error(404)
            return
        if not target.is_file():
            self.send_error(404)
            return
        kind = "font/woff2" if target.suffix == ".woff2" else "application/octet-stream"
        self._send(200, kind, target.read_bytes())

    def _export(self, root: Path, qs):
        fmt = ((qs.get("format") or ["md"])[0] or "md").lower()
        if fmt not in ("md", "pdf", "text"):
            raise ValueError("formato inválido (use md ou pdf)")
        raw_ids = (qs.get("ids") or [""])[0]
        one = (qs.get("id") or [""])[0]
        ids = [x for x in raw_ids.split(",") if x] if raw_ids else ([one] if one else [])
        store = Store(config.Paths(root))
        by_id = {f.id: f for f in store.findings()}
        if ids:
            missing = [i for i in ids if i not in by_id]
            if missing:
                raise ValueError(f"finding {missing[0]} inexistente")
            chosen = [by_id[i] for i in ids]
        else:
            chosen = list(by_id.values())
        if not chosen:
            raise ValueError("nenhum achado para exportar")
        eng = store.load_engagement()
        corpo = "\n".join(render_finding_export(asdict(f)) for f in chosen)
        if len(chosen) > 1:
            corpo = f"# {eng.name}\n\n" + corpo
        slug = eng.slug
        nome = chosen[0].id if len(chosen) == 1 else slug
        if fmt == "pdf":
            data = build_pdf(eng.name, corpo)
            self._download(f"{nome}.pdf", "application/pdf", data)
            return
        payload = corpo.encode("utf-8")
        if fmt == "text":
            self._send(200, "text/plain; charset=utf-8", payload)
            return
        self._download(f"{nome}.md", "text/markdown; charset=utf-8", payload)

    def _download(self, filename: str, content_type: str, body: bytes):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _bytes(self, name: str, data: bytes):
        kind = "text/plain; charset=utf-8" if _looks_text(data) else "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", f'inline; filename="{name}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(code, "application/json; charset=utf-8", body)

    def _send(self, code: int, content_type: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)


def _looks_text(data: bytes) -> bool:
    if b"\x00" in data[:1024]:
        return False
    try:
        data[:2000].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _lock_port(port: int):
    """Uma instância por porta, via arquivo em ~/.config/pt."""
    config.pt_home().mkdir(parents=True, exist_ok=True)
    path = config.pt_home() / f"ptdash-{port}.lock"
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    if os.path.getsize(path) == 0:
        os.write(fd, b"\0")
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise SystemExit(f"já existe um ptdash na porta {port}")
    return fd


_LOCK_FD = None


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ptdash", description="Dashboard local de revisão do pentest.")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8731)
    parser.add_argument("--allow-remote", action="store_true",
                        help="permite bind fora de localhost; desligado por padrão")
    args = parser.parse_args(argv)
    if args.bind not in ("127.0.0.1", "localhost", "::1") and not args.allow_remote:
        raise SystemExit("bind recusado. O dashboard escuta só em 127.0.0.1. Use --allow-remote para abrir exceção.")
    import secrets
    token = secrets.token_urlsafe(24)
    global _LOCK_FD
    _LOCK_FD = _lock_port(args.port)
    httpd = DashServer(args.bind, args.port, token)
    url = f"http://{args.bind}:{args.port}/"
    print(f"ptdash {VERSION} em {url}")
    print("revisão local; o Notion só recebe o que você marcar como publicado")
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        thread.join()
    except KeyboardInterrupt:
        print("\nptdash encerrado")
        httpd.shutdown()
        return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
