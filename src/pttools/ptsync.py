"""ptsync — sincronizador híbrido local -> Notion com fallback.

Fluxo a cada execução:
    1. Regenera o snapshot (state.json).
    2. Sonda a conectividade com api.notion.com.
       ONLINE      -> reconcilia o estado com o Notion (idempotente) e limpa o
                      marcador 'dirty'.
       BLOCKED_TLS -> rede intercepta o TLS (FortiGate). Não fala com o Notion;
                      exporta via git (se configurado) e mantém 'dirty'.
       OFFLINE     -> sem rota. Exporta via git (se configurado) e mantém 'dirty'.
       AUTH_ERROR  -> alcançável, token inválido; registra e mantém 'dirty'.

Reconciliação declarativa: "faça o Notion refletir o estado local". Um mapa
finding_id -> notion_page_id (em .sync/notion_map.json) garante idempotência —
reexecutar nunca duplica. O mapa viaja junto no fallback via git, de modo que
um "drenador" rodando fora da rede restritiva (outra cópia do ptsync apontando
para o mesmo diretório sincronizado) reconcilie sem conflito.

Modos:
    ptsync --once        uma passada e sai
    ptsync --loop        laço contínuo (systemd --user); relê o engagement ativo
                         a cada passada
    ptsync --probe       apenas diagnostica a conectividade
"""
from __future__ import annotations

import argparse
import fcntl
import os
import signal
import sys
import time
from pathlib import Path
from typing import List, Optional

from . import config, notion
from .store import Store

_RUNNING = True


def _log(verbose: bool, msg: str) -> None:
    if verbose:
        from .models import now_iso
        print(f"[{now_iso()}] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Reconciliação declarativa
# ---------------------------------------------------------------------------

def _summary_text(snap: dict, published: int) -> str:
    c = snap["counts"]
    return (f"Atualizado em {snap['updated_at']} — "
            f"Publicados no Notion: {published} de {c['findings_total']} achados | "
            f"Hosts: {c['hosts']} | A investigar: {c['todos_abertos']}")


def reconcile(store: Store, verbose: bool = False) -> int:
    """Reconcilia o estado local com o Notion. Retorna o nº de mudanças aplicadas.

    Sem achado publicado e sem página já vinculada, não cria nada no Notion.
    """
    from .review import ReviewStore, publishable
    reviews = ReviewStore(store.p.root)
    queued = publishable(store.findings(), reviews)
    nm = store.load_notion_map()
    if not queued and "__engagement__" not in nm:
        _log(verbose, "nada publicado; Notion intocado")
        return 0

    snap = store.snapshot()
    eng = store.load_engagement()
    client = notion.Notion()
    changes = 0
    errors: List[str] = []

    # 1) página do engagement (linha na database Pentests)
    if "__engagement__" not in nm:
        pid = client.create_engagement_page(eng.name, eng.status)
        nm["__engagement__"] = pid
        eng.notion_page_id = pid
        store.save_engagement(eng)
        store.save_notion_map(nm)
        changes += 1
        _log(verbose, f"página do engagement criada: {pid}")
    else:
        try:
            client.set_engagement_status(nm["__engagement__"], eng.status)
        except notion.NotionError as e:
            errors.append(f"status do engagement: {e}")

    eng_page = nm["__engagement__"]

    # 2) sub-database de achados
    if "__findings_db__" not in nm:
        db = client.create_findings_db(eng_page)
        nm["__findings_db__"] = db
        store.save_notion_map(nm)
        changes += 1
        _log(verbose, f"sub-database de achados criada: {db}")
    findings_db = nm["__findings_db__"]

    # 3) só achados marcados como publicados nesta cópia (fila de revisão).
    skipped = len(store.findings()) - len(queued)
    if skipped:
        _log(verbose, f"{skipped} achado(s) fora da fila de publicação")
    for f in queued:
        d = _as_dict(f)
        h = f.content_hash()
        hkey = "#" + f.id
        try:
            if f.id not in nm:
                pid = client.create_finding_page(findings_db, d)
                nm[f.id] = pid
                nm[hkey] = h
                store.save_notion_map(nm)
                changes += 1
                _log(verbose, f"{f.id} criado no Notion")
            elif nm.get(hkey) != h:
                client.update_finding_page(nm[f.id], d)
                nm[hkey] = h
                changes += 1
                _log(verbose, f"{f.id} atualizado no Notion")
        except notion.NotionError as e:
            errors.append(f"{f.id}: {e}")

    # 4) bloco de resumo no topo da página do engagement
    text = _summary_text(snap, len(queued))
    try:
        if "__summary__" not in nm:
            bid = client.append_summary_block(eng_page, text)
            nm["__summary__"] = bid
            changes += 1
        else:
            client.update_summary_block(nm["__summary__"], text)
    except notion.NotionError as e:
        errors.append(f"resumo: {e}")

    store.save_notion_map(nm)
    store.journal("reconcile", {"changes": changes, "errors": errors})

    if errors:
        for e in errors:
            _log(verbose, f"ERRO {e}")
        raise notion.NotionError(f"{len(errors)} erro(s) na reconciliação")
    return changes


def _as_dict(obj) -> dict:
    from dataclasses import asdict
    return asdict(obj)


# ---------------------------------------------------------------------------
# Fallback via git
# ---------------------------------------------------------------------------

def git_export(store: Store, verbose: bool = False) -> bool:
    """Exporta o diretório do engagement para um repositório git privado.

    Serve como canal fora de banda quando o Notion está inacessível: um drenador
    rodando fora da rede restritiva reconcilia a partir do mesmo diretório.
    Habilitado por PT_SYNC_GIT_REMOTE em secrets.env. Best-effort.
    O diretório inclui o campo comando dos achados: não grave senha, hash ou token nele.
    """
    import subprocess
    remote = config.secret("PT_SYNC_GIT_REMOTE", "")
    if not remote:
        return False
    root = store.p.root

    def git(*args) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(root), *args],
                              capture_output=True, text=True)

    if not (root / ".git").is_dir():
        git("init", "-q")
        git("remote", "add", "origin", remote)
        # evita versionar evidências pesadas
        (root / ".gitignore").write_text("artifacts/\n.sync/review.json\n", encoding="utf-8")
    # identidade local do repositório: um Kali novo não tem user.name/email
    # globais, e o commit falharia com "Please tell me who you are"
    git("config", "user.name", "ptsync")
    git("config", "user.email", "ptsync@local")
    git("add", "-A")
    from .models import now_iso
    r = git("commit", "-m", f"ptsync export {now_iso()}")
    if r.returncode != 0 and "nothing to commit" in (r.stdout + r.stderr):
        _log(verbose, "git: nada a exportar")
        return True
    push = git("push", "-u", "origin", "HEAD")
    ok = push.returncode == 0
    _log(verbose, "git: exportado" if ok
         else f"git: push falhou: {push.stderr.strip()}")
    store.journal("git_export", {"ok": ok})
    return ok


# ---------------------------------------------------------------------------
# Passada única / laço
# ---------------------------------------------------------------------------

def _acquire_lock(path: Path, blocking: bool = False) -> Optional[int]:
    """Adquire trava flock exclusiva em `path`.

    Retorna o fd aberto da trava, ou None se não-bloqueante e já tomada.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        fcntl.flock(fd, flags)
    except OSError:
        os.close(fd)
        return None
    return fd


def _sync_pass(root: Path, verbose: bool = False, force: bool = False,
               blocking: bool = True) -> int:
    """Executa run_once sob .sync/sync.lock para evitar páginas duplicadas."""
    lock_fd = _acquire_lock(root / ".sync" / "sync.lock", blocking=blocking)
    if lock_fd is None:
        _log(verbose, "sync já em curso; aguardando próxima passada")
        return 0
    try:
        store = Store(config.Paths(root))
        return run_once(store, verbose=verbose, force=force)
    finally:
        os.close(lock_fd)


def _sleep_interruptibly(seconds: int) -> None:
    for _ in range(seconds):
        if not _RUNNING:
            break
        time.sleep(1)


def _run_loop(interval: int, engagement, verbose: bool, force: bool) -> int:
    """Laço do serviço. Relê o engagement ativo a cada passada.

    `ptstate init` e `ptstate use` passam a valer no ciclo seguinte, sem
    reiniciar o processo. Um `--engagement` explícito continua fixo, porque
    resolve_engagement_root devolve sempre esse caminho.
    """
    _install_signal_handlers()
    _log(verbose, f"ptsync em laço (intervalo {interval}s)")
    locked_root: Optional[Path] = None
    loop_lock_fd: Optional[int] = None
    started = False
    try:
        while _RUNNING:
            try:
                root = config.resolve_engagement_root(engagement)
            except SystemExit:
                # serviço sobe antes do primeiro 'ptstate init'; aguarda
                _log(verbose, "nenhum engagement ativo; aguardando 'ptstate init'")
                _sleep_interruptibly(interval)
                continue

            if locked_root != root:
                if loop_lock_fd is not None:
                    os.close(loop_lock_fd)
                    loop_lock_fd = None
                    locked_root = None
                acquired = _acquire_lock(
                    root / ".sync" / "loop.lock", blocking=False)
                if acquired is None:
                    if not started:
                        _log(verbose, "outro ptsync já está em laço; encerrando")
                        return 0
                    _log(verbose, f"engagement {root} ocupado por outro laço; "
                                  "nova tentativa no próximo ciclo")
                    _sleep_interruptibly(interval)
                    continue
                loop_lock_fd = acquired
                locked_root = root
                started = True
                _log(verbose, f"sincronizando {root}")
            try:
                _sync_pass(root, verbose=verbose, force=force, blocking=False)
            except SystemExit as e:
                _log(verbose, f"engagement indisponível: {e}")
            except Exception as e:  # o laço nunca morre por erro pontual
                _log(verbose, f"erro na passada: {e}")
            _sleep_interruptibly(interval)
    finally:
        if loop_lock_fd is not None:
            os.close(loop_lock_fd)
    _log(verbose, "ptsync encerrado")
    return 0

def run_once(store: Store, verbose: bool = False, force: bool = False) -> int:
    if not force and not store.is_dirty():
        _log(verbose, "sem mudanças pendentes")
        return 0

    dirty_before = store.dirty_mtime()
    state, detail = notion.probe()
    _log(verbose, f"conectividade: {state} — {detail}")

    if state == notion.ONLINE:
        try:
            n = reconcile(store, verbose=verbose)
            if store.dirty_mtime() == dirty_before:
                store.clear_dirty()
            else:
                _log(verbose, "escrita durante o sync; pendência mantida")
            _log(verbose, f"reconciliado ({n} mudança(s))")
            git_export(store, verbose=verbose)  # mantém o espelho git atualizado
            return 0
        except notion.NotionError as e:
            _log(verbose, f"reconciliação falhou, mantendo 'dirty': {e}")
            git_export(store, verbose=verbose)
            return 2

    if state == notion.AUTH_ERROR:
        _log(verbose, "token do Notion inválido; corrija PT_NOTION_TOKEN")
        return 3

    if state == notion.FORBIDDEN:
        _log(verbose, "Notion alcançável, mas a integração não tem acesso. "
                      "Compartilhe a database Pentests com a integração.")
        return 3

    # BLOCKED_TLS ou OFFLINE: exporta via git e aguarda janela de saída
    exported = git_export(store, verbose=verbose)
    _log(verbose, "Notion inacessível; "
         + ("exportado via git" if exported
            else "sem git configurado — estado preservado localmente"))
    return 1


def run(loop: bool = False, interval: int = 180, engagement=None,
        verbose: bool = False, force: bool = False) -> int:
    if loop:
        return _run_loop(interval, engagement, verbose, force)

    root = config.resolve_engagement_root(engagement)
    return _sync_pass(root, verbose=verbose, force=force, blocking=True)


def _install_signal_handlers() -> None:
    def _stop(signum, frame):
        global _RUNNING
        _RUNNING = False
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _stop)
        except ValueError:
            pass  # fora da thread principal


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="ptsync",
        description="Sincroniza o estado local do pentest com o Notion (híbrido).")
    p.add_argument("--engagement", help="raiz do engagement (sobrepõe o ativo)")
    p.add_argument("--once", action="store_true", help="uma passada e sai")
    p.add_argument("--loop", action="store_true", help="laço contínuo (serviço)")
    p.add_argument("--interval", type=int, default=180,
                   help="intervalo do laço em segundos (padrão 180)")
    p.add_argument("--force", action="store_true",
                   help="reconcilia mesmo sem mudanças pendentes")
    p.add_argument("--probe", action="store_true",
                   help="apenas diagnostica a conectividade")
    p.add_argument("-q", "--quiet", action="store_true")
    args = p.parse_args(argv)

    verbose = not args.quiet

    if args.probe:
        state, detail = notion.probe()
        print(f"{state}: {detail}")
        sys.exit(0 if state in (notion.ONLINE,) else 1)

    rc = run(loop=args.loop, interval=args.interval,
             engagement=args.engagement, verbose=verbose, force=args.force)
    sys.exit(rc)


if __name__ == "__main__":
    main()
