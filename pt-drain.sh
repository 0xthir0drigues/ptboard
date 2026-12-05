#!/usr/bin/env bash
# pt-drain.sh — puxa o estado do engagement do Kali para o notebook.
# Não publica no Notion. A publicação é decisão do dashboard (ptdash),
# que só envia achados marcados como publicados.
#
# Requisitos no host drenador: rsync e ssh. O dashboard (ptdash) publica.
#
# Uso:
#   PT_DRAIN_SSH=kali@coop-kali \
#   PT_DRAIN_REMOTE_DIR=/home/kali/pentest/CREDIALP-2026-11 \
#     ./pt-drain.sh [--loop] [--interval 180]
#
set -euo pipefail

SSH_TARGET="${PT_DRAIN_SSH:-}"
REMOTE_DIR="${PT_DRAIN_REMOTE_DIR:-}"
LOCAL_DIR="${PT_DRAIN_LOCAL_DIR:-$HOME/pentest-drain/$(basename "${REMOTE_DIR:-engagement}")}"
INTERVAL=180
LOOP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --loop) LOOP=1 ;;
    --interval)
      [ $# -ge 2 ] || { echo "--interval exige um valor em segundos" >&2; exit 2; }
      INTERVAL="$2"
      shift
      ;;
    *) echo "argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done

[ -n "$SSH_TARGET" ] || { echo "defina PT_DRAIN_SSH (ex.: kali@coop-kali)"; exit 1; }
[ -n "$REMOTE_DIR" ] || { echo "defina PT_DRAIN_REMOTE_DIR (ex.: /home/kali/pentest/<slug>)"; exit 1; }
command -v rsync >/dev/null || { echo "rsync ausente no PATH"; exit 1; }

drain_once() {
  mkdir -p "$LOCAL_DIR"

  # Puxa o estado. Evidências ficam no Kali. review.json fica só no notebook.
  rsync -az --exclude 'artifacts/' --exclude '.sync/*.lock' --exclude '.sync/review.json' \
    "$SSH_TARGET:$REMOTE_DIR/" "$LOCAL_DIR/"

  # Devolve o mapa de idempotência, se um publish anterior o tiver gerado.
  if [ -f "$LOCAL_DIR/.sync/notion_map.json" ]; then
    rsync -az "$LOCAL_DIR/.sync/notion_map.json" \
      "$SSH_TARGET:$REMOTE_DIR/.sync/notion_map.json"
  fi
}

if [ "$LOOP" = "1" ]; then
  echo "drenagem em laço (intervalo ${INTERVAL}s) — Ctrl-C para sair"
  while true; do
    drain_once || echo "falha na passada; nova tentativa em ${INTERVAL}s"
    sleep "$INTERVAL"
  done
else
  drain_once
fi
