#!/usr/bin/env bash
# pt-bootstrap.sh — prepara um ambiente novo (Kali) para o pipeline de pentest.
#
# Idempotente: pode ser executado várias vezes sem efeitos colaterais.
# Zero dependência de rede: instala wrappers que chamam a stdlib do Python,
# sem pip/pipx nem PyPI — essencial em redes de cooperativa com FortiGate.
#
# Uso:
#   cd "<pasta do projeto>" && ./pt-bootstrap.sh
#
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$HOME/.local/bin"
CFG="$HOME/.config/pt"
WORK="${PT_WORKDIR:-$HOME/pentest}"

info()  { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }

# 1) pré-requisitos ---------------------------------------------------------
command -v python3 >/dev/null || { echo "python3 ausente"; exit 1; }
PYV="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
info "python3 $PYV encontrado"

# 2) diretórios -------------------------------------------------------------
mkdir -p "$BIN" "$CFG" "$CFG/agents" "$WORK"

# 3) wrappers (não requerem build nem rede) ---------------------------------
make_wrapper() {
  local name="$1" module="$2"
  cat > "$BIN/$name" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
[ -f "\$HOME/.config/pt/env" ] && . "\$HOME/.config/pt/env"
export PYTHONPATH="$REPO/src\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -m $module "\$@"
WRAP
  chmod +x "$BIN/$name"
}
make_wrapper ptstate pttools.ptstate
make_wrapper ptsync  pttools.ptsync
ok "wrappers instalados em $BIN (ptstate, ptsync)"

# 4) ambiente de shell ------------------------------------------------------
# PT_AUTOSYNC é definido depois da sonda. Aqui só garante o arquivo.
ENV_CREATED=0
if [ ! -f "$CFG/env" ]; then
  ENV_CREATED=1
  cat > "$CFG/env" <<'ENV'
# Carregado pelos wrappers ptstate/ptsync.
# PT_AUTOSYNC=1 dispara um ptsync em segundo plano a cada escrita.
# O bootstrap grava 0 quando este host não alcança api.notion.com:
# o Kali da cooperativa só registra o estado, e a VM local drena para o Notion.
export PT_AUTOSYNC=0
ENV
  ok "criado $CFG/env (PT_AUTOSYNC ajustado após a sonda)"
else
  ok "ambiente já presente em $CFG/env"
fi

# PATH
case ":$PATH:" in
  *":$BIN:"*) ;;
  *)
    for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
      [ -f "$rc" ] || continue
      grep -q 'HOME/.local/bin' "$rc" 2>/dev/null || \
        echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$rc"
    done
    warn "adicionado \$HOME/.local/bin ao PATH — reabra o shell ou rode: export PATH=\"\$HOME/.local/bin:\$PATH\""
    ;;
esac

# 5) segredos ---------------------------------------------------------------
if [ ! -f "$CFG/secrets.env" ]; then
  cp "$REPO/config/secrets.env.example" "$CFG/secrets.env"
  chmod 600 "$CFG/secrets.env"
  warn "criado $CFG/secrets.env a partir do exemplo — PREENCHA o token do Notion"
else
  ok "segredos já presentes em $CFG/secrets.env"
fi

# 6) contratos dos agentes --------------------------------------------------
# O contrato vive só em _contrato-estado.md. Os prompts instalados já saem
# com ele anexado, para as duas trilhas não divergirem.
cp "$REPO/agents/_contrato-estado.md" "$CFG/agents/_contrato-estado.md"
python3 - "$REPO/agents" "$CFG/agents" <<'PY'
import pathlib, sys
src_dir, dest_dir = map(pathlib.Path, sys.argv[1:])
contract = (src_dir / "_contrato-estado.md").read_text(encoding="utf-8").lstrip()
marker = "<!-- include: _contrato-estado.md -->"
for src in sorted(src_dir.glob("pentest-*.md")):
    text = src.read_text(encoding="utf-8")
    if marker in text:
        head = text.split(marker, 1)[0].rstrip() + "\n\n"
        body = head + contract
    else:
        body = text
    (dest_dir / src.name).write_text(body, encoding="utf-8")
PY
ok "contratos dos agentes em $CFG/agents (anexe as cópias instaladas aos prompts do Opencode)"

# 7) diagnóstico de conectividade ------------------------------------------
# ONLINE, AUTH_ERROR e FORBIDDEN alcançam a API (token ou permissão da integração).
# BLOCKED, BLOCKED_TLS e OFFLINE: este host não sincroniza; a VM local drena.
info "diagnóstico de conectividade com o Notion:"
PROBE_OUT="$(PYTHONPATH="$REPO/src" python3 -m pttools.ptsync --probe 2>&1 || true)"
printf '%s\n' "$PROBE_OUT"
PROBE_STATE="${PROBE_OUT%%:*}"
case "$PROBE_STATE" in
  ONLINE|AUTH_ERROR|FORBIDDEN) NOTION_REACHABLE=1 ;;
  *) NOTION_REACHABLE=0 ;;
esac

set_autosync() {
  # Substitui (ou acrescenta) a linha export PT_AUTOSYNC= no env do usuário.
  PT_AUTOSYNC_VALUE="$1" python3 - "$CFG/env" <<'PY'
import os, sys
path, value = sys.argv[1], os.environ["PT_AUTOSYNC_VALUE"]
line = f"export PT_AUTOSYNC={value}\n"
text = open(path, encoding="utf-8").read()
lines = text.splitlines(keepends=True)
out, found = [], False
for ln in lines:
    if ln.startswith("export PT_AUTOSYNC="):
        out.append(line)
        found = True
    else:
        out.append(ln)
if not found:
    if out and not out[-1].endswith("\n"):
        out[-1] += "\n"
    out.append(line)
open(path, "w", encoding="utf-8").write("".join(out))
PY
}

if [ "$NOTION_REACHABLE" = "1" ]; then
  ok "Notion alcançável deste host ($PROBE_STATE)"
  if [ "$ENV_CREATED" = "1" ] || ! grep -q '^export PT_AUTOSYNC=' "$CFG/env"; then
    set_autosync 1
    ok "autosync habilitado (PT_AUTOSYNC=1) — ajuste em $CFG/env"
  else
    ok "PT_AUTOSYNC preservado em $CFG/env"
  fi
else
  set_autosync 0
  warn "Notion inacessível deste host ($PROBE_STATE). PT_AUTOSYNC=0."
  warn "O Kali da cooperativa só grava o estado local. Na VM local, suba o drenador (pt-drain.sh)."
fi

# 8) serviço systemd --user -------------------------------------------------
render_unit() {
  # render_unit <arquivo.service> — substituição literal via Python:
  # caminhos com '&', '#' ou espaços não quebram.
  REPO_PATH="$REPO" python3 -c 'import os, sys; sys.stdout.write(sys.stdin.read().replace("__REPO_PATH__", os.environ["REPO_PATH"]))' \
    < "$REPO/systemd/$1" > "$UNIT_DIR/$1"
}

install_unit() {
  UNIT_DIR="$HOME/.config/systemd/user"
  mkdir -p "$UNIT_DIR"
  render_unit ptsync.service
  render_unit ptdash.service
  systemctl --user daemon-reload
}

if command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1; then
  install_unit
  if [ "$NOTION_REACHABLE" = "1" ]; then
    systemctl --user enable --now ptsync.service 2>/dev/null || true
    ok "serviço ptsync habilitado (systemctl --user status ptsync)"
    ok "o laço relê o engagement ativo a cada passada (ptstate use / init)"
    systemctl --user enable --now ptdash.service 2>/dev/null || true
    ok "dashboard ptdash habilitado em http://127.0.0.1:8731/ (systemctl --user status ptdash)"
  else
    systemctl --user disable --now ptsync.service 2>/dev/null || true
    systemctl --user disable --now ptdash.service 2>/dev/null || true
    ok "serviços ptsync e ptdash instalados e desligados — este host não é o de revisão"
  fi
elif [ "$NOTION_REACHABLE" = "1" ]; then
  warn "systemd --user indisponível. Rode em tmux:"
  warn "  tmux new -d -s ptsync 'PYTHONPATH=\"$REPO/src\" python3 -m pttools.ptsync --loop'"
  warn "  tmux new -d -s ptdash 'PYTHONPATH=\"$REPO/src\" python3 -m pttools.ptdash --bind 0.0.0.0 --allow-remote --port 8731'"
else
  warn "systemd --user indisponível e Notion bloqueado aqui. Não suba ptsync neste host."
  warn "Na VM local: PT_DRAIN_SSH=kali@<IP> PT_DRAIN_REMOTE_DIR=~/pentest/<slug> ./pt-drain.sh --loop"
fi

if [ "$NOTION_REACHABLE" != "1" ]; then
  PASSO4="4. Trabalhe no Kali da cooperativa (o estado fica local). Na VM local, suba o drenador apontando para o engagement — ver MEMENTO.md."
elif grep -q '^export PT_AUTOSYNC=1$' "$CFG/env"; then
  PASSO4="4. Trabalhe normalmente; cada escrita sincroniza com o Notion (PT_AUTOSYNC=1)."
else
  PASSO4="4. PT_AUTOSYNC está desligado. Sincronize com 'ptstate sync --once' ou ligue-o em $CFG/env."
fi

cat <<FIM

$(ok "bootstrap concluído")
Nota: os wrappers apontam para $REPO; se mover esta pasta, rode ./pt-bootstrap.sh novamente.
Próximos passos:
  1. Edite  $CFG/secrets.env  (token do Notion e database_id). No Kali da cooperativa bloqueado, o token só é necessário na VM local.
  2. Inicie um engagement:
       ptstate init --coop <COOP> --ciclo $(date +%Y-%m) --tracks interno-ad,web-apis
  3. Anexe os contratos de $CFG/agents aos prompts dos seus dois agentes no Opencode.
  $PASSO4
FIM
