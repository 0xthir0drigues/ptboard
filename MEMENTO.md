# Memento — pipeline de pentest (ptstate + ptsync + Notion)

Fluxo: o estado vive no **Kali da cooperativa** (*offline-first*). Como o
FortiGate bloqueia `api.notion.com`, a sincronização sai de um host com egress
limpo (**WSL no notebook**), que puxa o estado por SSH e reconcilia com o Notion.
O Notion é a camada de apresentação; o relatório PTES nasce do `relatorio.md`.

---

## 1. Kali da cooperativa — uma vez por máquina

```bash
cd ~/pentest/AI\ Pentesting
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
```

A sonda neste host não alcança o Notion. O bootstrap grava `PT_AUTOSYNC=0` e
deixa o serviço `ptsync` desligado. Bootstrap antigo ainda com o serviço ativo:
`systemctl --user disable --now ptsync`.

## 2. WSL no notebook — drenador, uma vez por máquina

```bash
cd ~/"AI Pentesting"
sudo apt install -y rsync tmux
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
nano ~/.config/pt/secrets.env     # cole o token do Notion (database_id já preenchido)
# chave SSH p/ o Kali (evita senha a cada ciclo):
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id kali@<IP_DO_KALI>
```

## 3. A cada novo engagement

No Kali:
```bash
ptstate init --coop <COOP> --ciclo AAAA-MM --tracks interno-ad,web-apis \
  --scope "<alvos>" --window "<janela>"
```
Slug já existente: o `init` recusa. Reativar com `ptstate use <caminho>`, ou
regravar só metadados com `--force` (achados preservados).
No WSL, (re)inicia o drenador apontando para o novo diretório:
```bash
tmux kill-session -t drain 2>/dev/null
tmux new -d -s drain 'PT_DRAIN_SSH=kali@<IP> \
  PT_DRAIN_REMOTE_DIR=/home/kali/pentest/<COOP>-<CICLO> \
  ~/"AI Pentesting"/pt-drain.sh --loop'
```

## 4. Durante o trabalho — no Kali (agentes ou manual)

```bash
ptstate finding add --track interno-ad --sev Alta --title "..." \
  --cwe CWE-n --mitre T#### --host IP:porta --cvss "CVSS:4.0/..." \
  --description "..." --etapa "..." --pontos "IP:porta,IP:porta" \
  --impact "..." --recommendation "..." --references "url" \
  --evidence artifacts/arquivo --comando "..."
ptstate finding set F-0001 --status confirmado
ptstate host add 10.0.0.10 --hostname DC01 --os "Windows Server 2019" --roles DC,LDAP
# o mesmo IP de novo mescla; campo omitido é preservado
ptstate todo add --track web-apis "Testar SSTI em /login"
ptstate todo set T-0001 --status "em andamento"
ptstate todo done T-0001
ptstate finding show F-0001
ptstate export --finding F-0001
ptstate engagements
ptstate phase --set "Em execução"
ptstate status            # resumo + pendência de sync
```

Template de falha (corpo do achado, nesta ordem): Cálculo CVSS 4.0, Descrição,
Etapa do Teste, Pontos Afetados, Impactos, Recomendações, Referências,
Exploração e evidências / Comando usado.

## 5. Verificação e diagnóstico

```bash
ptstate status                 # no Kali
ptsync --probe                 # no WSL: deve dar ONLINE
tmux attach -t drain           # acompanha a drenagem (Ctrl-b d para destacar)
```

Estados da sonda: `ONLINE` (sincroniza) · `BLOCKED`/`BLOCKED_TLS`/`OFFLINE`
(aguarda/drenado) · `AUTH_ERROR` (token inválido) · `FORBIDDEN` (API no ar,
integração sem acesso à database).

## Segurança

- Credenciais do alvo (domínio, máquinas) **não entram no pipeline**; o achado
  só referencia o caminho da evidência em `artifacts/`.
- `secrets.env` guarda apenas o token do Notion e o `database_id`; permissão 600.
  O token vive em dois lugares: WSL (drenador) e Kali. Rotacione-o se vazar.
- Evidências pesadas ficam em `artifacts/`; não vão para o git nem para o Notion.
