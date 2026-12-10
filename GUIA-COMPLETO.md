# Guia completo — pipeline de pentest (ptstate + ptsync + Notion)

Pacote `pttools` (Python, só biblioteca padrão). Mantém o estado de um pentest
em arquivos locais no Kali da cooperativa e o sincroniza com a database
**Pentests** no Notion. Este guia cobre o processo de ponta a ponta: conceito,
instalação, rotina por engagement, sincronização, verificação, diagnóstico e
segurança.

> Princípio central: **o estado vive localmente no Kali da cooperativa (fonte
> da verdade, offline-first); o Notion é a camada de apresentação.** As
> evidências pesadas nunca saem do Kali; o Notion recebe apenas o registro
> estruturado.

---

## 1. Por que existe e por que há um "drenador"

O Kali da cooperativa fica atrás de um FortiGate (40F) que intercepta TLS e
**bloqueia `api.notion.com`** por domínio. Logo, o Kali não alcança o Notion
diretamente. Solução: o sincronizador (`ptsync`) roda em um **host com saída
limpa** — uma VM local com Kali no notebook de trabalho —, que puxa o estado do
Kali da cooperativa por SSH e sincroniza de lá. Esse processo na VM é o
**drenador** (`pt-drain.sh`).

A VM é um host Linux separado do Kali da cooperativa. Ela precisa de duas rotas
simultâneas: saída limpa até `api.notion.com` (fora do FortiGate) e alcance por
SSH ao Kali da cooperativa. Em NAT, a VM costuma herdar as duas rotas do host —
a internet do notebook para o Notion e a rota da VPN (FortiClient) para o Kali.
O navegador do Windows abre o dashboard em `http://<IP_DA_VM>:8731/`.

---

## 2. Peças

- **Diretório do engagement** (`~/pentest/<coop>-<ciclo>/`):
  - `engagement.json` — metadados (coop, ciclo, trilhas, status, escopo, janela).
  - `findings.jsonl`, `hosts.jsonl`, `todo.jsonl` — logs append-only.
  - `state.json` — projeção (snapshot) regenerável.
  - `relatorio.md` — rascunho do relatório PTES, regenerado a cada snapshot.
  - `artifacts/` — evidências (nunca sobem ao Notion nem ao git).
  - `.sync/` — `notion_map.json` (idempotência), `dirty` (pendência), `journal.jsonl` (auditoria), travas `*.lock`.
- **`ptstate`** — CLI que os agentes (e você) chamam para registrar o estado.
- **`ptsync`** — sincroniza o estado local com o Notion via API REST.
- **`pt-drain.sh`** — roda o `ptsync` de fora da rede restrita (o drenador).
- **`pt-bootstrap.sh`** — instalador idempotente por máquina.
- **Contratos dos agentes** (`agents/*.md`) — anexados aos prompts do Opencode.

---

## 3. Instalação por máquina (uma vez)

### 3.1 Kali da cooperativa

```bash
cd ~/ptboard
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"     # ou reabra o shell
```

A sonda do bootstrap, neste host, volta `BLOCKED`, `BLOCKED_TLS` ou `OFFLINE`.
O script grava `PT_AUTOSYNC=0` e deixa o serviço `ptsync` desligado. Se um
bootstrap antigo ainda tiver o serviço ativo:

```bash
systemctl --user disable --now ptsync 2>/dev/null || true
```

### 3.2 VM local no notebook (o drenador)

A VM é um host Kali em VMware, VirtualBox ou Hyper-V. Antes do bootstrap,
garanta as rotas: `curl -sI https://api.notion.com` deve responder (saída limpa,
fora do FortiGate) e `ping <IP_DO_KALI>` deve alcançar o Kali da cooperativa
(em NAT, a VM herda a rota da VPN do host). A VM Kali tem systemd nativo — não
precisa do ajuste de `wsl.conf` que o WSL exigia.

```bash
cd ~/ptboard
sudo apt install -y rsync tmux
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
nano ~/.config/pt/secrets.env            # cole o token do Notion (database_id já vem preenchido)
# chave SSH para o Kali (evita senha a cada ciclo do drenador):
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id kali@<IP_DO_KALI>
```

Confirme o alcance ao Notion a partir da VM: `ptsync --probe` deve retornar `ONLINE`.

---

## 4. Por engagement

### 4.1 No Kali da cooperativa — iniciar o engagement

```bash
ptstate init --coop <COOP> --ciclo AAAA-MM --tracks interno-ad,web-apis \
  --window "<janela>"
```
Isto cria `~/pentest/<COOP>-<ciclo>/` e o torna o engagement ativo. Se o slug
já existir, o comando recusa. Para regravar só os metadados (achados, hosts e
todos preservados): `ptstate init ... --force`. Para apenas reativar:
`ptstate use ~/pentest/<COOP>-<ciclo>`.

### 4.2 Na VM local — subir o drenador apontando para esse engagement

É **um comando só** (variáveis de ambiente na frente do script, embrulhado em tmux):

```bash
tmux new -d -s drain 'PT_DRAIN_SSH=kali@<IP> PT_DRAIN_REMOTE_DIR=/home/kali/pentest/<COOP>-<ciclo> ~/ptboard/pt-drain.sh --loop'
```

- `PT_DRAIN_SSH` — usuário@IP do Kali da cooperativa.
- `PT_DRAIN_REMOTE_DIR` — a pasta do engagement no Kali da cooperativa.
- O drenador roda em laço (padrão a cada 180s; `--interval N` para mudar).
- Ao **trocar de engagement**: `tmux kill-session -t drain` e suba de novo com o novo `PT_DRAIN_REMOTE_DIR`.

---

## 5. Durante o trabalho (no Kali da cooperativa)

Os agentes do Opencode (ou você) registram tudo por `ptstate`. Verbos:

```bash
# achados
ptstate finding add --track interno-ad --sev Alta --title "..." \
  --cwe CWE-287 --mitre T1557.001 --host 10.0.0.10:636 \
  --cvss "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N" \
  --description "..." --etapa "..." --pontos "10.0.0.10:636,10.0.0.11:636" \
  --impact "..." --recommendation "..." --references "https://..." \
  --evidence artifacts/ldeep_cb.txt --comando "ldeep ldap ..."
ptstate finding set F-0001 --status confirmado      # evolui o estado
ptstate finding list
ptstate finding show F-0001
ptstate export --finding F-0001          # formato de redação; score calculado do vetor

# hosts e fatos a investigar
ptstate host add 10.0.0.10 --hostname DC01 --os "Windows Server 2019" --roles DC,LDAP
ptstate todo add --track web-apis "Testar SSTI em /login"
ptstate todo set T-0001 --status "em andamento"
ptstate todo done T-0001

# fase, resumo, status
ptstate phase --set "Em execução"
ptstate snapshot        # regenera state.json e relatorio.md
ptstate status          # resumo + pendência de sync
```

**Template de falha** (corpo de cada achado no Notion, nesta ordem): Cálculo
CVSS 4.0, Descrição, Etapa do Teste, Pontos Afetados, Impactos, Recomendações,
Referências, Exploração e evidências / Comando usado. Mapeamento para a CLI:
`--cvss`, `--description`, `--etapa`, `--pontos`, `--impact`, `--recommendation`,
`--references`, `--evidence` + `--comando`.

Validações: severidade, status e trilha restritos; CWE no formato `CWE-<n>`;
CVSS validado como vetor 4.0 completo (um vetor inválido é rejeitado). O score
numérico é calculado na hora de projetar o relatório e o corpo do Notion.
`--comando` com `-p`, `--password`, `--hashes`, `ntlm:` ou `secret_` gera um
aviso: o texto é gravado mesmo assim, e sobe ao Notion.

Cada escrita faz append no `.jsonl`, regenera `state.json` e `relatorio.md` e
marca o estado como pendente. Com `PT_AUTOSYNC=1` dispara um `ptsync` em
segundo plano. No Kali da cooperativa o bootstrap deixa esse valor em `0`, então
a escrita não tenta falar com o Notion. **Nada disso depende de rede**, por
isso o trabalho nunca trava.

`ptstate host add` no mesmo IP mescla: um campo omitido conserva o valor já
gravado.

---

## 6. Como a sincronização funciona

### 6.1 A sonda de conectividade (`ptsync`)

| Estado | Significado | Ação |
|---|---|---|
| `ONLINE` | API alcançável | reconcilia e limpa a pendência |
| `BLOCKED` | filtro por domínio/proxy (HTTP 403 sem corpo da API, 407 ou reset de SNI) | não sincroniza; aguarda a drenagem |
| `BLOCKED_TLS` | certificado não confiável (interceptação sem CA no trust store) | idem |
| `OFFLINE` | sem rota / DNS / timeout | idem |
| `AUTH_ERROR` | alcançável, token inválido (HTTP 401) | registra e mantém a pendência |
| `FORBIDDEN` | alcançável, integração sem acesso à database (HTTP 403 com corpo da API) | registra e mantém a pendência; compartilhe a base com a integração |

Robustez: o cliente Notion repete requisições em 429 (rate limit) e 5xx, com
backoff e respeito ao `Retry-After`.

### 6.2 Reconciliação declarativa e idempotente

"Faça o Notion refletir o estado local." Um mapa `finding_id → notion_page_id`
(em `.sync/notion_map.json`) garante que reexecutar nunca duplique. A cada
criação remota o mapa é salvo de imediato, e cada passada roda sob
`.sync/sync.lock` (dois syncs simultâneos não geram páginas duplicadas).

Resultado no Notion: a linha do engagement na database **Pentests** (com status),
a sub-database **Achados** (uma linha por vulnerabilidade, com Severidade/Status/
Trilha/CVSS/CWE/MITRE/Host como colunas), o corpo de cada achado no template de
8 seções, e um bloco de resumo no topo da página.

### 6.3 O drenador (`pt-drain.sh`), ciclo a ciclo

1. Lê o carimbo do `dirty` no Kali da cooperativa (antes).
2. `rsync` por SSH puxando o engagement (menos `artifacts/` e `.sync/*.lock`).
3. Roda `ptsync --once --force` sobre a cópia local, reconciliando com o Notion.
4. Devolve o `notion_map.json` ao Kali da cooperativa (preserva a idempotência).
5. Relê o carimbo do `dirty` (depois). Se **nada mudou** no Kali durante o sync,
   devolve `state.json`/`relatorio.md` e **limpa o `dirty` do Kali**; se mudou,
   mantém a pendência para o próximo ciclo pegar.

O laço local do `ptsync` (serviço no host em que a sonda volta `ONLINE`) relê
`~/.config/pt/active` a cada passada. `ptstate init` e `ptstate use` passam a
valer no ciclo seguinte, sem reiniciar o serviço. O drenador não faz isso: ao
trocar de engagement, recrie a sessão `drain` com o novo `PT_DRAIN_REMOTE_DIR`.

---

## 7. Verificação e diagnóstico

```bash
ptstate status                 # no Kali da cooperativa: contadores + pendência + vínculo com o Notion
ptsync --probe                 # na VM: deve dar ONLINE
tmux attach -t drain           # acompanha o drenador (Ctrl-b d para destacar)
```
A página do engagement na database Pentests é a confirmação final. O
`relatorio.md` local é a base do relatório formal.

---

## 8. Troubleshooting

- **`ptsync --probe` dá `OFFLINE`/`BLOCKED` no Kali da cooperativa:** esperado —
  o FortiGate bloqueia o Notion lá. O sync real sai da VM (drenador).
- **Drenador pede senha do Kali a cada ciclo:** falta a chave SSH; rode
  `ssh-copy-id kali@<IP>`.
- **VM não alcança o Kali da cooperativa:** confira a rota (em NAT, a VM herda a
  VPN do host; teste `ping <IP_DO_KALI>` e `ssh kali@<IP> echo ok`).
- **Navegador do Windows não abre `http://<IP_DA_VM>:8731/`:** falta rota host→VM
  na 8731 (use adaptador host-only ou encaminhe a porta), ou o firewall da VM
  bloqueia (`sudo ufw allow 8731/tcp`), ou o dashboard subiu só em `127.0.0.1`
  (suba com `--bind 0.0.0.0 --allow-remote`).
- **`AUTH_ERROR`:** token do Notion inválido/expirado em `~/.config/pt/secrets.env`.
- **`ptstate: command not found`:** `export PATH="$HOME/.local/bin:$PATH"` ou reabra o shell.
- **Mudou a pasta do projeto de lugar:** rode `./pt-bootstrap.sh` de novo (os
  wrappers apontam para o caminho do repositório).
- **Corpo de achado antigo não reflete o template:** a reescrita do corpo só
  ocorre quando o conteúdo do achado muda; para forçar a reescrita de todos,
  remova as chaves de hash (`#...`) do `notion_map.json` no Kali e rode mais um ciclo.

---

## 9. Segurança

- Credenciais do alvo (contas de domínio, máquinas, hashes) **não entram no
  pipeline**; o achado só referencia o caminho da evidência em `artifacts/`.
- `secrets.env` guarda apenas o token do Notion e o `database_id`; permissão 600.
  O token vive em dois lugares (VM e Kali da cooperativa); rotacione-o se vazar.
- Evidências ficam em `artifacts/` e não sobem ao Notion nem ao git.
- `PT_AUTOSYNC=1` envia o texto dos achados ao Notion sem etapa de revisão; para
  exigir envio manual, troque para `0` em `~/.config/pt/env`.

---

## 10. Estrutura do repositório

```
pyproject.toml            empacotamento (stdlib-only)
pt-bootstrap.sh           bootstrap idempotente por ambiente
pt-drain.sh               drenagem via SSH (roda na VM/notebook)
MEMENTO.md                guia operacional rápido
README.md                 arquitetura e caso real
GUIA-COMPLETO.md          este guia
src/pttools/
  models.py               schemas (Finding, Host, Todo, Engagement) + validações
  cvss4.py                score CVSS 4.0 (tabelas do calculador FIRST)
  config.py               paths do engagement e leitura de segredos
  store.py                persistência append-only + projeção + travas de ID
  ptstate.py              CLI invocada pelos agentes
  notion.py               cliente REST (urllib) + sonda + retentativa
  ptsync.py               reconciliação + travas de sync/laço + fallback git
  report.py               projeção do relatorio.md
agents/                   contratos de estado (interno-ad, web-apis)
config/secrets.env.example
systemd/ptsync.service    unit systemd --user
```

---

## 11. Referência rápida de comandos

```bash
# Kali da cooperativa — iniciar engagement
ptstate init --coop <COOP> --ciclo AAAA-MM --tracks interno-ad,web-apis

# VM local — subir o drenador (um comando)
tmux new -d -s drain 'PT_DRAIN_SSH=kali@<IP> PT_DRAIN_REMOTE_DIR=/home/kali/pentest/<COOP>-<ciclo> ~/ptboard/pt-drain.sh --loop'

# Kali da cooperativa — durante o trabalho
ptstate finding add --track <t> --sev <S> --title "..." [demais campos]
ptstate finding set <ID> --status confirmado
ptstate host add <IP> --hostname ... --roles DC
ptstate todo add --track <t> "..."
ptstate status

# Verificação
ptsync --probe            # VM local
tmux attach -t drain      # VM local
```
