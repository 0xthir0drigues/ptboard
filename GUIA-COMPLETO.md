# Guia completo — pipeline de pentest (ptstate + ptdash + ptsync + Notion)

Pacote `pttools` (Python, só biblioteca padrão). Mantém o estado de um pentest
em arquivos locais no Kali, traz uma cópia ao notebook (WSL) para revisão no
dashboard local (`ptdash`) e publica seletivamente na database **Pentests** do
Notion. Este guia cobre o funcionamento interno e a operação de ponta a ponta:
conceito, instalação, rotina por engagement, revisão, sincronização,
verificação, diagnóstico e segurança.

> Princípio central: **o estado vive localmente no Kali (fonte da verdade,
> offline-first); o notebook (WSL) revisa; o Notion só recebe o que você marcar
> como `publicado`.** As evidências pesadas (`artifacts/`) nunca saem do Kali.

---

## 1. Por que existem o drenador e a revisão local

O Kali da cooperativa fica atrás de um FortiGate (40F) que intercepta TLS e
**bloqueia `api.notion.com`** por domínio. Logo, o Kali não alcança o Notion
diretamente.

A solução separa o fluxo em duas etapas:

1. **Drenagem (`pt-drain.sh`):** roda no WSL do notebook (saída limpa) e puxa o
   estado do Kali por `rsync`/SSH, sem publicar nada no Notion.
2. **Revisão e publicação (`ptdash` + `ptsync`):** o dashboard local no WSL
   (`http://127.0.0.1:8731/`) exibe achados, hosts e pendências. Somente os
   achados marcados como `publicado` na fila local (`.sync/review.json`) são
   enviados ao Notion pelo `ptsync`.

---

## 2. Peças

- **Diretório do engagement** (`~/pentest/<coop>-<ciclo>/` no Kali; cópia em
  `~/pentest-drain/<coop>-<ciclo>/` no WSL):
  - `engagement.json` — metadados (coop, ciclo, trilhas, status, escopo,
    exclusões, janela, contato).
  - `findings.jsonl`, `hosts.jsonl`, `todo.jsonl` — logs append-only.
  - `state.json` — projeção (snapshot) regenerável.
  - `relatorio.md` — rascunho do relatório PTES, regenerado a cada snapshot.
  - `artifacts/` — evidências (nunca saem do Kali nem sobem ao Notion ou git).
  - `.sync/` — `notion_map.json` (idempotência), `review.json` (fila de revisão
    local no notebook; não volta ao Kali), `dirty` (pendência), `journal.jsonl`
    (auditoria), travas `*.lock`.
- **`ptstate`** — CLI que os agentes (e você) chamam no Kali para registrar o
  estado.
- **`ptdash`** — dashboard web local de revisão, exportação (Markdown/PDF) e
  publicação seletiva no Notion.
- **`ptsync`** — sincronizador declarativo com o Notion via API REST (só envia
  achados marcados como `publicado` em `.sync/review.json`).
- **`pt-drain.sh`** — puxa o estado do Kali para o WSL via `rsync`/SSH e
  devolve `.sync/notion_map.json` ao Kali. Não publica no Notion.
- **`pt-bootstrap.sh`** — instalador idempotente por máquina (wrappers
  `ptstate`/`ptsync`, contratos dos agentes, sonda de conectividade e serviços
  `systemd --user`).
- **Contratos dos agentes** (`agents/*.md`) — anexados aos prompts do Opencode.

---

## 3. Instalação por máquina (uma vez)

O passo a passo detalhado de clone, `systemd` no WSL e cópia para o Kali está
no `README.md`. Em resumo:

### 3.1 Kali da cooperativa

```bash
sudo apt update && sudo apt install -y openssh-server rsync python3
sudo systemctl enable --now ssh
cd ~/ptboard
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"     # ou reabra o shell
```

A sonda do bootstrap, neste host, volta `BLOCKED`, `BLOCKED_TLS` ou `OFFLINE`.
O script grava `PT_AUTOSYNC=0` e deixa `ptsync.service` e `ptdash.service`
desligados. O Kali **não** precisa do token do Notion. Se um bootstrap antigo
ainda tiver algum serviço ativo:

```bash
systemctl --user disable --now ptsync.service ptdash.service 2>/dev/null || true
```

### 3.2 WSL no notebook (drenagem, revisão e publicação)

```bash
sudo apt update && sudo apt install -y git rsync openssh-client python3
cd ~/ptboard
./pt-bootstrap.sh
nano ~/.config/pt/secrets.env            # cole o token do Notion (database_id já vem preenchido)
./pt-bootstrap.sh                        # segunda passada já com o token: habilita ptdash.service e ptsync.service
export PATH="$HOME/.local/bin:$PATH"
# chave SSH para o Kali (evita senha na puxada e no dashboard):
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id kali@<IP_DO_KALI>
```

Confirme o alcance ao Notion e o serviço do dashboard:

```bash
ptsync --probe                           # deve retornar ONLINE
systemctl --user status ptdash.service
```

Com `ONLINE` e `systemd --user` ativo, o bootstrap liga o `ptdash.service` em
`0.0.0.0:8731` (para o navegador do Windows abrir `http://127.0.0.1:8731/`) e o
`ptsync.service` (que fica em espera sem engagement ativo no WSL).

---

## 4. Por engagement

### 4.1 No Kali — iniciar o engagement

```bash
ptstate init --coop <COOP> --ciclo AAAA-MM --tracks interno-ad,web-apis \
  --window "<janela>" --contact "<contato>"
```

Isto cria `~/pentest/<COOP>-<ciclo>/` e o torna o engagement ativo. Se o slug
já existir, o comando recusa. Para regravar só os metadados (achados, hosts e
todos preservados): `ptstate init ... --force`. Para apenas reativar:
`ptstate use ~/pentest/<COOP>-<ciclo>`.

### 4.2 No WSL — configurar `drain.env` e puxar

Aponte `~/.config/pt/drain.env` (`chmod 600`) para o engagement atual:

```bash
cat > ~/.config/pt/drain.env << 'EOF'
PT_DRAIN_SSH=kali@<IP_DO_KALI>
PT_DRAIN_REMOTE_DIR=/home/kali/pentest/<COOP>-<ciclo>
PT_DRAIN_LOCAL_DIR=/home/<usuario>/pentest-drain/<COOP>-<ciclo>
EOF
chmod 600 ~/.config/pt/drain.env
```

O dashboard relê `drain.env` a cada ação. Você pode puxar pelo botão **Puxar do
Kali** em `http://127.0.0.1:8731/` ou pelo terminal (uma vez ou em laço):

```bash
set -a; . ~/.config/pt/drain.env; set +a
bash ~/ptboard/pt-drain.sh                       # uma passada
bash ~/ptboard/pt-drain.sh --loop --interval 180 # laço contínuo
```

Ao trocar de engagement, atualize `drain.env` (e reinicie o laço manual, caso
esteja rodando `pt-drain.sh --loop`).

---

## 5. Durante o trabalho (no Kali)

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
ptstate status          # resumo + pendência local
```

**Template de falha** (corpo de cada achado no Notion, nesta ordem): Cálculo
CVSS 4.0, Descrição, Etapa do Teste, Pontos Afetados, Impactos, Recomendações,
Referências, Exploração e evidências / Comando usado. Mapeamento para a CLI:
`--cvss`, `--description`, `--etapa`, `--pontos`, `--impact`, `--recommendation`,
`--references`, `--evidence` + `--comando`.

Validações: severidade, status e trilha restritos; CWE no formato `CWE-<n>`;
CVSS validado como vetor 4.0 completo (um vetor inválido é rejeitado). O score
numérico é calculado na hora de projetar o relatório, o dashboard e o corpo do
Notion.

`--comando` com `-p`, `--password`, `--pass`, `--hashes`, `ntlm:`, `secret_` ou
`Bearer` gera um aviso: o texto é gravado mesmo assim e aparece marcado como
**segredo** no dashboard (filtro *só com segredo*). Remova a credencial antes
de publicar.

Cada escrita faz append no `.jsonl`, regenera `state.json` e `relatorio.md` e
marca o estado local como pendente (`.sync/dirty`). Com `PT_AUTOSYNC=1` dispara
um `ptsync --once` em segundo plano — que ainda respeita a fila de revisão e só
envia achados marcados como `publicado`. No Kali da cooperativa o bootstrap
deixa `PT_AUTOSYNC=0`, então a escrita não tenta falar com o Notion. **Nada
disso depende de rede**, por isso o trabalho nunca trava.

`ptstate host add` no mesmo IP mescla: um campo omitido conserva o valor já
gravado.

---

## 6. Como a revisão e a sincronização funcionam

### 6.1 A sonda de conectividade (`ptsync`)

| Estado | Significado | Ação |
|---|---|---|
| `ONLINE` | API alcançável | reconcilia e limpa a pendência local |
| `BLOCKED` | filtro por domínio/proxy (HTTP 403 sem corpo da API, 407 ou reset de SNI) | não sincroniza; aguarda a drenagem |
| `BLOCKED_TLS` | certificado não confiável (interceptação sem CA no trust store) | idem |
| `OFFLINE` | sem rota / DNS / timeout | idem |
| `AUTH_ERROR` | alcançável, token inválido (HTTP 401) | registra e mantém a pendência |
| `FORBIDDEN` | alcançável, integração sem acesso à database (HTTP 403 com corpo da API) | registra e mantém a pendência; compartilhe a base com a integração |

Robustez: o cliente Notion (`notion.py`) repete requisições em HTTP 429 (rate
limit) e 5xx, com backoff exponencial e respeito ao cabeçalho `Retry-After`.

### 6.2 Fila de revisão local (`review.json` e `ptdash`)

As decisões de revisão ficam somente na cópia local do notebook, em
`.sync/review.json`, fora do Kali:

- `rascunho` (padrão) — não vai ao Notion.
- `revisado` — texto aceito na revisão; ainda não vai ao Notion.
- `descartado` — fica de fora do Notion.
- `publicado` — liberado para criação ou atualização no Notion.

Cada decisão guarda o `content_hash()` do achado (todos os campos exceto
timestamps). Se o conteúdo do achado mudar no Kali depois da revisão, na
próxima puxada o dashboard sinaliza **alterado** (`stale`) e a decisão efetiva
volta a `rascunho` até você revisar e publicar de novo.

Pelo dashboard também é possível:

- Alterar **status** do achado e **fase** do engagement: grava na cópia local e,
  quando o engagement aberto coincide com `PT_DRAIN_LOCAL_DIR`, envia o comando
  equivalente ao Kali por SSH (`ptstate finding set` / `ptstate phase`).
- Exportar um ou mais achados em **Markdown**, **PDF** (gerado apenas com a
  biblioteca padrão) ou copiar a redação para a área de transferência.

### 6.3 Reconciliação declarativa e idempotente (`ptsync`)

"Faça o Notion refletir os achados marcados como `publicado`."

- Se não houver nenhum achado `publicado` e o engagement ainda não tiver página
  registrada em `.sync/notion_map.json`, `reconcile()` retorna sem criar nada
  no Notion.
- Um mapa `finding_id → notion_page_id` e hashes `#finding_id` (em
  `.sync/notion_map.json`) garante idempotência — reexecutar nunca duplica. A
  cada criação remota o mapa é salvo de imediato, e cada passada roda sob
  `.sync/sync.lock` (dois syncs simultâneos não geram páginas duplicadas).
- Ao atualizar um achado já publicado cujo hash mudou, o `ptsync` atualiza as
  propriedades e **reescreve os blocos do corpo** da página no Notion com as 8
  seções do template.
- Ao publicar pelo dashboard, se `ptsync` concluir com sucesso (`rc == 0`) e o
  engagement for o alvo de `PT_DRAIN_LOCAL_DIR`, o `ptdash` envia o
  `notion_map.json` atualizado de volta ao Kali via `scp`.

Resultado no Notion: a linha do engagement na database **Pentests** (com
status), a sub-database **Achados** (uma linha por vulnerabilidade publicada,
com Severidade/Status/Trilha/CVSS/CWE/MITRE/Host como colunas), o corpo de cada
achado no template de 8 seções e um bloco de resumo no topo da página.

Opcionalmente, se `PT_SYNC_GIT_REMOTE` estiver definido em `secrets.env`, o
`ptsync` também faz backup best-effort do diretório do engagement via Git
(excluindo `artifacts/` e `.sync/review.json`).

### 6.4 O drenador (`pt-drain.sh`), ciclo a ciclo

O `pt-drain.sh` **não publica no Notion** e não executa `ptsync`. Cada passada
faz apenas duas etapas:

1. `rsync -az` do Kali (`$PT_DRAIN_SSH:$PT_DRAIN_REMOTE_DIR/`) para a cópia
   local no WSL (`$PT_DRAIN_LOCAL_DIR/`), excluindo `artifacts/`,
   `.sync/*.lock` e `.sync/review.json`.
2. Se existir `.sync/notion_map.json` na cópia local (gerado por uma publicação
   anterior), `rsync -az` devolve esse arquivo ao Kali para preservar a
   idempotência.

O drenador não devolve `state.json`/`relatorio.md` nem limpa `.sync/dirty` no
Kali.

O laço local do `ptsync` (`ptsync.service` no host em que a sonda volta
`ONLINE`) relê `~/.config/pt/active` a cada passada. Já o `pt-drain.sh` lê as
variáveis `PT_DRAIN_*` do ambiente no momento em que é iniciado.

---

## 7. Verificação e diagnóstico

```bash
ptstate status                           # no Kali: contadores + pendência local + vínculo com Notion
ptsync --probe                           # no WSL: deve dar ONLINE
systemctl --user status ptdash.service   # no WSL: dashboard ativo na porta 8731
PYTHONPATH=src python3 -m unittest discover -s tests -v   # testes locais (Kali ou WSL)
```

Abra `http://127.0.0.1:8731/` no navegador do Windows para revisar e publicar. A
página do engagement na database **Pentests** confirma o que foi publicado; o
`relatorio.md` local é a base do relatório formal.

---

## 8. Troubleshooting

- **`ptsync --probe` dá `OFFLINE`/`BLOCKED` no Kali:** esperado — o FortiGate
  bloqueia o Notion lá. A revisão e a publicação saem do WSL.
- **Puxada pede senha do Kali ou falha:** falta chave SSH sem senha ou o SSH
  está desligado no Kali (`ssh-copy-id kali@<IP>` e `sudo systemctl start ssh`).
- **Botão *Puxar do Kali* desabilitado no dashboard:** faltam `PT_DRAIN_SSH` ou
  `PT_DRAIN_REMOTE_DIR` em `~/.config/pt/drain.env`.
- **Página `http://127.0.0.1:8731/` não abre no Windows:** confira
  `systemctl --user status ptdash.service` e `ss -ltn | grep 8731`. Se o
  serviço estiver preso a `127.0.0.1` dentro do WSL, use
  `--bind 0.0.0.0 --allow-remote` (como definido em `systemd/ptdash.service`).
- **`AUTH_ERROR`:** token do Notion inválido/expirado em `~/.config/pt/secrets.env`.
- **`FORBIDDEN`:** a integração do Notion ainda não foi compartilhada na
  database **Pentests**.
- **`ptstate: command not found`:** `export PATH="$HOME/.local/bin:$PATH"` ou
  reabra o shell.
- **Mudou a pasta do projeto de lugar:** rode `./pt-bootstrap.sh` de novo (os
  wrappers e serviços apontam para o caminho do repositório).
- **Achado aparece como *alterado* no dashboard:** o texto mudou no Kali após a
  revisão; revise e publique novamente.
- **Forçar reescrita do corpo de um achado já publicado no Notion:** a
  reescrita só ocorre quando o hash muda; remova a chave `#<ID>` do
  `.sync/notion_map.json` na cópia local do WSL (e no Kali, se necessário) e
  publique novamente pelo dashboard.

---

## 9. Segurança

- Credenciais do alvo (senhas, hashes, tickets, tokens) **não entram no
  pipeline**; o achado referencia apenas o caminho da evidência em `artifacts/`.
- `secrets.env` (token do Notion e `database_id`) e `drain.env` (SSH e pastas
  do dreno, sem senha — use chave SSH) ficam com permissão `600` e estão no
  `.gitignore`.
- **O token do Notion fica somente no WSL**, nunca no Kali. Se vazar, revogue
  em https://www.notion.so/my-integrations.
- Evidências ficam em `artifacts/` no Kali e não sobem ao Notion, ao git nem ao
  dreno.
- Mesmo com `PT_AUTOSYNC=1`, o `ptsync` **não envia** rascunhos: só achados
  marcados como `publicado` em `.sync/review.json` sobem ao Notion.
- O `ptdash.service` escuta em `0.0.0.0:8731` para permitir acesso do navegador
  do Windows ao WSL. Não exponha a porta `8731` em redes não confiáveis.

---

## 10. Estrutura do repositório

```
pyproject.toml              empacotamento (stdlib-only)
pt-bootstrap.sh             bootstrap idempotente por ambiente
pt-drain.sh                 drenagem via SSH/rsync (roda no WSL/notebook)
MEMENTO.md                  guia operacional rápido
README.md                   instalação, operação diária e referência
GUIA-COMPLETO.md            este guia
docs/
  README.md                 índice da documentação
src/pttools/
  __init__.py               versão do pacote
  models.py                 schemas (Finding, Host, Todo, Engagement) + validações
  cvss4.py                  score CVSS 4.0 (tabelas do calculador FIRST)
  config.py                 paths do engagement e leitura de segredos
  store.py                  persistência append-only + projeção + travas de ID
  ptstate.py                CLI invocada pelos agentes e pelo operador
  notion.py                 cliente REST (urllib) + sonda + retentativa
  ptsync.py                 reconciliação seletiva + travas de sync/laço + fallback git
  review.py                 fila de revisão local (.sync/review.json) e detecção de segredo
  report.py                 projeção do relatorio.md e exportação por achado
  pdfexport.py              geração de PDF simples (stdlib-only)
  ptdash.py                 servidor HTTP do dashboard local de revisão (:8731)
  dash_static/
    index.html              interface web do dashboard
    fonts/                  fontes JetBrains Mono locais (offline)
agents/
  _contrato-estado.md       contrato único anexado aos agentes
  pentest-interno-ad.md     prompt base da trilha interno-ad
  pentest-web-apis.md       prompt base da trilha web-apis
config/
  secrets.env.example       modelo de ~/.config/pt/secrets.env
  drain.env.example         modelo de ~/.config/pt/drain.env
systemd/
  ptdash.service            unit systemd --user do dashboard
  ptsync.service            unit systemd --user do sincronizador
tests/
  test_pttools.py           testes de CVSS 4.0, sonda Notion, store e CLI
  test_review.py            testes da fila de revisão e exportação PDF
```

---

## 11. Referência rápida de comandos

```bash
# Kali — iniciar engagement
ptstate init --coop <COOP> --ciclo AAAA-MM --tracks interno-ad,web-apis

# Kali — durante o trabalho
ptstate finding add --track <t> --sev <S> --title "..." [demais campos]
ptstate finding set <ID> --status confirmado
ptstate host add <IP> --hostname ... --roles DC
ptstate todo add --track <t> "..."
ptstate snapshot
ptstate status

# WSL — puxar estado do Kali (ou usar o botão "Puxar do Kali" no dashboard)
set -a; . ~/.config/pt/drain.env; set +a
bash ~/ptboard/pt-drain.sh [--loop --interval 180]

# WSL — verificação e dashboard
ptsync --probe
systemctl --user status ptdash.service
```
