# ptboard — fork de revisão

Fork do `AI Pentesting` para o notebook. O Kali continua gravando com `ptstate`.
Este diretório roda no WSL: puxa o estado por SSH, mostra um dashboard em
`127.0.0.1` e só então envia ao Notion o que você marcar como publicado.

```bash
cd ~/ptboard
./pt-bootstrap.sh
cp config/drain.env.example ~/.config/pt/drain.env   # edite SSH e o diretório do Kali
python3 -m pttools.ptdash
```

Abra `http://127.0.0.1:8731/`. O serviço recusa bind fora de localhost.

O `pt-drain.sh` deste fork não chama o Notion. O botão "Puxar do Kali" usa o
mesmo script. "Publicar" grava a decisão em `.sync/review.json` e roda o
`ptsync`, que ignora achado sem decisão `publicado`. Se o conteúdo mudar no
Kali, o hash muda e o item volta a rascunho.

O projeto original, sem essa trava, permanece em `AI Pentesting/`.

---

# AI Pentesting — pipeline de estado e sincronização

Pipeline para conduzir pentests assistidos por IA (*Opencode*, *Codex*,
*Claude Code*) em um Kali, com os dois agentes de pentest (interno/AD e web/APIs),
mantendo em disco o estado do engagement — achados, *hosts*, fatos a investigar —
e sincronizando-o de forma incremental com a página do pentest no Notion.

Projetado para ser flexível, ágil e o mais automático possível, resiliente a
redes de cooperativa com interceptação TLS (*FortiGate*), e reprodutível em
cada ambiente novo por meio de um único *script* de *bootstrap*.

## Princípios de projeto

- **Zero dependência de *runtime*.** `ptstate` e `ptsync` usam apenas a
  biblioteca padrão do Python. O *bootstrap* não precisa alcançar o *PyPI* —
  o que falharia dentro da cooperativa.
- **Estado append-only.** `findings.jsonl`, `hosts.jsonl` e `todo.jsonl` são
  gravados em modo *append* atômico; os dois agentes escrevem concorrentemente
  sem *lock*. O `state.json` é uma projeção derivada, regenerável.
- **Sincronização declarativa e idempotente.** O `ptsync` reconcilia o estado
  local com o Notion ("faça o Notion refletir o local"), mantendo um mapa
  `finding_id → notion_page_id`. Reexecutar nunca duplica.
- **Kali grava, WSL drena.** O estado nasce no Kali e não depende de
  `api.notion.com`. O *bootstrap* sonda a rede: se o Notion responde, o
  `ptsync` local sincroniza; se a sonda volta `BLOCKED`, `BLOCKED_TLS` ou
  `OFFLINE` (caso real do FortiGate), o autosync local fica desligado e a
  reconciliação sai do WSL via `pt-drain.sh`. Um repositório git privado
  continua como fallback opcional, desligado por padrão.

## Arquitetura

```
opencode/codex/claude-code  (Kali, dentro da cooperativa)
  ├── agente pentest-interno-ad ─┐
  └── agente pentest-web-apis ───┤  invocam ptstate (verbos determinísticos)
                                 ▼
   ~/pentest/<coop>-<ciclo>/     (estado local: fonte da verdade)
     ├── engagement.json         metadados
     ├── findings.jsonl          append-only
     ├── hosts.jsonl             append-only
     ├── todo.jsonl              append-only
     ├── state.json              projeção (snapshot)
     ├── relatorio.md            rascunho PTES, regenerado a cada escrita
     ├── artifacts/              evidências (não saem do Kali)
     └── .sync/notion_map.json   idempotência do sync
                                 │
                    ptsync --probe no bootstrap
            ┌────────────────────┴────────────────────┐
         ONLINE / AUTH_ERROR              BLOCKED / BLOCKED_TLS / OFFLINE
      sync direto neste host           Kali não fala com o Notion
      (PT_AUTOSYNC=1, systemd)         PT_AUTOSYNC=0, serviço desligado
                                                │
                                                ▼
                              WSL no notebook (egress limpo)
                              pt-drain.sh: rsync por SSH → ptsync → Notion
                                                │
                                                ▼
          Notion: database "Pentests" → página do engagement
          (linha + sub-database de Achados + bloco de resumo)
```

## Instalação (cada ambiente novo)

```bash
cd "<pasta do projeto>"
./pt-bootstrap.sh
```

O *bootstrap* é idempotente e:
instala os *wrappers* `ptstate`/`ptsync` em `~/.local/bin`;
cria `~/.config/pt/` com `secrets.env` (a partir do exemplo) e os contratos dos
agentes; cria `~/pentest/`; sonda `api.notion.com`. Se a sonda volta `ONLINE`
ou `AUTH_ERROR`, habilita `PT_AUTOSYNC=1` (instalação nova) e o serviço
`ptsync` no *systemd --user*. Se volta `BLOCKED`, `BLOCKED_TLS` ou `OFFLINE`,
grava `PT_AUTOSYNC=0` e deixa o serviço desligado: o sync desse host não
alcança o Notion, e a drenagem fica com o WSL. Um `PT_AUTOSYNC` já editado
em rede limpa é preservado.

Depois, edite `~/.config/pt/secrets.env` com o token do Notion e o `database_id`
da base "Pentests".

### Configuração do Notion

1. Crie uma integração interna em `https://www.notion.so/my-integrations`.
2. Compartilhe a database **Pentests** com essa integração.
3. Preencha em `~/.config/pt/secrets.env`:
   - `PT_NOTION_TOKEN` — o token `secret_...` da integração;
   - `PT_NOTION_PENTESTS_DB` — o `database_id` da base "Pentests".

No primeiro `ptsync`, o pipeline cria a linha do engagement na database, uma
sub-database **Achados** dentro da página e um bloco de resumo no topo.

## Uso

```bash
# iniciar um engagement (torna-se o ativo; recusa se o slug já existe)
ptstate init --coop CREDIALP --ciclo 2026-11 --tracks interno-ad,web-apis \
  --scope 10.0.0.0/24,app.credialp.local --window "2026-11-10 a 2026-11-21"
# regravar só metadados, preservando achados: ptstate init ... --force
# reativar um engagement existente: ptstate use ~/pentest/CREDIALP-2026-11

# registrar achados
ptstate finding add --track interno-ad --sev Alta \
  --title "LDAP channel binding não aplicado" --cwe CWE-287 \
  --mitre TA0006/T1557.001 --host 10.0.0.10:636 \
  --cvss "CVSS:4.0/AV:A/AC:L/..." --description "..." \
  --etapa "Enumeração autenticada do LDAP" --pontos "10.0.0.10:636,10.0.0.11:636" \
  --impact "..." --recommendation "..." --references "https://..." \
  --evidence artifacts/ldeep_cb.txt \
  --comando "ldeep ldap -u user -d dom.local -s ldaps://10.0.0.10 search"
# não coloque -p, --password, --hashes, ntlm: nem secret_ em --comando

# evoluir o estado de um achado
ptstate finding set F-0001 --status confirmado \
  --cvss "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
ptstate finding show F-0001
ptstate export --finding F-0001

# hosts e fatos a investigar
ptstate host add 10.0.0.10 --hostname DC01 --os "Windows Server 2019" --roles DC,LDAP
# segunda chamada para o mesmo IP mescla; campos omitidos são preservados
ptstate todo add --track web-apis "Testar SSTI no parâmetro redirect de /login"
ptstate todo set T-0003 --status "em andamento"
ptstate todo done T-0003
ptstate engagements

# fase, resumo e sincronização
ptstate phase --set "Em execução"
ptstate snapshot
ptstate status
ptstate sync --once
```

Cada escrita regenera `state.json` e `relatorio.md` e marca o engagement como
pendente. Com `PT_AUTOSYNC=1` (padrão do *bootstrap* só quando a sonda volta
`ONLINE`), a escrita também dispara um `ptsync --once` em segundo plano, sem
bloquear o agente. No Kali da cooperativa o *bootstrap* deixa esse valor em `0`.

## Modelo de sincronização

O agente roda no Kali da cooperativa. O `ptstate` grava o estado nesse Kali e
não espera rede. Quem fala com o Notion é o `ptsync`, e o *bootstrap* decide
onde ele roda a partir de `ptsync --probe`. Alcance da API da *DeepSeek* não
implica alcance do Notion: o FortiGate filtra por domínio.

| Estado | Significado | Ação |
|---|---|---|
| `ONLINE` | alcançável | reconcilia e limpa `dirty` |
| `AUTH_ERROR` | alcançável, token inválido (HTTP 401) | registra e mantém `dirty`; corrija `PT_NOTION_TOKEN` |
| `FORBIDDEN` | alcançável, integração sem acesso (HTTP 403 com corpo da API) | registra e mantém `dirty`; compartilhe a database com a integração |
| `BLOCKED` | filtro por domínio/proxy (HTTP 403 sem corpo da API, 407 ou *reset* de SNI) | não sincroniza; o WSL drena |
| `BLOCKED_TLS` | certificado não confiável (interceptação sem CA no *trust store*) | idem |
| `OFFLINE` | sem rota / DNS / timeout | idem |

### Caminho de produção na cooperativa: drenagem pelo SSH

Topologia confirmada em engagement real: FortiGate 40F intercepta TLS e bloqueia
`api.notion.com`. A *DeepSeek* passa (interceptada); o Notion sofre *timeout*.
O `pt-drain.sh` roda no WSL do notebook, que tem egress limpo (CA *Google Trust
Services*) e já alcança o Kali por SSH:

1. puxa o diretório do engagement por `rsync` sobre SSH (exceto `artifacts/` e locks);
2. roda `ptsync --once --force` sobre a cópia local;
3. devolve `notion_map.json` ao Kali, preservando a idempotência;
4. se o Kali não escreveu durante o ciclo, devolve `state.json` e `relatorio.md` e limpa o `dirty`.

```bash
PT_DRAIN_SSH=kali@coop-kali \
PT_DRAIN_REMOTE_DIR=/home/kali/pentest/CREDIALP-2026-11 \
  ./pt-drain.sh            # use --loop para drenar continuamente
```

Setup do drenador no WSL:

1. `sudo apt install -y rsync tmux` e `./pt-bootstrap.sh` (a sonda deve voltar `ONLINE`).
2. Token do Notion em `~/.config/pt/secrets.env` (o `database_id` já vem preenchido).
3. Chave SSH para o Kali, para o laço não pedir senha a cada ciclo:
   `ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519 && ssh-copy-id kali@<IP>`.
4. Laço em segundo plano:
   `tmux new -d -s drain 'PT_DRAIN_SSH=kali@<IP> PT_DRAIN_REMOTE_DIR=/home/kali/pentest/<slug> ~/"AI Pentesting"/pt-drain.sh --loop'`.

No Kali o *bootstrap* já deixa `PT_AUTOSYNC=0` e o serviço `ptsync` desligado.
O `ptstate` segue gravando o estado localmente; o WSL empurra para o Notion a
cada ciclo. Como o `notion_map.json` volta para o Kali, não há duplicação se o
sync direto voltar a funcionar. Passo a passo operacional: `MEMENTO.md`.

### Sync direto

Quando `ptsync --probe` imprime `ONLINE`, cada escrita com `PT_AUTOSYNC=1`
dispara `ptsync --once` em segundo plano. O serviço *systemd --user* repete a
passada a cada 180s e **relê o engagement ativo** (`~/.config/pt/active`) a
cada ciclo. `ptstate init` e `ptstate use` passam a valer na passada seguinte,
sem reiniciar o serviço.

### Fallback git (opcional)

Se não houver SSH no momento, defina `PT_SYNC_GIT_REMOTE` para o `ptsync`
exportar o diretório (exceto `artifacts/`) a um repositório git privado.
Desligado por padrão. Não substitui a drenagem. O campo `--comando` entra
nesse export: não coloque senha, hash ou token nele.

## Integração dos agentes

Anexe aos *prompts* dos seus dois agentes no Opencode o contrato correspondente
(`~/.config/pt/agents/pentest-interno-ad.md` e `pentest-web-apis.md`). O contrato
instrui o agente a registrar cada achado e cada linha de investigação por meio do
`ptstate`, em vez de manter o estado em texto livre.

## Estrutura do repositório

```
pyproject.toml            empacotamento (stdlib-only)
pt-bootstrap.sh           bootstrap idempotente por ambiente
pt-drain.sh               drenagem via SSH (contingência, roda no notebook)
MEMENTO.md                guia operacional rápido (primeiro uso e rotina)
src/pttools/
  models.py               schemas casados ao formato de relatório (PTES)
  cvss4.py                score CVSS 4.0 (tabelas do calculador FIRST)
  config.py               paths do engagement e leitura de segredos
  store.py                persistência append-only + projeção snapshot
  ptstate.py              CLI invocada pelos agentes
  notion.py               cliente REST (urllib) + detecção de MITM de TLS
  ptsync.py               sincronizador híbrido com fallback
agents/                   contratos de estado para os dois agentes
config/secrets.env.example
systemd/ptsync.service    unit systemd --user
```
