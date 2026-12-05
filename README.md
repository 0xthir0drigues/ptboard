# ptboard

O ptboard conduz o pentest em duas máquinas. No Kali, o `ptstate` registra
achados, hosts e o que ainda falta investigar. No notebook, o WSL copia esse
estado por SSH e o dashboard em `http://127.0.0.1:8731/` deixa você ler,
confirmar ou descartar. Só o achado marcado como publicado entra no Notion.

O Kali não envia nada para a API: o FortiGate da cooperativa bloqueia
`api.notion.com`. As evidências (`artifacts/`) nunca saem do Kali.

```
KALI (grava)                         WSL no notebook (revisa e publica)
ptstate  ->  ~/pentest/<COOP>-<ciclo>/   <-- rsync/SSH --   ptdash :8731  ->  Notion
```

O código fica em `~/ptboard` nas duas máquinas. A pasta `~/pentest/` guarda
os engagements, não o projeto.

Sumário:

1. Instalação do zero
2. Atualizar o projeto
3. Cada engagement
4. Durante o teste
5. Fim do dia e retomada
6. Revisão e publicação
7. Encerramento do engagement
8. Referência de comandos
9. Arquivos e variáveis
10. Diagnóstico
11. Segurança

Todo shell novo, nas duas máquinas, precisa do `PATH`. O bootstrap grava essa
linha no `~/.bashrc` e no `~/.zshrc`; até reabrir o shell, rode:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

---

## 1. Instalação do zero

Faça nesta ordem. O repositório é privado: só o WSL clona do GitHub. O Kali
recebe a pasta do WSL por `rsync`, sem credencial do GitHub e sem depender de
o FortiGate liberar o GitHub.

### 1.1 Kali: ligar o SSH

O SSH vem desligado no Kali. O WSL precisa dele para copiar o projeto e,
depois, para puxar o estado do engagement.

```bash
sudo apt update && sudo apt install -y openssh-server rsync python3
sudo systemctl enable --now ssh
ip -br a
```

Anote o IP do Kali. Os exemplos abaixo usam `kali@10.0.0.5`.

### 1.2 WSL: pacotes, systemd e clone

```bash
sudo apt update && sudo apt install -y git rsync openssh-client python3
```

O dashboard roda como serviço do `systemd --user`. Confira se o WSL está
com systemd ligado:

```bash
systemctl --user status >/dev/null && echo ok
```

Se não der `ok`, ligue o systemd e reinicie o WSL:

```bash
printf '[boot]\nsystemd=true\n' | sudo tee -a /etc/wsl.conf
```

No PowerShell do Windows: `wsl --shutdown`. Abra o WSL de novo e repita a
conferência.

Clone dentro do Linux, não copie a pasta do Windows. Copiado do Windows, o
`.sh` chega com CRLF e falha com `$'\r': command not found`.

```bash
gh auth login        # ou use um token pessoal quando o git pedir senha
git clone https://github.com/0xthir0drigues/ptboard.git ~/ptboard
cd ~/ptboard
chmod +x *.sh
```

### 1.3 WSL: token do Notion e bootstrap

```bash
./pt-bootstrap.sh
nano ~/.config/pt/secrets.env
```

O primeiro bootstrap cria `~/.config/pt/secrets.env` a partir de
`config/secrets.env.example`. Troque `PT_NOTION_TOKEN` pelo token da
integração (https://www.notion.so/my-integrations). O `PT_NOTION_PENTESTS_DB`
já vem preenchido. A integração precisa ter acesso à database **Pentests**.

Rode o bootstrap de novo, agora com o token:

```bash
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
ptsync --probe
```

`ONLINE: API alcançável` quer dizer que o token foi aceito. Com a sonda
`ONLINE`, o bootstrap instala e liga o `ptdash.service`, que escuta em
`0.0.0.0:8731` para o navegador do Windows alcançar o WSL.

```bash
systemctl --user status ptdash.service
```

Abra `http://127.0.0.1:8731/` no navegador do Windows.

O bootstrap também liga o `ptsync.service` no WSL. Sem engagement ativo nesta
máquina, ele só espera. Quem publica é o dashboard.

### 1.4 WSL: chave SSH e cópia para o Kali

```bash
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id kali@10.0.0.5
ssh kali@10.0.0.5 echo ok
rsync -az --exclude .git ~/ptboard/ kali@10.0.0.5:~/ptboard/
```

O `ssh ... echo ok` tem que responder sem pedir senha. O dashboard e o
`pt-drain.sh` não conseguem digitar senha.

### 1.5 Kali: bootstrap

```bash
cd ~/ptboard
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
```

A sonda volta `BLOCKED`, `BLOCKED_TLS` ou `OFFLINE`. É o esperado. O
bootstrap grava `PT_AUTOSYNC=0` e deixa `ptsync` e `ptdash` desligados neste
host. O Kali não precisa do token do Notion. Confira:

```bash
ptsync --probe
grep PT_AUTOSYNC ~/.config/pt/env
ptstate --help
```

### 1.6 Conferência final (opcional)

Os testes rodam no Kali ou no WSL:

```bash
cd ~/ptboard
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### 1.7 Agentes

O bootstrap copia os contratos dos agentes para `~/.config/pt/agents/`
(`pentest-interno-ad.md`, `pentest-web-apis.md`), já com o contrato de estado
anexado. Anexe essas cópias aos prompts dos agentes. Eles registram tudo por
`ptstate`.

---

## 2. Atualizar o projeto

WSL:

```bash
cd ~/ptboard
git pull
./pt-bootstrap.sh
```

Kali, a partir do WSL:

```bash
rsync -az --exclude .git ~/ptboard/ kali@10.0.0.5:~/ptboard/
ssh kali@10.0.0.5 'cd ~/ptboard && ./pt-bootstrap.sh'
```

O bootstrap é idempotente. Ele regrava os wrappers e os serviços, preserva
`secrets.env` e `env`, e refaz a sonda. Rode de novo também se mover a pasta
do projeto: os wrappers e os serviços apontam para o caminho do repositório.

Depois de atualizar o WSL, reinicie o dashboard para carregar o código novo:

```bash
systemctl --user restart ptdash.service
```

---

## 3. Cada engagement

### 3.1 Kali

```bash
ptstate init --coop CREDIALP --ciclo 2026-12 --tracks interno-ad,web-apis \
  --window "2026-12-08 a 2026-12-19" --contact "Nome do contato"
ptstate phase --set "Em execução"
```

O comando cria `~/pentest/CREDIALP-2026-12/` e deixa esse engagement ativo.
O nome da pasta é a cooperativa, um hífen e o ciclo. `--tracks` aceita uma ou
as duas trilhas. `--exclusions` recebe uma lista separada por vírgula.

Se o slug já existir, o `init` recusa. Volte para ele com:

```bash
ptstate use ~/pentest/CREDIALP-2026-12
```

`--force` regrava só os metadados. Achados, hosts e todos permanecem.

Evidências vão para `~/pentest/CREDIALP-2026-12/artifacts/`. No achado entra
só o caminho relativo, como `artifacts/nxc_smb_signing.txt`.

### 3.2 WSL

Aponte o `drain.env` para o slug deste ciclo. Troque só as duas primeiras
linhas:

```bash
KALI=kali@10.0.0.5
SLUG=CREDIALP-2026-12
cat > ~/.config/pt/drain.env << EOF
PT_DRAIN_SSH=$KALI
PT_DRAIN_REMOTE_DIR=/home/kali/pentest/$SLUG
PT_DRAIN_LOCAL_DIR=$HOME/pentest-drain/$SLUG
EOF
chmod 600 ~/.config/pt/drain.env
cat ~/.config/pt/drain.env
```

`PT_DRAIN_REMOTE_DIR` é a pasta no Kali, sempre em caminho absoluto.
`PT_DRAIN_LOCAL_DIR` é a cópia no notebook. O dashboard relê esse arquivo a
cada ação; não precisa reiniciar.

Puxe pelo botão **Puxar do Kali**, ou pelo terminal:

```bash
set -a; . ~/.config/pt/drain.env; set +a
bash ~/ptboard/pt-drain.sh
```

O `pt-drain.sh` lê as variáveis do ambiente, por isso o `set -a` antes. Com
`--loop` ele puxa a cada 180 s (`--interval N` muda o intervalo):

```bash
set -a; . ~/.config/pt/drain.env; set +a
bash ~/ptboard/pt-drain.sh --loop --interval 300
```

---

## 4. Durante o teste, no Kali

Três campos criam o achado. O resto entra depois, quando o texto existir.
Um `finding set` não apaga campo que você não repetiu.

```bash
ptstate finding add --track interno-ad --sev Alta \
  --title "Assinatura SMB não exigida"

ptstate finding set F-0001 --status "em análise" \
  --host 10.0.0.20:445 --comando "nxc smb 10.0.0.20" \
  --cwe CWE-319 --mitre T1557.001 \
  --cvss "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N" \
  --etapa "Enumeração SMB" --pontos "10.0.0.20:445,10.0.0.21:445" \
  --description "..." --impact "..." --recommendation "..." \
  --references "https://..." --evidence artifacts/nxc_smb_signing.txt

ptstate finding set F-0001 --status confirmado

ptstate host add 10.0.0.10 --hostname DC01 --os "Windows Server 2019" --roles DC,LDAP
ptstate todo add --track interno-ad "Validar relay contra o FS01"
ptstate todo set T-0001 --status "em andamento"
ptstate todo done T-0001
```

Valores aceitos:

| Campo | Valores |
|---|---|
| Trilha | `interno-ad`, `web-apis` |
| Severidade | `Crítica`, `Alta`, `Média`, `Baixa`, `Informativa` |
| Status do achado | `hipótese`, `em análise`, `confirmado`, `falso-positivo`, `corrigido` |
| Status do todo | `aberto`, `em andamento`, `concluído`, `descartado` |
| Fase | `Planejamento`, `Em execução`, `Relatório`, `Concluído` |
| CWE | `CWE-<número>` |
| CVSS | vetor 4.0 completo (AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA); o score é calculado |

Campos do achado e seção do relatório:

| Opção | Seção |
|---|---|
| `--cvss` | Cálculo CVSS 4.0 |
| `--description` | Descrição |
| `--etapa` | Etapa do Teste |
| `--pontos` | Pontos Afetados |
| `--impact` | Impactos |
| `--recommendation` | Recomendações |
| `--references` | Referências |
| `--evidence` + `--comando` | Exploração e evidências / Comando usado |

`--comando` com `-p`, `--password`, `--hashes`, `ntlm:`, `secret_` ou
`Bearer` gera um aviso. O texto é gravado mesmo assim e vai ao relatório e ao
Notion. Tire a credencial do comando antes.

`ptstate host add` no mesmo IP mescla: campo omitido conserva o valor gravado.

Para olhar, sem gravar:

```bash
ptstate finding list
ptstate finding show F-0001
ptstate export --finding F-0001
ptstate host list
ptstate todo list
ptstate status
```

`ptstate status` no Kali mostra pendência local. Não quer dizer que o Notion
já recebeu o achado.

---

## 5. Fim do dia e retomada

O estado fica em disco. Fechar o notebook ou desligar o Kali não perde nada.
O engagement ativo fica em `~/.config/pt/active` e sobrevive ao reboot.

### Fim do dia

Kali:

```bash
ptstate snapshot
ptstate status
ptstate todo list
```

O `snapshot` regenera `state.json` e `relatorio.md`. Registre como `todo` o
que ficou pela metade, para achar no dia seguinte.

WSL: **Puxar do Kali** no dashboard, para o notebook levar o dia. Revise e
publique o que já estiver pronto.

Se deixou um `pt-drain.sh --loop` rodando, pare com Ctrl-C.

### Dia seguinte

Kali:

```bash
export PATH="$HOME/.local/bin:$PATH"
ptstate engagements
ptstate status
ptstate todo list
```

O `*` em `ptstate engagements` marca o ativo. Se não for o deste ciclo:

```bash
ptstate use ~/pentest/CREDIALP-2026-12
```

Se o IP do Kali mudou, atualize `PT_DRAIN_SSH` no `drain.env` do WSL e
confira `ssh kali@<IP_NOVO> echo ok`.

WSL: abra um terminal do WSL (é o que sobe o `systemd --user`) e confira:

```bash
export PATH="$HOME/.local/bin:$PATH"
systemctl --user status ptdash.service
```

Se o serviço não estiver ativo:

```bash
systemctl --user start ptdash.service
```

Abra `http://127.0.0.1:8731/` e clique **Puxar do Kali**.

---

## 6. Revisão e publicação

1. Puxe de novo quando houver achado novo.
2. Abra o achado. **Aplicar status** muda hipótese, confirmado ou falso-positivo.
   Se o `drain.env` aponta para essa pasta, a mudança volta ao Kali.
3. **Marcar revisado** registra que o texto está aceito. Ainda não publica.
4. **Publicar este**, ou vários marcados com **Publicar selecionados**, envia
   ao Notion.
5. **Descartar** deixa de fora. **Segurar** devolve a rascunho.
6. **Markdown** e **PDF** só baixam arquivo.

| Decisão | Notion |
|---|---|
| rascunho | não envia |
| revisado | não envia |
| descartado | não envia |
| publicado | cria ou atualiza a página |

Se o Kali alterar o achado depois da revisão, a próxima puxada mostra
**alterado** e a decisão volta a rascunho. Leia de novo e publique outra vez.

A decisão de revisão fica só no notebook (`.sync/review.json`). O Kali nunca
a recebe. O mapa de páginas do Notion (`.sync/notion_map.json`) volta ao Kali
a cada puxada, para publicar de novo sem duplicar página.

No Notion, o engagement vira uma linha na database **Pentests**, com a
sub-database **Achados** e o corpo de cada achado nas oito seções do
template.

---

## 7. Encerramento do engagement

Kali:

```bash
ptstate phase --set "Relatório"
ptstate snapshot
```

WSL: **Puxar do Kali**, revisar e publicar o que faltar. O `relatorio.md` em
`PT_DRAIN_LOCAL_DIR` é a base do relatório formal.

Kali, quando o relatório for entregue:

```bash
ptstate phase --set "Concluído"
```

WSL: puxe uma última vez, para a fase chegar ao notebook.

As evidências seguem no Kali, em `artifacts/`. Guarde ou descarte conforme a
política de retenção do contrato.

---

## 8. Referência de comandos

### ptstate (Kali)

| Comando | O que faz |
|---|---|
| `ptstate init --coop C --ciclo AAAA-MM [--tracks ...] [--window ...] [--contact ...] [--exclusions ...] [--force]` | cria o engagement e o ativa |
| `ptstate use <pasta>` | ativa um engagement existente |
| `ptstate engagements` | lista os engagements; `*` marca o ativo |
| `ptstate phase --set <fase>` | muda a fase |
| `ptstate finding add --track T --sev S --title "..." [...]` | cria achado |
| `ptstate finding set F-0001 [...]` | altera achado; omitido não muda |
| `ptstate finding list` / `show F-0001` | lista / mostra no formato do relatório |
| `ptstate export [--finding F-0001]` | exporta no formato de redação |
| `ptstate host add <IP> [--hostname --os --roles --notes]` | cria ou mescla host |
| `ptstate host list` | lista hosts |
| `ptstate todo add --track T "texto"` | abre item a investigar |
| `ptstate todo set T-0001 --status <s>` / `done T-0001` | muda / conclui item |
| `ptstate todo list` | lista itens |
| `ptstate snapshot` | regenera `state.json` e `relatorio.md` |
| `ptstate status` | resumo e pendência local |

Os comandos aceitam `--json`, menos `use` e `phase`. `--engagement <pasta>`, antes do subcomando,
age sobre outra pasta sem trocar o ativo.

### ptsync

| Comando | O que faz |
|---|---|
| `ptsync --probe` | testa o alcance ao Notion |
| `ptsync --once` | uma passada (publica só achados marcados como publicados) |
| `ptsync --loop [--interval N]` | laço; é o que o `ptsync.service` roda |

### Serviços (WSL)

```bash
systemctl --user status ptdash.service
systemctl --user restart ptdash.service
journalctl --user -u ptdash.service -n 50
```

### Drenagem (WSL)

```bash
set -a; . ~/.config/pt/drain.env; set +a
bash ~/ptboard/pt-drain.sh [--loop] [--interval N]
```

---

## 9. Arquivos e variáveis

| Caminho | Máquina | Conteúdo |
|---|---|---|
| `~/ptboard/` | ambas | o código |
| `~/.local/bin/ptstate`, `ptsync` | ambas | wrappers do bootstrap |
| `~/.config/pt/env` | ambas | `PT_AUTOSYNC` (0 no Kali) |
| `~/.config/pt/secrets.env` | WSL | token do Notion e database (600) |
| `~/.config/pt/drain.env` | WSL | SSH do Kali e as duas pastas (600) |
| `~/.config/pt/active` | Kali | engagement ativo |
| `~/.config/pt/agents/` | ambas | contratos dos agentes |
| `~/pentest/<COOP>-<ciclo>/` | Kali | o engagement |
| `~/pentest-drain/<COOP>-<ciclo>/` | WSL | cópia puxada do Kali |
| `~/.config/systemd/user/ptdash.service`, `ptsync.service` | ambas | serviços |

Dentro do engagement:

| Arquivo | Conteúdo |
|---|---|
| `engagement.json` | coop, ciclo, trilhas, fase, janela |
| `findings.jsonl`, `hosts.jsonl`, `todo.jsonl` | logs append-only |
| `state.json` | projeção regenerável |
| `relatorio.md` | rascunho do relatório |
| `artifacts/` | evidências; não sai do Kali |
| `.sync/` | pendência, mapa do Notion, revisão, travas |

Não edite os `.jsonl` nem o `state.json` à mão. Use o `ptstate`.

Variáveis opcionais:

| Variável | Padrão | Uso |
|---|---|---|
| `PT_WORKDIR` | `~/pentest` | onde ficam os engagements |
| `PT_HOME` | `~/.config/pt` | configuração |
| `PT_SECRETS` | `~/.config/pt/secrets.env` | arquivo de segredos |
| `PT_ENGAGEMENT` | — | força um engagement sem trocar o ativo |
| `PT_AUTOSYNC` | `0` no Kali | `1` dispara `ptsync` a cada escrita |
| `PT_DASH_DIRS` | — | pastas extras que o dashboard lista |

---

## 10. Diagnóstico

Página não abre:

```bash
systemctl --user status ptdash.service
journalctl --user -u ptdash.service -n 50
ss -ltn | grep 8731
curl -fsS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8731/
```

O `curl` dentro do WSL responde e o Windows recusa: o serviço escutou só em
`127.0.0.1` do Linux. Suba com `--bind 0.0.0.0 --allow-remote`.

Sem `systemd --user` no WSL, suba à mão:

```bash
cd ~/ptboard
PYTHONPATH=src python3 -m pttools.ptdash --bind 0.0.0.0 --allow-remote --port 8731
```

| Sintoma | Causa | Correção |
|---|---|---|
| `ptstate: command not found` | `PATH` sem `~/.local/bin` | `export PATH="$HOME/.local/bin:$PATH"` |
| `$'\r': command not found` | pasta copiada do Windows (CRLF) | clone no Linux ou `sed -i 's/\r$//' *.sh` |
| `Nenhum engagement ativo` | sem `init` ou `use` | `ptstate use ~/pentest/<slug>` |
| `engagement já existe` | slug repetido no `init` | `ptstate use`, ou `init --force` |
| **Puxar do Kali** desabilitado | falta `PT_DRAIN_SSH` ou `PT_DRAIN_REMOTE_DIR` | corrija o `drain.env` |
| puxada pede senha ou falha | chave SSH ausente ou SSH desligado no Kali | `ssh-copy-id`; `sudo systemctl start ssh` no Kali |
| `ptsync --probe` = `AUTH_ERROR` | token inválido | corrija `secrets.env` |
| `ptsync --probe` = `FORBIDDEN` | integração sem acesso à database | compartilhe a **Pentests** com a integração |
| `BLOCKED`/`OFFLINE` no Kali | FortiGate | esperado; o WSL publica |
| achado aparece como **alterado** | mudou no Kali após a revisão | revise e publique de novo |

---

## 11. Segurança

- Credencial do alvo (senha, hash, ticket) não entra no achado. O achado
  aponta para o arquivo em `artifacts/`.
- `secrets.env` e `drain.env` ficam com permissão 600 e estão no
  `.gitignore`. Se o token vazar, revogue em https://www.notion.so/my-integrations.
- O Kali não guarda token do Notion nem credencial do GitHub.
- `PT_AUTOSYNC=1` envia ao Notion a cada escrita. Mesmo assim, só achado
  marcado como publicado no dashboard sobe.

A lista curta de comandos está no `MEMENTO.md`. O `GUIA-COMPLETO.md` explica
o funcionamento interno da sincronização.
