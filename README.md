# ptboard

O ptboard conduz o pentest em duas máquinas. No Kali, o `ptstate` registra
achados, hosts e o que ainda falta investigar. No notebook, o WSL copia esse
estado por SSH e o dashboard em `http://127.0.0.1:8731/` deixa você ler,
confirmar ou descartar. Só o achado marcado como publicado entra no Notion.
O Kali não envia nada para a API. O código fica em `~/ptboard`. A pasta
`~/pentest/` guarda os engagements, não o projeto.

Todo shell novo, nas duas máquinas, precisa do `PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

## 1. Kali, uma vez

```bash
cd ~/ptboard
chmod +x pt-bootstrap.sh
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
```

O bootstrap coloca `ptstate` e `ptsync` em `~/.local/bin`, cria `~/pentest/`
e sonda o Notion. No Kali a sonda volta bloqueada. Ele grava `PT_AUTOSYNC=0`
e deixa `ptsync` e `ptdash` desligados. Confira:

```bash
ptsync --probe
grep PT_AUTOSYNC ~/.config/pt/env
```

## 2. WSL, uma vez

O token do Notion já está em `~/.config/pt/secrets.env`.

```bash
sudo apt install -y rsync openssh-client
cd ~/ptboard
chmod +x pt-bootstrap.sh
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
ptsync --probe
```

`ONLINE: API alcançável` quer dizer que o token foi aceito. Com a sonda
`ONLINE`, o bootstrap instala e liga o `ptdash.service`, que escuta em
`0.0.0.0:8731` para o navegador do Windows alcançar o WSL. Confira:

```bash
systemctl --user status ptdash.service
```

Abra `http://127.0.0.1:8731/`.

A chave para entrar no Kali sem senha, uma vez:

```bash
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id kali@10.0.0.5
ssh kali@10.0.0.5 echo ok
```

## 3. Cada engagement, no Kali

```bash
ptstate init --coop CREDIALP --ciclo 2026-12 --tracks interno-ad,web-apis \
  --window "2026-12-08 a 2026-12-19"
ptstate phase --set "Em execução"
```

O comando cria `~/pentest/CREDIALP-2026-12/` e deixa esse engagement ativo.
O nome da pasta é a cooperativa em maiúsculas, um hífen e o ciclo.

Se o slug já existir, o `init` recusa. Volte para ele com:

```bash
ptstate use ~/pentest/CREDIALP-2026-12
```

`--force` regrava só os metadados. Achados, hosts e todos permanecem.

## 4. Cada engagement, no WSL

Aponte o `drain.env` para o slug deste ciclo:

```bash
cat > ~/.config/pt/drain.env << 'EOF'
PT_DRAIN_SSH=kali@10.0.0.5
PT_DRAIN_REMOTE_DIR=/home/kali/pentest/CREDIALP-2026-12
PT_DRAIN_LOCAL_DIR=/home/thiago/pentest-drain/CREDIALP-2026-12
EOF
chmod 600 ~/.config/pt/drain.env
```

`PT_DRAIN_REMOTE_DIR` é a pasta no Kali. `PT_DRAIN_LOCAL_DIR` é a cópia no
notebook. As duas terminam no mesmo nome `<COOP>-<ciclo>`. O dashboard relê
esse arquivo a cada ação; não precisa reiniciar.

Puxe pelo botão **Puxar do Kali**, ou pelo terminal:

```bash
set -a; . ~/.config/pt/drain.env; set +a
bash ~/ptboard/pt-drain.sh
```

O `pt-drain.sh` lê as variáveis do ambiente, por isso o `set -a` antes.
As evidências ficam no Kali. A decisão de revisão fica no notebook.

## 5. Durante o teste, no Kali

Três campos criam o achado. O resto entra depois, quando o texto existir.
Um `finding set` não apaga campo que você não repetiu.

```bash
ptstate finding add --track interno-ad --sev Alta \
  --title "Assinatura SMB não exigida"

ptstate finding set F-0001 --status "em análise" \
  --host 10.0.0.20:445 --comando "nxc smb 10.0.0.20" \
  --description "..." --impact "..." --recommendation "..."

ptstate host add 10.0.0.10 --hostname DC01 --roles DC,LDAP
ptstate todo add --track interno-ad "Validar relay contra o FS01"
ptstate todo done T-0001
```

Trilha: `interno-ad` ou `web-apis`.
Severidade: `Crítica`, `Alta`, `Média`, `Baixa`, `Informativa`.
Status: `hipótese`, `em análise`, `confirmado`, `falso-positivo`, `corrigido`.

Para olhar, sem gravar:

```bash
ptstate finding list
ptstate finding show F-0001
ptstate host list
ptstate todo list
ptstate status
```

`ptstate status` no Kali mostra pendência local. Não quer dizer que o Notion
já recebeu o achado.

## 6. Fim do dia e retomada

O estado fica em disco. Fechar o notebook ou desligar o Kali não perde nada,
e o engagement ativo (`~/.config/pt/active`) sobrevive ao reboot.

Fim do dia, no Kali:

```bash
ptstate snapshot
ptstate status
```

Fim do dia, no WSL: **Puxar do Kali** no dashboard, para o notebook levar o
dia. Revise e publique o que já estiver pronto.

Dia seguinte, no Kali:

```bash
export PATH="$HOME/.local/bin:$PATH"
ptstate engagements
ptstate status
ptstate todo list
```

O `*` em `ptstate engagements` marca o ativo. Se não for o deste ciclo:
`ptstate use ~/pentest/CREDIALP-2026-12`.

Dia seguinte, no WSL:

```bash
export PATH="$HOME/.local/bin:$PATH"
systemctl --user status ptdash.service
```

O serviço sobe sozinho com a sessão do usuário. Se o WSL foi reiniciado e o
serviço não está ativo: `systemctl --user start ptdash.service`. Abra
`http://127.0.0.1:8731/` e clique **Puxar do Kali**.

## 7. Revisão e publicação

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

No fim do engagement:

```bash
ptstate phase --set "Relatório"
```

## 8. Se a página não abrir

```bash
systemctl --user status ptdash.service
journalctl --user -u ptdash.service -n 50
ss -ltn | grep 8731
curl -fsS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8731/
ptsync --probe
```

Sem `systemd --user` no WSL, suba à mão:

```bash
cd ~/ptboard
PYTHONPATH=src python3 -m pttools.ptdash --bind 0.0.0.0 --allow-remote --port 8731
```

O `curl` dentro do WSL responde e o Windows recusa: o serviço escutou só em
`127.0.0.1` do Linux. Suba com `--bind 0.0.0.0 --allow-remote`.

**Puxar do Kali** desabilitado: falta `PT_DRAIN_SSH` ou `PT_DRAIN_REMOTE_DIR`
no `drain.env`.

Mudou a pasta do projeto de lugar: rode `./pt-bootstrap.sh` de novo. Os
wrappers e os units apontam para o caminho do repositório.

A lista curta de comandos está no `MEMENTO.md`.
