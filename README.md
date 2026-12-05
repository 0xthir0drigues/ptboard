# ptboard

O ptboard conduz o pentest em duas máquinas. No Kali, o `ptstate` registra
achados, hosts e o que ainda falta investigar. No notebook, o WSL copia esse
estado por SSH e o dashboard em `http://127.0.0.1:8731/` deixa você ler,
confirmar ou descartar. Só o achado marcado como publicado entra no Notion.
O Kali não envia nada para a API. O código fica em `~/ptboard`. A pasta
`~/pentest/` guarda os engagements, não o projeto.

## 1. Kali, uma vez

```bash
cd ~/ptboard
chmod +x pt-bootstrap.sh
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
```

O bootstrap coloca `ptstate` e `ptsync` em `~/.local/bin`, cria `~/pentest/`
e sonda o Notion. No Kali a sonda volta bloqueada. Ele grava `PT_AUTOSYNC=0`
e não sobe o serviço. Confira:

```bash
ptsync --probe
grep PT_AUTOSYNC ~/.config/pt/env
```

Se um bootstrap antigo deixou o serviço ligado:

```bash
systemctl --user disable --now ptsync
```

Abra outro shell, ou mantenha o `export PATH`, para achar o `ptstate`.

## 2. WSL, uma vez

O token do Notion já está em `~/.config/pt/secrets.env`.

```bash
sudo apt install -y rsync openssh-client
cd ~/ptboard
export PATH="$HOME/.local/bin:$PATH"
ptsync --probe
```

`ONLINE: API alcançável` quer dizer que o token foi aceito.

A chave para entrar no Kali sem senha, uma vez:

```bash
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id kali@10.0.0.5
ssh kali@10.0.0.5 echo ok
```

O arquivo do dreno. Troque o IP e o slug quando o engagement mudar.

```bash
mkdir -p ~/.config/pt
cat > ~/.config/pt/drain.env << 'EOF'
PT_DRAIN_SSH=kali@10.0.0.5
PT_DRAIN_REMOTE_DIR=/home/kali/pentest/CREDIALP-2026-12
PT_DRAIN_LOCAL_DIR=/home/thiago/pentest-drain/CREDIALP-2026-12
EOF
chmod 600 ~/.config/pt/drain.env
```

`PT_DRAIN_REMOTE_DIR` é a pasta no Kali. `PT_DRAIN_LOCAL_DIR` é a cópia no
notebook. As duas terminam no mesmo nome `<COOP>-<ciclo>`.

Suba a página:

```bash
systemctl --user enable --now ptdash.service
```

Se o serviço não existir:

```bash
cd ~/ptboard
PYTHONPATH=src python3 -m pttools.ptdash --bind 0.0.0.0 --allow-remote --port 8731
```

A escuta em `0.0.0.0` é o que faz o navegador do Windows alcançar o WSL.
Abra `http://127.0.0.1:8731/`.

## 3. Cada engagement, no Kali

```bash
ptstate init --coop CREDIALP --ciclo 2026-12 --tracks interno-ad,web-apis \
  --window "2026-12-08 a 2026-12-19"
```

O comando cria `~/pentest/CREDIALP-2026-12/` e deixa esse engagement ativo.
O nome da pasta é a cooperativa em maiúsculas, um hífen e o ciclo.

Se o slug já existir, o `init` recusa. Volte para ele com:

```bash
ptstate use ~/pentest/CREDIALP-2026-12
```

`--force` regrava só os metadados. Achados, hosts e todos permanecem.

## 4. Cada engagement, no WSL

Ajuste os dois caminhos do `drain.env` para o slug deste ciclo e puxe:

```bash
bash ~/ptboard/pt-drain.sh
```

O botão **Puxar do Kali** faz o mesmo. As evidências ficam no Kali. A decisão
de revisão fica no notebook.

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
ptstate phase --set "Em execução"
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

## 7. Se a página não abrir

```bash
systemctl --user status ptdash.service
ss -ltn | grep 8731
curl -fsS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8731/
ptsync --probe
```

O `curl` dentro do WSL responde e o Windows recusa: o serviço escutou só em
`127.0.0.1` do Linux. Suba com `--bind 0.0.0.0 --allow-remote`.

**Puxar do Kali** desabilitado: falta `PT_DRAIN_SSH` ou `PT_DRAIN_REMOTE_DIR`
no `drain.env`. Reinicie o `ptdash` depois de editar esse arquivo.

A lista curta de comandos está no `MEMENTO.md`.
