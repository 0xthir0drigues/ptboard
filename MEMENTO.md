# Memento

Código: `~/ptboard` nas duas máquinas. Engagements: `~/pentest/<COOP>-<ciclo>/`.
O Kali da cooperativa grava. O dashboard na VM local publica.

## Uma vez

Kali da cooperativa:

```bash
cd ~/ptboard
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
```

VM local:

```bash
cd ~/ptboard
./pt-bootstrap.sh
export PATH="$HOME/.local/bin:$PATH"
ptsync --probe
systemctl --user status ptdash.service
```

Navegador do Windows: `http://<IP_DA_VM>:8731/`.

`~/.config/pt/drain.env` aponta o SSH do Kali da cooperativa e as duas pastas do
engagement.

## Cada engagement

Kali da cooperativa:

```bash
ptstate init --coop CREDIALP --ciclo 2026-12 --tracks interno-ad,web-apis \
  --window "2026-12-08 a 2026-12-19"
```

VM local: atualize o slug no `drain.env` e puxe.

```bash
set -a; . ~/.config/pt/drain.env; set +a
bash ~/ptboard/pt-drain.sh
```

Ou o botão **Puxar do Kali**.

## Durante o teste, no Kali da cooperativa

```bash
ptstate finding add --track interno-ad --sev Alta --title "Assinatura SMB não exigida"
ptstate finding set F-0001 --status "em análise" --host 10.0.0.20:445 --comando "nxc smb 10.0.0.20"
ptstate host add 10.0.0.10 --hostname DC01 --roles DC,LDAP
ptstate todo add --track interno-ad "Validar relay contra o FS01"
ptstate phase --set "Em execução"
ptstate status
```

## Fim do dia

Kali da cooperativa: `ptstate snapshot && ptstate status`. VM local: **Puxar do Kali**.

## Dia seguinte

Kali da cooperativa:

```bash
export PATH="$HOME/.local/bin:$PATH"
ptstate engagements
ptstate status
```

VM local: `systemctl --user status ptdash.service`, abrir a página, **Puxar do Kali**.

## Publicar

No dashboard: **Puxar do Kali**, ler, **Marcar revisado**, **Publicar este**.
Rascunho, revisado e descartado não vão para o Notion.

O passo a passo está no `README.md`.
