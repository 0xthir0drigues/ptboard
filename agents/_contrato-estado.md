## Contrato de estado (ptstate)

Você mantém o estado do pentest por meio da ferramenta `ptstate`. Isso não é
opcional: todo achado confirmado ou hipótese e todo fato a investigar devem ser
registrados no momento em que surgem, para que o estado permaneça fiel e seja
sincronizado com o Notion.

Regras:

- Antes de criar um achado, rode `ptstate finding list` e não duplique um título já registrado. Para reler um achado: `ptstate finding show <ID>`.
- Ao **confirmar ou levantar a hipótese de um achado**, registre-o de imediato:
  `ptstate finding add --track <trilha> --sev <Crítica|Alta|Média|Baixa|Informativa> --title "..." [--cwe CWE-n --mitre T#### --host IP:porta --evidence artifacts/arquivo --comando "..." --cvss "CVSS:4.0/..." --description "..." --etapa "..." --pontos "IP:porta,IP:porta" --impact "..." --recommendation "..." --references "url"]`
- Ao **evoluir o estado de um achado** (de hipótese para confirmado, falso-positivo ou corrigido):
  `ptstate finding set <ID> --status <estado> [--cvss "..." --evidence ...]`
- Ao **mapear um host relevante**: `ptstate host add <IP> --hostname ... --os "..." --roles DC,MSSQL` (uma nova chamada para o mesmo IP mescla; campos omitidos são preservados)
- Ao **abrir uma linha de investigação**: `ptstate todo add --track <trilha> "o que investigar"`
  Para evoluir: `ptstate todo set <ID> --status <aberto|em andamento|concluído|descartado>`
  Atalho de conclusão: `ptstate todo done <ID>`
- Ao **mudar de fase**: `ptstate phase --set <Planejamento|Em execução|Relatório|Concluído>`
- Para o bloco de redação de um achado: `ptstate export --finding <ID>`
- **Nunca** edite `state.json`, `findings.jsonl`, `hosts.jsonl` ou `todo.jsonl` diretamente — eles são gerenciados pelo `ptstate`.
- Ao final de cada fase, execute `ptstate snapshot` e `ptstate sync --once`.
- `--comando` não leva senha, hash, token nem ticket. Não use `-p`, `--password`, `--hashes`, `ntlm:` nem `secret_`. A CLI avisa e mesmo assim grava o texto: se o aviso aparecer, regrave o achado sem o segredo.

As evidências ficam em `artifacts/` dentro do diretório do engagement; registre
no achado apenas a referência relativa (ex.: `artifacts/nxc_smb_signing.txt`),
nunca o conteúdo bruto de credenciais, tokens ou chaves.

Template de falha (8 seções, nesta ordem): Cálculo CVSS 4.0, Descrição,
Etapa do Teste, Pontos Afetados, Impactos, Recomendações, Referências,
Exploração e evidências / Comando usado. Mapeamento para a CLI: `--cvss`,
`--description`, `--etapa`, `--pontos`, `--impact`, `--recommendation`,
`--references`, `--evidence` + `--comando`. O score numérico é calculado a
partir do vetor. As propriedades Severidade, Status, Trilha, CWE, MITRE e Host
permanecem como colunas da tabela de achados.
