"""pttools — pipeline de estado e sincronização para pentests assistidos por IA.

Módulos:
    models   Schemas (Finding, Host, Todo, Engagement) casados ao formato de relatório.
    config   Resolução de paths do engagement e leitura de segredos.
    store    Persistência append-only (JSONL) + projeção do snapshot (state.json).
    notion   Cliente REST (urllib) + detecção de interceptação TLS (FortiGate).
    ptsync   Sincronizador híbrido local -> Notion. Só achados publicados.
    ptstate  CLI invocada pelos agentes.
    review   Fila de revisão (rascunho, revisado, publicado, descartado).
    ptdash   Dashboard local de revisão, em 127.0.0.1.

Sem dependências de runtime: apenas a biblioteca padrão do Python.
"""

__version__ = "0.2.0"
