# Documentação

- [README.md](../README.md) — instalação do zero, operação diária e caminho Kali grava / WSL revisa e publica.
- [GUIA-COMPLETO.md](../GUIA-COMPLETO.md) — funcionamento interno da revisão local, sincronização, diagnóstico e estrutura.
- [MEMENTO.md](../MEMENTO.md) — rotina curta de cada engagement.

Testes (no Kali ou no WSL, onde há `fcntl`):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
