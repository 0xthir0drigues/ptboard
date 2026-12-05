# Documentação

- [README.md](../README.md) — arquitetura e o caminho Kali grava / WSL drena.
- [GUIA-COMPLETO.md](../GUIA-COMPLETO.md) — instalação, engagement, sincronização e diagnóstico.
- [MEMENTO.md](../MEMENTO.md) — rotina curta de cada engagement.

Testes (no Kali ou no WSL, onde há `fcntl`):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
