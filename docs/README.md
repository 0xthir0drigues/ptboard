# Documentação

- [README.md](../README.md) — arquitetura e o caminho Kali da cooperativa grava / VM local drena.
- [GUIA-COMPLETO.md](../GUIA-COMPLETO.md) — instalação, engagement, sincronização e diagnóstico.
- [MEMENTO.md](../MEMENTO.md) — rotina curta de cada engagement.

Testes (no Kali da cooperativa ou na VM local, onde há `fcntl`):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
