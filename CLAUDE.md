# Instruções para o Claude neste repositório

## Rotina de toda sessão

1. **Ao começar:** leia `MEMORY.md` (estado atual, onde paramos, próximos passos). Para o
   contexto completo do projeto, consulte `docs/PLANO_OFICIAL.md`.
2. **Ao terminar:** atualize `MEMORY.md`:
   - "Onde paramos" e "Status por fase";
   - "Decisões tomadas" (se houve alguma nova);
   - "Próximos passos";
   - uma entrada nova no "Diário" com a data e o que foi feito.
3. Registre também mudanças de versão em `CHANGELOG.md`.

## Como trabalhar aqui

- Responda e documente em português, com soluções simples.
- Rode `python -m pytest` antes de cada commit.
- Siga o contrato de adaptadores em `modules/README.md` para novas ferramentas.
- Nunca grave valores de segredos em código, testes, relatórios ou no MEMORY.md.
- Branch principal: `main`.
