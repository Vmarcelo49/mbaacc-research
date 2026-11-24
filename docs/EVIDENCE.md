# Proveniência e revisão

## Registro mínimo

Uma anotação deve dizer **o que a rotina faz**, por que essa descrição se aplica à entrada e quais partes ainda são incertas. Registre:

- o alvo pelo SHA-256, o RVA da entrada e a versão/configuração da análise quando relevantes;
- as instruções, chamadas, leituras/escritas ou referências a dados que sustentam a conclusão, com VAs; use intervalos semiabertos `[início, fim)` e hashes de intervalo quando relevantes à reprodução;
- a origem da evidência: inspeção direta, observação de uma execução identificada ou relatório anterior, com caminho e seção ou linhas; para relatório de outro repositório, anote o projeto e o commit ou marque expressamente como fonte de árvore de trabalho;
- os limites da conclusão e nomes conflitantes que ainda merecem revisão.

Uma referência ao endereço numa lista de chamadas serve para busca, não prova semântica. Um trace prova o que foi medido no cenário; não prova que um nome descreve todos os ramos. Se só um ramo for conhecido, registre esse ramo e evite dar seu nome à função inteira.

## Migração das fontes históricas

Use o `mbaacc-remake` e, em seguida, o `MBAA-Decomp` como fontes de candidatos, **sem dependência em tempo de análise** e sem trazer o jogo, a implementação ou os dados brutos. Indexe `FUN_` e `FUNC_`, preserve a grafia e os locais citados, valide cada endereço como entrada, endereço interno ou não resolvido e deduplique pela identidade do alvo. Os resultados da busca e os lotes de propostas vão em `local-data/`.

O checkout legado não registra o SHA-256 da cópia que analisou. Bater com uma entrada atual é só um teste estrutural: não estabelece identidade entre builds nem valida o nome antigo. Os números aproximados de renomes nos relatórios legados são históricos, não inventários completos.

Para aceitar uma anotação, revalide a conclusão contra o alvo e incorpore ao catálogo um resumo com evidência suficiente para conferência sem precisar do checkout do remake. Não importe rótulos automaticamente. Não use histórico de confirmação de outro projeto como substituto para essa revisão.

## Limite do repositório

Commite ferramentas originais de pesquisa, metadados revisados, notas e fixtures sintéticas. Não inclua binário, assets, dumps de memória, projeto Ghidra, exportação bruta de disassembly ou pseudocódigo integral. Notas próprias e referências a VAs são preferíveis à reprodução de material de terceiros.
