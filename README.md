# MBAACC Research

Pesquisa independente de engenharia reversa sobre **Melty Blood Actress Again Current Code**. O objetivo é produzir um mapa verificável do executável: inventariar as funções reconhecidas pelo Ghidra, classificá-las por responsabilidade e dar nomes descritivos àquelas para as quais há evidência suficiente.

Este repositório **não é um port, uma decompilação recompilável nem uma implementação do jogo**. Não depende do MBAA-Decomp nem do remake para funcionar. Relatórios do remake podem servir de ponto de partida, desde que cada conclusão importada tenha proveniência registrada e seja conferida contra o binário alvo antes de ser aceita.

## Alvo inicial

O [alvo fixado](targets/mbaacc-107-rev140.json) é uma cópia local de `MBAA.exe` que se identifica como v1.07 Rev.1.4.0. O SHA-256, e não apenas a versão exibida, define qual build o catálogo descreve. Para outra cópia com hash diferente, use outro alvo; não reaplique endereços automaticamente.

Na análise headless de referência do Ghidra 12.2 foram contabilizadas **5.446 funções internas** em `.text` (55 thunks) e **247 entradas externas**, totalizando **5.693**. Esses números descrevem a análise registrada, não uma contagem exata de rotinas do código-fonte. Dessas, **825 têm anotação publicada**; as restantes continuam inventariadas sem classificação aceita.

## O que fica aqui

- [Catálogo](catalog/README.md): convenções, [anotações publicadas](catalog/entries.json) e [índice de busca](catalog/index.json) por VA/RVA, categoria e nome.
- [Proveniência e revisão](docs/EVIDENCE.md): critérios para reaproveitar pesquisa antiga e aceitar uma conclusão nova.
- [Alvos](targets/mbaacc-107-rev140.json): identidade do binário e referência para reproduzir a análise.

O executável, arquivos do jogo, projetos Ghidra, dumps e exportações brutas ficam fora do Git. Use `local-data/` para saídas geradas; mantenha a instalação original fora do checkout e somente para leitura.

## Estado e operação

- [Busca na pesquisa](docs/SEARCH.md): encontre funções por descrição, tópico, chamada externa, símbolo, endereço ou referência histórica.

## Uso pelo remake

O [mbaacc-remake](../mbaacc-remake) usa este repositório como **fonte primária de pesquisa de engenharia reversa**: os agentes do remake começam qualquer pergunta sobre uma função, VA ou subsistema aqui (skill `research-lookup` do remake). Toda inspeção estática passa por aqui: `xref.py` procura leituras/escritas, `function_context.py --at/--range` entrega janelas e hashes verificados, e `decompiled.py` oferece pseudocódigo Ghidra explicitamente marcado como hipótese; o remake não roda Ghidra nem disassembly diretamente. Uma entrada aceita é uma pista para o remake, não evidência `traced` nem `observed`; o oracle continua provando o comportamento. O fluxo de volta é indireto: os relatórios `docs/p4` do remake citam VAs e nomes `FUN_`, e `tools/build_queue.py --remake ../mbaacc-remake` os coleta como evidência histórica na próxima execução. Nenhum código de gameplay entra aqui.

- [Inventário e fila](docs/QUEUE.md): snapshot headless do Ghidra e fila histórica (857 entradas citadas no remake e no MBAA-Decomp).
- [Operação](docs/HARNESS.md): ledger SQLite, fases, estado medido e rotina de vários dias.
- [Loop do coordenador](docs/LOOP.md), [protocolo do worker](docs/WORKER_PROTOCOL.md) e [referência do operador](docs/COORDINATOR.md): como agentes de uma sessão propõem, revisam e reconciliam funções.

A triagem histórica está fechada (857 itens) e a fase `discovery` também (4.589 funções, analisadas a partir do binário por uma proposta e uma revisão cega independente): 4.541 aceitas e 48 em disputa preservada. A publicação é um passo explícito: estão no catálogo as 825 entradas com conclusão `supported` e categoria ou nome acordado, todas com âncoras estáticas reverificadas contra o PE fixado. O resto das aceitas (conclusão mais fraca, sem categoria/nome acordado) e as disputadas não entram.

Testes: `python3 -m unittest discover -s tests` (somente dados sintéticos).
