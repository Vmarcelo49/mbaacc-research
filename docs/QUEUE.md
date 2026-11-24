# Inventário e fila de revisão

Os dois produtos têm propósitos diferentes: o inventário registra todas as funções que o Ghidra reconheceu no alvo fixado; a fila indica quais têm evidência histórica para consultar. Nenhum dos dois aprova nomes nem altera símbolos.

## Gerar localmente

Pré-requisitos: Python 3.10+, Git para a coleta de evidência histórica e Ghidra headless 12.2 com JDK 25 para reproduzir a análise de referência. Se as instalações não estiverem em `~/.local/opt/`, forneça `GHIDRA_HOME` e `JAVA_HOME`. A instalação original é apenas lida; o primeiro comando cria um projeto Ghidra próprio em `local-data/ghidra/`, e as execuções seguintes abrem esse projeto somente para leitura. Este exemplo aponta para checkouts irmãos existentes; ambos são entradas opcionais para a fila, não dependências do inventário.

```sh
python3 tools/export_inventory.py --exe ../mbaacc-remake/MBAACC/MBAA.exe
python3 tools/build_queue.py \
  --remake ../mbaacc-remake \
  --legacy ../mbaacc-remake/reference/MBAA-Decomp \
  --legacy-rev 01c12b67b3c71238f894783c86f077e8cc58db1a
```

A coleta assume a árvore de trabalho por padrão. Isso permite aproveitar material em elaboração sem atribuí-lo a um commit. Para uma fonte imutável, acrescente `--remake-rev` ou `--legacy-rev`. Cada referência guarda o caminho e a linha; a origem e o hash do arquivo ficam em `sources`. A ordem da fila não depende da ordem dos argumentos.

## Ler a saída

- `local-data/inventory.json`: identidade do alvo, VAs, RVAs, intervalos de corpo, thunks e entradas externas.
- `local-data/queue/queue.json`: inventário vinculado pelo SHA-256 do snapshot, referências históricas, resumo por origem e uma fila deduplicada pelo VA de entrada. Os blocos de revisão são `remake` → `legacy` → `address_hints` (VAs sem associação explícita com um símbolo ou nome). A coleta reconhece `FUN_`/`FUNC_` e os rótulos legados `mbaa_*`. VAs avulsos na faixa de código são pistas fracas, no máximo quatro por linha, e não promovem uma entrada aos blocos prioritários. Uma entrada referida nas duas origens aparece uma vez, com a evidência das duas.
- `review_batches`: lotes sem sobreposição, de até 32 entradas por padrão (`--batch-size`), sem misturar os blocos. Cada entrada lista VA, RVA, rótulos históricos e número de referências; os detalhes estão em `candidates`. Os lotes são uma fila de trabalho, não um disparador de agentes.
- `non_entry_references`: endereços internos e não resolvidos, preservados separadamente. Um endereço interno aponta para a função que o contém; não é promovido a nova função. Se essa função entrou na fila por uma referência direta, `interior_label_vas` indica os rótulos internos relacionados.
- `historical_name_candidates` serve para comparação, não como autoridade. Nomes diferentes são preservados mesmo quando podem ser sinônimos. Os estados de nome e categoria começam em `unreviewed`.

A ordem da fila é de consulta, não de confiança. Para aceitar uma anotação, siga os [critérios de evidência](EVIDENCE.md) e confira se a descrição se aplica à função, não apenas a um ramo ou cenário.

## Primeiro levantamento medido

Inventário Ghidra 12.2: **5.446 internas** (55 thunks) e **247 externas**. Importação limpa, reimportação e leitura do projeto existente produziram o mesmo SHA-256 do inventário: `1d9427fcfdc8f666d5256a7435081a98f2594ae1784892b0955a261d24915f80`.

| Bloco | Entradas na fila | Lotes de até 32 |
|---|---:|---:|
| Remake (`FUN_`/`FUNC_`) | 623 | 20 |
| MBAA-Decomp: entradas adicionais com símbolo ou rótulo | 121 | 4 |
| Pistas de endereço sem associação explícita | 113 | 4 |
| **Total, sem duplicatas** | **857** | **28** |

A fonte do remake foi a **árvore de trabalho sobre `57fc015098d65b7d4dcda123f35ab667a280d86d`**, não esse commit puro; a fonte legada foi o commit `01c12b67b3c71238f894783c86f077e8cc58db1a`. O remake reproduziu as 623 entradas do levantamento anterior. O legado trouxe 300 entradas com símbolo ou rótulo, das quais 179 coincidem com a primeira fila. Dos 249 VAs com rótulo de função legado, 235 são entradas e 14 são endereços internos. Entre as entradas enfileiradas, 43 têm mais de um nome histórico. **Nenhum nome ou categoria foi aprovado automaticamente.**

A repetição da fila com os mesmos arquivos, em ordem inversa de argumentos, produziu JSON byte a byte idêntico. Os hashes da fila podem mudar se a árvore de trabalho usada como fonte mudar; isso não muda o pin do executável. Para rodar os testes sem a instalação do jogo ou do Ghidra, use `python3 -m unittest discover -s tests -v`.
