# Catálogo de funções

O catálogo guarda **anotações revisadas**. O inventário integral do Ghidra é uma saída local; uma entrada pode estar inventariada sem ter sido classificada ou nomeada.

## Identidade

- Identifique código interno por **SHA-256 do executável + RVA da entrada**. Calcule `RVA = VA - image_base` e cite as duas formas quando isso ajudar a reprodução.
- Cada anotação descreve uma entrada de função confirmada no snapshot de análise. Endereços internos, call sites e braços de `switch` são evidência sobre a função que os contém, não novas funções. Endereços não resolvidos ficam na fila de revisão, não viram registros aceitos.
- Imports externos não têm RVA de código no executável. Mantenha-os separados, com biblioteca e nome ou ordinal quando disponíveis. Um thunk interno continua tendo RVA próprio; registre também seu destino quando conhecido.

## Classificação e nomes

- Registre a origem estimada (`game`, `library`, `unknown`) separadamente da função estrutural (`body`, `thunk`, `unknown`) e da área semântica. Categorias iniciais: `match_flow`, `input`, `animation`, `movement`, `collision`, `combat`, `effects`, `rendering`, `audio`, `assets`, `ui`, `rng`, `platform` e `unknown`. A lista pode mudar com o piloto.
- Uma categoria pode ser aceita sem um nome. Um nome aceito deve descrever o comportamento demonstrado da função, não apenas o de um ramo. Use nomes descritivos em inglês, em `snake_case`, com prefixo `mbaa_` para rotinas internas do jogo. Não os apresente como símbolos originais recuperados.
- A fila local distingue `unreviewed`, `proposed`, `accepted` e `disputed` para decisões de categoria e nome. Uma conclusão `unknown` é válida e não conta como classificação semântica na métrica de cobertura.

Cada anotação aceita deve referenciar a [evidência](../docs/EVIDENCE.md) que sustenta a decisão. O formato das decisões é validado por `tools/review_schema.py`, e a publicação passa por `tools/publish_catalog.py`: exige duas decisões independentes que concordem e reverifica cada intervalo estático contra o PE fixado.

## Arquivos publicados

- [`entries.json`](entries.json): 825 anotações revisadas. Cada entrada traz `entry_va`, `rva`, `category`, `name` (quando há), `origin`, `summary`, `limits`, `reviewers` e as âncoras estáticas com o digest dos bytes. Os 8 nomes aceitos são hipóteses descritas, não símbolos originais recuperados.
- [`index.json`](index.json): índice compacto e ordenado por VA, com `ghidra_name` do inventário para cruzar com o projeto de análise. É a forma mais rápida de buscar uma função.

Critérios de inclusão: conclusão acordada `supported`, categoria ou nome acordado (não apenas `unknown`), dois revisores distintos e todas as âncoras estáticas verificadas no binário com o SHA-256 fixado. Itens com conclusão mais fraca, 11 com `supported` mas sem categoria/nome acordado e 48 em disputa ficam de fora. O catálogo não contém binário, projeto Ghidra, dump nem pseudocódigo bruto.

Exemplos de consulta:

```sh
jq '.entries[] | select(.name != null) | {entry_va, name, category}' catalog/index.json
jq '.entries[] | select(.entry_va == 4248688)' catalog/index.json
jq '.entries[] | select(.category == "input") | {entry_va, summary}' catalog/entries.json
```

## Regeneração

Com o ledger local, o inventário e uma cópia do `MBAA.exe` que bate com o SHA fixado:

```sh
python3 tools/build_catalog.py --exe /caminho/para/MBAA.exe --coordinator <nome>
python3 tools/build_catalog.py --exe /caminho/para/MBAA.exe --coordinator <nome> --apply
```

O padrão é dry-run: imprime contagens e motivos de exclusão sem tocar nos arquivos. `--apply` reescreve `entries.json` e `index.json` de forma atômica e determinística. Em caso de desempate cego, a publicação usa a decisão original que concordou com o terceiro revisor — nunca um par que discordou.
