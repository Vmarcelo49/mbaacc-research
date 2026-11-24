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

Cada anotação aceita deve referenciar a [evidência](../docs/EVIDENCE.md) que sustenta a decisão. O formato das decisões é validado por `tools/review_schema.py`, e a publicação é feita por `tools/publish_catalog.py`, que exige duas decisões independentes concordantes e reverifica o PE. Ainda não há registros publicados.
