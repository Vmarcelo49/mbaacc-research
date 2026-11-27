# Operar a pesquisa do catálogo

O estado de trabalho fica em SQLite (`local-data/ledger/main.sqlite3`), não numa conversa de agente. As fases são `remake → legacy → address_hints → discovery`, com barreira estrita: uma fase só abre quando todos os itens das anteriores estão fechados.

## Estado atual (medido)

| Fase | Itens | Estado |
|---|---|---|
| remake | 623 | `triaged` (492 supported / 115 lead / 16 unknown) |
| legacy | 121 | `triaged` (21 / 95 / 5) |
| address_hints | 113 | `triaged` (16 / 75 / 22) |
| discovery | 4.589 | fechada em 2026-11-24: 4.541 `accepted` (2.090 com categoria de consenso, 8 com nome) e 48 `disputed`; 0 `blocked` |

Triagem histórica é terminal e **não** é aceitação: nenhum nome entrou no catálogo. Os documentos de triagem continuam em `local-data/reviews/` e servem de pistas para a descoberta.

## Significado dos estados

- **Triagem histórica:** leitura das fontes antigas com `supported`, `lead` ou `unknown` por entrada, validada e com as citações re-hasheadas (`tools/audit_history.py`).
- **Descoberta:** um agente propõe a partir do binário fixado (`kind: proposal`); outro, com identidade diferente e sem ver a proposta, decide de novo (`kind: review`). `reconcile` compara apenas `category, name, origin, outcome` e aceita o **consenso**: o que as duas decisões afirmam em comum (se uma não dá nome ou dá um outcome mais fraco, fica o mais fraco; gravado em `items.consensus`). Um conflito real (categorias diferentes, nomes diferentes, `game` contra `library`, ou `supported` contra `unknown`) vira `contested` e recebe uma **terceira decisão cega** (`claim --tiebreak`, por alguém que não escreveu nenhuma das duas). Se a terceira concorda com uma das anteriores, o consenso entre as duas é aceito; senão, o item fica `disputed` para revisão humana.
- **Publicação:** passo separado. `tools/build_catalog.py` agrupa as decisões aceitas por par de revisores (usando o desempate cego quando ele decidiu) e chama `tools/publish_catalog.py`, que reverifica o PE e exige revisores distintos do coordenador. Só escreve em `catalog/` com `--apply`; o padrão é dry-run. `ledger.py export` continua disponível para inspecionar um lote individual.

## Rodada de trabalho (agentes dentro de uma sessão)

O coordenador segue [LOOP.md](LOOP.md): `restart`, depois `tick` → iniciar exatamente os workers listados → `done` para cada um que termina → `tick`. Quem decide tudo é `tools/coordinate.py`: quantos workers de desempate, revisores e propositores iniciar (nessa ordem), retirar workers parados, reconciliar, fazer backup a cada 6 h e pausar com alarme (muitos `blocked` ou mais de 50% de `disputed`). Os workers seguem o [protocolo de worker](WORKER_PROTOCOL.md). O operador ajusta os limites com `coordinate.py configure` ([COORDINATOR.md](COORDINATOR.md)).

O contexto de código de cada função vem de `tools/function_context.py`, que verifica o SHA-256 do executável e decodifica apenas os intervalos do corpo, com limite de tamanho. Um hash identifica bytes, mas não comprova a interpretação de um agente.

`tools/run_workers.py` é um caminho opcional e testado para rodar workers fora de uma sessão (via `dsh --profile headless`, `--role proposal|review`, `--exe`). Ele exige credencial própria (`DEEPSEEK_API_KEY`) e não é usado no fluxo normal.

## Como saber se terminou ou está progredindo

```sh
python3 tools/coordinate.py progress
```

Somente leitura; pode rodar a qualquer momento, inclusive com o loop em execução.

| `verdict` | significado | o que fazer |
|---|---|---|
| `NOT_STARTED` | nenhum worker trabalhou ainda | iniciar a sessão do coordenador |
| `RUNNING` | houve atividade de worker nos últimos 90 min | nada; acompanhar `closed` e `eta_hours` |
| `STALLED` | itens abertos, sem atividade há mais de 90 min | ver se a sessão do coordenador caiu ou parou em `PAUSE`; abrir nova sessão com o goal do LOOP.md |
| `FINISHED` | todo item de discovery fechado | fim da fase; revisar `disputed`/`blocked` e decidir a publicação |

Outros campos: `closed` (fechados/total), `settled_last` (itens reconciliados em 1 h/24 h — é a velocidade real), `submissions_last` (trabalho bruto, conta propostas e revisões), `accepted_with_category`/`accepted_with_name` (resultado útil), `disputed` e `blocked` (trabalho para revisão humana). Progresso é `closed` subindo entre duas consultas; `submissions_last` alto com `settled_last` baixo quer dizer muitas propostas esperando revisão.

## Comandos do ledger

`init`, `claim [--review]`, `renew`, `fail`, `submit`, `triage-batch`, `reconcile`, `reject --submission`, `close --status deferred|blocked`, `status`, `batches --output`, `export --batch-id --output-dir`, `backup`. O `--db` precisa ficar dentro de `local-data/`. Ledgers de piloto (`--discovery-only`) precisam de "pilot" no nome do arquivo e só aceitam a fase discovery.

## Rotina de vários dias

- Faça rodadas finitas. Comece com poucos agentes, meça a taxa de `accepted`/`disputed` e mantenha o limite conservador de 10 (não subir devido ao rate limit de 12 h).
- Se algo parar, mantenha o banco. Claims expiram e voltam com token novo, e uma entrega atrasada com o token antigo é recusada. Itens sem tentativas restantes ficam `blocked` e aparecem em `needs_attention`.
- Não apague o banco nem reinicie a fase para esconder divergências. Itens `disputed` são trabalho de revisão, não ruído.
- Faça backup pelo `ledger.py backup` (snapshot consistente), não copiando o arquivo em uso.
- Agentes não escrevem no binário, nos repositórios de origem nem no banco do Ghidra.
