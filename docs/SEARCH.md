# Buscar na pesquisa do MBAACC

Use `python3 tools/search_research.py` na raiz do repositório (ou `python3 ../mbaacc-research/tools/search_research.py` a partir do mbaacc-remake; os caminhos padrão são relativos ao script, não ao diretório atual). A ferramenta cruza o inventário do Ghidra, a fila histórica e as submissões do ledger. Ela abre o SQLite em modo somente leitura, consulta um snapshot consistente mesmo com workers rodando e verifica que os três arquivos pertencem ao mesmo alvo e à mesma exportação. Não precisa abrir o Ghidra, executar o jogo ou acessar os checkouts históricos.

## Exemplos

```sh
# Texto nas descrições, mesmo se o consenso não deu categoria nem nome
python3 tools/search_research.py --text PAniDataFile

# Categoria em alguma anotação + texto na mesma anotação
python3 tools/search_research.py --topic effects --text spawn

# Parsing de dados: combine texto e API externa
python3 tools/search_research.py --external CreateFileA --regex --text 'character|moon|pani'

# Categorias de consenso (efeitos OU renderização)
python3 tools/search_research.py --confirmed-topic effects --confirmed-topic rendering

# Áudio: busque notas de gameplay e siga os respectivos chamadores
python3 tools/search_research.py --topic audio --regex --text 'sound|voice|music|audio'

# Renderização: encontre chamadas e thunks por nome de import
python3 tools/search_research.py --regex --external 'Direct3D|D3DX'

# Símbolos históricos, propostos, de consenso ou do Ghidra
python3 tools/search_research.py --symbol mbaa_pani

# Referências históricas por caminho, trecho do token ou endereço mencionado
python3 tools/search_research.py --source remake --ref LOADING_EVIDENCE
python3 tools/search_research.py --ref-va 0x40100f
python3 tools/search_research.py --unresolved --source legacy

# Abra uma função ou um endereço dentro dela; depois siga o grafo em um salto
python3 tools/search_research.py --va 0x404a40 --details
python3 tools/search_research.py --to 0x404a40
python3 tools/search_research.py --called-by 0x404a40 --details

# Consulte incertezas ou passe candidatos em JSON para outro programa
python3 tools/search_research.py --field limits --text 'caller'
python3 tools/search_research.py --topic audio --json --limit 0
```

## Como interpretar

- Filtros diferentes são combinados com **E**. Repetir `--topic`, `--confirmed-topic`, `--source`, `--status` ou `--phase` permite alternativas (**OU**) dentro do filtro. Repetir `--text` exige todos os termos na **mesma anotação**; repetir `--ref` exige todos na **mesma referência**. A busca textual ignora maiúsculas/minúsculas e é literal, a menos que se use `--regex`.
- `--text` procura no resumo e no nome proposto. Use `--field` para escolher `summary`, `name` ou `limits`; repita para incluir mais de um. A busca lê o que foi submetido no ledger, não os arquivos livres em `local-data/work/` nem o texto dos relatórios antigos. `--ref` consulta as âncoras desses relatórios, com fonte, caminho e linha.
- `--topic` é uma busca ampla nas notas individuais e no consenso. `--confirmed-topic` exige categoria no **consenso**. As notas mostram o tipo de submissão, veredito e identificador; `--details` inclui limites, evidência, chamadas, chamadores e referências. Notas rejeitadas só entram com `--include-rejected`.
- `--external` encontra chamadas externas registradas no inventário e destinos de thunks. Não inclui automaticamente os chamadores de wrappers; use `--to` com a VA do wrapper para dar esse salto. Chamadas indiretas não resolvidas e referências a dados que nunca foram exportadas não aparecem. `--to` pode retornar uma aresta `address` sem função resolvida; não é prova de que o destino seja uma função.
- Referências a endereços internos são associadas à função que os contém, mas continuam rotuladas `interior`. `--unresolved` consulta só referências históricas sem dono. Nenhum desses endereços vira uma nova função.
- Sem `--text`, os resultados vêm ordenados por VA. Com `--text`, a ordem padrão coloca primeiro funções com categoria de consenso e depois VA; `--rank va` força VA e `--rank consensus` pede a ordem por consenso. Use `--limit 0` para obter todos. Um acerto é uma **pista de investigação**, não confirmação de semântica nem prova de cobertura total de um subsistema.
## Referências por instrução: `xref.py`

O índice decodifica **cada corpo de função do inventário** a partir do PE fixado e guarda instruções, operandos de memória, imediatos e destinos diretos em `local-data/xref/index.sqlite3`. A construção verifica SHA-256 do executável, esquema/contagens do inventário e hash do inventário; a consulta reabre o SQLite e o ledger em modo somente leitura e falha se as identidades divergirem.

```sh
# Construir ou reconstruir o cache ignorado pelo Git
python3 tools/xref_index.py

# Quem escreve/lê um deslocamento; filtre base, tamanho ou função
python3 tools/xref.py --writes-offset 0x173
python3 tools/xref.py --writes-offset 0x173 --base edi --size 1
python3 tools/xref.py --reads-offset 0x171 --in-function 0x470fc0
python3 tools/xref.py --offset 0x33c --json --limit 0

# Globais absolutos, imediatos e sítios de chamada direta
python3 tools/xref.py --writes-global 0x55d20b
python3 tools/xref.py --reads-global 0x55d20b
python3 tools/xref.py --global 0x557df4
python3 tools/xref.py --imm 0x7533
python3 tools/xref.py --calls 0x4683e0

# Limpezas/cópias em bloco: rep stos/movs e chamadas conhecidas
python3 tools/xref.py --bulk --base edi --limit 10
python3 tools/xref.py --calls 0x4e6340 --verbose
```

Cada grupo começa pela função, categoria/nome do consenso quando existentes, senão pela primeira nota de triagem suportada; a primeira linha do resumo vem da última nota aceita ou da triagem. `--verbose` mostra índice, escala, endereço absoluto e erros de parsing; a forma padrão omite campos não definidos.

### Classificação de acesso

A classificação é conservadora e depende do mnemônico e da posição do operando de memória:

| Mnemônico | Acesso do operando de memória |
|---|---|
| `mov`, `movzx`, `movsx` | destino `write`, origem `read` |
| `lea` | `none` (não acessa memória) |
| `add`, `sub`, `and`, `or`, `xor` | destino `rw`, origem `read` |
| `inc`, `dec`, `neg`, `not` | `rw` |
| `shl`, `shr`, `sar`, `rol`, `ror` | destino `rw`, contador `read` |
| `setcc` | destino `write` |
| `xchg` | operandos `rw` |
| `cmpxchg` | destino `rw`, origem `read` |
| `pop` / `push` | destino `write` / origem `read` |
| `cmp`, `test` | `read` |
| `fld`, `fild` | `read` |
| `fst`, `fstp`, `fist`, `fistp`, `fnstsw` | destino `write` |
| `stos` | destino `write` |
| `movs` | destino `write`, origem `read` |
| `call`/`jmp` indiretos | operando `read`; destinos diretos ficam separados |
| qualquer outro mnemônico/posição | `unknown` |

`rep stos` e `rep movs` também são marcados como operações em bloco, com base implícita de escrita `edi` e, para `movs`, leitura `esi`. Chamadas para thunks externos de memória e o helper preenchido `0x4e6340` (nota `tri-66c226c9a6ce575c5a88`) recebem indicação de chamada em bloco. `--writes-*` inclui `write` e `rw`; `--reads-*` inclui `read` e `rw`; `--offset/--global` inclui acessos conhecidos e `unknown`, mas exclui `lea`.

Um endereço global dentro de um item de dados definido pelo Ghidra procura referências absolutas em todo o intervalo do item e imprime seção, nome e limites. Itens indefinidos ainda aceitam o endereço exato e impressão da seção. Os 8.839 itens vêm de `local-data/xref/data_items.json`, exportado pelo mesmo projeto read-only usado para a decompilação.

**Limites:** deslocamentos são matches de displacement, não de tipo — o mesmo `0x173` em outra struct aparece; ponteiros computados e argumentos de chamada não são resolvidos; uma chamada `memset` não prova qual struct ela limpa. Mnemônicos fora da tabela ficam `unknown`.

Medida nesta máquina: construção **48,220 s**, **44.929.024 bytes**, 324.915 instruções, 115.587 operandos de memória, 4.013 acessos `unknown` e zero erros de parsing de endereço. Consulta `--writes-offset 0x173 --limit 1`: mediana **1,300 s**.
## Janelas e VAs internos: `function_context.py`

```sh
# Qualquer VA interno resolve a função contida e abre 40 instruções antes/depois
python3 tools/function_context.py --at 0x46999f
python3 tools/function_context.py --at 0x46999f --before 10 --after 25

# Uma faixa semiaberta, alinhada a instruções, dentro de um corpo contíguo
python3 tools/function_context.py --entry 0x4693e0 --range 0x46999f 0x4699e9

# Corpo inteiro continua disponível; o teto é 200.000 caracteres
python3 tools/function_context.py --entry 0x470fc0 --max-chars 200000
```

A janela é decodificada da entrada da função/bloco corporal, não de um recorte arbitrário, para não começar no meio de uma instrução. `allowed_static_evidence` conserva os intervalos citáveis; `window.evidence` e `range_sha256` trazem os hashes da janela. `--max-chars` limita a saída por função/janela e a mensagem de erro menciona o teto de 200000. Mediana para `--at 0x46999f --before 2 --after 2`: **0,176 s**.

Uma VA fora de todo corpo não é promovida a função. `search_research.py --va` e `function_context.py` imprimem seção, a mensagem `not inside any inventory function (unanalyzed code or data)` e as funções corporais anteriores/seguintes mais próximas, com fronteira e distância.

## Pseudocódigo cacheado: `decompiled.py`

```sh
# Exportar piloto (quatro funções grandes + 50 mais citadas) ou catálogo completo
python3 tools/export_decompilation.py --mode pilot
python3 tools/export_decompilation.py --mode all

# Consultar qualquer VA interno; a saída é sempre uma HIPÓTESE do decompilador
python3 tools/decompiled.py --va 0x4772b0
python3 tools/decompiled.py --va 0x46999f --json
```

O exportador abre **somente** `local-data/ghidra`, com `-noanalysis -readOnly` e no máximo quatro CPUs. Verifica SHA do programa, imagem, linguagem, versões do Ghidra/JDK, identidade do projeto, nome/corpo de cada função e hash do inventário. Escreve C e manifesto em `local-data/decomp/`; os arquivos canônicos não contêm tempos de execução. A consulta verifica manifesto, corpo e SHA de cada arquivo antes de imprimir.

O cabeçalho diz **Ghidra decompiler HYPOTHESIS; not evidence**. Não cite C como evidência estática: cite o intervalo PE-verificado com `function_context.py` ou `static_witness.py`. A identidade divergente ou um corpo diferente faz a consulta falhar.

Medidas: piloto de 54 funções, **12,294 s** totais e 6,652 ms de decompilação (mín. 4 ms, máx. 1.962 ms); catálogo completo de 5.446 funções, **70,272 s** totais e 58,990 ms de decompilação (mín. 0 ms, máx. 5.721 ms), **7.656.873 bytes**, todas concluídas. Consulta `--va 0x4772b0`: mediana **0,167 s**. Tempos variam com a máquina.

## Filtros de texto e ordem

`--exclude-text TERM` exige que o termo não ocorra na mesma nota que satisfaz `--text`; repetir exclui qualquer um dos termos. Use `--regex` para que inclusão e exclusão sejam regex insensíveis a maiúsculas/minúsculas.

```sh
# Combinação recomendada para ruído de exceções C++ em busca de combate
python3 tools/search_research.py --confirmed-topic combat --text throw --exclude-text exception

# Se o consenso ainda não tiver a nota, inclua a triagem por categoria
python3 tools/search_research.py --topic combat --text throw --exclude-text exception

# Forçar ordenação
python3 tools/search_research.py --text throw --rank consensus
python3 tools/search_research.py --text throw --rank va
```

Com `--text`, a ordem padrão é categoria de consenso primeiro e VA depois; `--rank va` preserva a ordem antiga. A busca textual continua lendo somente as notas do ledger, não relatórios livres.
