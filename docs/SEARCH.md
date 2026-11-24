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
- Os resultados vêm ordenados por VA, com 20 registros por padrão. Use `--limit 0` para obter todos. Um acerto é uma **pista de investigação**, não confirmação de semântica nem prova de cobertura total de um subsistema.
