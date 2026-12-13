# O que implementar a partir dos concorrentes

Data: 13/12/2026. Base: `61a1ad3`.

## Como chegamos aqui

1. O [mapa de concorrentes](README.md) selecionou 37 repositórios próximos ou com tração.
2. Oito agentes leram o código desses repositórios (não só o README), sem executar nada, e propuseram cerca de 80 itens `recommend` ou `consider`.
3. Os itens foram agrupados em 35 temas. Três verificadores independentes conferiram cada tema contra o nosso código, desafiaram valor e esforço e rodaram o binário em diretórios mínimos.
4. As falhas da seção 1 foram reproduzidas uma segunda vez, de forma independente.

Escala: valor de 1 a 5; esforço S (dias), M (uma a duas semanas), L (mais que isso). Os IDs entre parênteses (D1-01 etc.) apontam para os candidatos dos aprofundamentos.

## 1. Corrigir primeiro: falhas nossas encontradas no caminho

São correções, não funcionalidades novas, e quase todas são pequenas.

Situação: as oito foram corrigidas logo depois deste levantamento, com testes que falhavam antes da correção (ver `CHANGELOG.md`, seção Unreleased). Os dois casos do item 8 se confirmaram. Continua aberta só a decisão sobre `verify_with_keys` descrita abaixo da tabela.

| # | Falha | Evidência | Esforço |
|---|---|---|---|
| 1 | SHIELD-030 não lê a docstring de tools Python. No FastMCP, a docstring é a descrição da tool. | Reproduzido. "Ignore previous instructions…" em `description=` gera 2 achados SHIELD-030 High; o mesmo texto na docstring não gera nenhum. | S |
| 2 | SHIELD-001 Critical em `subprocess.run(["git", "status"])`, sem entrada do usuário ("unknown source"). A versão TypeScript não dispara. | Reproduzido. Ver também o tema A10 na seção 2. | S–M |
| 3 | Cobertura silenciosa: o adapter OpenClaw ignora arquivos que não lê sem registrar lacuna. Segundo o verificador, Hermes e Cursor fazem o mesmo; o MCP faz certo. | Reproduzido. Uma skill com `run.js` (`execSync(process.argv[2])`) e `.pkl` termina com 0 achados, `skipped_total: 0` e exit 0 com `--require-complete-coverage`. | S |
| 4 | `.cursor/mcp.json` com comentário (JSONC): os servidores somem sem lacuna de cobertura, porque o erro de parse é ignorado em `src/adapter/cursor_rules.rs:84`. | Reproduzido em parte: segredos ainda são achados por leitura do texto bruto, mas os servidores declarados não entram no IR. | S |
| 5 | Log de auditoria do proxy HTTP: todas as chamadas de `log_audit` em `src/runtime/mcp_proxy_http/server.rs` passam `None` em `rule_id` e `tool_name`. Erros de abertura e escrita são descartados (`forward.rs`). Veredito `warn` não deixa registro, e o proxy stdio não tem `--audit-log`. | Conferido no código. | S |
| 6 | `rules_version` fixo em `"v0.5"` no predicate de atestação (`src/certify/envelope.rs:570`). | Conferido no código. | S |
| 7 | SARIF: o `defaultConfiguration.level` de cada regra vem do primeiro achado, não do registro de regras (`src/output/sarif.rs:72-89`). | Conferido no código. | S |
| 8 | A confirmar (relatado pelo verificador A, não reproduzido aqui): `open(os.path.expanduser(...), "a")` classificado como leitura; detecção do Vercel AI aceita `"keywords": ["ai"]` no `package.json`. | — | S |

Pendências encontradas durante as correções, ainda abertas:

- Uma chamada perigosa aninhada em outra na mesma linha não é detectada: `str(subprocess.run(user, shell=True))` dá 0 achados, porque a expressão regular de chamadas do parser Python consome a chamada externa inteira.
- Um decorador de tool Python em várias linhas (`@mcp.tool(\n name=..., description=...\n)`) não é reconhecido pelo extrator, então nem a descrição nem a docstring são lidas.
- A expressão regular do GitPython ainda para no primeiro `)` dos argumentos, como fazia a de chamadas antes da correção.

Decisão pendente: `DsseEnvelope::verify_with_keys` recusa o envelope inteiro se qualquer assinatura estiver malformada, mesmo de uma chave não confiável, mas ignora assinaturas válidas de chaves desconhecidas. Falhar fechado é seguro; ignorar assinaturas malformadas de chaves desconhecidas seria mais coerente com a especificação DSSE.

## 2. Fazer na v1.3.0

Todos cabem no offline-first e não mudam formatos existentes.

| Tema | Valor | Esforço | Menor corte útil |
|---|---|---|---|
| **A01 Unicode oculto e normalização** (D1-01, D2-04, D8-01, D8-02; pedido por quatro aprofundamentos) | 5 | M | Detector para tag characters, bidi e zero-width em descrições, docstrings, SKILL.md e configs, e normalização (NFKC, remoção de invisíveis, mapa curto de confusáveis) antes de SHIELD-030, 036 e 037. A evasão de SHIELD-030 com letra cirílica e zero-width foi confirmada. Risco de falso positivo em emoji com ZWJ e texto RTL legítimo. Depende da correção 1. |
| **C01 `agentshield verify`** (D6-01, D2-05) | 5 | S | `verify <envelope> --trusted-key <arquivo\|hex> [--source DIR]`, usando `verify_with_keys`. Com `--source`, recalcula o digest do manifesto aceitando as mesmas flags de filtro do `certify`, porque o predicate v2 não registra essas opções. Exit 0 verificado, 1 não verificado, 2 erro de entrada; hoje `ShieldError::exit_code()` sempre devolve 2. O `certify` passa a imprimir o hex da chave pública. Trust ring, threshold e `--max-age` ficam para depois. |
| **A02 Flags perigosas e tools prontas irrestritas** (D7-05, D2-03, D7-06) | 4 | S | Detector para `allow_dangerous_code`, `allow_dangerous_deserialization`, `trust_remote_code`, `human_input_mode="NEVER"`, `PythonREPLTool`, `ShellTool` e equivalentes. Hoje nada cobre isso. Conferir os nomes nas documentações oficiais de cada framework. |
| **C07 Comparação entre releases para a #105** (D4-05, D1-09, D7-09) | 4 | M | O runner de casos rotulados existe, mas roda um binário por vez. Falta comparar dois binários regra a regra e fixar o corpus por SHA, com casos vulnerável, corrigido e benigno. Sem corpora externos de licença incerta. |
| **A03 SDKs Python de agentes** (D7-01, D7-02) | 4 | M | OpenAI Agents SDK, PydanticAI e Google ADK, incluindo registro por `tools=[...]`. Hoje um projeto que só usa esses SDKs termina em NoAdapter (exit 2). Confirmar decoradores e construtores nas documentações oficiais. |
| **A10 Classificação argv** (D4-03) | 4 | M | Distinguir programa contaminado, `sh -c` com contaminação e argumento contaminado, respeitando `--`. Resolve a correção 2 na raiz. |
| **A07 e A08 SKILL.md e `.mdc`** (D1-02, D8-03) | 4 | M | Passar os blocos de código cercados de SKILL.md pelos parsers de shell e Python e ler os scripts JS/TS da skill. Hoje um `curl \| sh` em bloco de SKILL.md passa limpo. Ler `.cursor/rules/*.mdc`, que hoje dá NoAdapter sozinho. Cuidado: o manifesto de atestação deduplica por caminho, então arquivos virtuais não podem repetir o caminho do `.md`. |
| **B11 Negar tools por nome no guard** (D3-03, D2-07) | 3 | S | `deny`/`allow` por nome em `[runtime.proxy]`. Sem estado, vale em stdio e HTTP. Hoje não há como negar uma tool. |
| **B10 Mais padrões de segredo na redação** (D3-05) | 3 | S | Tokens `hf_`, `npm_`, `glpat-` e URLs de conexão com senha. No teste com o guard 1.2.3, só `sk-ant-` foi redigido. Os mesmos padrões mascaram respostas encaminhadas, então falso positivo altera dados: cada padrão precisa de casos negativos. |
| **C06 SARIF por regra** (D1-10) | 3 | S | `fullDescription`, `help` e `security-severity` a partir do registro de regras, junto com a correção 7. `suppressions[]` fica para depois (M), porque achados suprimidos não chegam ao renderer. |

## 3. Em seguida

| Tema | Valor | Esforço | Observação |
|---|---|---|---|
| **B01 Fixar `tools/list` no guard** (D3-01, D2-01, D5-05; o tema mais pedido, por cinco aprofundamentos) | 4 | L | O guard encaminha `tools/list` sem olhar. Fixar só em memória pega apenas mudança no meio da sessão; o rug pull real acontece entre sessões, então o pin precisa ser persistido. Começar por stdio. Bloquear `tools/call` fora do inventário só depois de ver a lista completa. Depende da #109 (estado por `Mcp-Session-Id`), do teto de 64 KiB do buffer HTTP e da resposta via `GET /sse` no SSE legado. |
| **C02 Proveniência e SBOM dos nossos releases** (D6-05) | 4 | S | `release.yml` só gera checksums; nenhum workflow gera SBOM. Issue de release separada. Confirmar `actions/attest-build-provenance` e se o buildx já anexa provenance no `docker.yml`. |
| **B05 Discover: JSONC e mais clientes** (D5-01, D5-02, D2-09) | 3 | M | São 4 descritores hoje. Começar por JSONC no VS Code, `~/.claude.json` (a documentação oficial confirma que guarda os servidores MCP do Claude Code) e mais 3 a 5 clientes com caminhos confirmados em documentação oficial. |
| **B03 e B09 Hook do Claude Code** (D3-07, D2-06, D3-04) | 3 | M | O `guard --stdin` sai com 3 ao bloquear, mas o Claude Code só bloqueia com exit 2 ou JSON de decisão. O guard hoje tem dois detectores e ignora `path`. Fazer junto com as regras de argumentos (shell destrutivo, arquivos de credencial). |
| **A06 Go** (D4-01; Rust e Java depois) | 4 | L | Hoje falha alto e honesto: NoAdapter, ou lacuna de cobertura em projeto misto. Conferir a compatibilidade de `tree-sitter-go` com `tree-sitter` 0.24. |
| **A04 Frameworks TS** (D7-04) | 3 | M | Mastra e `@openai/agents` caem em NoAdapter. Usar a mesma tabela de A03. |
| **C05 OWASP LLM 2025 e OWASP Agentic (ASI)** (D7-08, D8-05, D2-11) | 3 | M | O código é pequeno, mas a curadoria é manual e regra a regra. Fixar a versão de cada lista. ATLAS depois. |
| **B06 Achados sobre o launch nos configs de cliente** (D5-07, D1-08, D3-12) | 2 | M | Confirmado: `sh -c "curl … \| sh"` num `.cursor/mcp.json` não gera achado de comando. No `scan` cabe; no `discover` conflita com a seção 7 da spec e exigiria ADR. |
| A05 parâmetros injetados (D7-03, D4-09) | 2 | S | Falso positivo confirmado (`ctx` vira parâmetro Critical), mas raro; pesa mais depois de A03. |
| B08 log de auditoria encadeado e assinado (D6-06, D3-06, D2-12) | 2 | M | Só depois da correção 5. |
| B07 `guard install` (D3-08) | 3 | M | Começar imprimindo o trecho de config já embrulhado, sem reescrever arquivos. |
| B04 auditoria de settings de agentes (D1-05, D5-09) | 3 | M | Corte pequeno, só hooks. A documentação oficial diz que o Claude Code ignora `bypassPermissions` vindo de settings de projeto. |
| A13 anotações MCP enganosas (D2-08) | 3 | M | Dentro de SHIELD-019, sem regra nova. |
| C03 exportar Statement e passo de atestação na Action (D6-03, D6-04, D6-02) | 3 | S | Ergonomia; o Statement já sai do envelope com `jq` e `base64`. |
| A11 regras customizadas sobre o IR e importador ATR (D8-07, D4-06, D8-04) | 2 | M | Capacidade nova; o ATR ainda é um rascunho sem comitê. |

## 4. Não fazer

| Tema | Motivo |
|---|---|
| B02 lockfile estático de tools (D5-03, D3-02, D5-04, D7-10) | O IR do adapter MCP não tem schema (`input_schema` sempre `None`) e só captura descrições literais. B01 cobre o risco melhor. |
| C08 AI-BOM CycloneDX (D2-02, D5-08) | `locked_version` e `locked_hash` nunca são preenchidos em produção (`src/adapter/mcp/dependencies.rs`), e não há consumidor claro. |
| C09 vulnerabilidades por snapshot OSV local (D8-06, D1-12, D2-14) | osv-scanner e grype já fazem isso offline. |
| C04 baseline e supressões assinados (D6-07) | `--trust-target-config` e CODEOWNERS já cobrem a maior parte do risco. |
| Juiz LLM, sondas de rede, VirusTotal, sandbox, executar servidores para listar tools, red-team ativo (D1-14, D1-16, D5-10, D5-11, D8-10, D2-15) | Quebram o offline-first, o determinismo ou a promessa de não executar código do alvo. |
| YARA-X, CEL e Datalog (D1-15, D8-08) | Motores novos sem ganho sobre o IR e o taint que já temos. |
| Baseline TOFU global em `~/` (D5-12) | Silencioso e sensível a rotação de segredos. |

## 5. Cuidados transversais

- **Numeração de regras:** pelo menos cinco propostas pedem SHIELD-038. Alocar os IDs de uma vez e atualizar as contagens de "37 detectores" na documentação.
- **Fingerprints:** o scheme-v2 inclui o texto da evidência no hash. Reescrever mensagens de detectores existentes, inclusive ao normalizar Unicode, invalida baselines e supressões. Manter o texto ou tratar a mudança como migração.
- **Fontes oficiais antes de implementar:** formato de hooks do Claude Code, paginação de `tools/list` e `list_changed` na especificação MCP, anotações MCP, IDs OWASP ASI, nomes de flags e decoradores de cada framework, formato `.mdc`.
- **Licenças:** g0 e tirith são AGPL-3.0, e o diretório `enterprise/` do Pipelock é Elastic License 2.0. Usar só como descrição de comportamento, sem consultar código ao implementar. AI-Infra-Guard exige atribuição pelo NOTICE se algum dado dele for reaproveitado.

## Onde já estamos à frente

Nenhum dos 37 repositórios combina taint entre arquivos com detecção de entry points de frameworks, fingerprints estáveis com baseline versionado, atestação DSSE ligada ao conteúdo e guard de runtime com proxy de egress, tudo offline e determinístico. Os concorrentes de maior tração dependem de LLM, rede, API remota ou de executar o servidor analisado para chegar ao que medem. Os números de precisão que eles publicam são deles e não foram reproduzidos aqui.
