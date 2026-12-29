# AgentShield após a v1.2.4 — mapa de processos

[Ver a visão geral em SVG](agentshield-v1.2.4-overview.svg) · [Abrir o modelo BPMN 2.0.2](agentshield-v1.2.4-processes.bpmn) · [Consultar a matriz de testes](agentshield-v1.2.4-source-map.json)

Comece por **Visão geral — comandos do AgentShield** (`P_CLI`). O primeiro losango da [CLI](../../src/bin/cli.rs) direciona o comando para uma das nove chamadas — agora incluindo `verify`. O segundo reúne os caminhos antes do retorno. **Projeto**, **Código** e **Execução** identificam as áreas nos rótulos das setas. As atividades com **+** têm um diagrama de detalhe.

![Mapa da CLI com os 9 comandos de projeto, código e execução](agentshield-v1.2.4-overview.svg)

O arquivo reúne **31 diagramas OMG BPMN 2.0.2** na revisão [fd7612b](https://github.com/aiconnai/agentshield/commit/fd7612bd2a20cc4cfa05e732eec3da54c8282c0e) (main após a tag [v1.2.4](https://github.com/aiconnai/agentshield/releases/tag/v1.2.4) (f1b9f6d) e o PR #126, com o subcomando `verify`, a fachada Rust `ScanRequest`, `--coverage-report` e o gate de regressão de cobertura na CI). São **29 processos** e **2 subprocessos colapsados** (`Scan_Core` e `Proxy_Message`), todos descritivos (`isExecutable="false"`), somando **528 nós de fluxo**, **561 fluxos de sequência** e **34 `callActivity`s** com `calledElement` integralmente resolvido. Em um editor compatível com múltiplos diagramas, selecione a vista pelo nome. A contagem vigente da [matriz de rastreabilidade](agentshield-v1.2.4-source-map.json) para o checkout atual está projetada em [Rastreabilidade e verificação](#rastreabilidade-e-verificação).

Para acompanhar o scanner de ponta a ponta, abra **Scan — comando, status e código de saída** (`P_Scan`), siga para **Scan — orquestração, cobertura, baseline e saída** (`Scan_Core`) e aprofunde em **Adaptadores e parsers** (`P_Adapters`), **Análise estática** (`P_StaticAnalysis`) e **Motor de regras** (`P_RuleEngine`). Para uma chamada MCP em tempo de execução, percorra `P_Guard` → `P_Proxy` → `Proxy_Message` → `P_Delivery` e `P_Redaction` (ou `P_GuardStdin` no modo pontual). Para política de egresso, combine `P_Wrap` e `P_EgressProxy`. Integrações (`P_RustAPI`, `P_PythonSDK`, `P_VSCodeExt`, `P_Action`) e workflows de CI/distribuição (`P_CI`, `P_Release`, `P_Docker`, `P_Python`, `P_VSCode`) têm entradas independentes.

Os [contratos](to-be/CONTRACTS.md) detalham os invariantes arquiteturais e a [versão anterior (v1.2.2)](agentshield-v1.2.2-bpmn-guide.md) permanece arquivada para comparação.

## Catálogo completo dos 31 diagramas

### CLI e comandos de projeto (9 diagramas)

| ID | Diagrama | Nós | Fluxos | Chamadas (`callActivity`) | Escopo |
| --- | --- | ---: | ---: | --- | --- |
| `P_CLI` | Visão geral — comandos do AgentShield | 14 | 21 | 9 (`P_Consult`, `P_Setup`, `P_Scan`, `P_Certify`, `P_Verify`, `P_Fix`, `P_Suppress`, `P_Guard`, `P_Wrap`) | Parse `clap` em [`src/bin/cli.rs`](../../src/bin/cli.rs) e despacho exclusivo para os 9 fluxos principais da CLI. |
| `P_Consult` | Projeto — consultas e diagnóstico | 10 | 12 | 1 (`P_Discovery`) | Consultas somente leitura: `discover`, `doctor`, `list-rules` e `list-suppressions`, sem execução do scanner. |
| `P_Discovery` | Descoberta — inventário seguro de clientes locais | 22 | 26 | 0 | Inspeção dos 4 descritores permitidos (Cursor user/workspace, Claude Code, VS Code) via `openat(NOFOLLOW\|CLOEXEC)` no Unix, limites rígidos, checagem TOCTOU `fstat` de 7 campos, deduplicação `(device, inode)` e envelope `agentshield.discovery/v1`. |
| `P_Setup` | Projeto — configuração e instalação da CI | 15 | 15 | 1 (`P_Quickstart`) | `init` (`.agentshield.toml`) e `ci install` (workflow simples ou `--suite` fixando `aiconnai/agentshield@v1.2.4`), com recusa de sobrescrita sem `--force`. |
| `P_Quickstart` | Quickstart — configuração inicial e primeira análise | 19 | 19 | 0 | Cria ou preserva `<path>/.agentshield.toml`, executa a análise pela biblioteca com `trust_target_config = true` e exibe `Gate: INCONCLUSIVE` com código `0` quando não há adaptador. |
| `P_Fix` | Remediação — fix escopado e atômico | 17 | 19 | 0 | Remediação determinística de `SHIELD-016` e `SHIELD-009` por diretório, arquivo ou fingerprint de 64 hex, revalidação ao vivo, `--dry-run` e escrita segura `write_if_unchanged`. |
| `P_Suppress` | Remediação — registro de supressão verificada | 13 | 12 | 0 | Validação de motivo e data `YYYY-MM-DD`, idempotência em duplicatas, confirmação do fingerprint via scan ao vivo e gravação TOML sob lock consultivo. |
| `P_Certify` | Atestação — certify (DSSE v1.0 / v2) | 14 | 16 | 0 | Gate de cobertura completa antes de assinar ou gravar, emissão de Statement in-toto v1 com predicado AgentShield v2 (`rules_version = 1.2.4`, `source_manifest_digest`) e assinatura Ed25519 opcional sobre PAE DSSE v1.0. |
| `P_Verify` | Verificação — verify de atestado DSSE | 19 | 23 | 0 | Autenticação de envelopes DSSE contra `--trusted-key`, validação de Statement v1, reescaneamento opcional `--source` (rejeitando legado `v1`) e separação entre `VerificationError::Failed` (`1`) e erros de entrada/cobertura (`2`). |

*Subtotal da camada: 143 nós, 163 fluxos, 11 `callActivity`s.*

### Motor de análise estática (5 diagramas)

| ID | Diagrama | Nós | Fluxos | Chamadas (`callActivity`) | Escopo |
| --- | --- | ---: | ---: | --- | --- |
| `P_Scan` | Scan — comando, status e código de saída | 14 | 15 | 0 *(contém subprocesso `Scan_Core`)* | Wrapper externo de `scan`: executa `Scan_Core`, grava opcionalmente `scan-status-v1` via `persist_noclobber` e define o código final (`0`, `1` ou `2`). |
| `Scan_Core` *(subprocesso)* | Scan — orquestração, cobertura, baseline e saída | 32 | 31 | 3 (`P_Adapters`, `P_StaticAnalysis`, `P_RuleEngine`) | `run_scan` (`Result<ScanStatus, ShieldError>`): validação de opções e raiz, resolução de política/confiança, `--coverage-report`, gate `--require-complete-coverage`, baseline v2, `--emit-egress-policy`, `--explain`, risco opcional e saída. |
| `P_Adapters` | Adaptadores e parsers — descoberta, caminhada e cobertura | 16 | 17 | 0 | `CheckedDir`, `SourceWalker` anti-evasão (ignora `.gitignore`, profundidade 512, teto 8 MiB), execução não exclusiva dos 11 adaptadores (`FileInventory`, `PythonImportProbe`), 4 parsers, entry points e lacunas diferidas de cobertura. |
| `P_StaticAnalysis` | Análise estática — IR, sanitização cruzada, interprocedural e fluxo composto | 10 | 10 | 0 | Sanitização cruzada por parâmetro/categoria de sink, consolidação das 5 superfícies de `ScanTarget`, projeção de capacidades e taint 1-hop, fluxo composto SSA (`SHIELD-020` sob feature `typescript`) e propagação interprocedural (`ScopeCache`, profundidade 16). |
| `P_RuleEngine` | Motor de regras — detecção, fingerprints v2, política e veredito | 12 | 13 | 0 | Regras customizadas (estrito vs tolerante), 37 regras nativas mapeadas ao OWASP MCP Top 10, supressão de 5 pares sobrepostos no mesmo span exato, fingerprints SHA-256 v2, política e retorno do veredito ao chamador. |

*Subtotal da camada: 88 nós, 91 fluxos, 3 `callActivity`s.*

### Runtime Guard, proxy MCP e mascaramento (6 diagramas)

| ID | Diagrama | Nós | Fluxos | Chamadas (`callActivity`) | Escopo |
| --- | --- | ---: | ---: | --- | --- |
| `P_Guard` | Guard — seleção e validação do modo de execução | 11 | 11 | 2 (`P_GuardStdin`, `P_Proxy`) | Validação de flags e features (`runtime-guard` / `runtime`) em `validate_guard_mode` e roteamento entre `--stdin`, `--mcp-proxy` e `--listen --target`. |
| `P_GuardStdin` | Guard — avaliação pontual por stdin | 13 | 13 | 1 (`P_Redaction`) | Leitura limitada a 1 MiB, JSON UTF-8, `--strict-schema` opt-in, avaliação de `RuntimeEvent`, mascaramento e retorno fail-closed (`0` para Allow/Warn, `3` para Block ou entrada inválida). |
| `P_Proxy` | Guard — ciclo de vida do proxy MCP (stdio e HTTP/SSE) | 18 | 21 | 1 (`P_Delivery`) *(contém subprocesso `Proxy_Message`)* | Carregamento de política, loop stdio (modo linha e ponte de servidor filho) e servidor HTTP/SSE + Streamable HTTP (pré-validação de destino, `Origin`, `Mcp-Session-Id`, `/health`, `/metrics`, limites de conexão/SSE). |
| `Proxy_Message` *(subprocesso)* | Guard — decisão para uma mensagem ou lote | 22 | 25 | 3 (`P_Redaction`, 2× `P_Delivery`) | Avaliação de todos os membros de uma mensagem ou lote JSON-RPC antes da consolidação, aplicação de `fail_on` por ferramenta, plano HTTP de mascaramento pré-envio e auditoria JSONL. |
| `P_Delivery` | Guard — entrega da resposta por transporte e mascaramento | 23 | 22 | 2 (2× `P_Redaction`) | Entrega específica por transporte: `forward` em linha, mascaramento na ponte stdio e em frames SSE `data:`, retransmissão simples e inspeção/mascaramento/retenção (`-32003`) de respostas HTTP selecionadas. |
| `P_Redaction` | Mascaramento — motor de ocultação de segredos | 11 | 13 | 0 | Motor compartilhado de 12 famílias `RedactionKind` (prioridade 0/1), scrubber exaustivo de `RuntimeEvent` (pilha em heap > profundidade 256) e mascaramento de linha de transporte preservando bytes e `sessionId`. |

*Subtotal da camada: 98 nós, 105 fluxos, 9 `callActivity`s.*

### Política de egresso e `wrap` (2 diagramas)

| ID | Diagrama | Nós | Fluxos | Chamadas (`callActivity`) | Escopo |
| --- | --- | ---: | ---: | --- | --- |
| `P_Wrap` | Wrap — política de saída e processo filho | 20 | 22 | 1 (`P_EgressProxy`) | Carga/validação de `agentshield.egress.toml`, `--override-policy` estritamente restritivo, abertura prévia de auditoria, bind em `127.0.0.1:0`, ambiente de proxy do filho, `shutdown_timeout(1s)` e propagação de saída. |
| `P_EgressProxy` | Proxy de egresso — enquadramento, IDNA/DNS pinning e auditoria | 35 | 40 | 0 | Fluxo por conexão TCP (`MAX_CONNECTIONS = 64`, `MAX_DNS_QUERIES = 16`): leitura limitada de cabeçalhos, framing HTTP/`CONNECT`, IDNA UTS #46 e IPv6 embutido/6to4, verificação anti-DNS-rebinding, dial em `SocketAddr` pinados, túneis/uploads e auditoria `403`/`502`/`504`. |

*Subtotal da camada: 55 nós, 62 fluxos, 1 `callActivity`.*

### Integrações e GitHub Action (4 diagramas)

| ID | Diagrama | Nós | Fluxos | Chamadas (`callActivity`) | Escopo |
| --- | --- | ---: | ---: | --- | --- |
| `P_RustAPI` | Integração — biblioteca Rust (`ScanRequest`) | 19 | 23 | 3 (`P_Adapters`, `P_StaticAnalysis`, `P_RuleEngine`) | Fachada estável `ScanRequest` / `ScanOutcome` em [`src/lib.rs`](../../src/lib.rs) e paridade com as 6 funções compatíveis `scan*`. |
| `P_PythonSDK` | Integração — SDK Python (`aiconnai-agentshield`) | 21 | 21 | 2 (`P_Scan`, `P_CLI`) | `scan()` tipado via CLI `--format json`, repasse `python -m agentshield` e decorator `@shield` síncrono/assíncrono contra SSRF de metadados e vazamento de segredos. |
| `P_VSCodeExt` | Integração — extensão VS Code | 19 | 23 | 4 (`P_Scan`, 2× `P_Fix`, `P_Suppress`) | Execução local da CLI, coalescência `rescanPending`, invalidação de diagnósticos ao editar, contexto de revisão em `WeakMap` para Quick Fixes e supressão verificada. |
| `P_Action` | GitHub Action — execução, verificação e classificação | 12 | 11 | 1 (`P_Scan`) | Composite Action em [`action.yml`](../../action.yml): download/verificação SHA-256 do binário, sondagem de flags, checagem cruzada status/SARIF, upload opcional, resumo de PR e gate final. |

*Subtotal da camada: 71 nós, 78 fluxos, 10 `callActivity`s.*

### CI/CD, segurança e distribuição (5 diagramas)

| ID | Diagrama | Nós | Fluxos | Chamadas (`callActivity`) | Escopo |
| --- | --- | ---: | ---: | --- | --- |
| `P_CI` | CI — validação contínua, cobertura e segurança | 27 | 18 | 0 | Os 9 workflows independentes em `.github/workflows/`: `ci.yml`, `feature-matrix.yml`, `agentshield.yml` (incluindo `coverage-regression`), `action-e2e.yml`, `regression.yml`, `codeql.yml`, `gitleaks.yml`, `semgrep.yml` e `pages.yml`. |
| `P_Release` | Distribuição — binários no GitHub Release | 12 | 12 | 0 | [`release.yml`](../../.github/workflows/release.yml) e `check-release-invariants.sh`: binários `--features full` para 5 plataformas (`.tar.gz`/`.zip` + `.sha256`) em tags `v*`. |
| `P_Docker` | Distribuição — imagens multi-arquitetura GHCR | 14 | 14 | 0 | [`docker.yml`](../../.github/workflows/docker.yml): imagens distroless nonroot `linux/amd64` e `linux/arm64` em `ghcr.io/aiconnai/agentshield`, restringindo `latest` à maior semver estável. |
| `P_Python` | Distribuição — pacote Python no PyPI | 13 | 12 | 0 | [`python.yml`](../../.github/workflows/python.yml): gate `pytest`, 5 wheels Maturin (`--features full --locked`) com smoke test isolado + sdist em tags `v*`/manual, e publicação OIDC no PyPI sob `publish=true` ou `PYPI_PUBLISH=true`. |
| `P_VSCode` | Distribuição — extensão VS Code | 11 | 11 | 0 | [`vscode.yml`](../../.github/workflows/vscode.yml): build, testes, auditoria e empacotamento `agentshield.vsix` em Node 22, reutilizando o VSIX testado para Open VSX (`OVSX_PAT`) e Visual Studio Marketplace via OIDC. |

*Subtotal da camada: 62 nós, 65 fluxos, 0 `callActivity`s.*

**Total consolidado:** 31 diagramas (29 processos + 2 subprocessos colapsados), **528** nós de fluxo, **561** fluxos de sequência e **34** `callActivity`s. Para referências de implementação das integrações e entrega, consulte a [API Rust](../RUST_API.md), o [SDK Python](../../python/agentshield/__init__.py), a [extensão VS Code](../../vscode/src/scanner.ts), a [Action](../../action.yml) e o [checklist de release](../RELEASE_CHECKLIST.md).

Em `P_CI`, push e PR para `main` acionam seis workflows e o CodeQL, que também roda às segundas às 04:00 UTC. A regressão semanal roda às 04:27 UTC de segunda ou por acionamento manual. Pages roda manualmente ou em push na `main` que altere `docs/**` ou o próprio workflow. Cada execução tem resultado próprio.

## Novidades modeladas em relação à v1.2.2

A passagem da v1.2.2 (21 diagramas, 21 controles, 63–64 testes) para a main pós-v1.2.4 expande a cobertura arquitetural em dois eixos: 10 novos diagramas de detalhe interno e as mudanças funcionais das releases v1.2.3, v1.2.4 e PR #126.

### Os 10 novos diagramas de profundidade

| Diagrama | Camada | O que passa a ser modelado explicitamente |
| --- | --- | --- |
| `P_Verify` | CLI / Projeto | Fluxo completo de `agentshield verify`: carga de chaves públicas, `verify_with_keys_detailed`, rejeição fail-closed de assinaturas malformadas, reescaneamento `--source` e separação de códigos `0`/`1`/`2`. |
| `P_Discovery` | CLI / Projeto | Travessia `openat(NOFOLLOW\|CLOEXEC)` no Unix (fail-closed em não-Unix), orçamentos de descoberta, validação TOCTOU de 7 campos `fstat`, deduplicação `(device, inode)` e `agentshield.discovery/v1`. |
| `P_Adapters` | Análise Estática | `CheckedDir`, `SourceWalker`, os 11 adaptadores não exclusivos em 3 famílias (`FileInventory`, `PythonImportProbe`), os 4 parsers, marcação de entry points e lacunas diferidas de cobertura. |
| `P_StaticAnalysis` | Análise Estática | Sanitização cruzada sensível à categoria de sink, consolidação das 5 superfícies de `ScanTarget`, projeção de capacidades/taint 1-hop, fluxo composto SSA (`SHIELD-020`) e propagação interprocedural (`ScopeCache`). |
| `P_RuleEngine` | Análise Estática | Carregamento estrito vs tolerante de regras customizadas, 37 regras nativas (OWASP MCP), supressão de 5 pares sobrepostos no mesmo span exato, fingerprints v2, política e veredito. A CLI calcula o risco opcional e renderiza após cobertura e baseline. A API devolve `ScanOutcome` sem renderizar. |
| `P_Redaction` | Runtime Guard | Motor compartilhado de 12 famílias `RedactionKind`, prioridade `0`/`1`, desestruturação exaustiva de `RuntimeEvent` (pilha em heap > 256) e mascaramento de transporte JSON com preservação de bytes e `sessionId`. |
| `P_EgressProxy` | Egresso / `wrap` | Ciclo por conexão TCP do proxy forward HTTP/`CONNECT`, limites `64`/`16`, enquadramento rígido, IDNA UTS #46 + IPv6 embutido/6to4, pinning de `SocketAddr`, `100 Continue` e auditoria `403`/`502`/`504`. |
| `P_RustAPI` | Integrações | Fachada estável `ScanRequest` / `ScanOutcome` e delegação das 6 funções compatíveis `scan*` ao mesmo pipeline `execute_scan`. |
| `P_PythonSDK` | Integrações | Pacote `aiconnai-agentshield`: `scan()` offline tipado, repasse `python -m agentshield` e decorator `@shield` síncrono e `async`. |
| `P_VSCodeExt` | Integrações | Orquestração local da CLI no editor, coalescência `rescanPending`, invalidação de diagnósticos ao editar, `WeakMap` de revisão para Quick Fixes e supressão em `.agentshield.toml`. |

### Evoluções desde a v1.2.3

As três primeiras linhas descrevem mudanças posteriores à tag v1.2.4. Em `fd7612b`, `cmd_verify` chama `verify_attestation`, imprime erros em stderr e retorna `Ok(error.exit_code())`. A variante `VerificationError::Input(ShieldError)` resulta em 2. O método público `verify_with_keys` mantém a compatibilidade com `ShieldError`.

| Área | Alteração modelada e verificada | Referência |
| --- | --- | --- |
| Verificação DSSE (`verify`) | Novo subcomando `agentshield verify` e `VerificationError::Failed`: retorna `1` em falha criptográfica, assinatura malformada, predicado inválido ou divergência de `--source`, e `2` em erro de entrada, curva Ed25519, IO, JSON ou cobertura incompleta. `certify --sign-key` passa a imprimir `Public key (hex)` em `stderr` e grava `rules_version = "1.2.4"` no predicado v2. | [CERTIFICATION.md](../CERTIFICATION.md) · [`reporting.rs`](../../src/bin/cli/reporting.rs) |
| API Rust (`ScanRequest`) | Novo builder extensível `ScanRequest` (campos privados, `#[must_use]`) retornando `ScanOutcome` (`#[non_exhaustive]`) com `ScanReport`, `ScanCoverageDetails` e inventário opcional de `ParserEntry`. | [RUST_API.md](../RUST_API.md) · [`lib.rs`](../../src/lib.rs) |
| `--coverage-report` e CI | `scan --coverage-report <FILE>` grava `scan-coverage-v1` completo (sem truncamento de 100 itens) via `persist_noclobber`, rejeitando caminhos em alias; na CI, o job `coverage-regression` executa [`.github/scripts/check_coverage.py`](../../.github/scripts/check_coverage.py) contra `.github/coverage-baseline.json`. | [`scan.rs`](../../src/bin/cli/scan.rs) · [`agentshield.yml`](../../.github/workflows/agentshield.yml) |
| Lacunas `parser_unsupported` / `parser_failed` | OpenClaw, Hermes Agent e Cursor Rules registram arquivos de código não analisados como observações diferidas que viram `parser_unsupported` se nenhum outro adaptador os analisar (arquivos de dados ficam fora); `.cursor/mcp.json` malformado registra `parser_failed`. Ambos bloqueiam `--require-complete-coverage` e `certify`. | [`coverage.rs`](../../src/coverage.rs) · [`adapter_coverage_gaps.rs`](../../tests/adapter_coverage_gaps.rs) |
| SARIF `defaultConfiguration.level` | Regras no relatório SARIF 2.1.0 passam a derivar `defaultConfiguration.level` da severidade padrão nos metadados da regra (com fallback para o achado apenas na ausência de metadados), mantendo o nível individual em cada resultado. | [`sarif.rs`](../../src/output/sarif.rs) |
| Métricas HTTP em `/metrics` | `GET /metrics` expõe os três contadores numéricos para resultados HTTP selecionados: `http_results_unchanged`, `http_results_masked` e `http_results_withheld` (iniciados em `0`, independentes de `redacted_events` do SSE). | [guard-metrics.md](../guard-metrics.md) · [`types.rs`](../../src/runtime/mcp_proxy_http/types.rs) |
| Auditoria HTTP `--audit-log` | Eventos JSONL de `tools/call` incluem `rule_id` (em bloqueios) e `tool_name` (em bloqueios e encaminhamentos), classificam vereditos `warn` encaminhados como `allowed_warned` e relatam falhas de abertura/escrita em `stderr` apenas uma vez por indisponibilidade sem derrubar o proxy. | [`audit.rs`](../../src/runtime/mcp_proxy_http/audit.rs) · [`forward.rs`](../../src/runtime/mcp_proxy_http/forward.rs) |
| Detecção Vercel AI SDK | O adaptador exige dependência `ai` ou `@ai-sdk/*` em uma seção de dependências de `package.json`, evitando falsos positivos quando `"ai"` aparece apenas em `keywords`, `name` ou `scripts`. | [`vercel_ai.rs`](../../src/adapter/vercel_ai.rs) |
| Precisão do parser Python | Leitura de argumentos com parênteses balanceados (inclusive GitPython com `)` em string), captura de chamadas aninhadas na mesma linha até profundidade 16, classificação de listas/tuplas literais de comando sem falso positivo em `SHIELD-001`, suporte a decoradores `@mcp.tool(...)` multilinhas e fallback para docstring no `SHIELD-030` quando não há `description=`. | [`scanner.rs`](../../src/parser/python/scanner.rs) · [`parser_accuracy.rs`](../../tests/parser_accuracy.rs) |

## Contratos observados e matriz de códigos de saída

| Comando | `0` | `1` | `2` | `3` / Outro | Notas e evidência |
| --- | --- | --- | --- | --- | --- |
| `discover` | Envelope `agentshield.discovery/v1` emitido (console ou JSON) | — | Formato inválido, falha ao abrir `--root` explícito ou plataforma não-Unix | — | Somente leitura; nunca expõe valores de configuração nem caminhos reais no `--explain` ([`discover.rs`](../../src/bin/cli/discover.rs)). |
| `doctor` | Diagnóstico emitido (incluindo `target_config_trust_note`) | — | Configuração `--config` ausente ou inválida | — | Mostra adaptadores detectados, features habilitadas e confiança da política ([`doctor.rs`](../../src/doctor.rs)). |
| `list-rules` | Regras listadas em tabela ou JSON | — | `--rules-dir` explícito ausente, não diretório ou com regra inválida | — | Carregamento estrito via `load_custom_rules_from_strict` ([`rules.rs`](../../src/bin/cli/rules.rs)). |
| `list-suppressions` | Supressões listadas (incluindo justificativas/fingerprints UTF-8) | — | Configuração ausente ou inválida | — | Preserva caracteres multibyte sem truncar o JSON/tabela ([`reporting.rs`](../../src/bin/cli/reporting.rs)). |
| `init` | `.agentshield.toml` criado | Arquivo existente sem `--force` | Erro de IO | — | Recusa sobrescrita por padrão ([`setup.rs`](../../src/bin/cli/setup.rs)). |
| `ci install` | Workflow criado (simples ou `--suite`) | Arquivo existente sem `--force` | Severidade inválida ou erro de IO | — | Valida `--fail-on` antes de gravar; fixa `aiconnai/agentshield@v1.2.4` ([`ci.rs`](../../src/ux/ci.rs)). |
| `quickstart` | Política aprovada ou `INCONCLUSIVE` sem adaptador | Política reprovada | Severidade/configuração inválida ou erro de scan/IO | — | Preserva `.agentshield.toml` existente sem `--force`; usa `trust_target_config = true` ([`setup.rs`](../../src/bin/cli/setup.rs)). |
| `scan` *(com `--status-file` e `--coverage-report`)* | `passed` (política aprovada) | `failed_policy` (política reprovada após baseline) | `no_adapter` (inconclusivo), `scan_error`, cobertura incompleta sob `--require-complete-coverage`, colisão/alias de `--coverage-report` ou falha ao gravar `--status-file` após `Ok` | — | A ausência confirmada de adaptador exige detecção sem falha real de leitura; `--coverage-report` grava antes do gate estrito ([`scan.rs`](../../src/bin/cli/scan.rs)). |
| `certify` | Envelope DSSE emitido (Statement v1 + predicado v2, assinatura opcional) | — | Cobertura incompleta, erro de scan, chave de assinatura inválida ou erro de escrita | — | Imprime `Public key (hex)` em `stderr` quando assinado; o consumidor avalia os achados com sua própria política ([`reporting.rs`](../../src/bin/cli/reporting.rs)). |
| `verify` | Verificado (`v2` + `--source` opcional, ou assinatura legada `v1` com aviso em `stderr`) | `VerificationError::Failed`: sem assinatura, chave não confiável, adulteração, entrada de assinatura malformada, legado `v1` com `--source` ou divergência de digest | Erro de entrada, `--trusted-key` inválido/curva Ed25519 inválida, IO, JSON inválido ou cobertura incompleta em `--source` | — | Trata `keyid` como dica não autenticada e falha fechado em qualquer assinatura malformada ([`envelope.rs`](../../src/certify/envelope.rs)). |
| `fix` | Prévia `--dry-run` exibida ou patches aplicados com sucesso | — | Fingerprint inválido, fora de `--scan-root`, edição concorrente, config ou IO | — | Escopo determinístico (`SHIELD-016`/`SHIELD-009`) com verificação de conteúdo original em `write_if_unchanged` ([`fix.rs`](../../src/bin/cli/fix.rs)). |
| `suppress` | Supressão gravada ou duplicata idempotente já existente | — | Motivo/data inválidos, fingerprint ausente no scan ao vivo ou erro de gravação/lock | — | Edita TOML com `toml_edit` sob lock consultivo ([`reporting.rs`](../../src/bin/cli/reporting.rs)). |
| `guard` | `--stdin` Allow/Warn emitido; proxy stdio sem bloqueios; desligamento limpo do proxy HTTP | — | Flags conflitantes/incompletas (`validate_guard_mode`), ausência da feature `runtime` em HTTP ou política explícita inválida | `3`: `--stdin` Block/entrada inválida/falha de emissão, invocação sem modo explícito, ou proxy stdio após qualquer bloqueio; ponte stdio sem bloqueio propaga saída do filho | Requer feature `runtime-guard` (e `runtime` para `--listen --target`); rejeições HTTP ocorrem na resposta da requisição ([`runtime.rs`](../../src/bin/cli/runtime.rs)). |
| `wrap` | *(propaga saída `0` do processo filho)* | *(propaga saída `1` do processo filho)* | Erro de política, `--override-policy`, log de auditoria, bind do proxy, spawn ou espera | Propaga o código do filho (`128 + sinal` em Unix quando encerrado por sinal) | Define `HTTP_PROXY`, `HTTPS_PROXY` e `ALL_PROXY` (maiúsculas e minúsculas) e remove `NO_PROXY`/`no_proxy`; encerra o proxy com `shutdown_timeout(1s)` ([`runtime.rs`](../../src/bin/cli/runtime.rs), [`proxy.rs`](../../src/egress/proxy.rs)). |

### Persistência de status do `scan` (`--status-file`)

O scanner valida combinações de opções (por exemplo, `--explain --format json` e `--experimental-risk` fora de console/JSON falham com `scan_error` e código `2`; um `--format` desconhecido gera aviso e usa console) e abre a raiz via `CheckedDir` antes de resolver a política. Os filtros `include`/`exclude` são validados antes da detecção de adaptadores, e os fingerprints SHA-256 v2 são calculados sobre os achados consolidados após a supressão de pares sobrepostos e antes dos filtros de política e baseline.

O subprocesso `Scan_Core` representa `run_scan`, cujo retorno interno é `Result<ScanStatus, ShieldError>`. O wrapper `P_Scan` usa esse valor para gravar `scan-status-v1` (via arquivo temporário no diretório de destino, `sync_all` e `persist_noclobber`, protegendo arquivos existentes conforme o contrato do [tempfile 3.25.0](https://docs.rs/tempfile/3.25.0/tempfile/struct.NamedTempFile.html#method.persist_noclobber); a atomicidade depende da plataforma).

| Situação em `Scan_Core` (`run_scan`) | Retorno interno | `outcome` | Sem status / gravação OK | Falha ao gravar `--status-file` |
| --- | --- | --- | --- | --- |
| Relatório emitido e política aprovada | `Ok(ScanStatus)` | `passed` | `0` | `2`, erro de saída (relatório pode já ter sido escrito) |
| Relatório emitido e política reprovada | `Ok(ScanStatus)` | `failed_policy` | `1` | `2`, erro de saída |
| Ausência confirmada de adaptador com `--explain` | `Ok(ScanStatus)` | `no_adapter` (`finding_count=0`) | `2` | `2`, erro de saída após a explicação |
| Ausência confirmada de adaptador sem `--explain` | `Err(ShieldError::NoAdapter)` | `no_adapter` (`finding_count=0`) | `2` | `2`, aviso em `stderr` e erro original preservado |
| Erro de configuração, raiz, cobertura ou análise | `Err(ShieldError)` | `scan_error` (`finding_count=0`) | `2` | `2`, aviso em `stderr` e erro original preservado |

`no_adapter` representa **análise inconclusiva** (`Gate: INCONCLUSIVE` quando `--explain` é solicitado), e não aprovação com zero achados. A matriz completa de persistência é exercitada em [`tests/scan_status_cli.rs`](../../tests/scan_status_cli.rs).

### Relatório e gate de cobertura (`--coverage-report` e `--require-complete-coverage`)

Enquanto o resumo `coverage` embutido no relatório JSON limita `skipped` a 100 entradas, `scan --coverage-report <FILE>` ativa a coleta de inventário em `ScanRequest` e grava o artefato completo `scan-coverage-v1` (`coverage`, `inventory`, `by_language`, `gaps_by_reason` e `gaps_by_directory`) via `persist_noclobber`. O comando rejeita caminhos em alias com `--output`, `--write-baseline` ou `--emit-egress-policy` e grava o relatório **antes** de avaliar `--require-complete-coverage`, garantindo diagnóstico completo mesmo quando o gate estrito encerra com código `2`.

Sob `--require-complete-coverage` (e sempre em `certify` e `verify --source`), lacunas reais (`truncated`, `depth_limit`, `unreadable`, `parser_failed`, `parser_partial`, `parser_unsupported`, links/entradas especiais) bloqueiam a execução com código `2`; diretórios podados deliberadamente (`pruned` com marcador válido ou worktree Git com backlink verificado) e subárvores ignoradas por `--ignore-tests` não bloqueiam. Em v1.2.4, OpenClaw, Hermes Agent e Cursor Rules reportam arquivos de código não analisados como observações diferidas que só viram `parser_unsupported` se nenhum outro adaptador os analisar. Na CI, o workflow [`agentshield.yml`](../../.github/workflows/agentshield.yml) valida o relatório completo com [`.github/scripts/check_coverage.py`](../../.github/scripts/check_coverage.py), falhando em novos arquivos não suportados/incompletos ou no desaparecimento de caminhos revisados.

### Runtime Guard HTTP: `/metrics`, `--audit-log` e mascaramento de respostas

Em `Proxy_Message`, o [Guard](../../src/runtime/mcp_proxy.rs) rejeita lotes vazios e avalia todos os membros em ordem antes de consolidar a decisão em `Message_Collect`: qualquer membro inválido ou bloqueado retém o lote inteiro atomicamente. Quando `[runtime.proxy].redact_http_response_tools` está configurada (vazia por padrão, correspondência por nome exato), `Message_Plan` rejeita antes do envio qualquer roteamento ambíguo, lote contendo ferramenta selecionada ou chamada selecionada sem ID string/inteiro (`-32600`, ou HTTP `202` vazio para notificação).

Em `P_Delivery`, a ponte stdio e streams SSE `data:` decodificam strings de linhas JSON completas (preservando BOM UTF-8, delimitadores CR/LF/CRLF e bytes não afetados, limite de 1 MiB) antes de aplicar o motor `P_Redaction`. Para HTTP sem SSE de ferramenta selecionada, o Guard exige HTTP `200`, `application/json`, codificação identidade, tamanho conhecido até `64 KiB` (antes e depois da reescrita), prazo de `30 s`, ID JSON-RPC correspondente e blocos exclusivamente textuais: entrega bytes originais se inalterado, recalcula `Content-Length` com `Cache-Control: no-store` se mascarado, ou retém com HTTP `200` e erro JSON-RPC `-32003` (a ferramenta pode já ter produzido efeitos no upstream).

- **`GET /health` e `GET /metrics`:** respondidos localmente sem contatar o upstream. `/metrics` contabiliza tráfego, sessões ativas, SSE (`redacted_events`, `active_sse_connections`) e exatamente um dos três contadores de resposta HTTP selecionada (`http_results_unchanged`, `http_results_masked`, `http_results_withheld`), sem rótulos de ferramenta ou payload ([`guard-metrics.md`](../guard-metrics.md)).
- **`--audit-log` HTTP:** grava eventos JSONL com `decision` (`allowed`, `allowed_warned`, `allowed_suppressed`, `blocked`, `session_terminate` e rejeições de protocolo), `rule_id`, `tool_name` e `session_id`. Falhas de escrita no log nunca derrubam o proxy e emitem aviso em `stderr` uma única vez por indisponibilidade (e na recuperação).

Para os esquemas e limites operacionais completos, consulte a [documentação de esquemas](../RUNTIME_JSON_SCHEMA.md) e o [guia do Guard](../RUNTIME_GUARD.md#opt-in-redaction-for-http-json-results).

### Proxy de egresso (`wrap` e `P_EgressProxy`)

`agentshield wrap` aplica a política `agentshield.egress.toml` (combinável com `--override-policy` em modo exclusivamente restritivo: listas `allow` disjuntas geram negação total `*`, `deny` faz união, bloqueios de rede fazem OR e limites não nulos mantêm o mais restritivo) ao tráfego enviado pelo filho através do proxy local em `127.0.0.1:0`. O ambiente do filho recebe `HTTP_PROXY`, `HTTPS_PROXY` e `ALL_PROXY` (em maiúsculas e minúsculas) e tem `NO_PROXY` e `no_proxy` removidos; clientes que ignoram variáveis de proxy não são confinados pelo `wrap` ([`EGRESS.md`](../EGRESS.md#what-wrap-does-and-does-not-guarantee)).

No processamento por conexão (`P_EgressProxy`), o proxy impõe `MAX_CONNECTIONS = 64` (`503` em `20 ms`), `MAX_DNS_QUERIES = 16` (`5 s`) e leitura limitada de cabeçalhos (`8192 B`, `128` headers, `10 s` → `408`/`431`/`400`). Em HTTP simples, rejeita `Transfer-Encoding` (`501`), limita `Content-Length <= 10 MiB` (`413`), rejeita `Expect` inválido (`417`), suporta `100 Continue`, reescreve `Connection: close` e bloqueia respostas upstream ambíguas com `502`. Tanto em HTTP quanto em `CONNECT`, normaliza hosts via IDNA UTS #46 (falhando fechado em IDNA inválido), classifica IPv4 embutido em IPv6 (`NAT64`, IPv4-mapped/compatible, `6to4`), zonas IPv6, redes privadas/CGNAT/ULA/link-local/localhost e metadados em nuvem (incluindo Azure WireServer `168.63.129.16`), reverifica cada IP resolvido contra DNS rebinding e abre a conexão TCP diretamente nos `SocketAddr` pinados (`5 s`). Quando a auditoria está habilitada, entradas `AuditEntry` (com `outcome` e `http_status`) são gravadas em toda resposta `403`, `502` e `504`, mesmo com `log_allowed = false`.

### Classificação pela GitHub Action

A [Action](../../action.yml) valida a integridade SHA-256 do binário baixado, sonda flags suportadas e verifica a coerência entre código de saída, `scan-status-v1` e SARIF 2.1.0 antes de publicar artefatos ou comentários de PR. A ausência de um arquivo de status obrigatório ou qualquer divergência entre status, SARIF e saída retém o SARIF e classifica a execução como `scan_error`. Para binários legados sem `--status-file`, `no_adapter` exige o diagnóstico exato em `stderr` e `stdout` vazio ([E2E da Action](../../.github/workflows/action-e2e.yml)).

| Resultado verificado | `scan-outcome` da Action | Código da etapa |
| --- | --- | --- |
| `passed` | `passed` | `0` |
| `failed_policy` | `failed_policy` | `1` |
| `no_adapter` com `strict=false` | `no_adapter_allowed` | `0` |
| `no_adapter` com `strict=true` | `no_adapter_error` | `2` |
| `scan_error` ou resultado inconsistente | `scan_error` | Código da CLI (`0` ou vazio convertido em `2`) |

## Rastreabilidade e verificação

<!-- traceability-summary:start -->
**Contagem vigente da matriz (checkout atual):** a [matriz de rastreabilidade](agentshield-v1.2.4-source-map.json) cobre **36 controles (`AS-*`)** ligados a **295 testes Rust únicos** distribuídos em **32 alvos Cargo** (294 referências únicas em `tests` + 1 `published_test` exclusivo em `AS-SCAN-RETURN-001`).
<!-- traceability-summary:end -->

Um teste compartilhado entre controles é executado uma vez por alvo e precisa registrar exatamente uma aprovação por nome exato no alvo correspondente. Testes do SDK Python (`pytest`), da extensão VS Code (`node:test`) e da Action E2E (`action-e2e.yml`) rodam nos respectivos workflows.

| Grupo | Controles (`AS-*`) | Escopo verificado |
| --- | --- | --- |
| CLI e projetos (7) | `AS-CONSULT-001`, `AS-DISCOVER-001`, `AS-SETUP-001`, `AS-FIX-001`, `AS-SUPPRESS-001`, `AS-CERT-001`, `AS-VERIFY-001` | Consultas somente leitura, descoberta `openat`/TOCTOU, `init`/`ci install`/`quickstart`, `fix` atômico, `suppress` verificado, atestação DSSE v2 e `verify` (`0`/`1`/`2`). |
| Política, cobertura e caminhada (6) | `AS-ROOT-001`, `AS-TRUST-001`, `AS-RULE-001`, `AS-COV-001`, `AS-COV-002`, `AS-WALK-001` | `CheckedDir`, fronteira de confiança `.agentshield.toml`, regras customizadas estritas vs tolerantes, gate de cobertura/`--coverage-report`, lacunas diferidas (`parser_unsupported`/`parser_failed`) e `SourceWalker` anti-evasão. |
| Adaptadores, análise e saídas (9) | `AS-ADAPTER-001`, `AS-ENTRY-001`, `AS-PARSER-001`, `AS-ANALYSIS-001`, `AS-FINGERPRINT-001`, `AS-BASE-001`, `AS-SCAN-RETURN-001`, `AS-STATUS-001`, `AS-OUTPUT-001` | 11 adaptadores (`FileInventory`, `PythonImportProbe`, Vercel AI), entry points, 4 parsers, sanitização cruzada/interprocedural/fluxo composto, 37 regras/fingerprints v2, baseline v2, retorno `Scan_Core`/`scan-status-v1`, SARIF/HTML/Console/JSON e `--experimental-risk`. |
| Runtime Guard e mascaramento (9) | `AS-GUARD-001`, `AS-MCP-001`, `AS-MCP-002`, `AS-MCP-003`, `AS-MCP-004`, `AS-MCP-005`, `AS-METRICS-001`, `AS-AUDIT-001`, `AS-REDACT-001` | Validação de modo e `--stdin`, lotes JSON-RPC, `fail_on` por ferramenta, transportes stdio/SSE/HTTP, plano pré-envio (`-32600`), mascaramento/retenção pós-envio (`-32003`), `/health` & `/metrics`, `--audit-log` e motor de mascaramento de 12 famílias. |
| Egresso e `wrap` (3) | `AS-WRAP-001`, `AS-EGRESS-001`, `AS-EGRESS-002` | Ciclo de vida e ambiente do `wrap`, política de egresso (IDNA UTS #46, IPv6 embutido/6to4, merge restritivo, rate limit) e proxy HTTP/`CONNECT` (framing, DNS pinning, `100 Continue`, auditoria `403`/`502`/`504`). |
| Integrações (2) | `AS-SDK-001`, `AS-ACTION-001` | Paridade do builder `ScanRequest` na API Rust e verificação/classificação na GitHub Action. |

### Como verificar esta revisão

Em [ci.yml](../../.github/workflows/ci.yml), `bpmn-traceability` verifica as referências e o job `test` no Linux confere a execução no log Cargo. A matriz anterior permanece como registro histórico.

Para reproduzir localmente, use Python 3 e Rust estável na raiz do repositório.

**1. Validação isolada de referências (nós BPMN, âncoras de código e declarações de teste):**

```bash
python3 -B .github/scripts/test_bpmn_traceability.py
python3 .github/scripts/check-bpmn-traceability.py docs/architecture/agentshield-v1.2.4-source-map.json --check-guide docs/architecture/agentshield-v1.2.4-bpmn-guide.md
```

**2. Validação completa contra a execução real da suíte de testes:**

```bash
set -eo pipefail
python3 -B .github/scripts/test_bpmn_traceability.py
checker=.github/scripts/check-bpmn-traceability.py
matrix=docs/architecture/agentshield-v1.2.4-source-map.json
log=$(mktemp)
bash scripts/check.sh test 2>&1 | tee "$log"
python3 "$checker" "$matrix" --results "$log"
```

Além do verificador de rastreabilidade ([`.github/scripts/check-bpmn-traceability.py`](../../.github/scripts/check-bpmn-traceability.py)) e de seus testes unitários ([`.github/scripts/test_bpmn_traceability.py`](../../.github/scripts/test_bpmn_traceability.py)), a validação estrutural local do arquivo `.bpmn` verifica conformidade com o XSD OMG BPMN 2.0.2, alcançabilidade direta e reversa de todos os nós, cobertura gráfica dos 561 fluxos, resolução das 34 `callActivity`s e abertura dos 31 diagramas no `bpmn-js`. A correspondência semântica entre as asserções dos testes e a especificação em prosa permanece uma revisão humana.
