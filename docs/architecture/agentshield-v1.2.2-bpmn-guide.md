# AgentShield v1.2.2 — mapa de processos

[Ver a visão geral em SVG](agentshield-v1.2.2-overview.svg) · [Abrir o modelo BPMN 2.0](agentshield-v1.2.2-processes.bpmn) · [Consultar a matriz de testes](agentshield-v1.2.2-source-map.json)

Comece por **Visão geral — comandos do AgentShield**. O primeiro losango da [CLI](../../src/bin/cli.rs) direciona o comando para uma das oito chamadas. O segundo reúne os caminhos antes do retorno. Projeto, Código e Execução identificam as áreas nos rótulos das setas. As atividades com **+** têm um diagrama de detalhe.

![Mapa da CLI com os comandos de projeto, análise de código e execução](agentshield-v1.2.2-overview.svg)

O arquivo reúne **21 diagramas** na revisão [17ad5c5](https://github.com/aiconnai/agentshield/commit/17ad5c5498a1ffd4c5d93f7d47b5243350f3e566). Os processos são descritivos e usam `isExecutable="false"`. Em um editor com suporte a múltiplos diagramas, selecione a vista pelo nome. O atributo `calledElement` identifica o processo chamado. Os subprocessos `Scan_Core` e `Proxy_Message` têm vistas próprias.

Para acompanhar um resultado do scanner, abra **Scan — comando e status** e depois **Scan — análise, política e saída**. Para acompanhar uma chamada MCP, passe por **Guard — seleção do modo de execução**, **ciclo de vida do proxy MCP**, **decisão para uma mensagem ou lote** e **entrega da resposta por transporte**. Os fluxos da GitHub Action, da CI e da distribuição têm entradas independentes.

Os [contratos](to-be/CONTRACTS.md) detalham o resultado da política, a gravação do status e a entrega da resposta. A [versão anterior](agentshield-v1.2.1-bpmn-guide.md) continua disponível.

## Mapa de capacidades

| Capacidade | Entrada | Diagramas |
| --- | --- | --- |
| Consultas | `discover`, `doctor`, `list-rules` e `list-suppressions` | **Projeto — consultas e diagnóstico** |
| Preparação | `init`, `ci install` e `quickstart` | **Projeto — configuração e instalação da CI**, **Quickstart — primeira análise** |
| Análise estática | CLI `scan`. GitHub Action, VS Code e SDK Python invocam a CLI e processam suas saídas | **Scan — comando e status**, **Scan — análise, política e saída**, **GitHub Action — classificação do scan** |
| Seleção de modo | `guard` e suas opções de transporte | **Guard — seleção do modo de execução** |
| Avaliação pontual | Evento JSON em `guard --stdin` | **Guard — avaliação pontual por stdin** |
| Proteção contínua | Proxy MCP stdio ou HTTP | **Guard — ciclo de vida do proxy MCP**, **Guard — decisão para uma mensagem ou lote**, **Guard — entrega da resposta por transporte** |
| Política de saída | Processo filho iniciado via `wrap` | **Wrap — política de saída e processo filho** |
| Remediação | Solicitações independentes de `fix` e `suppress` | **Remediação — fix**, **Remediação — suppress** |
| Atestação | Solicitação `certify`, com assinatura opcional | **Atestação — certify** |
| Entrega | PR, push, tag ou disparo manual, conforme o workflow | **CI — validação de mudanças**, **Distribuição** para GitHub Release, GHCR, pacote Python e extensão VS Code |

A Action chama o scanner, verifica as saídas e pode entregar SARIF. O VS Code transforma o relatório JSON em diagnósticos e oferece ações sobre achados. O SDK Python chama o binário e converte o resultado em `ScanReport`. Fontes [Action](../../action.yml), [VS Code](../../vscode/src/scanner.ts) e [Python](../../python/agentshield/__init__.py).

O [checklist de release](../RELEASE_CHECKLIST.md) cobre crates.io, Homebrew, verificações pós-publicação e outras etapas operacionais. O modelo apresenta os workflows de distribuição separadamente porque cada execução tem gatilho e resultado próprios.

No [workflow Python](../../.github/workflows/python.yml), a falha dos testes impede a geração de pacotes. Com testes aprovados, o fluxo termina sem build em pull requests e pushes na branch principal. Tags `v*` e execuções manuais geram os cinco wheels e o sdist. Uma execução manual com `publish=false` permite conferir os artefatos na CI. A publicação no PyPI exige uma execução manual com `publish=true` ou um push de tag `v*` com `PYPI_PUBLISH=true`. O [workflow da extensão](../../.github/workflows/vscode.yml) reutiliza o VSIX testado e publica no Marketplace via OIDC.

## Contratos observados

Na [preparação do projeto](../../src/bin/cli/setup.rs), `init` e `ci install` recusam a sobrescrita de um arquivo existente sem `--force` e retornam `1`. O `quickstart` preserva a configuração existente nesse caso e continua para a análise. Com um relatório, retorna `0` se a política aprovar e `1` se reprovar. Se nenhum adaptador se aplicar, mostra `INCONCLUSIVE` e retorna `0`. O mesmo resultado inconclusivo em `scan` retorna `2`.

O [inventário local](../../src/bin/cli/discover.rs) identifica configurações de clientes sem executar o scanner. O [diagnóstico](../../src/doctor.rs) mostra os adaptadores e a confiança da configuração. As demais consultas listam [regras](../../src/bin/cli/rules.rs) e [supressões](../../src/bin/cli/reporting.rs).

| Operação | Resultado e evidência |
| --- | --- |
| `scan` | `passed` usa código `0`, `failed_policy` usa `1`, e `no_adapter` e `scan_error` usam `2`. A ausência confirmada de adaptador exige que a detecção e o carregamento de adaptadores não tenham falhado. O veredito inicial pode ser recalculado após o filtro de baseline. A cobertura obrigatória interrompe o scan antes da saída normal quando há lacunas. |
| `scan --status-file` | Grava e sincroniza um temporário no diretório de destino. `persist_noclobber` protege arquivos existentes. Se a gravação falhar, preserva o erro original de `Err` com aviso ou retorna erro de saída após um `Ok` interno. O relatório pode já ter sido escrito. |
| `guard --stdin` | Código `0` para Allow ou Warn com emissão bem-sucedida. Código `3` para Block, entrada inválida ou falha de emissão. Sem um modo explícito, `guard` emite Block e retorna `3`. Opções de transporte incompatíveis retornam `2`. |
| Proxy MCP | Calcula o veredito, aplica `fail_on` da ferramenta e decide `Forward`, `ForwardSuppressed` ou `Block`. Um membro bloqueado retém o lote. O código de saída pertence à sessão e depende do transporte. Uma rejeição HTTP é tratada na resposta da requisição. |
| `fix` e `suppress` | O `fix --dry-run` retorna `0` após exibir a prévia e mantém os arquivos alvo. No `suppress`, uma entrada já registrada retorna `0` sem alteração. O código `2` inclui erros de validação ou gravação. |
| `certify` | Código `0` confirma a emissão de um in-toto Statement v1 com predicado AgentShield v2 em envelope DSSE. O predicado contém os achados, que o consumidor avalia com sua política. A assinatura é opcional. Lacunas de cobertura impedem a emissão com código `2`. |
| `wrap` | A política cobre o tráfego que o filho envia pelo proxy local. Após o filho encerrar, propaga seu código de saída com o tratamento de sinais da plataforma. Falhas reportadas pela operação de encapsulamento retornam `2`. |

A garantia de atomicidade da persistência do status depende da plataforma. A garantia de proteção contra sobrescrita vem do contrato do método. [tempfile 3.25.0](https://docs.rs/tempfile/3.25.0/tempfile/struct.NamedTempFile.html#method.persist_noclobber)

### Ordem da análise e retorno interno

O scanner valida as opções e tenta abrir a raiz antes de resolver a política. Uma raiz inválida interrompe o processamento com `scan_error` e código `2`. O motor trata sobreposições entre regras por alvo e consolida os achados. Os fingerprints v2 são calculados sobre esse conjunto antes dos filtros de política e baseline e preservam ocorrências distintas. [Resolução da política](../../src/lib.rs) · [Motor de regras](../../src/rules/mod.rs) · [Fingerprints](../../src/rules/fingerprint.rs)

A biblioteca valida os padrões de inclusão e exclusão antes de detectar o adaptador. Para explicar um resultado inconclusivo, a CLI usa os padrões originais da configuração seguidos pelos da linha de comando. Assim preserva a ordem e a grafia sem recompilar os filtros. Um padrão inválido gera `scan_error`, inclusive em um diretório vazio.

Um valor desconhecido em `--format` gera aviso e usa o formato console. A CLI valida as combinações de opções após escolher o formato. Por exemplo, `--explain --format json` retorna `scan_error` com código `2`. [Validação das opções](../../src/bin/cli/scan.rs)

`Scan_Core` representa o retorno de `run_scan`, cujo tipo é `Result<ScanStatus, ShieldError>`. O wrapper `P_Scan` usa esse valor para obter o status, preservando o erro original quando existe.

| Situação | Retorno interno | Outcome | Código |
| --- | --- | --- | --- |
| Relatório emitido e política aprovada | `Ok(ScanStatus)` | `passed` | `0` |
| Relatório emitido e política reprovada | `Ok(ScanStatus)` | `failed_policy` | `1` |
| Ausência confirmada de adaptador, sem `--explain` | `Err(ShieldError::NoAdapter)` | `no_adapter` | `2` |
| Ausência de adaptador com explicação emitida | `Ok(ScanStatus)` | `no_adapter` | `2` |
| Erro de análise ou falha ao emitir a explicação | `Err(ShieldError)` | `scan_error` | `2` |

`no_adapter` indica **análise inconclusiva**. O scanner fica sem veredito de política para o alvo, mesmo com `finding_count=0`. Quando solicitada, a explicação apresenta `Gate: INCONCLUSIVE`. [Teste da explicação](../../src/ux/explain/tests.rs)

Se solicitado, o wrapper grava o status contido em `Ok` ou deriva um status de `Err`. `no_adapter` e `scan_error` têm `finding_count=0`. Se essa gravação falhar após `Ok`, o comando retorna um erro de saída. Após `Err`, emite um aviso e preserva o erro original. O tipo do retorno pertence à implementação interna. O contrato público continua sendo `scan-status-v1`. [CLI do scanner](../../src/bin/cli/scan.rs)

### Matriz de persistência

O [teste parametrizado](../../tests/scan_status_cli.rs) combina as quatro primeiras linhas com os três destinos de status. O 13º caso usa uma severidade inválida e um diretório de status inexistente. O teste mantém um achado e troca o limiar para distinguir aprovação de ausência de achados.

| Retorno de `run_scan` | Sem status solicitado | Gravação concluída | Falha ao gravar |
| --- | --- | --- | --- |
| `Ok(passed)` | 0 | 0 | 2, erro de saída |
| `Ok(failed_policy)` | 1 | 1 | 2, erro de saída |
| `Ok(no_adapter)` com explicação | 2 | 2 | 2, erro de saída após a explicação |
| `Err(NoAdapter)` | 2 | 2 | 2, aviso e erro original |
| `Err` de configuração | Fora desta matriz | Fora desta matriz | 2, aviso e erro original |

Os eventos finais em `Scan_Core` registram o retorno interno e o código previsto. O processo externo só define o resultado definitivo após tratar o status. Nos caminhos de código 2, verifique também o diagnóstico em stderr.

### Classificação pela GitHub Action

A Action valida o status quando o binário suporta `--status-file`. Em formato SARIF, valida o relatório nas saídas `0` e `1` e verifica sua consistência com o status quando disponível. Um status obrigatório ausente ou uma inconsistência gera `scan_error`. Para binário legado, a confirmação de `no_adapter` requer o diagnóstico exato e stdout vazio. [Implementação da Action](../../action.yml)

| Resultado verificado | Resultado da Action | Código da etapa |
| --- | --- | --- |
| `passed` | `passed` | `0` |
| `failed_policy` | `failed_policy` | `1` |
| `no_adapter` com `strict=false` | `no_adapter_allowed` | `0` |
| `no_adapter` com `strict=true` | `no_adapter_error` | `2` |
| `scan_error` ou resultado inconsistente | `scan_error` | Código da CLI, com `0` ou vazio convertido em `2` |

O resultado `no_adapter_allowed` permite que o pipeline prossiga com a análise inconclusiva. O código `0` dessa etapa expressa a decisão de integração.

### Respostas do proxy MCP

Em **Decisão para uma mensagem ou lote**, o [Guard](../../src/runtime/mcp_proxy.rs) avalia uma mensagem única uma vez e rejeita um lote vazio. Para um lote com dados, o fluxo volta ao próximo membro até avaliar todos em ordem, mesmo após detectar um bloqueio. `Message_Collect` consolida as decisões uma única vez. Um bloqueio impede o envio de todo o lote. Se houver apenas permissões e supressões, o proxy preserva a ordem das regras suprimidas.

| Transporte | Tratamento da resposta |
| --- | --- |
| Stdio em modo linha | Emite o objeto `forward` no stdout quando a solicitação é encaminhável. |
| Ponte stdio | Examina cada linha do processo filho e decodifica strings de linhas JSON completas antes de mascarar. |
| SSE | Reconstrói cada linha `data:` entre blocos HTTP, reconhece o BOM UTF-8 inicial e os delimitadores CR, LF e CRLF. Aplica o mesmo tratamento de strings JSON da ponte stdio. |
| HTTP sem SSE, padrão ou ferramenta fora da lista | Retransmite os bytes do corpo. |
| HTTP sem SSE, ferramenta selecionada | Inspeciona o resultado antes de liberar os cabeçalhos. Preserva os bytes, entrega texto mascarado ou retém a resposta. |

**Antes do envio.** `Message_Plan` preserva um bloqueio da política. Para POST JSON-RPC permitido, a lista `[runtime.proxy].redact_http_response_tools` é vazia por padrão e usa nomes exatos. Com a lista ativa, roteamento ambíguo ou um lote que inclua uma ferramenta selecionada impedem o envio. Uma chamada selecionada exige ID string ou inteiro. A rejeição gera `-32600` quando cabe resposta. Uma notificação selecionada sem ID recebe HTTP 202 vazio.

**Após o envio.** `Message_Forward` e `Message_Suppressed` chamam `P_Delivery`. O evento final de decisão registra o encaminhamento. O diagrama de entrega mostra o que o cliente recebe. SSE válido segue o fluxo de eventos. Para HTTP sem SSE selecionado, o Guard exige HTTP 200, JSON-RPC 2.0, ID correspondente, conteúdo textual e tamanho conhecido. A leitura tem prazo de 30 s. O limite de 64 KiB vale antes e depois da transformação. Se houver alteração, o Guard recalcula `Content-Length` e envia `Cache-Control: no-store`.

**Falha de entrega.** Um resultado incompatível, ilegível ou acima do limite produz HTTP 200 com erro JSON-RPC `-32003` e o ID da chamada. A ferramenta pode ter produzido efeitos. Verifique o estado antes de repetir. Erros de conexão ou de framing podem gerar erros HTTP próprios. [Plano e inspeção](../../src/runtime/mcp_proxy_http/response_redaction.rs) · [Limites do piloto](../RUNTIME_GUARD.md#opt-in-redaction-for-http-json-results)

O [E2E de encadeamento](../../tests/guard_http_chaining.rs) usa duas sessões simultâneas com os mesmos IDs JSON-RPC. Em cada sessão, `verify_echo` recebe exatamente o texto entregue ao cliente na primeira chamada, inclusive UTF-8 e quebra final. A segunda ferramenta de leitura, `read_other`, permanece fora da lista. A [matriz de clientes](../RUNTIME_GUARD.md#live-pilot-compatibility-matrix) separa as provas em clientes reais da simulação local.

Para um lote bloqueado composto apenas por notificações, stdio omite a resposta vazia e HTTP retorna `202` sem corpo. A auditoria JSONL de HTTP depende da configuração. [Stdio](../../src/runtime/mcp_proxy_stdio.rs) · [SSE](../../src/runtime/mcp_proxy_http/sse.rs) · [Respostas HTTP](../../src/runtime/mcp_proxy_http/forward.rs) · [Bloqueio HTTP](../../src/runtime/mcp_proxy_http/server.rs)

As referências de implementação, os nós BPMN e os testes correspondentes estão na [matriz de rastreabilidade](agentshield-v1.2.2-source-map.json). Para os formatos de runtime, consulte a [documentação dos esquemas](../RUNTIME_JSON_SCHEMA.md) e o [guia do Guard](../RUNTIME_GUARD.md).

## Como verificar esta revisão

Os [testes do modelo](../../.github/scripts/test_bpmn_traceability.py) conferem o despacho direto das oito chamadas da CLI, as saídas do fluxo Python e o ciclo de avaliação dos lotes. O job [BPMN Traceability](../../.github/workflows/ci.yml) testa o verificador e valida 21 controles, incluindo consultas, preparação e política de rede. Os controles `AS-MCP-004` e `AS-MCP-005` cobrem a seleção antes do envio e a entrega após o envio. A matriz contém 63 testes únicos em 17 alvos Cargo. Um teste compartilhado roda uma vez por alvo. O verificador exige uma aprovação por nome exato. A conferência de que as asserções representam todo o contrato continua sendo uma revisão humana.

Para repetir o job a partir da raiz do repositório, execute em Bash com Python 3 e Rust estável.

```bash
set -eo pipefail
python3 -B .github/scripts/test_bpmn_traceability.py
checker=.github/scripts/check-bpmn-traceability.py
matrix=docs/architecture/agentshield-v1.2.2-source-map.json
logs=$(mktemp -d)
python3 "$checker" "$matrix" --plan > "$logs/plan"
while IFS=$'\t' read -r -a row; do
  cargo test --locked --all-features "${row[@]:1}" --color never --format pretty --exact < /dev/null | tee "$logs/${row[0]}"
done < "$logs/plan"
python3 "$checker" "$matrix" --results "$logs"
```

A validação de referências pode ser executada isoladamente com `python3 "$checker" "$matrix"`. A validação do modelo inclui ainda o XSD BPMN 2.0.2, a alcançabilidade dos nós, a cobertura gráfica dos fluxos, a resolução das chamadas e a abertura dos 21 diagramas no bpmn-js. Essas verificações de modelo são locais e independentes do job.
