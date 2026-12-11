# AgentShield v1.2.1 — processos AS-IS

O [BPMN editável](agentshield-v1.2.1-processes.bpmn) descreve o código em `4202c5d81196d938068a663932b74fdd35d7eeef`. Abra o arquivo completo em um visualizador BPMN 2.0 e selecione o diagrama pelo nome. Os processos são descritivos e usam `isExecutable="false"`. Os ramos rotulados representam as condições observadas no código.

## Mapa de capacidades

| Capacidade | Entrada | Diagramas |
| --- | --- | --- |
| Análise estática | CLI `scan`. GitHub Action, VS Code e SDK Python invocam a CLI e processam suas saídas | **Scan — comando e status**, **Scan — análise, política e saída**, **GitHub Action — classificação do scan** |
| Avaliação pontual | Evento JSON em `guard --stdin` | **Guard — avaliação pontual por stdin** |
| Proteção contínua | Proxy MCP stdio ou HTTP | **Guard — ciclo de vida do proxy MCP**, **Guard — decisão para uma mensagem ou lote** |
| Política de saída | Processo filho iniciado via `wrap` | **Wrap — política de saída e processo filho** |
| Remediação | Solicitações independentes de `fix` e `suppress` | **Remediação — fix**, **Remediação — suppress** |
| Atestação | Solicitação `certify`, com assinatura opcional | **Atestação — certify** |
| Entrega | PR, push, tag ou disparo manual, conforme o workflow | **CI — validação de mudanças**, **Distribuição** para GitHub Release, GHCR, pacote Python e extensão VS Code |

A Action chama o scanner, verifica as saídas e pode entregar SARIF. O VS Code transforma o relatório JSON em diagnósticos e oferece ações sobre achados. O SDK Python chama o binário e converte o resultado em `ScanReport`. Fontes [Action](../../action.yml), [VS Code](../../vscode/src/scanner.ts) e [Python](../../python/agentshield/__init__.py).

O [checklist de release](../RELEASE_CHECKLIST.md) cobre crates.io, Homebrew, verificações pós-publicação e outras etapas operacionais. O modelo apresenta os workflows de distribuição separadamente porque cada execução tem gatilho e resultado próprios. Comandos auxiliares e operações fora desses fluxos estão fora do escopo deste recorte.

## Contratos observados

| Operação | Resultado e evidência |
| --- | --- |
| `scan` | `passed` usa código `0`, `failed_policy` usa `1`, e `no_adapter` e `scan_error` usam `2`. A ausência confirmada de adaptador exige que a detecção e o carregamento de adaptadores não tenham falhado. O veredito inicial pode ser recalculado após o filtro de baseline. A cobertura obrigatória interrompe o scan antes da saída normal quando há lacunas. |
| `scan --status-file` | Grava e sincroniza um temporário no diretório de destino. `persist_noclobber` protege arquivos existentes. Se a gravação falhar, preserva o erro original de `Err` com aviso ou retorna erro de saída após um `Ok` interno. O relatório pode já ter sido escrito. |
| `guard --stdin` | Código `0` para Allow ou Warn com emissão bem-sucedida. Código `3` para Block, entrada inválida ou falha de emissão. Combinações inválidas de modo que a CLI rejeita retornam `2`. |
| Proxy MCP | Calcula o veredito, aplica `fail_on` da ferramenta e decide `Forward`, `ForwardSuppressed` ou `Block`. Um membro bloqueado retém o lote. O código de saída pertence à sessão e depende do transporte. Uma rejeição HTTP é tratada na resposta da requisição. |
| `fix` e `suppress` | O `fix --dry-run` retorna `0` após exibir a prévia e mantém os arquivos alvo. No `suppress`, uma entrada já registrada retorna `0` sem alteração. O código `2` inclui erros de validação ou gravação. |
| `certify` | Código `0` confirma a emissão de um in-toto Statement v1 com predicado AgentShield v2 em envelope DSSE. O predicado contém os achados, que o consumidor avalia com sua política. A assinatura é opcional. Lacunas de cobertura impedem a emissão com código `2`. |
| `wrap` | Após o filho encerrar, propaga seu código de saída com o tratamento de sinais da plataforma. Falhas reportadas pela operação de encapsulamento retornam `2`. |

A garantia de atomicidade da persistência do status depende da plataforma. A garantia de proteção contra sobrescrita vem do contrato do método. [tempfile 3.25.0](https://docs.rs/tempfile/3.25.0/tempfile/struct.NamedTempFile.html#method.persist_noclobber)

### Ordem da análise e retorno interno

O scanner valida as opções e tenta abrir a raiz antes de resolver a política. Uma raiz inválida interrompe o processamento com `scan_error` e código `2`. O motor trata sobreposições entre regras por alvo e consolida os achados. Os fingerprints v2 são calculados sobre esse conjunto antes dos filtros de política e baseline e preservam ocorrências distintas. [Resolução da política](../../src/lib.rs) · [Motor de regras](../../src/rules/mod.rs) · [Fingerprints](../../src/rules/fingerprint.rs)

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

| Transporte | Tratamento da resposta |
| --- | --- |
| Stdio em modo linha | Emite o objeto `forward` no stdout quando a solicitação é encaminhável. |
| Ponte stdio | Aplica mascaramento por linha na saída do processo filho. |
| SSE | Aplica mascaramento no conteúdo das linhas `data:`. |
| HTTP sem SSE | Retransmite os bytes do corpo. |

Para um lote bloqueado composto apenas por notificações, stdio omite a resposta vazia e HTTP retorna `202` sem corpo. A auditoria JSONL de HTTP depende da configuração. [Stdio](../../src/runtime/mcp_proxy_stdio.rs) · [SSE](../../src/runtime/mcp_proxy_http/sse.rs) · [Respostas HTTP](../../src/runtime/mcp_proxy_http/forward.rs) · [Bloqueio HTTP](../../src/runtime/mcp_proxy_http/server.rs)

As referências de implementação, os nós BPMN e os testes correspondentes estão na [matriz de rastreabilidade](agentshield-v1.2.1-source-map.json). Para os formatos de runtime, consulte a [documentação dos esquemas](../RUNTIME_JSON_SCHEMA.md) e o [guia do Guard](../RUNTIME_GUARD.md).

## Verificação deste snapshot

| Nível | Resultado |
| --- | --- |
| Integridade e conformidade | XML validado com `xmllint` contra o conjunto XSD normativo da [OMG BPMN 2.0.2](https://www.omg.org/spec/BPMN/2.0.2). Os 15 diagramas foram abertos e renderizados sem avisos no [bpmn-js](https://bpmn.io/toolkit/bpmn-js/). |
| Semântica do grafo | IDs e referências resolvidos. Cada processo e subprocesso tem início, todos os nós são alcançáveis e todos têm caminho a um encerramento. Decisões têm ramos rotulados, e o BPMN DI cobre os nós e fluxos. O laço do proxy permite que a sessão permaneça ativa. |
| Fidelidade e comportamento | Conferência no código e 890 testes selecionados passaram com `--features full`. Em uma prova local com um marcador em código inerte, `scan` retornou `1`, `scan --baseline` retornou `0` e `certify` retornou `0` com o achado presente no envelope. Um destino de relatório inexistente retornou `2` com `scan_error`. Um status preexistente permaneceu intacto após a falha de persistência. As provas da CLI confirmaram que raiz inválida precede configuração inválida, que os dois caminhos de `no_adapter` tratam a falha de persistência conforme `Ok` ou `Err` e que falha ao escrever a explicação resulta em `scan_error`. Os trechos de classificação e decisão da Action passaram em nove casos sintéticos e classificaram corretamente dois arquivos de status emitidos pelo binário. |
| Homologação | Pendente de aprovação e registro do snapshot. A evidência comportamental cobre os caminhos exercitados pelos testes e pela prova local. |

A partir da raiz do repositório, a execução dos testes pode ser repetida com

```sh
cargo test --locked --features full -j 4 --lib \
  --test scan_status_cli --test target_config_trust --test coverage_gate_cli \
  --test fingerprint_contract --test fix_scope_cli --test policy_hardening \
  --test certify_dsse_interop --test runtime_guard --test runtime_guard_config \
  --test scanner_coverage --test overlap_suppression
```
