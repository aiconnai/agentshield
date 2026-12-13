# Projetos similares ao AgentShield: mapeamento de 13/12/2026

Busca em GitHub, GitLab, Codeberg, SourceHut, Bitbucket, Gitee, GitCode, 极狐 e nos registries npm, PyPI, crates.io e Go. Nove buscadores Claude Haiku 5.5 (effort xhigh) fizeram as buscas. Oito supervisores Claude Sonnet 5.5 (xhigh) verificaram e corrigiram os resultados, e um script consolidou tudo. Estrelas e datas são de 13/12/2026.

## Resumo

- **O campo é grande, novo e fragmentado.** Foram aceitos **647 projetos** depois da verificação: 559 no núcleo e 88 adjacentes. Outros 58 foram rejeitados. Dos 559 do núcleo, 382 (68%) têm até 5 estrelas e só 62 têm 100 ou mais. Além disso, 351 receberam push desde setembro de 2026.
- **Quem tem tração:**
  - NVIDIA/SkillSpector (29,6 mil estrelas): skills, taint por AST, SARIF.
  - Tencent/AI-Infra-Guard (7,9 mil): plataforma de red team, com MCP Scan e Skill Scan conduzidos por LLM.
  - agentgateway (6,8 mil, Rust) e IBM/mcp-context-forge (5,0 mil): gateways, quase sem detecção.
  - nolabs-ai/nono (5,3 mil, Rust): sandbox.
  - snyk/agent-scan (3,3 mil): é o antigo invariantlabs-ai/mcp-scan, com o mesmo id de repositório, e exige token Snyk.
  - cisco-ai-defense/skill-scanner (2,8 mil) e cisco-ai-defense/mcp-scanner (1,1 mil).
  - sheeki03/tirith (2,8 mil, Rust).
- **Onde somos comuns:** tool poisoning (59% do núcleo), classes de vulnerabilidade (49%), proxy em runtime (37%), skills e regras (36%) e SARIF/CI (35%).
- **Onde somos raros:**
  - Análise estática de tools de frameworks (LangChain, CrewAI etc.): 13 projetos, 2% do núcleo.
  - Extensão de IDE: 4 projetos.
  - Atestação: 38 projetos. Atestar o **resultado do scan** com DSSE/in-toto é ainda mais raro: koda-ai-studio/agent-bom, AdilSiddiquiHQ/skillsleuth e Reeve-Security/reeve (Sigstore/Rekor). Os demais assinam inventário, lockfile ou recibos de runtime.
  - Política de egress: 46 projetos. Taint/dataflow: 62. Análise estática do código-fonte MCP: 69.
- **O diferencial é a combinação, não uma capacidade isolada:**
  - 9 projetos juntam análise estática de código com proxy em runtime.
  - 2 cobrem as três superfícies (MCP, frameworks e skills).
  - 3 têm 10 ou mais das nossas 14 capacidades.
- **Concorrentes mais diretos em amplitude, todos com pouca tração:**
  - koda-ai-studio/agent-bom (40 estrelas, Python, Apache-2.0): mais amplo que nós; consulta OSV/NVD, então não é offline.
  - guard0-ai/g0 (50 estrelas, TypeScript, AGPL-3.0): 1.200+ regras e 10 frameworks; assina com Ed25519, sem DSSE; último push em 21/09/2026.
  - yagyeshVyas/VibeGuard (7 estrelas): o README diz que está em teste interno.
  - AgentLatch/agent-latch (17 estrelas): o proxy só observa e está em preview.
- **Mais fortes em partes do nosso escopo:**
  - Skills estático: NVIDIA/SkillSpector e cisco-ai-defense/skill-scanner.
  - Runtime:
    - pipelab-org/pipelock (1,1 mil, Go): redação, egress e recibos assinados.
    - PrismorSec/prismor (1,2 mil).
    - hashgraph-online/hol-guard (1,1 mil, Rust).
  - Gateway com SARIF e Ed25519: sheeki03/tirith.
- **Rust:** 49 projetos. Os mais próximos são tirith, paolovella/vellaveto, sektronium/selektron, dmdhrumilmistry/nandi (GitLab) e highflame-ai/ramparts (100 estrelas, que segundo o próprio README só analisa metadados).
- **Risco de nome:** affaan-m/agentshield tem 1.525 estrelas, é TypeScript e MIT, e se descreve como "AI agent security scanner", focado em configs do Claude Code. Tem o mesmo nome e a mesma categoria que o nosso. Existem mais 6 homônimos pequenos.
- **China:** o ecossistema vive no GitHub. Só há 2 projetos nativos de forge chinês: yzj1/skill-security-scanner (Gitee) e openeuler/skillhub (GitCode). Os destaques são:
  - Tencent/AI-Infra-Guard.
  - antgroup/MCPScan (taint Semgrep mais LLM).
  - antgroup/agent-aegis.
  - berabuddies/Semia (Datalog mais LLM).
  - bruc3van/agent-skills-guard (Rust).

  Não encontramos scanners específicos para Coze, Dify, Qwen-Agent ou Wenxin.
- **Fora do GitHub:** cerca de 13 projetos pequenos no GitLab, vários espelhos de repositórios do GitHub. No Codeberg, só um, encontrado via registry. Nada no SourceHut nem no Bitbucket.

## Alerta de segurança

O README de **graygnatconsole/mcp-audit-tool**, que aparece como espelho no GitCode, traz um instalador PowerShell `iex(iwr ...)` que baixa de `soft-storage.top`. A origem no GitHub responde 404. Nenhum agente executou o instalador nem acessou o domínio. Trate como possível isca de malware.

## Método

| Frente | Escopo | Buscador | Supervisor |
|---|---|---|---|
| H1 | GitHub: scanners de servidores MCP | Haiku 5.5 | S1 (Sonnet 5.5) |
| H2 | GitHub: skills, plugins, Cursor Rules, GPT Actions, Hermes | Haiku 5.5 | S6 |
| H3 | GitHub: SAST e taint em frameworks de agentes, Semgrep/CodeQL, Actions | Haiku 5.5 | S2 |
| H4 | GitHub: proxies, gateways e firewalls MCP, redação, egress | Haiku 5.5 | S3 |
| H5 | GitHub: supply chain, atestação, AI-BOM, pinning, red team | Haiku 5.5 | S8 |
| H6 | GitLab, Codeberg, SourceHut, Bitbucket | Haiku 5.5 | S7 |
| H7 | Gitee, GitCode, 极狐 | Haiku 5.5 | S4 |
| H8 | Empresas e comunidades chinesas no GitHub | Haiku 5.5 | S4 |
| H9 | Registries npm, PyPI, crates.io e Go | Haiku 5.5 | S5 |

- Cada supervisor reconsultou os metadados de todos os itens pela API e leu os READMEs. Nas alegações fortes (taint, proxy, redação, atestação), leu também o código. Depois deu um veredito por item (confirmado, corrigido ou rejeitado), buscou lacunas e acrescentou projetos.
- A consolidação é feita por script, com deduplicação por URL. Quando dois supervisores divergiram sobre as capacidades de um mesmo projeto (57 casos), foi usada a união. Dois projetos rejeitados pelo S2 como SAST genérico foram aceitos por outro supervisor e ficaram na lista: aws-samples/sample-mcp-security-scanner e synvoya/codeinspectus.
- Conferi pessoalmente, via API do GitHub, os números dos 14 projetos mais relevantes. Todos batem.
- **Proximidade** é a soma ponderada das capacidades em comum. Pesam 2 a análise estática de código MCP, a análise estática de frameworks, taint e o proxy em runtime; as demais pesam 1. O máximo é 18. Mede sobreposição de escopo, não qualidade.

### O que os supervisores corrigiram

- **Métricas:** estrelas, datas e licença do GitHub estavam praticamente exatas. Os erros vieram do H7, que usou as estrelas dos espelhos GitCode (por exemplo, 13 em vez de 29.610 para o SkillSpector), e de itens de registry.
- **Classificação:** foi o erro principal. Houve capacidades alegadas sem mecanismo real (no H2, 45 itens perderam 72 capacidades), `static_mcp` atribuído a scanners que só leem config e categoria "both" inflada.
- **Ausências:**
  - No H2 faltaram SkillSpector, as duas ferramentas da Cisco, tirith e Prismor.
  - No H4 faltaram agentgateway, IBM ContextForge, stacklok/toolhive, docker/mcp-gateway e lasso-security/mcp-gateway.

  A causa foi a Search API: com vários termos ela faz um AND e devolve zero. Os supervisores recuperaram esses projetos seguindo links dos READMEs e buscando por topic.
- **Conclusão refutada:** o H5 concluiu que ninguém atesta o resultado do scan. O S8 mostrou o contrário com agent-bom, Reeve e Nexus-Symbiote, e o S6 confirmou o mesmo no skillsleuth.

### Lacunas de cobertura

- A Search API do GitHub casa só nome, descrição e topics, e o limite de 30 requisições por minuto foi disputado entre os agentes. Projetos que só citam o tema no README podem ter ficado de fora.
- O GitLab bloqueou o IP com 429, tanto na API quanto nas páginas. Seis consultas não rodaram, e nenhum README do GitLab foi lido.
- O Codeberg recusa scrapers de IA, e o bloqueio não foi contornado. O SourceHut tem proteção anti-bot, e o Bitbucket não oferece listagem pública.
- As APIs do Gitee e do GitCode exigem token. A cobertura desses hosts veio só de busca web, sem datas.
- O PyPI não tem API de busca, e a página de busca exige desafio JavaScript.
- As capacidades vêm de README e de leitura pontual de código. Nada foi executado, e os benchmarks que os autores declaram não foram reproduzidos.

### Uso de IA

| Papel | Modelo | Effort | Agentes | Tokens observados |
|---|---|---|---:|---:|
| Buscadores | Claude Haiku 5.5 | xhigh | 9 | ≈ 2,50 milhões |
| Supervisores | Claude Sonnet 5.5 | xhigh | 8 | ≈ 1,77 milhão |
| Integrador | Claude Opus 5.5 | padrão da sessão | 1 | não medido |

O S6 criou por conta própria 4 sub-revisores Sonnet para ler os READMEs do H2. Não está claro se os tokens deles entram no total acima. O H6 foi encerrado antes do fim, porque o GitLab continuava bloqueado; o que ele já tinha levantado foi verificado pelo S7.

### Arquivos

- `concorrentes.json` traz os 647 aceitos, com capacidades, evidência, veredito e fontes; os 58 rejeitados, com o motivo; e os 2 conflitos.
- As tabelas abaixo são geradas desse arquivo.

<!-- TABELAS GERADAS POR consolidate.py -->

## Verificação dos supervisores

| Supervisor | Frentes | Recebidos | Confirmados | Corrigidos | Rejeitados | Inexistentes | Métricas erradas |
|---|---|---:|---:|---:|---:|---:|---:|
| sonnet-S1 | H1 | 48 | 12 | 34 | 2 | 0 | 0 |
| sonnet-S2 | H3 | 76 | 39 | 29 | 8 | 0 | 0 |
| sonnet-S3 | H4 | 93 | 29 | 51 | 13 | 0 | 0 |
| sonnet-S4 | H7, H8 | 46 | 13 | 30 | 2 | 0 | 9 |
| sonnet-S5 | H9 | 112 | 20 | 87 | 5 | 3 | 10 |
| sonnet-S6 | H2 | 104 | 18 | 82 | 4 | 0 | 0 |
| sonnet-S7 | H6 | 20 | 6 | 8 | 6 | 0 | 0 |
| sonnet-S8 | H5 | 90 | 21 | 64 | 5 | 0 | 5 |

Total após deduplicação: **647** projetos aceitos (559 no núcleo, 88 adjacentes), **58** rejeitados. Itens com capacidades divergentes entre supervisores (unidas no consolidado): 57. Itens rejeitados por um supervisor e aceitos por outro: 2.

## Quantos concorrentes têm cada capacidade nossa

| Capacidade | Projetos | % do núcleo |
|---|---:|---:|
| Extensão de IDE (`ide`) | 4 | 1% |
| Estático em frameworks (`static_frameworks`) | 13 | 2% |
| Atestação / assinatura (`attestation`) | 38 | 7% |
| Política de egress (`egress_policy`) | 46 | 8% |
| Taint / dataflow (`taint_dataflow`) | 62 | 11% |
| Redação de segredos (`secret_redaction`) | 65 | 12% |
| Estático em código MCP (`static_mcp`) | 69 | 12% |
| Descoberta de configs (`discovery`) | 105 | 19% |
| Supply chain (`supply_chain`) | 159 | 28% |
| SARIF / CI (`sarif_ci`) | 195 | 35% |
| Skills / Cursor Rules / GPT Actions (`skills_rules`) | 201 | 36% |
| Proxy MCP em runtime (`runtime_proxy`) | 206 | 37% |
| Classes de vulnerabilidade (`vuln_classes`) | 276 | 49% |
| Tool poisoning (`tool_poisoning`) | 329 | 59% |

| Combinação | Projetos |
|---|---:|
| Estático (MCP ou frameworks) + proxy em runtime | 9 |
| Taint + SARIF + proxy em runtime | 4 |
| Proxy + redação + egress | 13 |
| Estático + atestação | 11 |
| MCP + frameworks + skills (as três superfícies) | 2 |
| 10 ou mais das 14 capacidades | 3 |

## 30 mais próximos do nosso produto

Proximidade = soma ponderada das capacidades em comum (máx. 18; peso 2 para análise estática de código, taint e proxy em runtime). ⚠ = sem verificação de supervisor.

| Repositório | Host | Estrelas | Último push | Linguagem | Categoria | Proximidade | Capacidades em comum |
|---|---|---:|---|---|---|---:|---|
| [koda-ai-studio/agent-bom](https://github.com/koda-ai-studio/agent-bom) | github | 40 | 2026-12-13 | Python | both | 15/18 | attestation, discovery, egress_policy, runtime_proxy, sarif_ci, secret_redaction, skills_rules, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [guard0-ai/g0](https://github.com/guard0-ai/g0) | github | 50 | 2026-09-21 | TypeScript | both | 14/18 | attestation, discovery, runtime_proxy, sarif_ci, secret_redaction, skills_rules, static_frameworks, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [yagyeshVyas/VibeGuard](https://github.com/yagyeshVyas/VibeGuard) | github | 7 | 2026-11-30 | JavaScript | both | 13/18 | attestation, egress_policy, runtime_proxy, sarif_ci, secret_redaction, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [AgentLatch/agent-latch](https://github.com/AgentLatch/agent-latch) | github | 17 | 2026-12-12 | Python | both | 12/18 | runtime_proxy, sarif_ci, secret_redaction, skills_rules, static_frameworks, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [akanthed/SecureAI-Scan](https://github.com/akanthed/SecureAI-Scan) | github | 26 | 2026-11-29 | TypeScript | static_scanner | 11/18 | sarif_ci, skills_rules, static_frameworks, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [pipelab-org/pipelock](https://github.com/pipelab-org/pipelock) | github | 1.052 | 2026-12-12 | Go | runtime_proxy | 10/18 | attestation, discovery, egress_policy, runtime_proxy, secret_redaction, skills_rules, taint_dataflow, tool_poisoning |
| [IkarusAILabs/SafeAI](https://github.com/IkarusAILabs/SafeAI) | github | 33 | 2026-12-09 | Python | static_scanner | 10/18 | discovery, sarif_ci, skills_rules, static_frameworks, static_mcp, taint_dataflow, vuln_classes |
| [sattyamjjain/agent-audit-kit](https://github.com/sattyamjjain/agent-audit-kit) | github | 12 | 2026-12-13 | Python | static_scanner | 10/18 | discovery, sarif_ci, skills_rules, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [HUA503/mcprism](https://github.com/HUA503/mcprism) | github | 4 | 2026-12-11 | Go | static_scanner | 10/18 | discovery, ide, sarif_ci, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [GuardBee/guardbee-mcp](https://github.com/GuardBee/guardbee-mcp) | github | 2 | 2026-12-12 | TypeScript | both | 10/18 | runtime_proxy, sarif_ci, secret_redaction, skills_rules, static_mcp, supply_chain, tool_poisoning, vuln_classes |
| [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) | github | 29.610 | 2026-12-11 | Python | static_scanner | 9/18 | sarif_ci, skills_rules, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [sheeki03/tirith](https://github.com/sheeki03/tirith) | github | 2.792 | 2026-12-13 | Rust | both | 9/18 | attestation, discovery, runtime_proxy, sarif_ci, secret_redaction, skills_rules, supply_chain, tool_poisoning |
| [PrismorSec/prismor](https://github.com/PrismorSec/prismor) | github | 1.218 | 2026-12-13 | Python | runtime_proxy | 9/18 | attestation, discovery, egress_policy, runtime_proxy, secret_redaction, skills_rules, supply_chain, tool_poisoning |
| [sinewaveai/agent-security-scanner-mcp](https://github.com/sinewaveai/agent-security-scanner-mcp) | github | 125 | 2026-10-18 | JavaScript | static_scanner | 9/18 | sarif_ci, skills_rules, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [clearframes/mcp-observatory](https://github.com/clearframes/mcp-observatory) | github | 113 | 2026-12-08 | TypeScript | both | 9/18 | discovery, runtime_proxy, sarif_ci, skills_rules, static_mcp, tool_poisoning, vuln_classes |
| [TryMightyAI/mighty-security](https://github.com/TryMightyAI/mighty-security) | github | 98 | 2025-08-19 | Python | both | 9/18 | discovery, runtime_proxy, static_mcp, taint_dataflow, tool_poisoning, vuln_classes |
| [traceforce/mcp-xray](https://github.com/traceforce/mcp-xray) | github | 95 | 2026-12-09 | Go | static_scanner | 9/18 | discovery, sarif_ci, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [devlab-group/mcp-scanner](https://github.com/devlab-group/mcp-scanner) | github | 51 | 2026-11-30 | Go | static_scanner | 9/18 | discovery, sarif_ci, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [paolovella/vellaveto](https://github.com/paolovella/vellaveto) | github | 7 | 2026-12-07 | Rust | runtime_proxy | 9/18 | attestation, discovery, runtime_proxy, secret_redaction, supply_chain, taint_dataflow, tool_poisoning |
| [badchars/mcp-security-scanner](https://github.com/badchars/mcp-security-scanner) | github | 6 | 2026-09-16 | TypeScript | static_scanner | 9/18 | discovery, sarif_ci, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [ethanroubal/MCPiranha](https://github.com/ethanroubal/MCPiranha) | github | 1 | 2026-11-09 | Python | static_scanner | 9/18 | discovery, sarif_ci, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [cisco-ai-defense/mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) | github | 1.145 | 2026-12-09 | Python | static_scanner | 8/18 | discovery, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [aisecnomad/Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote) | github | 6 | 2026-12-13 | Python | static_scanner | 8/18 | attestation, discovery, sarif_ci, skills_rules, static_frameworks, supply_chain, tool_poisoning |
| [lm203688/aishield](https://github.com/lm203688/aishield) | github | 1 | 2026-11-17 | Python | static_scanner | 8/18 | attestation, sarif_ci, skills_rules, static_mcp, supply_chain, tool_poisoning, vuln_classes |
| [SignalCoding/signal-sentinel-scanner](https://github.com/SignalCoding/signal-sentinel-scanner) | github | 1 | 2026-11-16 | C# | static_scanner | 8/18 | discovery, sarif_ci, skills_rules, static_mcp, supply_chain, tool_poisoning, vuln_classes |
| [mariuslihet/agentic-skills-scanner](https://github.com/mariuslihet/agentic-skills-scanner) | github | 0 | 2026-12-12 | Python | static_scanner | 8/18 | attestation, sarif_ci, skills_rules, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [sektronium/selektron](https://github.com/sektronium/selektron) | github | 0 | 2026-12-13 | Rust | both | 8/18 | discovery, egress_policy, runtime_proxy, sarif_ci, supply_chain, tool_poisoning, vuln_classes |
| [dmdhrumilmistry/nandi](https://gitlab.com/dmdhrumilmistry/nandi) | gitlab | 0 | 2026-12-02 | Rust | runtime_proxy | 8/18 | discovery, runtime_proxy, secret_redaction, supply_chain, taint_dataflow, tool_poisoning |
| [cisco-ai-defense/skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) | github | 2.833 | 2026-12-07 | Python | static_scanner | 7/18 | sarif_ci, skills_rules, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [Justin0504/Aegis](https://github.com/Justin0504/Aegis) | github | 523 | 2026-10-31 | TypeScript | runtime_proxy | 7/18 | attestation, runtime_proxy, secret_redaction, taint_dataflow, tool_poisoning |

## 20 com maior tração (estrelas)

| Repositório | Host | Estrelas | Último push | Linguagem | Categoria | Proximidade | Capacidades em comum |
|---|---|---:|---|---|---|---:|---|
| [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) | github | 29.610 | 2026-12-11 | Python | static_scanner | 9/18 | sarif_ci, skills_rules, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | github | 7.944 | 2026-12-11 | Python | red_team | 6/18 | sarif_ci, skills_rules, static_mcp, tool_poisoning, vuln_classes |
| [agentgateway/agentgateway](https://github.com/agentgateway/agentgateway) | github | 6.816 | 2026-12-12 | Rust | runtime_proxy | 2/18 | runtime_proxy |
| [nolabs-ai/nono](https://github.com/nolabs-ai/nono) | github | 5.326 | 2026-12-12 | Rust | runtime_proxy | 3/18 | attestation, egress_policy, skills_rules |
| [IBM/mcp-context-forge](https://github.com/IBM/mcp-context-forge) | github | 4.993 | 2026-12-11 | Python | runtime_proxy | 3/18 | egress_policy, runtime_proxy |
| [snyk/agent-scan](https://github.com/snyk/agent-scan) | github | 3.338 | 2026-12-11 | Python | static_scanner | 4/18 | discovery, skills_rules, tool_poisoning, vuln_classes |
| [cisco-ai-defense/skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) | github | 2.833 | 2026-12-07 | Python | static_scanner | 7/18 | sarif_ci, skills_rules, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [sheeki03/tirith](https://github.com/sheeki03/tirith) | github | 2.792 | 2026-12-13 | Rust | both | 9/18 | attestation, discovery, runtime_proxy, sarif_ci, secret_redaction, skills_rules, supply_chain, tool_poisoning |
| [stacklok/toolhive](https://github.com/stacklok/toolhive) | github | 2.385 | 2026-12-13 | Go | runtime_proxy | 4/18 | attestation, egress_policy, runtime_proxy |
| [docker/mcp-gateway](https://github.com/docker/mcp-gateway) | github | 1.671 | 2026-11-19 | Go | runtime_proxy | 2/18 | runtime_proxy |
| [affaan-m/agentshield](https://github.com/affaan-m/agentshield) | github | 1.525 | 2026-10-18 | TypeScript | static_scanner | 6/18 | discovery, sarif_ci, skills_rules, supply_chain, tool_poisoning, vuln_classes |
| [PrismorSec/prismor](https://github.com/PrismorSec/prismor) | github | 1.218 | 2026-12-13 | Python | runtime_proxy | 9/18 | attestation, discovery, egress_policy, runtime_proxy, secret_redaction, skills_rules, supply_chain, tool_poisoning |
| [perplexityai/numbat](https://github.com/perplexityai/numbat) | github | 1.196 | 2026-12-09 | Go | runtime_proxy | 2/18 | runtime_proxy |
| [cisco-ai-defense/mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) | github | 1.145 | 2026-12-09 | Python | static_scanner | 8/18 | discovery, static_mcp, supply_chain, taint_dataflow, tool_poisoning, vuln_classes |
| [hashgraph-online/hol-guard](https://github.com/hashgraph-online/hol-guard) | github | 1.144 | 2026-12-13 | Rust | both | 6/18 | runtime_proxy, sarif_ci, skills_rules, supply_chain, tool_poisoning |
| [tophant-ai/ClawVault](https://github.com/tophant-ai/ClawVault) | github | 1.071 | 2026-08-20 | Python | runtime_proxy | 3/18 | runtime_proxy, secret_redaction |
| [pipelab-org/pipelock](https://github.com/pipelab-org/pipelock) | github | 1.052 | 2026-12-12 | Go | runtime_proxy | 10/18 | attestation, discovery, egress_policy, runtime_proxy, secret_redaction, skills_rules, taint_dataflow, tool_poisoning |
| [Cygnux-Labs/Tracekit](https://github.com/Cygnux-Labs/Tracekit) | github | 1.014 | 2026-12-11 | Python | runtime_proxy | 5/18 | attestation, runtime_proxy, taint_dataflow |
| [cisco-ai-defense/defenseclaw](https://github.com/cisco-ai-defense/defenseclaw) | github | 930 | 2026-12-13 | Go | both | 3/18 | runtime_proxy, skills_rules |
| [AgentSafeLabs/safelabs-eval](https://github.com/AgentSafeLabs/safelabs-eval) | github | 718 | 2026-11-06 | Python | red_team | 1/18 | vuln_classes |

## Escritos em Rust (49)

| Repositório | Host | Estrelas | Último push | Linguagem | Categoria | Proximidade | Capacidades em comum |
|---|---|---:|---|---|---|---:|---|
| [sheeki03/tirith](https://github.com/sheeki03/tirith) | github | 2.792 | 2026-12-13 | Rust | both | 9/18 | attestation, discovery, runtime_proxy, sarif_ci, secret_redaction, skills_rules, supply_chain, tool_poisoning |
| [paolovella/vellaveto](https://github.com/paolovella/vellaveto) | github | 7 | 2026-12-07 | Rust | runtime_proxy | 9/18 | attestation, discovery, runtime_proxy, secret_redaction, supply_chain, taint_dataflow, tool_poisoning |
| [sektronium/selektron](https://github.com/sektronium/selektron) | github | 0 | 2026-12-13 | Rust | both | 8/18 | discovery, egress_policy, runtime_proxy, sarif_ci, supply_chain, tool_poisoning, vuln_classes |
| [dmdhrumilmistry/nandi](https://gitlab.com/dmdhrumilmistry/nandi) | gitlab | 0 | 2026-12-02 | Rust | runtime_proxy | 8/18 | discovery, runtime_proxy, secret_redaction, supply_chain, taint_dataflow, tool_poisoning |
| [corsair96/agentsec](https://github.com/corsair96/agentsec) | github | 1 | 2026-11-02 | Rust | static_scanner | 7/18 | discovery, sarif_ci, skills_rules, static_mcp, supply_chain, vuln_classes |
| [hashgraph-online/hol-guard](https://github.com/hashgraph-online/hol-guard) | github | 1.144 | 2026-12-13 | Rust | both | 6/18 | runtime_proxy, sarif_ci, skills_rules, supply_chain, tool_poisoning |
| [highflame-ai/ramparts](https://github.com/highflame-ai/ramparts) | github | 100 | 2026-12-11 | Rust | static_scanner | 6/18 | discovery, sarif_ci, skills_rules, supply_chain, tool_poisoning, vuln_classes |
| [ryo-ebata/cc-audit](https://github.com/ryo-ebata/cc-audit) | github | 27 | 2026-12-13 | Rust | static_scanner | 6/18 | discovery, sarif_ci, skills_rules, supply_chain, tool_poisoning, vuln_classes |
| [AperionAI/shield](https://github.com/AperionAI/shield) | github | 13 | 2026-12-03 | Rust | runtime_proxy | 6/18 | runtime_proxy, supply_chain, taint_dataflow, tool_poisoning |
| [SECBLOK/belay](https://github.com/SECBLOK/belay) | github | 12 | 2026-12-06 | Rust | both | 6/18 | runtime_proxy, sarif_ci, secret_redaction, skills_rules, tool_poisoning |
| [Wazza0/mcp-runtime-authz](https://github.com/Wazza0/mcp-runtime-authz) | github | 21 | 2026-12-13 | Rust | runtime_proxy | 5/18 | egress_policy, runtime_proxy, taint_dataflow |
| [Oabraham1/mcp-scanner](https://github.com/Oabraham1/mcp-scanner) | github | 5 | 2026-03-28 | Rust | both | 5/18 | discovery, runtime_proxy, sarif_ci, tool_poisoning |
| [ncholis/oxcage](https://github.com/ncholis/oxcage) | github | 3 | 2026-12-11 | Rust | runtime_proxy | 5/18 | egress_policy, runtime_proxy, secret_redaction, tool_poisoning |
| [jbovet/oxidized-agentic-audit](https://github.com/jbovet/oxidized-agentic-audit) | github | 3 | 2026-04-29 | Rust | static_scanner | 5/18 | sarif_ci, skills_rules, supply_chain, tool_poisoning, vuln_classes |
| [NEWO-J/simvader](https://github.com/NEWO-J/simvader) | github | 0 | 2026-09-21 | Rust | runtime_proxy | 5/18 | runtime_proxy, taint_dataflow, vuln_classes |
| [bruc3van/agent-skills-guard](https://github.com/bruc3van/agent-skills-guard) | github | 392 | 2026-09-26 | Rust | static_scanner | 4/18 | skills_rules, taint_dataflow, vuln_classes |
| [Rul1an/assay](https://github.com/Rul1an/assay) | github | 17 | 2026-12-12 | Rust | runtime_proxy | 4/18 | attestation, runtime_proxy, sarif_ci |
| [XuebinMa/agent-guard](https://github.com/XuebinMa/agent-guard) | github | 5 | 2026-10-31 | Rust | runtime_proxy | 4/18 | attestation, egress_policy, runtime_proxy |
| [Sumeet-basfore/relay](https://github.com/Sumeet-basfore/relay) | github | 1 | 2026-10-23 | Rust | runtime_proxy | 4/18 | attestation, egress_policy, runtime_proxy |
| [al9eri/murqab](https://github.com/al9eri/murqab) | github | 1 | 2026-12-01 | Rust | runtime_proxy | 4/18 | runtime_proxy, secret_redaction, tool_poisoning |
| [studiomeyer-io/mcp-armor](https://github.com/studiomeyer-io/mcp-armor) | github | 1 | 2026-12-01 | Rust | runtime_proxy | 4/18 | runtime_proxy, supply_chain, tool_poisoning |
| [adambernier/aegis-ci](https://github.com/adambernier/aegis-ci) | github | 1 | 2026-12-11 | Rust | static_scanner | 4/18 | sarif_ci, skills_rules, supply_chain, tool_poisoning |
| [nassih-yassine/mcp-security-scanner](https://github.com/nassih-yassine/mcp-security-scanner) | github | 1 | 2026-11-26 | Rust | static_scanner | 4/18 | sarif_ci, supply_chain, tool_poisoning, vuln_classes |
| [MellyFinnese/AgentBOM](https://github.com/MellyFinnese/AgentBOM) | github | 0 | 2026-08-21 | Rust | static_scanner | 4/18 | discovery, static_mcp, supply_chain |
| [Pastalikek65/agentwall](https://github.com/Pastalikek65/agentwall) | github | 0 | 2026-12-07 | Rust | runtime_proxy | 4/18 | runtime_proxy, secret_redaction, tool_poisoning |
| [nolabs-ai/nono](https://github.com/nolabs-ai/nono) | github | 5.326 | 2026-12-12 | Rust | runtime_proxy | 3/18 | attestation, egress_policy, skills_rules |
| [samvallad33/vestige](https://github.com/samvallad33/vestige) | github | 666 | 2026-12-12 | Rust | runtime_proxy | 3/18 | attestation, runtime_proxy |
| [permit0-ai/permit0](https://github.com/permit0-ai/permit0) | github | 191 | 2026-06-22 | Rust | runtime_proxy | 3/18 | attestation, runtime_proxy |
| [vaporif/parry-guard](https://github.com/vaporif/parry-guard) | github | 46 | 2026-12-01 | Rust | runtime_proxy | 3/18 | runtime_proxy, tool_poisoning |
| [Maxusmusti/safety-mitts](https://github.com/Maxusmusti/safety-mitts) | github | 6 | 2026-02-16 | Rust | runtime_proxy | 3/18 | runtime_proxy, tool_poisoning |
| [crocodile-labs/openmoat](https://github.com/crocodile-labs/openmoat) | github | 6 | 2026-12-13 | Rust | runtime_proxy | 3/18 | egress_policy, runtime_proxy |
| [mdombrov-33/vex-mcp](https://github.com/mdombrov-33/vex-mcp) | github | 2 | 2026-06-20 | Rust | runtime_proxy | 3/18 | runtime_proxy, tool_poisoning |
| [mcphealth/mcp-vulnerability-health-scanner](https://github.com/mcphealth/mcp-vulnerability-health-scanner) | github | 2 | 2026-06-08 | Rust | static_scanner | 3/18 | discovery, tool_poisoning, vuln_classes |
| [Reeve-Security/reeve](https://github.com/Reeve-Security/reeve) | github | 2 | 2026-12-08 | Rust | static_scanner | 3/18 | attestation, discovery, supply_chain |
| [david-engelmann/ironpost](https://github.com/david-engelmann/ironpost) | github | 1 | 2026-12-10 | Rust | runtime_proxy | 3/18 | egress_policy, runtime_proxy |
| [asale-ai/agent-firewall](https://github.com/asale-ai/agent-firewall) | github | 1 | 2026-12-07 | Rust | runtime_proxy | 3/18 | egress_policy, secret_redaction, tool_poisoning |
| [BananovoeDerevo/ghosttext](https://github.com/BananovoeDerevo/ghosttext) | github | 1 | 2026-12-07 | Rust | static_scanner | 3/18 | ide, sarif_ci, tool_poisoning |
| [WyattAu/mcp-sentinel](https://github.com/WyattAu/mcp-sentinel) | github | 0 | 2026-12-13 | Rust | static_scanner | 3/18 | discovery, supply_chain, tool_poisoning |
| [agentgateway/agentgateway](https://github.com/agentgateway/agentgateway) | github | 6.816 | 2026-12-12 | Rust | runtime_proxy | 2/18 | runtime_proxy |
| [eqtylab/cupcake](https://github.com/eqtylab/cupcake) | github | 311 | 2026-03-02 | Rust | runtime_proxy | 2/18 | runtime_proxy |
| [eqtylab/mcp-guardian](https://github.com/eqtylab/mcp-guardian) | github | 205 | 2025-08-08 | Rust | runtime_proxy | 2/18 | runtime_proxy |
| [clay-good/proxilion-mcp](https://github.com/clay-good/proxilion-mcp) | github | 6 | 2026-11-04 | Rust | runtime_proxy | 2/18 | runtime_proxy |
| [monaa-research/monaa-guard](https://github.com/monaa-research/monaa-guard) | github | 5 | 2026-12-11 | Rust | runtime_proxy | 2/18 | runtime_proxy |
| [JUSICK/Argos-mcp-guardrail](https://github.com/JUSICK/Argos-mcp-guardrail) | github | 4 | 2026-12-11 | Rust | runtime_proxy | 2/18 | runtime_proxy |
| [hnlikui5/ai-guard](https://github.com/hnlikui5/ai-guard) | github | 4 | 2026-11-07 | Rust | runtime_proxy | 2/18 | secret_redaction, vuln_classes |
| [suryan/mcp-guard](https://github.com/suryan/mcp-guard) | github | 2 | 2026-08-18 | Rust | runtime_proxy | 2/18 | runtime_proxy |
| [bharat3645/mcp-sentinel](https://github.com/bharat3645/mcp-sentinel) | github | 0 | 2026-12-09 | Rust | static_scanner | 2/18 | supply_chain, vuln_classes |
| [studiomeyer-io/mcp-gauntlet](https://github.com/studiomeyer-io/mcp-gauntlet) | github | 0 | 2026-12-01 | Rust | red_team | 1/18 | sarif_ci |
| [AgenticHighway/vettd-skill-scanner](https://github.com/AgenticHighway/vettd-skill-scanner) | github | 1 | 2026-11-19 | Rust | static_scanner | 0/18 | — |

## Ecossistema chinês (35)

| Repositório | Host | Estrelas | Último push | Linguagem | Categoria | Proximidade | Capacidades em comum |
|---|---|---:|---|---|---|---:|---|
| [datouy/agent-skill-check](https://github.com/datouy/agent-skill-check) | github | 0 | 2026-12-05 | Python | static_scanner | 7/18 | egress_policy, sarif_ci, skills_rules, taint_dataflow, tool_poisoning, vuln_classes |
| [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | github | 7.944 | 2026-12-11 | Python | red_team | 6/18 | sarif_ci, skills_rules, static_mcp, tool_poisoning, vuln_classes |
| [antgroup/MCPScan](https://github.com/antgroup/MCPScan) | github | 227 | 2025-12-16 | Python | static_scanner | 6/18 | static_mcp, taint_dataflow, tool_poisoning, vuln_classes |
| [antgroup/agent-aegis](https://github.com/antgroup/agent-aegis) | github | 202 | 2026-07-14 | TypeScript | both | 6/18 | runtime_proxy, secret_redaction, skills_rules, tool_poisoning, vuln_classes |
| [Gach0ng/AgentStalker](https://github.com/Gach0ng/AgentStalker) | github | 132 | 2026-08-05 | Python | red_team | 6/18 | static_mcp, taint_dataflow, tool_poisoning, vuln_classes |
| [luke0485/mcp-safetripwire](https://github.com/luke0485/mcp-safetripwire) | github | 1 | 2026-11-07 | JavaScript | runtime_proxy | 5/18 | discovery, egress_policy, runtime_proxy, tool_poisoning |
| [lennney/mcp-guard](https://github.com/lennney/mcp-guard) | github | 0 | 2026-07-23 | TypeScript | runtime_proxy | 5/18 | egress_policy, runtime_proxy, tool_poisoning, vuln_classes |
| [bruc3van/agent-skills-guard](https://github.com/bruc3van/agent-skills-guard) | github | 392 | 2026-09-26 | Rust | static_scanner | 4/18 | skills_rules, taint_dataflow, vuln_classes |
| [AIPMAndy/safeskill](https://github.com/AIPMAndy/safeskill) | github | 10 | 2026-12-01 | Python | static_scanner | 4/18 | sarif_ci, skills_rules, tool_poisoning, vuln_classes |
| [FPSZ/Fulcrum](https://github.com/FPSZ/Fulcrum) | github | 3 | 2026-09-11 | Python | both | 4/18 | runtime_proxy, supply_chain, tool_poisoning |
| [hanshaoyuyehanshaoyuye/mcp-bandit](https://github.com/hanshaoyuyehanshaoyuye/mcp-bandit) | github | 1 | 2026-08-07 | Python | static_scanner | 4/18 | discovery, supply_chain, tool_poisoning, vuln_classes |
| [Supremes/mcp-guarder](https://github.com/Supremes/mcp-guarder) | github | 1 | 2026-11-09 | Python | runtime_proxy | 4/18 | runtime_proxy, secret_redaction, tool_poisoning |
| [aidless/mcp-guard](https://github.com/aidless/mcp-guard) | github | 0 | 2026-12-12 | Python | static_scanner | 4/18 | discovery, sarif_ci, supply_chain, tool_poisoning |
| [yzj1/skill-security-scanner](https://gitee.com/yzj1/skill-security-scanner) | gitee | 0 | ? | Python | static_scanner | 4/18 | sarif_ci, skills_rules, supply_chain, vuln_classes |
| [berabuddies/Semia](https://github.com/berabuddies/Semia) | github | 618 | 2026-09-01 | Python | static_scanner | 3/18 | sarif_ci, skills_rules, vuln_classes |
| [aliyun/openclaw-security-assistant](https://github.com/aliyun/openclaw-security-assistant) | github | 18 | 2026-06-09 | TypeScript | both | 3/18 | secret_redaction, skills_rules, tool_poisoning |
| [LeeFeee/skill-audit-skills](https://github.com/LeeFeee/skill-audit-skills) | github | 6 | 2026-03-12 | ? | static_scanner | 3/18 | skills_rules, supply_chain, vuln_classes |
| [XIAOXUsop/mcp-sentinel](https://github.com/XIAOXUsop/mcp-sentinel) | github | 1 | 2026-12-01 | Java | static_scanner | 3/18 | sarif_ci, supply_chain, tool_poisoning |
| [gitstq/MCPAudit-CLI](https://github.com/gitstq/MCPAudit-CLI) | github | 0 | 2026-06-15 | Python | static_scanner | 3/18 | discovery, sarif_ci, vuln_classes |
| [myzhgjb/skill-scanner-core](https://github.com/myzhgjb/skill-scanner-core) | github | 0 | 2026-12-04 | Python | static_scanner | 3/18 | skills_rules, tool_poisoning, vuln_classes |
| [Samantha09/mcpguard](https://github.com/Samantha09/mcpguard) | github | 0 | 2026-05-21 | Go | runtime_proxy | 3/18 | runtime_proxy, tool_poisoning |
| [alibaba/open-guardrail](https://github.com/alibaba/open-guardrail) | github | 175 | 2026-12-13 | Go | runtime_proxy | 2/18 | runtime_proxy |
| [purpleroc/mcp-security-inspector](https://github.com/purpleroc/mcp-security-inspector) | github | 37 | 2026-06-08 | TypeScript | red_team | 2/18 | tool_poisoning, vuln_classes |
| [hnlikui5/ai-guard](https://github.com/hnlikui5/ai-guard) | github | 4 | 2026-11-07 | Rust | runtime_proxy | 2/18 | secret_redaction, vuln_classes |
| [y147y147/agent-shield](https://github.com/y147y147/agent-shield) | github | 3 | 2026-11-04 | Python | both | 2/18 | tool_poisoning, vuln_classes |
| [akko624/agentforge-nightwatch](https://github.com/akko624/agentforge-nightwatch) | github | 2 | 2026-11-20 | Python | static_scanner | 2/18 | skills_rules, vuln_classes |
| [langarden/agent-firewall](https://github.com/langarden/agent-firewall) | github | 1 | 2026-11-13 | Python | runtime_proxy | 2/18 | runtime_proxy |
| [sunh3997-eng/MCP-Guard](https://github.com/sunh3997-eng/MCP-Guard) | github | 0 | 2026-04-01 | TypeScript | registry_scanner | 2/18 | supply_chain, tool_poisoning |
| [wangxumarshall/idea0003-SkillGuard](https://github.com/wangxumarshall/idea0003-SkillGuard) | github | 0 | 2026-02-10 | TypeScript | static_scanner | 2/18 | skills_rules, tool_poisoning |
| [slowmist/MasterMCP](https://github.com/slowmist/MasterMCP) | github | 98 | 2025-07-06 | Python | red_team | 1/18 | tool_poisoning |
| [openeuler/skillhub](https://gitcode.com/openeuler/wittyhub) | gitcode | 2 | ? | Python | registry_scanner | 1/18 | skills_rules |
| [langarden/agent-mcp-check](https://github.com/langarden/agent-mcp-check) | github | 1 | 2026-11-13 | Python | red_team | 1/18 | vuln_classes |
| [waitforwind1/AgentSafeMCP](https://github.com/waitforwind1/AgentSafeMCP) | github | 1 | 2026-06-09 | Java | static_scanner | 1/18 | vuln_classes |
| [1924605670/mcp-scan](https://github.com/1924605670/mcp-scan) | github | 0 | 2026-12-07 | Python | static_scanner | 1/18 | tool_poisoning |
| [liutongzhao/mcpfuzz](https://github.com/liutongzhao/mcpfuzz) | github | 0 | 2026-11-22 | Python | red_team | 1/18 | vuln_classes |

## Fora do GitHub (20)

| Repositório | Host | Estrelas | Último push | Linguagem | Categoria | Proximidade | Capacidades em comum |
|---|---|---:|---|---|---|---:|---|
| [dmdhrumilmistry/nandi](https://gitlab.com/dmdhrumilmistry/nandi) | gitlab | 0 | 2026-12-02 | Rust | runtime_proxy | 8/18 | discovery, runtime_proxy, secret_redaction, supply_chain, taint_dataflow, tool_poisoning |
| [anasmohiuddinsyed/mcp-safeguard](https://gitlab.com/anasmohiuddinsyed/mcp-safeguard) | gitlab | 0 | 2026-06-04 | Python | static_scanner | 7/18 | sarif_ci, static_mcp, taint_dataflow, tool_poisoning, vuln_classes |
| [jamKing168/mcp-audit](https://gitlab.com/jamKing168/mcp-audit) | gitlab | 0 | 2026-10-16 | Python | static_scanner | 5/18 | sarif_ci, static_mcp, tool_poisoning, vuln_classes |
| [yzj1/skill-security-scanner](https://gitee.com/yzj1/skill-security-scanner) | gitee | 0 | ? | Python | static_scanner | 4/18 | sarif_ci, skills_rules, supply_chain, vuln_classes |
| [correctover-labs/correctover-mcp-gateway](https://codeberg.org/correctover-labs/correctover-mcp-gateway) | codeberg | 0 | 2026-08-20 | TypeScript | runtime_proxy | 4/18 | attestation, runtime_proxy, tool_poisoning |
| [saqib99/mcp-agent-security-scanner](https://gitlab.com/saqib99/mcp-agent-security-scanner) | gitlab | 0 | 2026-06-14 | ? | static_scanner | 4/18 | static_mcp, tool_poisoning, vuln_classes |
| [https://www.npmjs.com/package/@syntrophy/mcp-scan](https://www.npmjs.com/package/@syntrophy/mcp-scan) | other | ? | ? | ? | static_scanner | 3/18 | sarif_ci, tool_poisoning, vuln_classes |
| [florin-builds/mcp-ssrf-scan](https://gitlab.com/florin-builds/mcp-ssrf-scan) | gitlab | 0 | 2026-12-01 | ? | static_scanner | 3/18 | static_mcp, vuln_classes |
| [TimelessVisions/agent-trust-plane](https://gitlab.com/TimelessVisions/agent-trust-plane) | gitlab | 0 | 2026-09-17 | Python | runtime_proxy | 3/18 | runtime_proxy, tool_poisoning |
| [firatmio/mcp-audit-proxy](https://gitlab.com/firatmio/mcp-audit-proxy) | gitlab | 0 | 2026-08-13 | Go | runtime_proxy | 3/18 | runtime_proxy, tool_poisoning |
| [insomniac-vibelabs-group/two-key](https://gitlab.com/insomniac-vibelabs-group/two-key) | gitlab | 1 | 2026-10-17 | ? | runtime_proxy | 2/18 | runtime_proxy |
| [caidongyun/agent-security-skill-scanner-master](https://gitee.com/caidongyun/agent-security-skill-scanner-master) | gitee | ? | ? | ? | static_scanner | 2/18 | skills_rules, vuln_classes |
| [https://www.npmjs.com/package/rogue-mcp](https://www.npmjs.com/package/rogue-mcp) | other | ? | ? | ? | static_scanner | 2/18 | tool_poisoning, vuln_classes |
| [https://www.npmjs.com/package/@strongkeep/scan](https://www.npmjs.com/package/@strongkeep/scan) | other | ? | ? | ? | static_scanner | 2/18 | discovery, vuln_classes |
| [https://www.npmjs.com/package/@yidun/agent-guard](https://www.npmjs.com/package/@yidun/agent-guard) | other | ? | ? | ? | both | 2/18 | skills_rules, supply_chain |
| [mansidarekaredu/mcp-shield](https://gitlab.com/mansidarekaredu/mcp-shield) | gitlab | 0 | 2026-06-30 | ? | static_scanner | 2/18 | supply_chain, vuln_classes |
| [Roxanne_Ardary/securekit](https://gitlab.com/Roxanne_Ardary/securekit) | gitlab | 0 | 2026-07-24 | ? | runtime_proxy | 2/18 | runtime_proxy |
| [nerv-io/plexo](https://gitlab.com/nerv-io/plexo) | gitlab | 0 | 2026-11-20 | C++ | runtime_proxy | 2/18 | runtime_proxy |
| [openeuler/skillhub](https://gitcode.com/openeuler/wittyhub) | gitcode | 2 | ? | Python | registry_scanner | 1/18 | skills_rules |
| [anasmohiuddinsyed/terminal-bench-mcp-tool-poisoning](https://gitlab.com/anasmohiuddinsyed/terminal-bench-mcp-tool-poisoning) | gitlab | 0 | 2026-08-22 | ? | red_team | 1/18 | tool_poisoning |

## Homônimos (nome contém agent-shield) (7)

| Repositório | Host | Estrelas | Último push | Linguagem | Categoria | Proximidade | Capacidades em comum |
|---|---|---:|---|---|---|---:|---|
| [affaan-m/agentshield](https://github.com/affaan-m/agentshield) | github | 1.525 | 2026-10-18 | TypeScript | static_scanner | 6/18 | discovery, sarif_ci, skills_rules, supply_chain, tool_poisoning, vuln_classes |
| [new-world-coder/AgentShield](https://github.com/new-world-coder/AgentShield) | github | 4 | 2026-08-13 | JavaScript | both | 5/18 | runtime_proxy, sarif_ci, tool_poisoning, vuln_classes |
| [y147y147/agent-shield](https://github.com/y147y147/agent-shield) | github | 3 | 2026-11-04 | Python | both | 2/18 | tool_poisoning, vuln_classes |
| [ejikezebedee/OpenClaw-AgentShield](https://github.com/ejikezebedee/OpenClaw-AgentShield) | github | 0 | 2026-06-04 | Python | both | 5/18 | discovery, runtime_proxy, skills_rules, tool_poisoning |
| [Agent-Shield-AI/agentshield](https://github.com/Agent-Shield-AI/agentshield) | github | 0 | 2026-02-04 | JavaScript | static_scanner | 3/18 | skills_rules, tool_poisoning, vuln_classes |
| [debatreyachakraborty/AgentShield](https://github.com/debatreyachakraborty/AgentShield) | github | 0 | 2026-11-18 | Python | runtime_proxy | 3/18 | runtime_proxy, tool_poisoning |
| [HanCQ-yoyo/agentshield](https://github.com/HanCQ-yoyo/agentshield) | github | 0 | 2026-06-16 | Python | red_team | 1/18 | skills_rules |
