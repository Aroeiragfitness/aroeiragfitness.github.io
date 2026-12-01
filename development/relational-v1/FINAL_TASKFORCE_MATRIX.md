# Força-tarefa final — matriz persistente dos seis pacotes

**Referência técnica inicial:** `a7c27cbe6705a07c7093092dbfd2094b6ea2d381` na branch `relational-foundation-v1`.

**Estado deste registro:** 2026-12-01 17:50 -03. Ambiente isolado; nenhuma alteração no Worker/D1 produtivo, no cofre real, em `main`, no portal do aluno ou no escopo funcional. Acompanhar este arquivo e `BLOCK2_ACCEPTANCE.md`; “encerrado” exige evidência sobre o commit candidato em questão, não apenas código ou workflow iniciado.

## Resumo

- **Pacotes efetivamente encerrados: 0 de 6.** Nenhum reúne todos os critérios de saída definidos na ordem.
- **Candidata:** branch isolada, commit de referência `a7c27cbe6705a07c7093092dbfd2094b6ea2d381`; não aprovada para release.
- **CI observado:** run [46739842372](https://github.com/liderancaindigofabio-lab/aroeiragfitness/actions/runs/46739842372), no SHA acima; pré-checks passaram, E2E Chromium estava em execução na última consulta. Não há conclusão final conhecida. Runs anteriores falharam (inclusive overflow real de Marketing a 768 px no run 46739224938). A correção desse breakpoint está no SHA `a7c27cbe...` e precisa passar no run acima.

| Pacote | Estado | Evidência confirmada | Saída ainda necessária / bloqueios |
|---|---|---|---|
| 1 — E2E e regressão | **Aberto — CI em andamento** | No run 46739842372, sintaxe, dependências, 14 testes Python, contratos de UI e testes de Service Worker passaram; Chromium foi instalado e o E2E começou. Testes API, Wrangler e Miniflare vêm depois do E2E. | Run final verde no mesmo SHA; conferir artefatos/logs; corrigir e repetir toda a sequência enquanto houver falha. Nenhuma asserção válida pode ser removida. |
| 2 — Interface e responsividade | **Aberto — validação objetiva em curso** | E2E contém larguras 320, 360, 390, 412, 430, 768 e 1280 px. Correções de overflow no cartão/head de Administradores e no grid de Marketing estão em `a7c27cbe...`. Screenshots anteriores são parciais e de runs falhos. | Suíte final gerar capturas de todas as páginas relevantes e larguras, revisar cortes, navegação, contraste e formulários. Referências corretas Aroeira não estão acessíveis; `3A78F37FE7CE.jpg` é MaxClean/CERTUS e foi descartada para comparação. |
| 3 — Backup e restauração | **Aberto — bloqueador crítico** | Export lógico AES-256-GCM/PBKDF2 no browser, testes sintéticos de integridade/round-trip SQL em SQLite. A UI declara restauração bloqueada. | Implementar/certificar cópia integral incluindo tabelas, histórico, auditoria, configurações e relações; plano seguro de preservação dos segredos operacionais fora da base; restore transacional em D1 isolado; testes de corrupção, incompatibilidade, consistência/reconciliação e rollback. Não habilitar restore produtivo. |
| 4 — Segurança | **Aberto — bloqueadores técnicos e externos** | Testes/harness existentes cobrem login challenge, sessão, RBAC, revogação e limite por IP; rotação por versões existe no draft. | MFA/passkeys ou método decidido e implementado; defesa distribuída contra abuso; custódia/recuperação e rotação efetivamente ensaiadas; revisão adversarial completa e auditoria independente externa. Aprovação do titular para modelo criptográfico. |
| 5 — Migração e rollback | **Aberto — aguarda cópia autorizada e pacote 3** | Importador sintético valida manifest, contagens, totais, findings, idempotência e batch; testes Python em SQLite e runtime sintético anterior. | Cópia real obtida pelo titular e autorizada para ensaio isolado; reconciliação de IDs/contagens/somas e findings; ensaio integral D1; testar alterações pós-corte e retorno conciliado sem perdas. Produção permanece intocada. |
| 6 — Infraestrutura e release | **Aberto — métricas parciais, release vedado** | Worker configurado como `usage_model: standard`; 01/12 Worker 62 requests, 0 errors, CPU 168.228 µs; D1 68 leituras/43 escritas, 110 rows read/76 written, armazenamento 94.208 bytes. Dia 30/11: 4 requests Worker, 4 leituras/3 escritas D1, 90.112 bytes. Sem recursos remotos criados. | Métricas não representam benchmark/cotas completas nem consumo futuro. Billing API falhou (`Your billing profile could not be loaded`); plano e custo continuam sem comprovação. Obter Billing Read/Analytics e confirmar cotas/uso faturável, completar runbooks e aprovação final. Nenhum deploy. |

## Ações do titular necessárias, agrupadas para o aceite final

1. Disponibilizar as referências visuais aprovadas da Aroeira G Fitness; não usar telas CERTUS/MaxClean.
2. Confirmar plano, faturas e consumo pela conta Cloudflare, ou prover acesso mínimo Billing Read (Cloudflare documenta também Analytics Read para analytics); não enviar token pelo chat. Até lá, custo zero não está demonstrado.
3. Autorizar especificamente a obtenção e o uso **somente em ambiente isolado** de cópia real para ensaio. Confirmar antes que os dispositivos relevantes sincronizaram; caches de aparelhos desconectados não são observáveis no backend.
4. Decidir e aprovar o modelo criptográfico proposto, custódia e mecanismo de recuperação de chaves; manter a auditoria independente externa como gate para produção.
5. Dar autorização expressa separada para eventual migração/corte remoto após todos os gates. Esta autorização não está concedida por esta ordem.

**Não pedir senhas, chaves privadas ou segredos operacionais pelo chat.** O proprietário deve gerar a exportação no próprio ambiente autenticado e transferi-la por canal seguro aprovado, com criptografia/custódia separadas e sem colocá-la no repositório.

## Procedimento preliminar para cópia D1 pelo proprietário

Cloudflare documenta exportação D1 integral por Wrangler (`wrangler d1 export`); export em execução pode bloquear requisições à base. O titular deve executar o procedimento em janela controlada, no terminal seguro da própria conta e apenas após confirmar alvo/banco, guardando o SQL em mídia cifrada fora do repo. Não usar `--remote` a partir deste diretório de desenvolvimento isolado nem importar o arquivo no banco ativo. O caminho oficial de export ainda não foi ensaiado neste projeto; qualquer cópia deverá ser validada em database isolado antes de uso. Referência: [Cloudflare D1 import/export](https://developers.cloudflare.com/d1/best-practices/import-export-data/).

## Esforço restante — estimativa de engenharia, não prazo garantido

Após receber referências, acesso read-only necessário e autorização de fixture real, estimativa preliminar: pacote 1: 0,5–1,5 dia; pacote 2: 0,5–1 dia; pacote 3: 3–5 dias; pacote 4: 3–7 dias de engenharia, mais prazo separado de auditoria externa; pacote 5: 2–4 dias; pacote 6: 1–2 dias. Em parte paralelizável, **aproximadamente 10–20 dias úteis de engenharia**, excluindo espera por acessos/decisões, bugs adicionais descobertos, revisão externa e eventual trabalho do titular. Pacotes 3–5 são dependentes entre si, então não somar estimativas como garantia de prazo.

## Diferenças criptográficas que aguardam decisão

- **Cofre original:** foi descrito como cifragem ponta a ponta no cliente. Pelo material de engenharia acessível, a chave do conteúdo não precisa ser entregue à API para que dados sigam cifrados no servidor. Benefício: menor exposição do conteúdo ao backend. Custo: recuperação depende de chave/senha do proprietário; perda pode tornar impossível a recuperação; buscas/relatórios server-side são limitados.
- **Proposta administrativa isolada:** AES-256-GCM cifra campos selecionados no Worker/API; a chave de aplicação fica nos segredos do Worker. Benefício: API pode oferecer funções administrativas e manipular dados estruturados sem expor senha do cofre ao proprietário a cada operação. Risco: o Worker e operadores/conta com controle de segredos têm capacidade de descriptografar campos cobertos; indisponibilidade/perda de chaves pode causar perda; rotação, auditoria e custódia ainda precisam validação. Metadados relacionais/financeiros continuam consultáveis por IDs aleatórios e outros campos não devem ser considerados ponta a ponta cifrados.
- Nenhum dos modelos está aprovado para o corte por este documento. Comparação precisa de revisão independente e decisão explícita do titular.
