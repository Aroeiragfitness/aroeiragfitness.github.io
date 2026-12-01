# Aroeira G Fitness — fundação relacional isolada (draft)

**Este diretório é desenvolvimento isolado. Não está publicado, não foi implantado como Worker e não tem binding a um D1 remoto.** O arquivo `wrangler.toml` tem `workers_dev = false`, UUID fictício e data de compatibilidade suportada pelo runtime fixada em 2026-08-06 apenas para uso local. Não execute `wrangler deploy`, `wrangler d1 execute --remote` ou `wrangler d1 migrations apply` com este diretório.

## Estado e guardrails

- Produção atual continua sendo o Worker publicado e o D1 `aroeira-gfitness-data`; nenhum dado/esquema de produção foi modificado.
- O portal do aluno continua desligado; não há endpoint público de consulta de alunos.
- O branch público contém somente código de fundação, esquema sintético e documentação; não incluir backup, export SQL, `.dev.vars`, chaves ou dados de alunos.
- Não foi criado outro Worker ou D1 remoto. A criação de recursos remotos fica suspensa até ser comprovado o plano/limite da conta e autorizado o custo zero para esses recursos.
- Não foi recuperado nem descriptografado cofre real. Não há acesso aos caches locais de outros aparelhos nem evidência de que todos os dispositivos sincronizaram.
- O acesso de Cloudflare disponível mostra duas bases D1, sem subscriptions pagas retornadas; o endpoint de billing falhou e a permissão Analytics não está disponível. **O plano Free e o faturamento não foram comprovados; não declarar custo zero como confirmado.**
- Última consulta somente de metadados ao cofre produtivo: revisão 64, `updated_at` 2026-12-01 16:40:00 UTC, registro de 48.980 bytes; a consulta final registrou `changed_db=false` e zero linhas escritas. Isso não detecta alterações locais em aparelhos desconectados; nenhum dado pessoal foi baixado.

## Interface administrativa candidata (Bloco 2 — implementação isolada; homologação pendente)

A nova aplicação fica em `admin/` e não altera os arquivos publicados nem o código do portal do aluno. Mantém paleta preta/dourada, logo oficial e slogan; navegação mobile com Início, Alunos, Marketing, Financeiro e Configurações; desktop com menu lateral. Inclui cards Feed/Stories exportáveis em PNG, QR/Pix, filtros CSV/financeiros, avaliação com gráfico, planos e matrículas, além de área técnica avançada exclusiva do titular. A troca de plano encerra a matrícula anterior e cria um novo snapshot em operação atômica; o contrato antigo não é reprecificado.

`admin/config.js` aponta por padrão para Wrangler local em `http://127.0.0.1:8787`; o Worker exige origem allowlisted do servidor estático local (por padrão `http://localhost:8788`) e a UI bloqueia a API de produção. Configuração remota de homologação não foi feita. Backup exporta manualmente dados disponíveis por sessão, cifra localmente com senha independente e valida AES-GCM; não é rotina automática, cópia server-side independente ou restauração. A restauração transacional permanece bloqueada até preservar e reconciliar IDs, alocações, estornos, configurações e auditoria. O portal do aluno e produção não foram alterados. Falta executar e capturar E2E autenticado em navegador real.

Arquivos de interface/teste: `admin/index.html`, `admin/admin.js`, `admin/admin.css`, `admin/visual.css`, `admin/config.js`, `admin/manifest.webmanifest`, `admin/sw.js`, ícones `admin/icon-{192,512}.png`, QR local `admin/qrcode.min.js`, `test_admin_ui.mjs` e `test_pwa.mjs`. Matriz detalhada de aceite e lacunas em `BLOCK2_ACCEPTANCE.md`.

## Arquivos

- `schema.sql` — esquema relacional, FKs, índices, unicidade, imutabilidade financeira/auditoria e views financeiras. Snapshots de matrícula incluem nome, preço, período e quantidade; planos guardam vigência sem reprecificar vínculos existentes.
- `worker.js` — API administrativa privada: bootstrap/login/logout, alunos/arquivamento lógico, planos, matrículas, cobranças, pagamentos, recebimentos/alocações/estornos, avaliações, configurações, painel, administradores/sessões, importações/reconciliação e rotação de chaves. Rotas privadas exigem sessão; owner controla credenciais, papel, ativação e revogação. Sessões expiram em 8h ou 30 min ociosas; challenge é consumido atomicamente, tentativas limitadas por IP e atividade tocada a cada 5 min. `APP_DATA_KEY` v1, `APP_DATA_KEY_V2` etc. são segredos separados; `APP_DATA_CURRENT_VERSION` controla novas cifras e `AUDIT_HMAC_KEY` (separado, >=32 bytes) protege digests. MFA, controles de brute force distribuído e revisão independente continuam pendentes.
- `d1_importer.js` — importador idempotente via binding D1, somente em rota owner-authenticated, valida digest, forma e totais, cifra dados com a chave vigente, inclui manifest de IDs e somas e aplica registros+marcador+auditoria num `D1.batch`. Trigger transacional recusa marcar como concluída uma migração cujas contagens, relações ou soma dos pagamentos não confiram. Não cria cobranças retroativas. Sem deploy e sem importação produtiva.
- `migrations/0001_initial.sql` / `0002_migration_integrity.sql` — schema base e proteção de integridade do commit de migração aplicáveis em ordem em D1 de desenvolvimento.
- `KEY_ROTATION_RUNBOOK.md` e `.dev.vars.example` — procedimento planejado e nomes de variáveis locais; o exemplo não contém chaves válidas.
- `runtime-tests.js` — ensaio com Miniflare e binding D1 local, incluindo auth/CRUD financeiro/importação e reconciliação sintética; o CI é a validação aplicável, pois o sandbox local não dispõe de memória para inicializar o Wasm de workerd.
- `backup.py` — criptografa um export SQL já obtido, não faz por si só a extração do Cloudflare. O endpoint/app para exportar e restaurar backup independentemente ainda precisa de UI e validação autenticada.
- `auth-client.js` — derivação PBKDF2 no cliente, prova HMAC de desafio único e provisionamento inicial.
- `legacy_migration.py` / `migration_tool.py` — decriptação do formato v1 a partir de backup explicitamente fornecido, normalização e bundle cifrado. Preserva a data legada de pagamento sem inventar hora, e preserva campos/metadados não mapeados. Indicadores cadastrais ou de matrícula ambíguos geram findings; data vencida não cria dívida nem define status cadastral. Planos com preço/nome desconhecido ficam desativados e sinalizados.
- `import_bundle.py` — importador transacional/idempotente para ensaio SQLite local. `d1_importer.js` acrescenta caminho D1 com manifest/triggers; passou no runtime Miniflare com bundle integral sintético. Não foi usado em D1 remoto/produtivo nem com dados reais.
- `backup.py` — criptografa export SQL como envelope versionado scrypt + AES-GCM; autentica data, SHA-256, versão/marca de esquema, contagens de tabelas e integridade SQLite. Lê envelope v1 e grava v2. Valida antes de produzir arquivo SQL local; não restaura automaticamente no D1 nem prova backup atual da produção.
- `test_relational.py` — testes sintéticos em SQLite local.

## Modelo de dados

A classificação de campos, a diferença de confidencialidade em relação ao cofre e o risco específico de autenticação estão descritos em `DATA_CLASSIFICATION.md`. Ela é uma proposta para revisar antes de corte, não decisão de liberar PII em claro.

Tabelas: `admins`, `admin_bootstrap_state`, `admin_sessions`, `auth_challenges`, `auth_rate_limits`, `students`, `plans`, `memberships`, `monthly_charges`, `payments`, `payment_allocations`, `payment_reversals`, `payment_allocation_reversals`, `physical_assessments`, `settings`, `audit_log`, `schema_migrations`, `migration_runs`, `migration_verification`, `legacy_records`, `migration_findings` (**21 tabelas**). Views: `v_payment_net_received`, `v_monthly_charge_balance`. Trigger de commit valida manifest, contagens, somas e relacionamentos antes de a migração ser marcada como concluída. Estorno de pagamento pode ser alocado a estornos de cobranças, para que saldo e status da mensalidade reabram sem apagar a transação original.

Dados pessoais do aluno, medidas, configurações, descrições de planos, notas e arquivos legados são cifrados na proposta AES-256-GCM. Valores/relacionamentos financeiros ficam consultáveis por IDs aleatórios; o Worker poderá descriptografar PII em requisições autorizadas. Isso reduz a confidencialidade em relação ao cofre ponta a ponta e **exige aprovação expressa antes de produção**. `APP_DATA_KEY` é segredo do Worker, nunca D1/Git. Há keyring com escrita por versão e rota owner de re-cifragem paginada para PII, avaliações, settings, descrição, notas, reversões e arquivo/findings; triggers permitem somente troca do ciphertext em pagamentos/estornos, nunca campos financeiros. Chaves antigas precisam ficar disponíveis até `remaining=0`. Backup externo/recuperação de chave, teste de perda e cerimônia de troca continuam pendentes; esse mecanismo não torna pronta a gestão operacional de chaves.

Verificador de senha: PBKDF2-SHA-256 com 600.000 iterações, challenge nonce de uso único e HMAC proof; senha bruta não deve trafegar ao Worker. Isso exige validação de runtime/UX e prova de compatibilidade antes de produção. A proteção contra tentativa offline continua condicionada à segurança do verificador e ao custo do KDF.

Financeiro usa centavos inteiros, registros de pagamento append-only, idempotency keys e snapshot de preço/período/quantidade em matrícula. O endpoint de resumo calcula recebimentos líquidos no fuso de São Paulo e só classifica saldo de cobranças explicitamente registradas; vencimento antigo sem cobrança não vira dívida. Alterar vencimento não cria pagamento. Estornos são novos registros; receitas líquidas usam a view. Um estorno reabre saldo de cobrança quando há alocação correspondente; para quitar de novo, registra-se um novo pagamento — não se reaproveita o recebimento já estornado. As restrições do banco limitam alocação e estorno ao valor líquido disponível.

## Validação local concluída

- Python + SQLite local, sem dados reais: `python3 -m unittest -v` — **14 testes aprovados** para FKs, centavos, unicidade, imutabilidade, concorrência financeira, zero geração de dívida na migração, preservação de campos sem correspondência/metadados, findings para situação cadastral ambígua, importação sintética transacional e idempotente, cifragem/restauração e round-trip de backup.
- **20 cenários de integração da API** executam o Worker diretamente num harness local com SQLite transacional: bootstrap/login challenge, import D1 cifrado + replay/rejeição bloqueante, leitura privada bloqueada, CRUD cifrado e filtros, concorrência otimista, avaliações, rotação multi-chave, snapshot de plano, cobrança/recebimento e painel, concorrência/idempotência e estornos alocados, controle de administradores/redefinição/revogação, expiração de sessão e rate limit.
- CI do Bloco 2 no run [46716508014](https://github.com/liderancaindigofabio-lab/aroeiragfitness/actions/runs/46716508014) passou no commit `fa2ce5c0…`: 14 testes Python, contrato da UI, 20 cenários da API, schema Wrangler/D1 local e Miniflare. Runtime incluiu renovação e preservação do snapshot antigo; Miniflare cobre um subset representativo.
- A UI foi validada por sintaxe e checks de contrato (rotas, CSP, responsividade declarada e bloqueio da API legacy), não por navegação visual autenticada em desktop/celular. Rotação, ciclo de admins e settings foram testados em harness SQLite, não no Miniflare. Nenhum teste usou produção, credenciais reais ou deploy.
- O teste de runtime usa D1 local efêmero com fixtures sintéticas; não é homologação na conta real nem valida quotas/cobrança da Cloudflare.

Não foi executado D1 remoto, benchmark real, teste biométrico/financeiro real, navegador final nem deploy.

## Migração e backup — não prontos para corte

- A ferramenta exige backup cifrado explícito, senha lida interativamente e chave de aplicação somente no ambiente privado. O relatório traz contagens, digest e achados sem nomes. Dados sem correspondência são mantidos no arquivo legado cifrado.
- Pagamentos sem data/valor válido e IDs duplicados geram finding; os suspeitos não são descartados nem corrigidos automaticamente.
- O importador D1 aplica bundle cifrado em Miniflare, recusa findings bloqueantes, verifica manifest de IDs/contagens/totais antes do commit e testa reexecução idempotente. Findings de revisão ficam sinalizados; ninguém deve tratá-los como aprovados automaticamente.
- `backup.py` passou round-trip sintético cifrado e integridade SQLite local. Não há export real D1, backup independente do banco real nem restauração de produção comprovados.
- A migração definitiva permanece bloqueada até backup real/independente, teste de restauração isolado, Analytics/plano, autorização de uso de cópia real, importador e comparação integral. Rollback exige reconciliar operações novas; copiar de volta o cofre antigo não inclui gravações posteriores.

## Trabalho ainda necessário antes de entrega operacional

1. Fazer o frontend responsivo novo e integrar cada tela/ação aos endpoints reais; não foi iniciada nesta branch. O frontend atual segue no modelo de cofre e não deve ser apontado para esta API.
2. Runtime local Worker/Miniflare e schema Wrangler/D1 passaram; medir CPU/latência/limites em ambiente alvo e validar todas as rotas/fluxos administrativos, pois Miniflare cobriu apenas subset representativo.
3. Revisão criptográfica independente, cópia de recuperação custodiada e teste formal de perda/restauro ainda pendentes. A rotação versionada existe no draft e passou no harness SQLite, mas falta ensaio da rotação completa em runtime D1 e confirmação de backup independente. Aprovação expressa do modelo de confiança continua obrigatória.
4. Cadastro/redefinição de gestor, RBAC owner/manager, sessões, revogação e limite de tentativas por IP estão implementados/testados. MFA e rate limit distribuído resistente a IP spoofing/variação de edge permanecem pendentes; revisar CORS/domínios e permissões finais.
5. Import D1 passa bundle sintético no Miniflare. Falta cópia real cifrada autorizada para ensaio D1 isolado, revisão e aprovação de findings, e contagens reais sem PII antes de qualquer corte.
6. Confirmar plano e quotas reais (Billing/Analytics); não houve confirmação de conta Free, consumo de Worker/D1 ou outros serviços potencialmente faturáveis. Sem upgrade/cartão.
7. Criar export independente real, backup cifrado com revisão/data/counts, testar restauração isolada e plano de rollback com reconciliação de escrita pós-corte; scripts atuais só foram testados com SQL sintético.
8. Verificar sincronização de todos os aparelhos administrativos antes da fotografia real. O backend só mostra o cofre sincronizado, não caches locais desconectados.
9. Homologar experiência mobile/desktop e fluxos de aluno, matrícula/planos, cobranças, pagamentos, avaliações, backup e auditoria; teste visual autenticado ainda não existe.
10. Fazer corte em janela controlada somente após todos os gates, backup independente validado, reconciliação integral, runtime/CI verde e nova autorização expressa. Manter original somente leitura e plano de retorno conciliável.
