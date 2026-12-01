# Aroeira G Fitness — fundação relacional isolada (draft)

**Este diretório é desenvolvimento isolado. Não está publicado, não foi implantado como Worker e não tem binding a um D1 remoto.** O arquivo `wrangler.toml` tem `workers_dev = false` e UUID fictício apenas para uso local. Não execute `wrangler deploy`, `wrangler d1 execute --remote` ou `wrangler d1 migrations apply` com este diretório.

## Estado e guardrails

- Produção atual continua sendo o Worker publicado e o D1 `aroeira-gfitness-data`; nenhum dado/esquema de produção foi modificado.
- O portal do aluno continua desligado; não há endpoint público de consulta de alunos.
- O branch público contém somente código de fundação, esquema sintético e documentação; não incluir backup, export SQL, `.dev.vars`, chaves ou dados de alunos.
- Não foi criado outro Worker ou D1 remoto. A criação de recursos remotos fica suspensa até ser comprovado o plano/limite da conta e autorizado o custo zero para esses recursos.
- Não foi recuperado nem descriptografado cofre real. Não há acesso aos caches locais de outros aparelhos nem evidência de que todos os dispositivos sincronizaram.
- O acesso de Cloudflare disponível mostra duas bases D1, sem subscriptions pagas retornadas; o endpoint de billing falhou e a permissão Analytics não está disponível. **O plano Free e o faturamento não foram comprovados; não declarar custo zero como confirmado.**
- Última leitura somente de metadados do cofre produtivo nesta execução: revisão 63, `updated_at` 2026-11-24 17:55:58 UTC, tamanho aproximado do registro 48,7 KB. Isso não prova que não existam edições pendentes em aparelhos fora de sincronia; nenhum dado pessoal do cofre foi baixado.

## Arquivos

- `schema.sql` — esquema relacional, FKs, índices, unicidade, imutabilidade de pagamentos/reversões/auditoria e views financeiras.
- `worker.js` — rascunho da API privada para auth, alunos, planos, matrículas, cobranças, pagamentos, estornos, alocações, avaliações, configurações e administradores. Exige APP_DATA_KEY, bootstrap secret, binding D1 e origin local. Provisionamento do primeiro owner usa state singleton e batch transacional; sessões têm expiração absoluta em 8h e expiram após 30 min sem atividade, com atualização de atividade limitada a uma escrita por 5 min. Não foi executado num runtime Cloudflare Workers nesta entrega.
- `auth-client.js` — derivação PBKDF2 no cliente, prova HMAC de desafio único e provisionamento inicial.
- `legacy_migration.py` / `migration_tool.py` — decriptação do formato v1 somente a partir de arquivo que a pessoa operadora forneça, normalização determinística e pacote de migração integralmente cifrado. Não escreve no D1 nem altera cofre.
- `backup.py` — criptografa e valida um export SQL em arquivo independente usando scrypt + AES-GCM; restaura para SQL local validado, não para a produção.
- `test_relational.py` — testes sintéticos em SQLite local.

## Modelo de dados

A classificação de campos, a diferença de confidencialidade em relação ao cofre e o risco específico de autenticação estão descritos em `DATA_CLASSIFICATION.md`. Ela é uma proposta para revisar antes de corte, não decisão de liberar PII em claro.

Tabelas: `admins`, `admin_bootstrap_state`, `admin_sessions`, `auth_challenges`, `auth_rate_limits`, `students`, `plans`, `memberships`, `monthly_charges`, `payments`, `payment_allocations`, `payment_reversals`, `payment_allocation_reversals`, `physical_assessments`, `settings`, `audit_log`, `schema_migrations`, `migration_runs`, `legacy_records`, `migration_findings`. Views: `v_payment_net_received`, `v_monthly_charge_balance`. Estorno de pagamento pode ser alocado a estornos de cobranças, para que saldo e status da mensalidade reabram sem apagar a transação original.

Dados pessoais do aluno, medidas de avaliação, configurações e anotações são cifrados pela aplicação com AES-256-GCM. Valores financeiros e referências operacionais ficam consultáveis no D1; o servidor passa a ter capacidade de descriptografar campos pessoais ao processá-los. Isso é uma redução relativa à cifra ponta a ponta do cofre atual e **não pode ser ativado em produção sem aprovação separada**. `APP_DATA_KEY` tem de ser segredo do Worker, não está no banco nem no Git; existe versionamento de envelope/ciphertext, mas rotação e recuperação da chave ainda precisam de procedimento formal.

Verificador de senha: PBKDF2-SHA-256 com 600.000 iterações, challenge nonce de uso único e HMAC proof; senha bruta não deve trafegar ao Worker. Isso exige validação de runtime/UX e prova de compatibilidade antes de produção. A proteção contra tentativa offline continua condicionada à segurança do verificador e ao custo do KDF.

Financeiro usa centavos inteiros, registros de pagamento append-only, idempotency keys e snapshot de preço/periodicidade em matrícula. Alterar vencimento não cria pagamento. Estornos são novos registros; receitas líquidas usam a view. Um estorno reabre saldo de cobrança quando há alocação correspondente; para quitar de novo, registra-se um novo pagamento — não se reaproveita o recebimento já estornado. As restrições do banco limitam alocação e estorno ao valor líquido disponível.

## Validação local concluída

- Python + SQLite local, sem dados reais: `python3 -m unittest -v` — **13 testes aprovados** para FKs, centavos, unicidade, imutabilidade, não gerar pagamento ao alterar vencimento, alocação acima do limite, estorno limitado com reabertura do saldo, atomicidade transacional local, preservação de campos legados, IDs estáveis e backup/migração sintéticos cifrados e recuperados.
- **11 cenários de integração da API** executam o Worker diretamente num harness local com SQLite transacional: bootstrap único, autenticação por desafio, leitura privada bloqueada, cadastro/edição cifrados e lista por status, concorrência otimista, plano/matrícula/cobrança idempotentes e cobranças filtradas por aluno, pagamentos filtrados por aluno, estorno/reabertura de saldo com novo pagamento, rejeição de sobrealocação, expiração por 30 minutos de inatividade e logout.
- Isso valida os fluxos do Worker sobre o contrato SQLite local; **não substitui execução no runtime Cloudflare Workers/D1**. Wrangler/Miniflare e integração remota não foram executados.
- CI da revisão-base `f87c1bac…` passou (run 46693225613). Esta revisão acrescenta expiração por inatividade de sessão; requer uma nova execução CI antes de ser considerada validada.

Não foi executado D1 remoto, benchmark real, teste biométrico/financeiro real, navegador final nem deploy.

## Migração e backup — não prontos para corte

- A ferramenta exige backup cifrado explícito, senha lida interativamente e chave de aplicação somente no ambiente privado. O relatório traz contagens, digest e achados sem nomes. Dados sem correspondência são mantidos no arquivo legado cifrado.
- Pagamentos sem data/valor válido e IDs duplicados geram finding; os suspeitos não são descartados nem corrigidos automaticamente.
- A ferramenta de estágio produz um bundle cifrado; **o importador idempotente para tabelas D1 ainda não está implementado**.
- `backup.py` passou round-trip sintético cifrado e integridade SQLite local. Não há export real D1, backup independente do banco real nem restauração de produção comprovados.
- A migração definitiva permanece bloqueada até backup real/independente, teste de restauração isolado, Analytics/plano, autorização de uso de cópia real, importador e comparação integral. Rollback exige reconciliar operações novas; copiar de volta o cofre antigo não inclui gravações posteriores.

## Próximos bloqueios antes de produção

1. Confirmar plano e métricas D1/Workers no Cloudflare com permissão Analytics/Billing; sem upgrade/cartão.
2. Obter cópia recente do cofre e verificar revisão/fingerprint; mudanças pendentes em aparelhos desconectados não são observáveis pelo servidor.
3. Fechar classificação campo a campo e chave/rotação/recuperação de AES-GCM.
4. Executar o Worker em Wrangler/Miniflare contra SQLite local e testar contrato de cada endpoint; corrigir erros restantes.
5. Implementar bootstrap seguro, rate limit, CRUD/validação completas, reconciliação de alocações/estornos e trilha auditável.
6. Construir importador idempotente de bundle cifrado e relatório de contagem/digest sem PII.
7. Gerar backup real cifrado independente, restaurá-lo em D1 isolado e documentar rollback conciliando gravações pós-corte.
8. Rodar CI e revisão de segurança. Só então pedir autorização separada para corte; a ordem atual não autoriza corte em produção.
