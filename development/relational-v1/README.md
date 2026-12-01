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

- `schema.sql` — esquema relacional, FKs, índices, unicidade, imutabilidade financeira/auditoria e views financeiras. Snapshots de matrícula incluem nome, preço, período e quantidade; planos guardam vigência sem reprecificar vínculos existentes.
- `worker.js` — rascunho da API privada para auth, alunos, planos, matrículas, cobranças, pagamentos, estornos, alocações, avaliações, configurações e administradores. Exige APP_DATA_KEY, bootstrap secret, binding D1 e origin local. Provisionamento do primeiro owner usa state singleton e batch transacional; sessões têm expiração absoluta em 8h e expiram após 30 min sem atividade, com atualização de atividade limitada a uma escrita por 5 min. Não foi executado num runtime Cloudflare Workers nesta entrega.
- `auth-client.js` — derivação PBKDF2 no cliente, prova HMAC de desafio único e provisionamento inicial.
- `legacy_migration.py` / `migration_tool.py` — decriptação do formato v1 a partir de backup explicitamente fornecido, normalização e bundle cifrado. Preserva a data legada de pagamento sem inventar hora, e preserva campos/metadados não mapeados. Indicadores cadastrais ou de matrícula ambíguos geram findings; data vencida não cria dívida nem define status cadastral. Planos com preço/nome desconhecido ficam desativados e sinalizados.
- `import_bundle.py` — importador transacional e idempotente para ensaio em SQLite local já preparado; valida envelope, referências, FKs, contagens e soma financeira, cifra PII/avaliações/arquivos legados/findings e cria relatório sem PII. Não cria cobranças retroativas. **Somente SQLite local; conexão/importação D1 e validação de restore remoto continuam pendentes.**
- `backup.py` — criptografa export SQL como envelope versionado scrypt + AES-GCM; autentica data, SHA-256, versão/marca de esquema, contagens de tabelas e integridade SQLite. Lê envelope v1 e grava v2. Valida antes de produzir arquivo SQL local; não restaura automaticamente no D1 nem prova backup atual da produção.
- `test_relational.py` — testes sintéticos em SQLite local.

## Modelo de dados

A classificação de campos, a diferença de confidencialidade em relação ao cofre e o risco específico de autenticação estão descritos em `DATA_CLASSIFICATION.md`. Ela é uma proposta para revisar antes de corte, não decisão de liberar PII em claro.

Tabelas: `admins`, `admin_bootstrap_state`, `admin_sessions`, `auth_challenges`, `auth_rate_limits`, `students`, `plans`, `memberships`, `monthly_charges`, `payments`, `payment_allocations`, `payment_reversals`, `payment_allocation_reversals`, `physical_assessments`, `settings`, `audit_log`, `schema_migrations`, `migration_runs`, `legacy_records`, `migration_findings`. Views: `v_payment_net_received`, `v_monthly_charge_balance`. Estorno de pagamento pode ser alocado a estornos de cobranças, para que saldo e status da mensalidade reabram sem apagar a transação original.

Dados pessoais do aluno, medidas, configurações, descrições de planos, notas e arquivos legados são cifrados na proposta AES-256-GCM. Valores/relacionamentos financeiros ficam consultáveis por IDs aleatórios; o Worker poderá descriptografar PII em requisições autorizadas. Isso reduz a confidencialidade em relação ao cofre ponta a ponta e **exige aprovação expressa antes de produção**. `APP_DATA_KEY` é segredo do Worker, nunca D1/Git. Há versão de ciphertext, mas keyring, cópia de recuperação, rotação online/offline e testes de troca/perda ainda estão pendentes; não declarar a gestão de chaves pronta.

Verificador de senha: PBKDF2-SHA-256 com 600.000 iterações, challenge nonce de uso único e HMAC proof; senha bruta não deve trafegar ao Worker. Isso exige validação de runtime/UX e prova de compatibilidade antes de produção. A proteção contra tentativa offline continua condicionada à segurança do verificador e ao custo do KDF.

Financeiro usa centavos inteiros, registros de pagamento append-only, idempotency keys e snapshot de preço/período/quantidade em matrícula. O endpoint de resumo calcula recebimentos líquidos no fuso de São Paulo e só classifica saldo de cobranças explicitamente registradas; vencimento antigo sem cobrança não vira dívida. Alterar vencimento não cria pagamento. Estornos são novos registros; receitas líquidas usam a view. Um estorno reabre saldo de cobrança quando há alocação correspondente; para quitar de novo, registra-se um novo pagamento — não se reaproveita o recebimento já estornado. As restrições do banco limitam alocação e estorno ao valor líquido disponível.

## Validação local concluída

- Python + SQLite local, sem dados reais: `python3 -m unittest -v` — **13 testes aprovados** para FKs, centavos, unicidade, imutabilidade, concorrência financeira, zero geração de dívida na migração, preservação de campos sem correspondência/metadados, findings para situação cadastral ambígua, importação sintética transacional e idempotente, cifragem/restauração e round-trip de backup.
- **13 cenários de integração da API** executam o Worker diretamente num harness local com SQLite transacional: bootstrap único, desafio/HMAC, leitura privada bloqueada, cadastro/lista filtrada cifrados, concorrência otimista, avaliações e notas cifradas, plano vigente com snapshots, cobranças/pagamentos filtrados, resumo financeiro só de cobranças explícitas, recibo atômico, idempotência/estorno, rejeição de sobrealocação, expiração por inatividade e logout.
- Isso valida os fluxos do Worker sobre o contrato SQLite local; **não substitui execução no runtime Cloudflare Workers/D1**. Wrangler/Miniflare e integração remota não foram executados.
- CI do código de implementação `1caf7640…` passou no run 46699321425; atualização documental `0679f7e5…` também passou no run 46699559024. As verificações incluem sintaxe Worker/cliente, 13 testes Python e 13 cenários API no adapter SQLite local.

Não foi executado D1 remoto, benchmark real, teste biométrico/financeiro real, navegador final nem deploy.

## Migração e backup — não prontos para corte

- A ferramenta exige backup cifrado explícito, senha lida interativamente e chave de aplicação somente no ambiente privado. O relatório traz contagens, digest e achados sem nomes. Dados sem correspondência são mantidos no arquivo legado cifrado.
- Pagamentos sem data/valor válido e IDs duplicados geram finding; os suspeitos não são descartados nem corrigidos automaticamente.
- A ferramenta local importa bundles cifrados, atomicamente e idempotente, em SQLite isolado e testa reexecução/PII cifrada/contagens/soma; **adaptador e importação no D1 ainda não estão implementados nem validados**.
- `backup.py` passou round-trip sintético cifrado e integridade SQLite local. Não há export real D1, backup independente do banco real nem restauração de produção comprovados.
- A migração definitiva permanece bloqueada até backup real/independente, teste de restauração isolado, Analytics/plano, autorização de uso de cópia real, importador e comparação integral. Rollback exige reconciliar operações novas; copiar de volta o cofre antigo não inclui gravações posteriores.

## Trabalho ainda necessário antes de entrega operacional

1. Fazer o frontend responsivo novo e integrar cada tela/ação aos endpoints reais; não foi iniciada nesta branch. O frontend atual segue no modelo de cofre e não deve ser apontado para esta API.
2. Executar Worker em Wrangler/Miniflare ou compatibilidade D1 local, medir CPU/latência/limites e homologar cada rota no runtime-alvo; o harness SQLite não prova isso.
3. Fazer revisão criptográfica independente; completar keyring, geração/armazenamento/versionamento/rotação/recuperação e teste de descriptografia após troca de chave. Obter aprovação expressa da mudança de confiança do cofre antes de produção.
4. Completar autenticação administrativa: gerenciamento seguro de senha e recuperação, autorização por papel em todas as rotas, revogação administrativa e proteção de força bruta. Revisar 2FA, permissões Cloudflare/GitHub e CORS/domínios no ambiente final.
5. Implementar adaptador/importador idempotente para D1 isolado; importador atual só escreve SQLite local. Validar pelo digest, IDs e valores sem corrigir automaticamente findings históricos.
6. Confirmar plano e quotas reais (Billing/Analytics); não houve confirmação de conta Free, consumo de Worker/D1 ou outros serviços potencialmente faturáveis. Sem upgrade/cartão.
7. Criar export independente real, backup cifrado com revisão/data/counts, testar restauração isolada e plano de rollback com reconciliação de escrita pós-corte; scripts atuais só foram testados com SQL sintético.
8. Verificar sincronização de todos os aparelhos administrativos antes da fotografia real. O backend só mostra o cofre sincronizado, não caches locais desconectados.
9. Homologar experiência mobile/desktop e fluxos de aluno, matrícula/planos, cobranças, pagamentos, avaliações, backup e auditoria; teste visual autenticado ainda não existe.
10. Fazer corte em janela controlada somente após todos os gates, backup independente validado, reconciliação integral, runtime/CI verde e nova autorização expressa. Manter original somente leitura e plano de retorno conciliável.
