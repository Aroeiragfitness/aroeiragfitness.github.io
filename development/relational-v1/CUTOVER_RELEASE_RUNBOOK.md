# Aroeira G Fitness — procedimento de migração, recuperação e publicação

**Candidata isolada:** branch `relational-foundation-v1`; nenhum comando deste procedimento autoriza mudança de produção. Executar somente quando os gates abaixo tiverem sido aprovados pelo titular. Infra prevista exclusivamente: GitHub Pages, Cloudflare Workers e D1; não adicionar serviço pago.

## 0. Gates antes de abrir janela

- [ ] Candidato commit exato identificado, revisado e com workflow consolidado verde: `static-ui`, `backend`, `security-audit`, `recovery`, `authenticated-e2e` e `acceptance`, todos no mesmo SHA. Guardar links/run, logs e artefatos.
- [ ] Proprietário conferiu Cloudflare **Manage Account → Billing → Subscriptions** e **Billing → Billable Usage** para o período/custos e limites aplicáveis. O scaffold declara D1 local; isso não confirma plano Free nem a elegibilidade/cotas da conta real.
- [ ] Nome, UUID, conta e configurações reais de Worker/D1 conferidos pelo titular na interface. Configuração local `wrangler.toml` usa um UUID placeholder; nunca copiá-la como destino remoto.
- [ ] Confirmado que os aparelhos/fontes usados pela academia sincronizaram com o sistema atual. Se algum terminal/dispositivo estiver desconectado ou com fila pendente, **parar**; o backend não enxerga toda a fila offline.
- [ ] Proprietário aprovou por escrito o modelo criptográfico, a custódia/recuperação de cada chave e a mudança de tratamento de dados, se houver. A nova API cifra campos no Worker (capacidade de descriptografar fica no limite de confiança do Worker); não equivale automaticamente ao cofre original ponta a ponta. Sem aprovação expressa, não migrar PII.
- [ ] Titular mantém separadamente, em cofre de segredos, cópias testadas das versões de `APP_DATA_KEY`/keyring, `AUDIT_HMAC_KEY` e demais segredos necessários. Nunca juntar chave ao backup, commit, log ou chat. A API de Cloudflare não permite obter novamente um secret previamente definido; se não há valor disponível e uma cópia segura confiável, parar e não rotacionar nem migrar.
- [ ] Janela de manutenção, responsável, ponto de comunicação e condição de abort definidos. Exportação nativa D1 pode bloquear requisições enquanto executa; avisar equipe e suspender writes operacionais durante snapshot/corte.
- [ ] Export, restauração e reconciliação ensaiados com cópia autorizada em ambiente isolado; erros/finding resolvidos; não se admite backfill presumido. Dados sintéticos não satisfazem este gate real.

## 1. Preservar estado atual e sincronização

1. Registrar SHA/versão do app atual e horário do corte planejado; impedir novos lançamentos durante a janela por procedimento operacional.
2. Confirmar visualmente em cada dispositivo que pendências locais sincronizaram e comparar o último horário/quantidade conhecida com o sistema atual. Não limpar fila nem apagar registros para “alinhar”. Em caso de incerteza, cancelar a janela e investigar separadamente.
3. Fazer export integral do banco atual pelo mecanismo autorizado pelo fornecedor do sistema atual. Preservar também, separadamente, os materiais necessários ao modelo criptográfico original; export SQL do Worker não contém nem recupera a chave antiga do cofre. Guardar artefato bruto cifrado e somente em mídia de acesso restrito.
4. Gerar e guardar cópia independente do D1 pelo Wrangler, na conta/projeto confirmados, conforme referência do fornecedor: `npx wrangler d1 export <NOME_CONFIRMADO> --remote --output <ARQUIVO_PRIVADO> --config <CONFIG_DO_TITULAR>`. O placeholder `<CONFIG_DO_TITULAR>` precisa ser um arquivo local conhecido e autenticado pelo titular; não usar `wrangler.toml` deste scaffold. Não enviar SQL, PII, secrets ou config autenticado para GitHub ou chat.
5. Cifrar a exportação segundo `RECOVERY_RUNBOOK.md`/`backup.py`, validar senha/tag, hash, esquema, contagens, `integrity_check`, `foreign_key_check` e totais em centavos. Guardar backup e senha de backup em cofres/localidades distintas, com responsáveis definidos. Preservar o bruto original necessário à cadeia de evidência.
6. Assinar a folha de controle interna do backup com horário/fuso, banco/conta, SHA-256 do artefato cifrado, fingerprint de schema, quantidades por entidade, totais brutos/líquidos e responsável. Não colocar PII na folha.

## 2. Ensaio de migração isolado

1. Provisionar, sob autorização e sem exceder plano gratuito, um destino **não produtivo** isolado já existente ou aprovado pelo titular. Não criar recurso remoto nem contratar plano por este procedimento.
2. Carregar versão de schema e chaves aprovadas por canal seguro fora deste chat. Confirmar que cada ambiente alvo e binding apontam para o D1 isolado correto; negar execução quando a identidade do alvo não for demonstrada.
3. Converter a cópia de origem pelo importador existente. Conferir manifest/digest/findings; identificar alunos, planos, matrículas, cobranças, pagamentos, estornos/alocações, avaliações, settings e históricos. Arquivos desconhecidos devem ser preservados/colocados em findings para revisão, não descartados.
4. Não criar débitos para competências sem cobrança de origem. Preservar IDs/marcações, datas e valores históricos contratados; não reprecificar matrículas antigas; pagamentos/estornos e alocações permanecem append-only e reconciliáveis. Não alterar dados financeiros para fazer os totais “baterem”.
5. Comparar, por grupo, contagem esperada/real, relações e somas brutas, estornos e líquidos. Verificar uniqueness/idempotência e efetuar teste repetido do mesmo bundle para provar que retry não duplica dados. Qualquer diferença ou PII inacessível é gate de parada.
6. Fazer cópia cifrada do destino de ensaio; restaurá-la em **um segundo** D1 isolado vazio com schema compatível. Validar tabelas, FKs, totais e leitura das PII usando as chaves aprovadas mantidas separadamente; confirmar que sessões/challenges antigos não reativam. O teste Miniflare cobre sintéticos e não substitui este ensaio da cópia real.
7. Executar E2E autenticado no ensaio, incluindo leituras/CRUD, matrícula/renovação, cobranças/pagamentos/estorno, PIX sem marcar recebimento, avaliações, exportação, PWA e todas as larguras suportadas. Reconciliar e guardar hashes/artefatos sem incluir dados pessoais.

## 3. Corte e publicação — somente após autorização final expressa

1. Solicitar uma única autorização final ao titular somente depois de todos os gates acima, UI/capturas aprovadas e run CI consolidado verde no SHA exato. Esta autorização deve nomear branch/SHA, ambiente, Worker, D1, janela e ação de publicação; não se presume autorização de texto anterior.
2. Sob a janela acordada, parar mutações no sistema atual, repetir confirmação de sincronização e gerar novo backup pré-corte. Validar e cifrar, guardar hashes/contagens/totais; se o snapshot diferir do ensaio, reexecutar import/reconciliação antes do corte.
3. Fazer backup protegido das configs/versões/chaves vigentes e registrar revisão/commit do Worker atual. Nunca registrar valor secreto. Preparar rollback ao artifact/commit anterior e o destino original sem executar retorno ainda.
4. Aplicar migração validada ao D1 pretendido somente com destino e autorização confirmados. Deployar Worker/UI apenas pelo fluxo e domínio GitHub Pages/Cloudflare aprovados, sem publicar preview no lugar de produção inadvertidamente.
5. Verificar health e fluxo autenticado mínimo na API e UI: owner login, permissão manager, leitura real de dados, histórico, resumo/dashboard, escrever uma operação não financeira sintética somente se fixture isolada permitida; não criar pagamento real de teste. Verificar logs sem PII/segredos, métricas e cache. Uma escrita financeira real só ocorre por evento legítimo e após confirmação da API.
6. Reconciliar inventário/totais e registros contra a cópia congelada. Sem correspondência ou com perda de integridade, interromper novas escritas e iniciar decisão de rollback, não corrigir manualmente ledger.
7. Informar titular do resultado, link oficial da página, versão/deploy e evidência de smoke-test. Reabrir operações só após aceite definido pelo titular.

## 4. Rollback sem perder eventos posteriores ao corte

1. **Parar imediatamente novas mutações** e registrar horário T, commit/Worker atual e bookmark/revisão disponível. Não voltar a apontar para backup antigo enquanto o novo sistema recebeu eventos.
2. Preservar uma nova exportação cifrada do estado atual pós-corte, incluindo payments, allocations, reversals, reversals de allocation, audit log e idempotency keys; preservar também eventos de negócio recebidos durante a janela e evidência de confirmação server-side.
3. Comparar ledger pós-corte com o snapshot pré-corte. Classificar mudanças por chave natural/idempotente e UUID original, reconciliar todas; eventos de pagamento não podem ser recriados com novo ID, enviados duplicados ou removidos. Se D1 tem Time Travel disponível/configurado, verificar o bookmark pelo CLI em modo de leitura conforme referência oficial e avaliar com operador; não confiar em disponibilidade não confirmada.
4. Escolher o alvo de retorno e modelo de restauração com o titular. Se uma migração parcialmente aplicada não puder ser revertida sem perda de ledger, manter writes suspensos e escalar para recuperação manual auditada. Não executar rollback destrutivo automático.
5. Restaurar primeiro a cópia em D1 isolado vazio, validar schema/contagens/relationships/somas e reexecutar ledger posterior em ordem, preservando IDs e chaves idempotentes. Se chave/registro não puder ser recuperado ou resposta de API não confirmar evento, parar; não declarar pagamento recebido.
6. Somente depois do restore isolado correto e autorização expressa do titular direcionar o Worker ao alvo restaurado/reversão de release. Revogar sessões capturadas no backup, verificar login novo, health, leitura de histórico, invariantes financeiros e trilha de auditoria. Reconciliar resultado e criar novo backup cifrado.

## 5. Publicação e limites de gratuidade

- GitHub Pages, Cloudflare Workers e D1 são os únicos provedores previstos; não há contratação, cartão, upgrade ou novo serviço autorizados.
- Gratuidade não está comprovada por este runbook. O titular deve confirmar plano/assinaturas, invoices e `Billable Usage` da conta Cloudflare no período, além dos limites oficiais aplicáveis a Worker, Pages e D1. Contagem baixa de requests numa janela não garante custo zero de todos os serviços/meses. Se o painel mostrar plano pago, overage, limite insuficiente ou método de pagamento necessário, não avançar sem decisão explícita; não inserir cartão nem fazer upgrade.

## Lista consolidada de decisões do titular

1. Confirmar sincronização de todos os aparelhos e autorizar exportação real protegida para ensaio isolado.
2. Aprovar ou rejeitar explicitamente o modelo de criptografia/custódia proposto. Se rejeitar, manter o modelo original e parar migração até desenho compatível.
3. Confirmar cópia segura recuperável de todas as chaves necessárias e responsáveis pelo acesso/recuperação, fora da base e do backup de dados.
4. Confirmar conta/planos/cotas/custos Cloudflare sem contratar nada.
5. Aprovar as telas/capturas visuais do candidato depois de validado Chromium.
6. Após todos os checks e reconciliação real, conceder uma autorização única e expressa para o corte/publicação, identificando SHA, janela e ambiente. Até então, tudo fica em staging/branch isolada.

## Melhorias futuras opcionais

- TOTP/passkeys se/quando o titular priorizar MFA; sem introduzir um serviço pago.
- Alertas operacionais e automatização de tarefas após uma V1 estável, desde que usem apenas recursos permitidos e sem cache/replicação de PII.
- Pré-matrícula pública somente na etapa posterior citada pelo titular; portal de aluno e integrações fora do escopo permanecem desativados.
