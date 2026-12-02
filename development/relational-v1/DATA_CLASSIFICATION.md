# Classificação e proteção proposta (ainda não aprovada para produção)

| Campo/conjunto | Uso necessário | Armazenamento proposto | Consultável pela API/D1? |
|---|---|---|---|
| UUIDs aleatórios, row version, timestamps técnicos | Relacionamentos, concorrência, auditoria | Em claro, aleatórios e sem semântica pessoal | Sim |
| Nome, e-mail, telefone | Identificar contato com aluno | AES-256-GCM, por registro, AAD ligado ao ID; sem índice por texto | Só após descriptografia no Worker autorizado |
| Avaliações físicas, medidas, notas | Histórico físico | AES-256-GCM em payload próprio; access control estrito | Só após descriptografia no Worker autorizado |
| Senha administrativa | Autenticação | PBKDF2-SHA-256 no navegador; verificador via HTTPS sem cache; senha bruta apenas na migração legada de uma vez | Hash/verificador PBKDF2; senha nunca armazenada nem registrada |
| Sessões | Autenticação | Token aleatório mostrado uma vez; D1 guarda SHA-256 do token, expiração, revogação | Só metadados de sessão |
| Planos (nome/preço/período) | Catálogo e snapshots de matrícula | Nome e preço em claro no protótipo; preços como INTEGER centavos | Sim; não deve conter dados pessoais |
| Matrícula (aluno/plano/início/vencimento/preço contratado) | Determinar competência e valor combinado | IDs, datas, status e snapshot de preço em claro; relação aluno com ID aleatório | Sim, é necessário para cobrança/relatório |
| Mensalidades/cobranças | Controle de vencimento e saldo | Valor em centavos, competência, data e status em claro | Sim, é necessário para conciliação |
| Pagamentos/estornos | Receita efetivamente recebida e conciliação | Valor, data, método, ids relacionais e chaves de idempotência em claro; notas/motivos cifrados | Sim para ledger e totais. Isso revela dados financeiros associáveis ao aluno via UUID; é dado pessoal/financeiro de risco elevado |
| Configurações que contenham identificadores bancários/chaves Pix/contato privado | Emitir cobrança | AES-256-GCM por configuração | Só após descriptografia pelo Worker autorizado |
| Auditoria | Rastrear ator/ação/tempo | IDs, ação, timestamp e digest criptográfico; sem payload PII ou segredo | Sim, sem nomes/medidas em claro |
| Dados legados sem mapeamento | Não perder informação histórica | Blob individual cifrado em `legacy_records`, digest e caminho do campo | Não, exceto ferramenta autorizada de revisão |
| Segredos operacionais (chave de cifra, bootstrap) | Cifrar/provisionar | Cloudflare Worker Secrets; nunca D1, Git ou logs | Não |

## Consequência de segurança

O cofre atual tem cifra ponta a ponta no navegador: o backend não consegue fazer consultas de domínio sem abrir o conteúdo. No modelo relacional, o Worker descriptografa PII quando atende pedidos autenticados; portanto a confiança se desloca para código, sessão, segredo de aplicação e políticas Cloudflare. Valores e datas financeiras precisam permanecer consultáveis para validar saldo e receita. A associação é feita via UUID aluno, mas ainda assim é dado financeiro pessoal.

A V1 isolada agora aceita chave por versão (`APP_DATA_KEY_Vn`/keyring JSON), escolhe a chave de escrita por `APP_DATA_CURRENT_VERSION` e oferece re-cifragem owner-authenticated em lotes pequenos, com digest/contagens e versões guardadas por ciphertext. Pagamentos e estornos mantêm imutáveis todos os campos financeiros: o trigger permite apenas trocar seu envelope cifrado de notas/motivo. Isso foi codificado, mas não substitui um keyring externo, custódia independente, cópia de recuperação, procedimento de troca e teste de recuperação. **Não remover uma versão antiga enquanto a rota mostrar resíduos, nem antes de verificar uma recuperação independente.** Segredos não vão a chat, log, Git ou D1.

## Revisão de segurança do rascunho (não é auditoria independente)

- AES-256-GCM por registro tem IV aleatório de 96 bits e AAD que liga o ciphertext ao ID da entidade; o ID/versão não cifra relações, valores e datas do ledger. Repetir nonce com a mesma chave seria crítico; geração usa `crypto.getRandomValues` e a rotação não altera dados financeiros.
- O Worker pode descriptografar PII: comprometimento de sessão, Worker, segredo de chave ou permissão Cloudflare pode revelar os registros consultados. Isso não equivale ao cofre ponta a ponta atual. A decisão e o risco residual precisam de aprovação antes de qualquer migração real.
- O challenge/HMAC vulnerável foi removido. PBKDF2-SHA-256 (600.000 iterações) é derivado no navegador; salt/verificador trafegam somente sob HTTPS e o Worker compara o resultado armazenado sem executar KDF. Só a migração da conta legada envia a senha em texto por HTTPS, uma vez, para validação em memória; depois disso o login envia apenas o verificador. Limites online são por conta/IP, sem MFA nem limite global/distribuído.
- O código isolado passou a produzir `before_digest`/`after_digest` e digest de requisição com HMAC-SHA-256 e segredo `AUDIT_HMAC_KEY` separado; exige chave aleatória >=32 bytes, não pode ser armazenada no D1/log/Git e precisa de custódia/recuperação independente. Dados de hashes legados sem chave permanecem sem anonimização; integração real requer revisão de compatibilidade e do ciclo de vida dessa chave.
- CORS é allowlist do origin de configuração, sessão é token aleatório com hash, limites de tempo e revogação; isso não comprova rate limit, RBAC ou isolamento entre tenants sem testes de runtime e revisão de cada rota.
- Rotação só fica recuperável se as versões antiga/nova e o segredo de auditoria estiverem guardados em mecanismo independente com acesso mínimo. Não existe ainda fluxo de recuperação pós-perda aprovado nem backup de produção cifrado de ponta a ponta verificado.

O protocolo challenge/HMAC foi removido. O navegador deriva PBKDF2-SHA-256 com salt individual; verificador é enviado por HTTPS sem cache e comparado pelo Worker. A senha bruta só é enviada em HTTPS durante o primeiro login de transição, validada contra o hash legado em memória e nunca armazenada/registrada; os segredos legados são removidos depois. Tentativas online têm limites por conta e IP. MFA e revisão independente são camadas adicionais ainda pendentes.
