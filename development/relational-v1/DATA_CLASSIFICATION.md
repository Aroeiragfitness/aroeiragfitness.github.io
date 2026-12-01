# Classificação e proteção proposta (ainda não aprovada para produção)

| Campo/conjunto | Uso necessário | Armazenamento proposto | Consultável pela API/D1? |
|---|---|---|---|
| UUIDs aleatórios, row version, timestamps técnicos | Relacionamentos, concorrência, auditoria | Em claro, aleatórios e sem semântica pessoal | Sim |
| Nome, e-mail, telefone | Identificar contato com aluno | AES-256-GCM, por registro, AAD ligado ao ID; sem índice por texto | Só após descriptografia no Worker autorizado |
| Avaliações físicas, medidas, notas | Histórico físico | AES-256-GCM em payload próprio; access control estrito | Só após descriptografia no Worker autorizado |
| Senha administrativa | Autenticação | Nunca guardar senha; salt + PBKDF2-SHA-256; desafio assinado | Hash/verificador somente |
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

A chave `APP_DATA_KEY` do rascunho é uma chave simétrica global de 256 bits. O campo `encryption_version` versiona o formato, mas **não há rotina completa de rotação/recuperação da chave nesta V1**. Antes de produção devem existir: cópia independente da chave sob controle do titular em mecanismo seguro, chave de backup cifrada em repouso, `key_id` explícito por registro, plano de rotação com recriptografia por lotes e testes de recuperação. Se chave/backup for perdida, os blobs cifrados não serão recuperáveis. Não enviar chaves por chat, log ou export sem cifra.

O protocolo de login do protótipo deriva verificador no navegador e usa HMAC challenge/response para não enviar a senha bruta. Um transcript de desafio/prova permite teste offline de palpites de senha; a PBKDF2 desacelera, mas não elimina isso. Exigir senha administrativa de alta entropia e revisão criptográfica independente; considerar passkeys/OPAQUE antes de produção. Não declarar equivalência com autenticação de senha convencional já validada.
