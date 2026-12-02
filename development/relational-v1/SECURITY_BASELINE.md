# Segurança proporcional — decisão técnica e estado

## Indispensável antes de qualquer dado real/publicação

- Senhas administrativas únicas de alta entropia (mínimo 16 caracteres no cadastro/redefinição); PBKDF2-SHA-256 (600 mil iterações) via Web Crypto no navegador e salt individual. Salt/verificador são enviados somente por HTTPS sem cache; o Worker compara em tempo constante, sem executar KDF ou registrar credenciais. O challenge/HMAC vulnerável foi removido. Na primeira migração da conta legada, a senha viaja somente por HTTPS e é verificada em memória; o browser fornece um novo PBKDF2, então os segredos de transição são removidos. Limites por conta/IP reduzem tentativas online.
- RBAC owner/manager aplicado no Worker, bootstrap de uso único com segredo, CORS allowlist, TLS, não cache de API, sessão bearer aleatória guardada como hash, expiração absoluta de 8h/inatividade de 30 min, logout, revogação e inativação de conta.
- Proteção contra força bruta tanto por IP quanto por identificador de conta normalizado **guardado apenas como hash com pepper**, 8 desafios por janela de 15 minutos. O limite por conta impede distribuir tentativas entre IPs; não é garantia contra corrida/ataques volumétricos na edge. Verificar teste API correspondente antes de aceitar o próximo SHA.
- AES-256-GCM com nonce aleatório para PII/configuração; chaves versionadas fora do banco e dos backups, `AUDIT_HMAC_KEY` separado. Só chave adequada permite abrir os campos após recuperação. Manter secret escrow sob custódia independente do backup de dados, com controle de acesso, cópia segura e teste documentado de recuperação antes de produção.
- D1 com FKs, centavos inteiros, snapshots de plano, ledger append-only, idempotência, reconciliação e backup cifrado testado. Em restore, invalidar sessões e qualquer estado temporário de autenticação antigo. Sem segredo/chave fora do arquivo de dados não há recuperação de PII.

## Recomendado como reforço para uma academia pequena

- MFA TOTP gratuita em app autenticador ou passkey/WebAuthn nativa do dispositivo/browser, sem servidor externo pago. TOTP é mais simples de explicar e implantar; passkeys resistem melhor a phishing, mas exigem registro/recuperação multidevice. Antes de escolher, exigir recuperação sem bypass inseguro, proteção contra replay, códigos de recuperação armazenados com hash e revogação de dispositivos. **Nenhuma MFA está implementada neste draft.** Avaliar como gate de acesso à internet pública e escolher com o proprietário; se não houver MFA no primeiro release, limitar acesso a operador titular, senha longa e mecanismo de acesso controlado.
- Alertas de autenticação e revisão periódica de sessões, teste de rotação/restore por versão de chave e simulação de perda de aparelho.

## Melhorias futuras

- Alertas automatizados e logs de anomalia de edge com retenção mínima; painéis próprios de tentativas, revisão de passkeys multi-device e procedimentos de continuidade anual.
- Teste de carga/abuso distribuído em staging e auditoria de código independente antes de ampliar a exposição. A revisão independente é uma camada distinta; não interrompe testes internos, mas permanece gate recomendado/necessário antes de usar PII real, dada a limitação conhecida do protocolo de autenticação e a diferença para o cofre ponta a ponta.

## Estado observado no draft

Implementados em código e/ou testes de harness: autenticação por senha via HTTPS com verificação PBKDF2, bootstrap one-shot, RBAC, expiração/revogação, allowlist de origin, limites de falha por IP e conta, bloqueio temporário de escritas por variável de ambiente, cifragem/versionamento de chaves e triggers financeiros. Só declare validados se o run do commit incluir `backend` verde. Não implementados: MFA, defesa distribuída além das cotas D1 por IP/conta, custódia real de chaves e revisão externa. Não habilitar dados produtivos com base apenas em testes sintéticos.

A proposta Worker-managed AES-GCM facilita consultas e operação API, mas reduz confidencialidade frente ao cofre ponta a ponta: operadores com controle dos Worker secrets podem abrir os campos. A decisão é do proprietário, após revisão e plano de recuperação; nenhuma troca de modelo criptográfico nem importação real é autorizada por este arquivo.
