# Rotação de chaves — draft isolado, sem execução produtiva

Este procedimento descreve o draft; não é autorização nem procedimento aprovado para o cofre atual. A cifra ponta a ponta do cofre é outra arquitetura. Não copiar dados/chaves de produção para este draft sem aprovação e plano de backup/restauração.

## Segredos e versões

- `APP_DATA_KEY` representa a chave de dados v1 durante compatibilidade inicial. Nova versão deve ser outro segredo Cloudflare, por exemplo `APP_DATA_KEY_V2`, nunca a mesma chave recodificada.
- `APP_DATA_CURRENT_VERSION` controla novas escritas. Manter todas as versões antigas disponíveis para leitura até terminar a re-cifragem e validar restauração.
- `AUDIT_HMAC_KEY` é separado e estável: HMAC de auditoria e digest de idempotência dependem dele. Perder/trocar a chave inviabiliza verificar os digests históricos da mesma forma; não a reutilizar como chave AES.
- `MIGRATION_BUNDLE_KEY` (se definido) só abre o bundle de staging; não é a chave de cifragem dos novos registros. Sem ele, a compatibilidade inicial usa `APP_DATA_KEY`.

## Procedimento planejado para homologação isolada

1. Gerar chaves aleatórias fora do chat; armazená-las no cofre de segredos com acesso mínimo e cópia de recuperação cifrada independente. Nunca colocar valores em `wrangler.toml`, arquivo versionado, issue ou log.
2. Instalar `APP_DATA_KEY_Vn` no ambiente isolado e verificar descriptografia de um backup de teste antes de promover a versão.
3. Configurar `APP_DATA_CURRENT_VERSION=n` para que novas escritas adotem a chave nova; manter versão anterior carregada.
4. Como owner, consultar `GET /api/security/key-rotation`; executar `POST /api/security/key-rotation` em lotes pequenos e repetir até `totalRemaining=0`.
5. Consultar novamente contagens por categoria, ler registros sintéticos via API, verificar integridade e restaurar um backup cifrado em ambiente isolado. Conferir que campos financeiros/pagamentos não mudaram e que apenas ciphertexts foram reescritos.
6. Só após aprovação independente e cópia de recuperação comprovada considerar remover a chave antiga; não há automação de remoção e o draft não apaga nenhum segredo.

## Limites conhecidos

- Este mecanismo de rotação ainda precisa de E2E Miniflare/Cloudflare e testes de falha/paralelismo; concorrência usa compare-and-swap por linha e o batch pode ser repetido.
- É necessário verificar alterações no esquema/Worker antes de cada execução; uma versão de cifra ou AAD desconhecida deve falhar fechada.
- Não existe recovery MFA/escrow do titular, custódia validada, alerta de resíduos, endpoint de backup independente nem rotação do `AUDIT_HMAC_KEY` com cadeia histórica. Isso mantém o modelo bloqueado para produção.
