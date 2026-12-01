# Runbook de backup/recuperação — draft operacional

**Não executar contra produção sem autorização específica.** Este runbook separa o backup D1 dos segredos da aplicação; o SQL e a chave de cifragem da aplicação nunca são armazenados juntos no Git.

## Componentes implementados e validação

- `backup.py` cifra export SQL completo com scrypt (N=16.384, r=8, p=1) + AES-256-GCM; solicita uma senha de backup de pelo menos 20 caracteres sem a exibir no terminal. A senha deve ser guardada separadamente em cofre físico/digital do proprietário.
- O envelope autenticado inclui SHA-256, fingerprint do esquema, versão, contagem de todas as tabelas, verificação SQLite e somas em centavos de cobranças, pagamentos, estornos, alocações, alocações estornadas e líquidos. Ao verificar/restaurar, os metadados são recalculados e comparados; `foreign_key_check` deve retornar zero violações.
- `d1-recovery.js` e `recovery-tests.js` exercitam snapshot de todas as tabelas do esquema via binding D1/Miniflare, envelope cifrado, recuperação em outro D1 vazio, comparação integral de linhas/relacionamentos e totais, legibilidade da PII cifrada com a chave original mantida separada, rejeição de arquivo adulterado/senha incorreta e recusa de alvo preenchido. Restore revoga sessões antigas e limpa challenges/limites de autenticação efêmeros.
- O teste simula escrita financeira posterior à primeira cópia, cria nova cópia cifrada e restaura essa cópia em outro D1; o movimento pós-corte e sua idempotency key permanecem. Isto prova a restauração sintética e retenção do ledger, não uma migração real nem cutover de produção.

## Exportação nativa Cloudflare D1 (proprietário; quando autorizada)

A documentação do Wrangler oferece `d1 export <NAME> --remote --output <OUTPUT>` para exportar schema e dados. A exportação pode bloquear requisições ao D1 enquanto executa. Escolha uma janela de manutenção e confira duas vezes conta, banco, caminho do arquivo e `--config`; **não use o `wrangler.toml` deste scaffold**, que tem UUID local fictício. Mantenha o SQL temporário num diretório cifrado fora do repositório e com acesso restrito.

Exemplo esquemático no terminal seguro do titular, usando seu config oficial já autenticado (o nome do banco e o config são dados locais do titular):

```sh
npx wrangler d1 export <NOME_DO_BANCO_CONFIRMADO> --remote --output /caminho-privado/aroeira-export.sql --config /caminho-privado/wrangler.toml
python3 backup.py create /caminho-privado/aroeira-export.sql /caminho-privado/aroeira-export.agfb
python3 backup.py verify /caminho-privado/aroeira-export.agfb
```

O CLI pedirá a mesma senha de backup duas vezes para criar; na verificação, pedirá a senha sem imprimi-la. Guarde o arquivo `.agfb` e a senha em locais separados, teste a leitura antes de apagar o SQL temporário e elimine o plaintext usando política segura do sistema. Não copiar arquivo real para chat, GitHub, issue, logs ou este workspace.

## Recuperação

1. Verifique arquivo e senha: `python3 backup.py verify /caminho-privado/aroeira-export.agfb`. Compare `record_counts`, `financial_totals_cents`, fingerprint do esquema e `foreign_key_violations=0` com a folha de controle do backup.
2. Descifre **somente** num volume cifrado e isolado: `python3 backup.py restore /caminho-privado/aroeira-export.agfb /caminho-privado/aroeira-restore.sql`. Isso produz plaintext; restrinja permissões e remova-o após o ensaio.
3. Restaure primeiro num D1 de teste separado, com schema compatível, seguindo as regras atuais da Cloudflare para importar SQL (inclusive remover `BEGIN TRANSACTION`/`COMMIT` se existirem). Nunca direcione o `execute --remote` ao nome do banco produtivo por conveniência.
4. Rode `integrity_check`, `foreign_key_check`, contagens e totais financeiros, confira leitura da API cifrada com os segredos corretos em ambiente isolado e execute os testes autenticados. No candidato, um restore real D1 ainda não foi realizado; o ensaio aprovado é Miniflare/D1 sintético.
5. Para recuperação com registros mais recentes que a fotografia original, tire e valide um snapshot posterior ou reconcilie cada movimento posterior com chaves de idempotência e evidências antes de desfazer/cortar. Nunca substitua a base nova pela antiga sem ledger e reconciliação; movimentos podem perder-se.

## Segredos criptográficos

O SQL/export guarda os campos de PII cifrados, mas **não contém** `APP_DATA_KEY`/keyring, `AUDIT_HMAC_KEY`, segredo bootstrap nem tokens. O proprietário deve manter, sob sua própria custódia fora do D1, Git e backup de dados, cada versão necessária dessas chaves com controle de acesso e cópia de recuperação. O teste sintético comprovou que a chave original permite leitura do dado recuperado; não comprovou custódia real, processo de escrow/recuperação nem perda/rotação em produção. Como segredo já configurado no Worker não pode ser relido para este runbook, não conte com recuperar o valor posteriormente pelo painel. Antes de liberar dados reais, provisionar keyring em cofre seguro do titular, testar restauração com cópia controlada e confirmar que a mesma versão de cada chave está disponível.

## Limites atuais

- Runbook e CLI ainda são procedimentos controlados pelo proprietário, não backup agendado nem restore one-click.
- O teste `d1-recovery.js` limita snapshot em memória a 8 MiB e aceita apenas banco de destino vazio e com schema correspondente. Em falha a meio de batches, descarte/recrie o D1 sintético vazio e repita; não reusar parcialmente preenchido.
- Não há exportação real, D1 de recuperação remoto, credenciais persistidas ou ação produtiva nesta branch. O plano Free/cotas ainda precisa confirmação pelo titular.

Referências: [Cloudflare D1 export/import](https://developers.cloudflare.com/d1/best-practices/import-export-data/) · [Wrangler D1 export/execute](https://developers.cloudflare.com/workers/wrangler/commands/d1/).
