# Instalação e configuração — Sophos Web Manager

Este guia prepara uma instalação local para os primeiros testes assistidos do Sophos Web Manager. O sistema usa uma API FastAPI, uma interface Next.js e MySQL ou MariaDB.

> Este procedimento prepara um ambiente de desenvolvimento e homologação. Antes de testar operações que gravam configurações, use um firewall de laboratório ou outro appliance autorizado para o teste.

## 1. Requisitos

- Linux com Python 3.11 ou superior e `venv`.
- Node.js 22 e npm.
- MySQL ou MariaDB acessível pelo host da API.
- Acesso de rede do host da API aos firewalls de teste na porta configurada para a Sophos XML API — por padrão, `7777`.
- Credenciais de um operador para a aplicação e credenciais de API individuais para cada firewall cadastrado.

Confira as ferramentas antes de começar:

```bash
python3 --version
node --version
npm --version
```

## 2. Preparar o banco de dados

Se necessário, instale o MariaDB em Ubuntu/Debian:

```bash
sudo apt update
sudo apt install mariadb-server
sudo systemctl enable --now mariadb
systemctl is-active mariadb
```

Em outras distribuições, instale e inicie MySQL/MariaDB usando o gerenciador de pacotes e o nome de serviço disponíveis no sistema. Abra uma sessão administrativa (`sudo mysql` ou `sudo mariadb`, conforme a distribuição). Crie o banco e um usuário dedicado. Substitua o texto de exemplo por uma senha forte antes de executar os comandos:

```sql
CREATE DATABASE sophos_manager CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'sophos_app'@'127.0.0.1' IDENTIFIED BY 'SUBSTITUA_POR_UMA_SENHA_FORTE';
GRANT ALL PRIVILEGES ON sophos_manager.* TO 'sophos_app'@'127.0.0.1';
FLUSH PRIVILEGES;
```

O usuário acima permite conexão local via TCP, como indica o endereço `127.0.0.1` na URL padrão. Se o banco estiver em outro host, ajuste o host autorizado do usuário, a URL e as regras de rede para refletir sua instalação.

## 3. Configurar variáveis e chaves

Na raiz do repositório, crie o arquivo de configuração local:

```bash
cp .env.example .env
chmod 600 .env
```

Edite `.env` e substitua todos os valores `CHANGE_ME`. Exemplo de configuração:

```dotenv
DATABASE_URL=mysql+asyncmy://sophos_app:SENHA_DO_BANCO@127.0.0.1:3306/sophos_manager

VAULT_MASTER_KEY=
VAULT_MASTER_KEY_FILE=vault.key

JWT_SECRET_KEY=SEGREDO_ALEATORIO_LONGO
JWT_ALGORITHM=HS256
JWT_EXPIRE_MINUTES=480
ADMIN_USERNAME=admin
ADMIN_PASSWORD=SENHA_FORTE_DO_OPERADOR

CORS_ORIGINS=http://localhost:3000
LOG_LEVEL=INFO
MAX_CONCURRENT_FIREWALLS=4
SOPHOS_REQUEST_TIMEOUT=15
```

Gere um segredo para assinar as sessões JWT e use a saída em `JWT_SECRET_KEY`:

```bash
python3 -c 'import secrets; print(secrets.token_hex(32))'
```

Crie a chave do cofre na seção 4, depois de instalar as dependências Python.

`VAULT_MASTER_KEY_FILE` é resolvido em relação à raiz do repositório quando o caminho é relativo. Mantenha `VAULT_MASTER_KEY` vazio ao usar o arquivo. Preserve `vault.key` junto do backup protegido do banco: sem a mesma chave, as credenciais de firewall já criptografadas no banco não poderão ser recuperadas. O arquivo `.env` e a chave são ignorados pelo Git; não os adicione ao repositório.

Se a senha do banco contiver caracteres reservados de URL, codifique-os na `DATABASE_URL`. Uma senha hexadecimal gerada com `secrets.token_hex()` evita esse ajuste.

`ADMIN_PASSWORD` é usada para criar o operador inicial na primeira inicialização da API, se a tabela de operadores estiver vazia. Use uma senha forte. Se já existir algum operador, alterar essa variável não redefine a senha existente.

## 4. Instalar dependências

Na raiz do repositório, crie e ative um ambiente virtual e instale os pacotes do backend:

```bash
python3 -m venv backend/.venv
source backend/.venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r backend/requirements.txt
```

Ainda na raiz do repositório, crie a chave do cofre se ela não existir:

```bash
python -c 'from pathlib import Path; from cryptography.fernet import Fernet; p=Path("vault.key"); p.write_bytes(Fernet.generate_key()+b"\n") if not p.exists() else None; p.chmod(0o600)'
```

Instale as dependências da interface:

```bash
cd frontend
npm install
cp .env.local.example .env.local
```

O valor padrão em `frontend/.env.local` aponta para `http://localhost:8000`. Para acesso local no mesmo computador, mantenha esse valor.

## 5. Aplicar as migrações

Com o ambiente virtual ativo, execute as migrações do banco:

```bash
cd ../backend
alembic upgrade head
alembic current
```

O comando `alembic current` deve mostrar a revisão `0001_initial_schema`. A primeira migração cria as tabelas de operadores, firewalls, credenciais criptografadas, jobs, snapshots e auditoria.

## 6. Iniciar a aplicação

Abra um terminal para o backend:

```bash
cd backend
source .venv/bin/activate
uvicorn src.main:app --host 127.0.0.1 --port 8000 --reload
```

Abra outro terminal para a interface:

```bash
cd frontend
npm run dev
```

Endereços locais:

- Interface: <http://localhost:3000>
- Documentação interativa da API: <http://localhost:8000/docs>
- Verificação de disponibilidade da API: <http://localhost:8000/api/health>

`/api/health` verifica que a API está respondendo; a execução bem-sucedida de `alembic upgrade head` confirma que o banco foi preparado.

## 7. Acesso a partir de outro computador

Para uma sessão assistida cujo navegador esteja em outro computador, configure tanto a interface quanto a API para usarem o mesmo nome de host ou endereço IP do servidor. Por exemplo, se o servidor for `192.0.2.10`:

- Inicie a API com `--host 0.0.0.0`.
- Em `frontend/.env.local`, use `NEXT_PUBLIC_API_URL=http://192.0.2.10:8000`.
- Em `.env`, defina `CORS_ORIGINS=http://192.0.2.10:3000`.
- Inicie a interface com `npm run dev -- --hostname 0.0.0.0`.
- Permita as portas `3000` e `8000` somente na rede necessária para o teste.

Use o mesmo host/IP no navegador para a interface e na URL da API. Se mudar variáveis `NEXT_PUBLIC_*`, reinicie o servidor Next.js para que a configuração seja carregada.

## 8. Primeiro roteiro de teste assistido

1. Abra a interface e entre com `ADMIN_USERNAME` e `ADMIN_PASSWORD` definidos antes da primeira inicialização.
2. Em **Firewalls**, cadastre manualmente um firewall de homologação: nome, IP ou hostname, porta da API, usuário e senha próprios do appliance.
3. Execute a sondagem desse firewall e confirme o status de conectividade e a versão detectada.
4. Abra os módulos e atualize a leitura de Perfis de Acesso, Usuários, Hosts e Regras de Firewall. Comece com consultas de leitura.
5. Para uma alteração aprovada, selecione apenas o firewall de teste, prepare a operação e execute o dry-run.
6. Revise o diff por firewall. A aplicação real exige confirmação explícita e o backend cria um snapshot antes de alterar o appliance.
7. Acompanhe o job, consulte snapshots e auditoria. Rollback também envia uma alteração ao firewall; use-o somente no appliance de teste e com autorização.

O botão **Importar Ansible** cadastra os itens encontrados em `Ansible/inventory/firewalls.yml`. Use-o apenas quando esse inventário for apropriado para o ambiente de teste. A importação não preenche credenciais ausentes: elas devem ser cadastradas individualmente pela interface.

## 9. Diagnóstico rápido

| Sintoma | Verificações |
| --- | --- |
| Login retorna `401` | Confirme usuário e senha. O seed inicial só ocorre se ainda não houver operadores e `ADMIN_PASSWORD` estiver preenchida. |
| API não conecta ao MySQL | Confira se o serviço está ativo, se o banco e usuário existem e se host, porta, senha e nome em `DATABASE_URL` correspondem. |
| `Credential vault is not configured` | Confirme que `VAULT_MASTER_KEY` contém uma chave válida ou que `VAULT_MASTER_KEY_FILE` aponta para um arquivo existente e legível. |
| Navegador mostra erro de CORS ou não mantém a sessão | Confirme que a origem em `CORS_ORIGINS` corresponde exatamente ao host e à porta usados no navegador; confira também `NEXT_PUBLIC_API_URL`. |
| Sonda indica offline ou falha de API | Confira conectividade entre o host do backend e o appliance, porta XML API, credencial e configuração de acesso da API no Sophos. |
| `alembic upgrade head` falha | Confira se o banco está ativo, se a URL do `.env` está correta e se as dependências Python foram instaladas no ambiente virtual ativo. |

## Arquivos de configuração usados

- `.env.example`: modelo das variáveis do backend.
- `frontend/.env.local.example`: modelo da URL da API para a interface.
- `backend/requirements.txt`: dependências Python.
- `frontend/package.json`: scripts e dependências Next.js.
- `backend/alembic/versions/0001_initial_schema.py`: migração inicial do banco.
