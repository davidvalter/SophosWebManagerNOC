# Sophos Web Manager — Plano de Implementação

## Overview

Sistema web local para gerenciar e automatizar firewalls **Sophos XG e XGS** (`SFOS 19.x` a `22.x`) sem depender do Sophos Central. A aplicação substitui gradualmente a execução manual dos playbooks em [`Ansible/`](file:///root/sophos-automation/Ansible) por uma interface web com:
- Cofre seguro de credenciais individuais por firewall (`admin` + senha própria);
- Sondagem automática de conectividade (`online/offline`) e detecção de família/versão SFOS (`APIVersion`) com adaptadores por geração;
- Fluxo obrigatório de **Dry-Run (diff)** + **Snapshot XML pré-alteração** + **Execução isolada por host**;
- Módulos priorizados: **(1) Perfil de Acesso**, **(2) Usuários**, **(3) Hosts** e **(4) Regras de Firewall (Policies)**.

## Project Type

**WEB** (Full-stack: Backend REST/SSE em Python FastAPI + Frontend Next.js/React + Banco MySQL local).

## Success Criteria

- [ ] Repositório Git inicializado com `.gitignore` seguro e credenciais em texto claro removidas de [`Ansible/`](file:///root/sophos-automation/Ansible).
- [ ] Serviço MySQL local instalado, ativo e com migrações Alembic aplicadas.
- [ ] Cadastro/importação dos 34 firewalls de [`firewalls.yml`](file:///root/sophos-automation/Ansible/inventory/firewalls.yml) com credenciais criptografadas individualmente (nunca expostas em API/logs).
- [ ] Sonda automática identifica firewalls `ONLINE`, `OFFLINE`, `AUTH_FAIL`, `API_OFF (532)` e `IP_BLOQUEADO (534)`, além da `APIVersion` real (`19.x`–`22.x`), usando TLS autoassinado na porta `7777`.
- [ ] Módulos de **Perfil de Acesso**, **Usuários**, **Hosts** e **Regras de Firewall** executam `Dry-Run` e aplicação em lote com snapshot XML prévio e rollback por host.
- [ ] Painel web autenticado (1 operador inicial, modelo pronto para RBAC futuro) passa em `checklist.py`, testes unitários/mock da XML API e build de produção.

## Tech Stack

| Camada | Tecnologia | Racional |
| --- | --- | --- |
| **Banco de Dados** | **MySQL** (serviço local instalado na VM) | Requisito explícito do projeto; pronto para concorrência multi-operador futura. |
| **Backend API** | **Python 3.11 + FastAPI + SQLAlchemy 2.0 (async) + Alembic** | Python 3.11.2 já instalado; excelente suporte a XML (`lxml`/`defusedxml`), criptografia (`cryptography`/Fernet) e integração com `Ansible/`. |
| **Cliente Sophos** | **`httpx` (async, `verify=False` configurável) + `lxml`/`defusedxml`** | Suporta TLS autoassinado na porta `7777`, failover entre `fw_ips`, streaming/parsing seguro de respostas grandes (ex.: 1.152 usuários em `hobl2`). |
| **Fila de Jobs** | **Worker assíncrono em processo (asyncio `Semaphore` + tabela `jobs` no MySQL)** | Controle estrito de concorrência (2–5 hosts simultâneos) evitando pico de RAM na VM sem exigir Redis no MVP. |
| **Cofre de Segredos** | **AES/Fernet (`cryptography`) com chave mestra em arquivo/env (`chmod 600`)** | Protege usuário/senha individual por firewall em repouso mantendo health-check automático após reboot. |
| **Frontend Web** | **Next.js (TypeScript) + Tailwind CSS** | Node v22.23.5 já instalado; UI tipada com dashboards de frota, visualizador de diff XML/JSON e acompanhamento de jobs em tempo real (SSE). |

## File Structure

```text
/root/sophos-automation/
├── .gitignore
├── sophos-web-manager.md          # Este plano
├── Ansible/                       # Scripts existentes (saneados e usados como referência/seed)
├── backend/
│   ├── alembic/                   # Migrações MySQL
│   ├── alembic.ini
│   ├── requirements.txt
│   ├── src/
│   │   ├── main.py                # FastAPI app + CORS + routers
│   │   ├── config.py              # Settings + leitura da chave mestra do cofre
│   │   ├── database.py            # AsyncEngine MySQL + Session
│   │   ├── auth/                  # Login operador (JWT/Cookie) + base RBAC
│   │   ├── security/              # CryptoService (Fernet) + mascaramento de logs
│   │   ├── firewalls/             # Inventário, multi-IP, status online/offline, credenciais
│   │   ├── sophos/                # SophosXMLClient, probe 19.x-22.x, adapters por versão
│   │   │   └── modules/           # access_profiles, users, hosts, firewall_rules
│   │   ├── jobs/                  # Fila assíncrona, dry-run, snapshots XML, rollback, SSE
│   │   └── ansible_bridge/        # Importador de firewalls.yml (seed inicial)
│   └── tests/                     # Mocks XML API por versão (19.x, 20.x, 21.x, 22.x)
└── frontend/
    ├── package.json
    ├── src/
    │   ├── app/                   # Login, Dashboard Frota, Firewalls, Operações, Auditoria
    │   ├── components/            # Tabela de status, DiffViewer, JobProgress, Modais
    │   ├── lib/                   # Cliente API tipado + auth
    │   └── types/
    └── tests/
```

## Task Breakdown

### Fase 1 — Fundação, Segurança e Banco (P0)

- **Task 1.1: Higiene Git, Segredos e Serviço MySQL**
  - **Agent:** `devops-engineer` | **Skills:** `server-management`, `vulnerability-scanner`
  - **Dependencies:** Nenhuma
  - **INPUT:** Workspace atual + [`Ansible/`](file:///root/sophos-automation/Ansible) (nota: MySQL ainda não está instalado na VM).
  - **OUTPUT:** Git inicializado com `.gitignore` bloqueando `.env`, chaves, logs e backups; credenciais em texto claro removidas de [`get_entidade.sh`](file:///root/sophos-automation/Ansible/playbooks/get_entidade.sh) e [`req_iphost.xml`](file:///root/sophos-automation/Ansible/files/req_iphost.xml); serviço `mysql-server` (ou `mariadb-server`) instalado, ativo e com database `sophos_manager` + usuário dedicado criados.
  - **VERIFY:** `systemctl is-active mysql` (ou `mariadb`) retorna `active` e `git status` não lista arquivos sensíveis.

- **Task 1.2: Modelagem MySQL e Migrações (Alembic)**
  - **Agent:** `database-architect` | **Skills:** `database-design`
  - **Dependencies:** Task 1.1
  - **INPUT:** Requisitos de inventário multi-IP, credencial por firewall, cache de versão SFOS, jobs, snapshots XML e auditoria.
  - **OUTPUT:** Modelos SQLAlchemy + migração inicial Alembic para tabelas: `operators` (com coluna `role` para evolução multi-operador), `firewalls` (`name`, `candidate_ips` JSON, `active_ip`, `api_port`, `sfos_version`, `api_version`, `connectivity_status`, `last_seen_at`), `firewall_credentials` (user/pass cifrados), `jobs`, `job_items`, `entity_snapshots` (XML antes/depois) e `audit_logs`.
  - **VERIFY:** `alembic upgrade head` executa sem erros no MySQL local e cria todas as tabelas.

- **Task 1.3: Autenticação de Operador e Cofre de Credenciais**
  - **Agent:** `security-auditor` + `backend-specialist` | **Skills:** `api-patterns`, `vulnerability-scanner`
  - **Dependencies:** Task 1.2
  - **INPUT:** Chave mestra externa (`chmod 600` / `.env`) e tabela `operators` / `firewall_credentials`.
  - **OUTPUT:** `CryptoService` (Fernet) para criptografar/descriptografar credenciais por firewall, endpoints `/api/auth/login|me` (JWT HttpOnly + bcrypt/argon2) e middleware de auditoria que mascara senhas em logs.
  - **VERIFY:** Teste unitário confirma que `firewall_credentials.encrypted_password` no MySQL não contém texto claro e login retorna sessão válida.

### Fase 2 — Motor Sophos XML API & Inventário (P1)

- **Task 2.1: Driver `SophosXMLClient` + Adaptadores SFOS `19.x`–`22.x` + Sonda Online/Offline**
  - **Agent:** `backend-specialist` | **Skills:** `python-patterns`, `clean-code`, `systematic-debugging`
  - **Dependencies:** Task 1.3
  - **INPUT:** Lógica validada de [`probe_versions.yml`](file:///root/sophos-automation/Ansible/playbooks/probe_versions.yml) e [`assign_profile.yml`](file:///root/sophos-automation/Ansible/playbooks/assign_profile.yml) (porta `7777`, TLS autoassinado, remoção de `transactionid=""` e tags read-only, códigos `529`/`532`/`534`).
  - **OUTPUT:** `SophosXMLClient` usando `defusedxml`/`lxml`, resolução automática do primeiro IP acessível em `candidate_ips`, detecção de `OFFLINE` (timeout/recusa), sonda automática de `APIVersion` (`1900.1`/`1905.1` até `2205.1`) com fallback webadmin e registro de adaptadores de versão (`VersionAdapterRegistry`).
  - **VERIFY:** Suíte `pytest` com respostas XML mockadas de SFOS 19, 20, 21, 22 e cenários offline/529/532/534 passa 100%.

- **Task 2.2: CRUD de Firewalls + Importador do Inventário Ansible**
  - **Agent:** `backend-specialist` | **Skills:** `api-patterns`, `python-patterns`
  - **Dependencies:** Task 2.1
  - **INPUT:** [`Ansible/inventory/firewalls.yml`](file:///root/sophos-automation/Ansible/inventory/firewalls.yml).
  - **OUTPUT:** Endpoints `/api/firewalls` (CRUD, atualização de credencial individual, trigger de health-check/probe unitário ou em lote) e script/endpoint de importação inicial do `firewalls.yml` (sinalizando hosts sem credencial cadastrada para preenchimento seguro na UI).
  - **VERIFY:** Importação popula os 34 hosts no MySQL e `POST /api/firewalls/probe` atualiza `connectivity_status` e `api_version`.

- **Task 2.3: Motor de Jobs em Lote, Dry-Run, Snapshots XML e Rollback**
  - **Agent:** `backend-specialist` | **Skills:** `python-patterns`, `api-patterns`
  - **Dependencies:** Task 2.1
  - **INPUT:** Requisito de execução resiliente (host offline não trava lote) + snapshot prévio.
  - **OUTPUT:** Serviço de fila assíncrona com semáforo de concorrência, modo `dry_run` (executa `<Get>`, calcula diff estrutural por host sem aplicar), captura automática de snapshot XML em `entity_snapshots` antes de `<Set>`, stream de progresso via SSE (`/api/jobs/{id}/stream`) e endpoint de rollback por `job_item`.
  - **VERIFY:** Teste simulando lote com 1 host online + 1 host offline valida que o lote conclui com `partial_success` e gera snapshot restaurável.

### Fase 3 — Módulos Prioritários Sophos (P1/P2)

- **Task 3.1: Módulo (a) Perfil de Acesso & Módulo (b) Gestão de Usuários**
  - **Agent:** `backend-specialist` | **Skills:** `python-patterns`, `clean-code`
  - **Dependencies:** Task 2.3
  - **INPUT:** Template [`perfil_opty.xml.j2`](file:///root/sophos-automation/Ansible/roles/access_profile/templates/perfil_opty.xml.j2) e regras de [`assign_profile.yml`](file:///root/sophos-automation/Ansible/playbooks/assign_profile.yml).
  - **OUTPUT:** Adaptadores XML para `AdministrationProfile` (listar, criar/atualizar conforme capabilities da versão SFOS) e `User` (listar com parsing leve, filtrar administradores/usuários, atribuir perfil preservando bloco completo sem `transactionid` e sem `<Status>`/`<PasswordHash/>`).
  - **VERIFY:** Testes de contrato XML validam criação/update de perfil e atribuição de usuário para SFOS 19.x–22.x.

- **Task 3.2: Módulo (c) Gestão e Cadastro de Hosts & Módulo (d) Regras de Firewall**
  - **Agent:** `backend-specialist` | **Skills:** `python-patterns`, `api-patterns`
  - **Dependencies:** Task 2.3
  - **INPUT:** Estrutura XML de `IPHost`/`FQDNHost`/`IPHostGroup` e `FirewallRule` (com matriz de diferenças de tags entre SFOS 19.x, 20.x, 21.x e 22.x).
  - **OUTPUT:** Endpoints e adaptadores para listar, criar, editar e remover hosts (`IPHost`, `FQDNHost`, `IPHostGroup`) e regras de firewall (`FirewallRule` — habilitar/desabilitar, criar/atualizar respeitando campos suportados pela `APIVersion` do appliance e validando dependências antes do `<Set>`).
  - **VERIFY:** Testes unitários validam adaptação de payload por versão (`19.x` vs `22.x`) e dry-run com diff legível.

### Fase 4 — Interface Web (P2)

- **Task 4.1: Base Frontend, Autenticação e Dashboard da Frota**
  - **Agent:** `frontend-specialist` | **Skills:** `frontend-design`, `frontend-architecture`, `tailwind-patterns`, `design-spec`
  - **Dependencies:** Task 2.2
  - **INPUT:** Especificação de UX operacional (criação prévia de `DESIGN.md` conforme `design-rules.md`).
  - **OUTPUT:** Aplicação Next.js + Tailwind com login do operador, dashboard da frota (status `Online` / `Offline` / `API Bloqueada` / `Auth Fail`, versão SFOS detectada por host), cadastro/edição de firewall com cofre individual de usuário/senha e botão de sondagem.
  - **VERIFY:** `npm run build` sem erros e fluxo login → inventário → sonda funciona contra API local.

- **Task 4.2: Telas dos 4 Módulos, Fluxo Dry-Run/Diff, Progresso de Jobs e Auditoria**
  - **Agent:** `frontend-specialist` | **Skills:** `frontend-design`, `nextjs-react-expert`, `web-design-guidelines`
  - **Dependencies:** Task 3.1, Task 3.2, Task 4.1
  - **INPUT:** Endpoints dos módulos (`access-profiles`, `users`, `hosts`, `firewall-rules`) e SSE de jobs.
  - **OUTPUT:** Telas dedicadas para Perfis de Acesso, Usuários, Hosts e Regras de Firewall com seleção multi-firewall (por versão ou seleção manual), pré-visualização obrigatória em Dry-Run com diff antes/depois, painel de execução em tempo real e tela de snapshots/rollback + auditoria.
  - **VERIFY:** Fluxo E2E no navegador cobre seleção de firewalls → Dry-Run → confirmação → visualização de log/rollback.

### Phase X — Verificação Final (P3)

- **Task X.1: Suite de Testes, Segurança e Validação Final**
  - **Agent:** `test-engineer` + `security-auditor` | **Skills:** `testing-patterns`, `webapp-testing`, `vulnerability-scanner`, `verify-changes`
  - **Dependencies:** Task 4.2
  - **INPUT:** Sistema completo (backend + frontend + MySQL).
  - **OUTPUT:** Cobertura de testes backend (`pytest`), lint/typecheck frontend (`npm run lint && npx tsc --noEmit && npm run build`), auditoria de segurança (`security_scan.py`) e validação ponta a ponta (`verify_all.py` / `checklist.py`).
  - **VERIFY:**
    - `pytest` (backend) — 100% pass;
    - `npm run lint && npx tsc --noEmit && npm run build` (frontend) — 0 erros;
    - `python .agents/scripts/checklist.py .` — pass;
    - `python .agents/scripts/verify_all.py . --url http://localhost:3000` — pass;
    - Teste manual contra 1 firewall real (ou sandbox) validando sonda `APIVersion` + `<Get>` seguro.

## Risks & Mitigations

- **Schema real de `19.x` e `FirewallRule`:** Ainda não há backups XML de SFOS `19.x` nem de `<FirewallRule>` em [`Ansible/files/backups/`](file:///root/sophos-automation/Ansible/files/backups). Mitigação: na Task 2.1/3.2, capturar `<Get>` reais de referência de cada família (`19.x`, `20.x`, `21.x`, `22.x`) antes de travar os schemas de edição.
- **Vazamento de credenciais antigas:** Senhas expostas previamente em `get_entidade.sh` e `req_iphost.xml` devem ser rotacionadas nos firewalls após a remoção dos arquivos.
- **Memória da VM:** Controlar concorrência dos jobs assíncronos e usar parsing XML com descarte imediato de nós não utilizados.
