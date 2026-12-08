---
version: 1.0.0
name: Sophos Web Manager NOC
description: Sistema industrial de centro de operações de rede (NOC) para automação e auditoria de firewalls Sophos XG/XGS (SFOS 19.x–22.x) sem Sophos Central.
colors:
  background: "#0B0F14"
  surface: "#121821"
  surface-elevated: "#18212E"
  surface-sunken: "#080B10"
  border: "#222D3D"
  border-strong: "#334155"
  on-surface: "#E6EDF3"
  on-surface-muted: "#94A3B8"
  on-surface-subtle: "#64748B"
  primary: "#2563EB"
  primary-hover: "#3B82F6"
  on-primary: "#F8FAFC"
  secondary: "#0284C7"
  neutral: "#475569"
  success: "#10B981"
  success-surface: "#06281E"
  warning: "#F59E0B"
  warning-surface: "#2A1C06"
  error: "#EF4444"
  error-surface: "#2B0B0E"
typography:
  headline-display:
    fontFamily: IBM Plex Sans
    fontSize: 28px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: -0.02em
  headline-lg:
    fontFamily: IBM Plex Sans
    fontSize: 20px
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: -0.015em
  headline-md:
    fontFamily: IBM Plex Sans
    fontSize: 16px
    fontWeight: 600
    lineHeight: 1.35
  body-lg:
    fontFamily: IBM Plex Sans
    fontSize: 15px
    fontWeight: 400
    lineHeight: 1.5
  body-md:
    fontFamily: IBM Plex Sans
    fontSize: 14px
    fontWeight: 400
    lineHeight: 1.5
  body-sm:
    fontFamily: IBM Plex Sans
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.45
  label-lg:
    fontFamily: IBM Plex Sans
    fontSize: 13px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: 0.02em
  label-md:
    fontFamily: IBM Plex Sans
    fontSize: 12px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: 0.04em
  label-sm:
    fontFamily: IBM Plex Sans
    fontSize: 11px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: 0.06em
  mono-md:
    fontFamily: JetBrains Mono
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.45
  mono-sm:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: 500
    lineHeight: 1.4
rounded:
  none: 0px
  sm: 2px
  md: 4px
  lg: 6px
  full: 9999px
spacing:
  xs: 4px
  sm: 8px
  md: 16px
  lg: 24px
  xl: 32px
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    typography: "{typography.label-lg}"
    rounded: "{rounded.md}"
    padding: 10px
    height: 36px
  button-primary-hover:
    backgroundColor: "{colors.primary-hover}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.md}"
  button-dry-run:
    backgroundColor: "{colors.warning-surface}"
    textColor: "{colors.warning}"
    typography: "{typography.label-lg}"
    rounded: "{rounded.md}"
    padding: 10px
    height: 36px
  button-danger:
    backgroundColor: "{colors.error-surface}"
    textColor: "{colors.error}"
    typography: "{typography.label-lg}"
    rounded: "{rounded.md}"
    padding: 10px
    height: 36px
  panel-surface:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.on-surface}"
    rounded: "{rounded.lg}"
    padding: 16px
  input-field:
    backgroundColor: "{colors.surface-sunken}"
    textColor: "{colors.on-surface}"
    typography: "{typography.body-md}"
    rounded: "{rounded.md}"
    height: 36px
  status-badge:
    typography: "{typography.mono-sm}"
    rounded: "{rounded.sm}"
    padding: 4px
---

# Sophos Web Manager NOC

## Overview

Interface operacional industrial para administradores de rede que operam frotas de firewalls **Sophos XG/XGS (`SFOS 19.x`–`22.x`)** em ambiente local, sem dependência do Sophos Central.

- **Tom visual:** Sala de controle / NOC de alta densidade informacional. Contraste direto, linhas de grade precisas, legibilidade prolongada em monitores escuros e separação inequívoca entre inspeção segura (`Dry-Run`) e escrita em produção (`Set`).
- **Idioma operacional:** Português (`pt-BR`) direto e técnico (*Sondar Frota*, *Simular Alteração*, *Aplicar em Lote*, *Reverter Snapshot*).

## Colors

Todas as superfícies evitam tons roxo, violeta, índigo ou magenta (**Purple Ban**). A hierarquia cromática é baseada em ardósia escura e sinais semânticos de telemetria:

- **Obsidiana Base (`background`: `#0B0F14`):** Plano de fundo raiz da aplicação.
- **Ardósia Painel (`surface`: `#121821`):** Contêineres de tabelas, formulários, barras laterais e cabeçalhos de seção.
- **Ardósia Elevada (`surface-elevated`: `#18212E`):** Linhas em foco (`hover`), barras de ferramentas ativas e cabeçalhos fixos de tabela.
- **Poço Recuado (`surface-sunken`: `#080B10`):** Campos de entrada, blocos de diff XML e visualizadores de resposta bruta da API.
- **Aço Estrutural (`border`: `#222D3D` / `border-strong`: `#334155`):** Bordas sólidas de `1px` para delimitação geométrica sem sombras difusas.
- **Cobalto de Comando (`primary`: `#2563EB` / `primary-hover`: `#3B82F6`):** Ação primária de execução autenticada ou confirmação após revisão de diff.
- **Aço Sinal (`secondary`: `#0284C7`):** Links de navegação ativos, seleção de versão SFOS e indicadores informativos.
- **Esmeralda Online (`success`: `#10B981` / `success-surface`: `#06281E`):** Estado `ONLINE`, leitura XML concluída e snapshot validado.
- **Âmbar Simulação (`warning`: `#F59E0B` / `warning-surface`: `#2A1C06`):** Modo `Dry-Run`, alertas de compatibilidade de versão (`APIVersion`), falha de autenticação (`AUTH_FAIL`) ou API desabilitada (`532`).
- **Carmesim Crítico (`error`: `#EF4444` / `error-surface`: `#2B0B0E`):** Firewall `OFFLINE`, `IP_BLOQUEADO (534)`, erro de lote e ações destrutivas/rollback.

## Typography

- **Interface & Títulos (`IBM Plex Sans`):** Tipografia humanista industrial com excelente distinção entre caracteres (`I`, `l`, `1`) e suporte completo a acentuação em `pt-BR`.
- **Telemetria, IPs, Portas & XML (`JetBrains Mono`):** Obrigatória em endereços IP (`candidate_ips`, `active_ip`), `APIVersion` (`1900.1`–`2205.1`), códigos de resposta Sophos (`529`, `532`, `534`), diffs XML e timestamps de auditoria.
- **Alinhamento Numérico:** Todo contador de frota, latência e coluna tabular deve usar `font-variant-numeric: tabular-nums`.

## Layout

- **Shell Operacional Assimétrico:** Barra lateral fixa estreita (`240px` em desktop, recolhível no mobile) para navegação de inventário, módulos (`Perfis de Acesso`, `Usuários`, `Hosts`, `Regras de Firewall`), fila de `Jobs` e `Auditoria`.
- **Faixa Superior de Telemetria (`48px`):** Exibe contagem instantânea da frota (`Online`, `Offline`, `Alerta API`), botão global de sondagem e sessão do operador ativo.
- **Área de Trabalho (`max-width: 1600px`):** Tabelas de alta densidade com barras de ação em lote fixadas no topo do contexto selecionado, evitando cartões decorativos com excesso de espaço morto.
- **Fluxo de Alteração em Duas Colunas Assimetria 40/60 (em telas de módulos):** Painel esquerdo de seleção de firewalls-alvo e parâmetros do módulo; painel direito dedicado à inspeção ao vivo (`<Get>`), diff XML/estrutural de `Dry-Run` e stream SSE por host.

## Elevation & Depth

- **Profundidade por Contraste Tonal e Bordas Sólidas:** Zero `backdrop-blur` (sem glassmorphism), zero gradientes `mesh`/`aurora` e zero sombras neon.
- **Camada 0 (`background` `#0B0F14`):** Canvas principal.
- **Camada 1 (`surface` `#121821` + `1px solid #222D3D`):** Painéis de trabalho e tabelas.
- **Camada 2 (`surface-elevated` `#18212E` + `1px solid #334155`):** Modais de confirmação de execução/rollback, popovers e barras flutuantes de seleção em lote.
- **Camada Recuada (`surface-sunken` `#080B10` + `1px solid #222D3D`):** Áreas de código XML, logs de auditoria e inputs.

## Shapes

- **Linguagem Retilínea de Instrumentação:** Raios contidos (`2px` para badges/tags de status, `4px` para botões e inputs, `6px` para painéis e modais).
- **Proibido:** Cartões em formato pílula ou cantos exageradamente arredondados (`>= 12px`), exceto `rounded-full` exclusivo para pontos indicadores de status (`6px`–`8px`) ao lado de rótulos.

## Components

- **Barra de Status de Firewall (`StatusBadge`):** Rótulo compacto em `JetBrains Mono` (`12px`) com ponto sólido e fundo semântico escuro (`ONLINE`, `OFFLINE`, `AUTH_FAIL`, `API_OFF`, `IP_BLOQUEADO`, `UNKNOWN`).
- **Tabela de Inventário & Módulos (`DataGrid`):** Cabeçalho fixo em `surface-elevated`, linhas de `40px`–`44px` de altura para leitura densa, checkboxes de seleção múltipla com filtro por família SFOS (`19.x`, `20.x`, `21.x`, `22.x`).
- **Botão de Simulação (`button-dry-run`):** Destaque âmbar explícito antes de qualquer operação de escrita (`Simular Dry-Run`), diferenciando visualmente leitura/cálculo de diff da gravação real (`button-primary`: `Aplicar nos Selecionados`).
- **Visualizador de Diff & Snapshot (`XmlDiffViewer`):** Fundo `#080B10`, linhas adicionadas em `#10B981` sobre `#06281E`, removidas em `#EF4444` sobre `#2B0B0E`, com numeração monospace e botão de `Reverter Snapshot` por `job_item`.
- **Painel de Progresso SSE (`JobStreamPanel`):** Lista cada firewall do lote de forma independente, exibindo `api_version_used`, `response_code`, status por host e indicador de snapshot restaurável sem bloquear a fila quando um appliance está `OFFLINE`.

## Do's and Don'ts

- **Fazer:** Usar `tabular-nums` e `JetBrains Mono` em todos os IPs, portas, versões SFOS e timestamps.
- **Fazer:** Exigir passo visual claro de `Dry-Run` antes da confirmação de aplicação em lote, exibindo quantos hosts estão `ONLINE` vs `OFFLINE`.
- **Fazer:** Mascarar credenciais de firewall na interface (mostrar apenas indicador de cofre configurado e campo de substituição opcional).
- **Não fazer:** Usar qualquer tom de roxo, violeta, índigo ou magenta em tokens, classes Tailwind (`indigo-*`, `purple-*`, `violet-*`, `fuchsia-*`) ou ilustrações.
- **Não fazer:** Instalar bibliotecas de componentes prontos (`shadcn`, `Radix`, `MUI`, `Chakra`). Todos os controles são componentes React/Tailwind customizados e acessíveis (`focus-visible`, `aria-*`, contraste WCAG AA).
- **Não fazer:** Usar jargão genérico de marketing ("Orquestrar", "Empoderar", "Elevar", "Fluido", "Orchestrate", "Empower", "Elevate", "Seamless").
