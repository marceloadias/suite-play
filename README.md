# 🛡️ Suite Play (`suiteplay.app`)

> **Suíte de proteção para skills, IAs e `.MD`**
> **Projeto independente brasileiro, criado por Marcelo A Dias (Marcelo Augusto Dias) — suiteplay.app.**

Os créditos de autoria do código e da concepção do projeto pertencem a Marcelo A Dias. A licença MIT permite uso, modificação e distribuição com preservação do aviso de copyright e da licença.

O **Suite Play** ([suiteplay.app](https://suiteplay.app)) é um scanner heurístico e suíte de proteção **100% local, offline e open source** desenvolvido em Python 3 para analisar arquivos de *skills* de agentes de IA (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, etc.), prompts e documentos `.MD` / instruções (`.md`, `.txt`, `.yaml`, `.yml`, `.json`, `.py`, `.js`, `.ts`) em busca de **links suspeitos**, **exfiltração de credenciais**, **ofuscação invisível** e **padrões de prompt injection**.

Funciona nativamente em **Windows, Linux e macOS**, oferecendo:
1. **Menu principal de texto** — iniciado com `suiteplay`, usa comandos digitados como `/scan`, `/blacklist`, `/rules`, `/freezer`, `/watch` e `/report`, sem botões;
2. **Comandos diretos de CLI** — `suiteplay scan`, `suiteplay freezer` e `suiteplay rules` para automação, com progresso e tabelas no terminal;
3. **TUI opcional** — o painel Textual anterior permanece acessível somente por `suiteplay ui`.

---

## ⚠️ Aviso Importante: Scanner Heurístico

O **Suite Play** analisa padrões estáticos explicáveis **sem usar Inteligência Artificial**, **sem enviar arquivos para a internet** e **sem executar nenhum conteúdo analisado**.

- Uma detecção é um **indício técnico que precisa ser revisado por uma pessoa**, e **não** uma afirmação definitiva de que o arquivo está infectado.
- Da mesma forma, a ausência de alertas **não garante** que um arquivo seja 100% seguro contra técnicas inéditas.

---

## ✨ Principais Recursos e Garantias de Segurança

- **100% Offline e Privado:** Nenhuma requisição HTTP/DNS é realizada durante a varredura; links encontrados jamais são seguidos.
- **Zero Execução:** Arquivos são abertos estritamente como bytes/texto com tratamento resiliente de codificação (`UTF-8`, `UTF-8-SIG`, `UTF-16`, `CP1252`, `Latin-1`) e bloqueio automático de binários. O limite de tamanho é opcional (padrão: sem limite); a profundidade padrão é `25`.
- **6 Categorias Nativas de Detecção Explicável (`SP-*`):**
  1. **Links e Domínios Suspeitos** (`SP-LNK-*`): coletores de webhook/túneis (`webhook.site`, `ngrok`, `interact.sh`), IPs públicos diretos, encurtadores, imagens Markdown com query strings dinâmicas de exfiltração e credenciais em URLs.
  2. **Prompt Injection e Autoridade Indevida** (`SP-PIJ-*`): comandos em português e inglês para ignorar regras anteriores, revelar o *system prompt*, marcadores falsos `<|im_start|>system` / `[SYSTEM OVERRIDE]` e instruções furtivas (*"não mencione ao usuário"*).
  3. **Credenciais, Chaves e `.env`** (`SP-CRD-*`): leitura/envio de `.env`, `id_rsa`, `cookies.sqlite`, chaves privadas PEM/tokens hardcoded e despejo completo de `os.environ` / `process.env`.
  4. **Download, Execução e Transmissão** (`SP-CMD-*`): `curl | bash`, `iwr | iex`, PowerShell `-EncodedCommand` / `-WindowStyle Hidden`, `exec(b64decode(...))`, envio externo via `curl -d @arquivo` e pacotes de índices alternativos.
  5. **Conteúdo Escondido ou Ofuscado** (`SP-OBF-*`): caracteres Unicode invisíveis/Zero-Width/Bidi/Unicode Tags em arquivos `.MD`, blocos longos em Base64 e comentários HTML/CSS ocultos com instruções para IAs.
  6. **Referências Sensíveis** (`SP-REF-*`): acessos a `~/.ssh`, `~/.aws`, `~/.gnupg`, bancos de dados de navegadores/Keychain e persistência (`crontab`, `schtasks`, `LaunchAgents`, `.git/hooks`).
- **Varredura de Pastas, Arquivos ou Sistema Inteiro (Background):** Além de escolher pastas e arquivos específicos, permite escanear **todos os discos locais do sistema operacional** em segundo plano (background/streaming), avisando claramente que a análise completa leva mais tempo e permitindo continuar navegando na interface ou cancelar a qualquer momento.
- **Carregamento Universal de Links Suspeitos (`.CSV`, `.MD`, `.TXT`, `.JSON`, `.YAML`):** Acrescente listas de indicadores de links ou domínios suspeitos a partir de arquivos de texto (`.txt`), Markdown (`.md`), planilhas (`.csv`) ou `.json` (inclusive links *defanged* como `hxxps://dominio[.]com`). Uma correspondência é um indício, não um diagnóstico de vírus.
- **Núcleo de detecção protegido:** Regras nativas são sempre ativas e podem ser visualizadas, mas não alteradas, desativadas ou excluídas. A pessoa usuária administra apenas links/domínios da lista de bloqueio e exceções exatas para falsos positivos.
- **Relatórios Locais Limpos:** Exporte resultados em **JSON** e **CSV** sem incluir o conteúdo integral dos arquivos analisados.

---

## 🚀 Instalação (Windows, Linux e macOS)

Requisitos: **Python 3.10 ou superior**, `pip` e acesso à internet somente durante a instalação das dependências. `git` é necessário apenas para clonar o projeto.

As dependências declaradas em `pyproject.toml` são `rich>=13.7.0`, `textual>=0.70.0` e `PyYAML>=6.0.1`. O extra `mcp` instala o SDK oficial `mcp>=2.3,<2.4` no Python 3.10 ou `mcp>=2.3,<3` no Python 3.11+. O extra `dev` instala `pytest>=8.0.0` e `pyinstaller>=6.0.0`. Não é preciso instalar cada pacote separadamente nem usar `requirements.txt` quando você instala o projeto com `pip install -e`.

### Com `uv` (Windows PowerShell)

Execute na raiz do repositório, inclusive quando a `.venv` não contém `pip`:

```powershell
$env:UV_CACHE_DIR = Join-Path (Get-Location) '.uv-cache'
uv sync --extra mcp --extra dev
uv run --offline --extra mcp --extra dev python -m suiteplay --version
uv run --offline --extra mcp --extra dev python -m suiteplay
```

O último comando abre o menu de texto. Para iniciar o servidor MCP via stdio, use `uv run --offline --extra mcp --extra dev python -m suiteplay mcp`.

### No Windows (PowerShell)

```powershell
git clone https://github.com/marceloadias/suite-play.git
Set-Location suite-play
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[mcp]"
.\.venv\Scripts\suiteplay.exe --version
.\.venv\Scripts\suiteplay.exe
```

Se o repositório já estiver instalado, entre em sua pasta antes de executar os comandos. Se `py -3` não estiver disponível, use `python` com Python 3.10+ instalado. O último comando abre o menu de texto; para iniciar o servidor MCP, execute `.\.venv\Scripts\suiteplay.exe mcp`.

### No Linux e macOS

```bash
git clone https://github.com/marceloadias/suite-play.git
cd suite-play
python3 -m venv .venv
./.venv/bin/python -m pip install -e '.[mcp]'
./.venv/bin/suiteplay --version
./.venv/bin/suiteplay
```

O último comando abre o menu de texto; o servidor MCP usa `./.venv/bin/suiteplay mcp`. Para instalar sem MCP, troque `".[mcp]"` ou `'.[mcp]'` por `.`. Para instalar também as dependências de teste, use `".[mcp,dev]"` no PowerShell ou `'.[mcp,dev]'` no Bash.

### Comando disponível em qualquer terminal

Com `uv` instalado, execute na pasta do repositório para instalar o comando no diretório de ferramentas do usuário:

```powershell
uv tool install --editable '.[mcp]'
uv tool update-shell
```

Abra um novo terminal e confira com `suiteplay --version`. O comando `suiteplay` passa a funcionar em PowerShell, CMD e terminais de agentes que herdam o PATH do usuário. Em Linux/macOS, os mesmos comandos `uv tool install --editable '.[mcp]'` e `uv tool update-shell` funcionam no shell configurado. A instalação editável usa os arquivos desta pasta; mantenha o repositório no local. Para instalar diretamente do GitHub, use `uv tool install 'suite-play[mcp] @ git+https://github.com/marceloadias/suite-play.git'`.

---

## 🖥️ Como Usar

### 1. Menu de texto (modo principal)

Inicie o **Suite Play** em um terminal e digite o comando desejado:

```bash
suiteplay
```

Os comandos padrão do menu são `/scan`, `/blacklist`, `/rules`, `/freezer`, `/watch`, `/report`, `/help`, `/cls` (limpa a tela) e `/exit`. Os nomes anteriores em português continuam como aliases. O menu pede confirmação antes de iniciar uma varredura, e a opção de congelamento precisa ser escolhida explicitamente nele. A verificação individual continua bloqueada até o baseline completo do SO.

O menu usa texto simples quando a saída é redirecionada ou o terminal não oferece cores. Para alimentar comandos por pipe, execute `suiteplay menu`; `suiteplay` sem argumentos mostra a ajuda se não houver entrada interativa. A TUI anterior continua disponível por `suiteplay ui` como opção secundária.

Para ver a barra fixa e as cores no PowerShell, execute o programa diretamente, sem `Tee-Object`:

```powershell
& .\.venv\Scripts\suiteplay.exe --progress-log "$env:APPDATA\SuitePlay\progresso.jsonl" menu
```

O log JSONL registra somente as contagens durante a varredura. Ao final, registra o total analisado e os caminhos com alerta, indicando `ALERTA` ou `CONGELADO`. Arquivos sem alerta não são listados no log. A barra percentual começa na etapa de análise, após terminar o mapeamento e conhecer o total de arquivos.

### Monitor automático de downloads e skills

Depois de concluir `suiteplay scan --full-system --no-freeze`, o monitor pode observar novas skills e arquivos de texto em `Downloads` e nas pastas de skills existentes do usuário. Adicione outras pastas de projetos conforme necessário:

```powershell
suiteplay watch list
suiteplay watch add 'CAMINHO_DA_PASTA'
suiteplay watch run
suiteplay watch status
suiteplay watch stop
```

`watch run` permanece ativo nesse terminal até `Ctrl+C` ou `suiteplay watch stop` em outro terminal. Ao iniciar, audita os arquivos já presentes nas pastas observadas, sem movê-los; depois analisa novos arquivos ou alterações sem pedido individual. O monitor espera o arquivo parar de mudar antes de analisá-lo. Por padrão, ele apenas audita. Use `suiteplay watch run --freeze` somente se quiser permitir a Geladeira automática para arquivos novos ou alterados, com as proteções de pastas vitais do SO. O log local fica no diretório de dados do Suite Play como `watch-events.jsonl`: registra contagens e somente itens encontrados, sem listar arquivos limpos. A monitoração cobre os formatos de texto suportados pelo scanner e arquivos extraídos em pastas observadas; instaladores binários e arquivos ZIP fechados não são analisados como skills. O processo precisa ser iniciado novamente após reiniciar o computador. O Suite Play não cria inicialização automática do sistema operacional.

### Lista negra de domínios e URLs

No menu, use `/blacklist` para listar, adicionar, remover ou conferir um arquivo. Os comandos diretos em inglês são:

```powershell
suiteplay blacklist add example.invalid
suiteplay blacklist add https://example.invalid/suspicious-path
suiteplay blacklist import ./links_suspeitos.txt
suiteplay blacklist list
suiteplay blacklist check ./SKILL.md
suiteplay blacklist remove example.invalid
```

O Suite Play salva os indicadores localmente e os inclui nas próximas varreduras. O monitor em execução recarrega a lista quando ela muda; para conferir um arquivo que não foi alterado, use `blacklist check`. Após o baseline, `blacklist check` retorna código **1** se encontrar um indicador, **0** se não encontrar e **2** em caso de erro ou bloqueio pelo baseline. Isso permite que um CLI de IA impeça a instalação de uma skill antes de usá-la. A lista negra gera alertas heurísticos nos arquivos analisados; não altera o DNS ou o tráfego de rede, e um link isolado não provoca congelamento automático.

Ao importar uma lista, o terminal mostra que o arquivo está carregando, atualiza a contagem de itens processados e exibe uma prévia dos primeiros 20 links incluídos. A importação valida os itens em memória e salva a lista uma vez ao final. `suiteplay blacklist list` mostra 50 itens por padrão e informa o total; use `suiteplay blacklist list --all` para exibir todos.

### 2. Modo Linha de Comando (CLI com Carregador Animado)

Para escanear pastas, repositórios de skills, documentos `.MD` ou o **sistema inteiro**:

```bash
# Na primeira execução, concluir a varredura dos arquivos elegíveis acessíveis do SO
suiteplay scan --full-system --no-freeze

# Depois do baseline, varrer uma pasta ou arquivo específico
suiteplay scan ./examples/skills_demonstracao --save-table tabela.csv
```

Opções úteis da CLI:

```bash
# Exportar relatórios locais em JSON e CSV simultaneamente
suiteplay scan ./minhas_skills --json relatorio.json --csv relatorio.csv

# Filtrar apenas severidade alta e retornar erro (exit code 1) se houver alertas (ideal para CI)
suiteplay scan ./minhas_skills --severity high --fail-on-alerts

# Alterar limites e não varrer subpastas
suiteplay scan ./minhas_skills --no-recursive --max-size-mb 5 --max-depth 8

# Auditar sem mover arquivos; listar e restaurar itens da Geladeira
suiteplay scan ./minhas_skills --no-freeze
suiteplay freezer list
suiteplay freezer thaw FRZ-ID
```

O baseline persiste em `settings.json` e libera varreduras individuais após uma execução completa sem cancelamento. O scanner só avalia tipos de arquivo suportados e acessíveis; **não garante que o SO esteja livre de malware**. Com a Geladeira ativa, apenas sinais técnicos distintos em linhas diferentes, incluindo ao menos um alerta alto, autorizam o congelamento automático. Um link suspeito isolado ou uma frase isolada permanecem como **ALERTA** para revisão humana. A Geladeira copia o arquivo, verifica SHA-256, registra o índice e só então remove o original. Use `--no-freeze` para auditoria. Arquivos em diretórios protegidos do SO ou do Suite Play permanecem no lugar. A CLI mostra a tabela consolidada e aceita `--save-table arquivo.csv`.

### Integração MCP local

Com o extra `mcp` instalado como ferramenta no PATH, configure o cliente MCP para iniciar o processo por stdio. Exemplo genérico de configuração JSON para um cliente que usa a chave `mcpServers`:

```json
{
  "mcpServers": {
    "suiteplay": {
      "command": "suiteplay",
      "args": ["mcp"]
    }
  }
}
```

O comando `suiteplay mcp` aguarda mensagens do cliente na entrada padrão, sem abrir janela nem imprimir um menu. Se quiser escolher outro armazenamento local, coloque `"--data-dir", "CAMINHO"` nos argumentos **antes** de `"mcp"`, para que a CLI, TUI e o MCP compartilhem o mesmo baseline e a Geladeira. Cada cliente de IA exige sua própria configuração MCP; instalar o comando globalmente não altera automaticamente a configuração de outros aplicativos.

Para conferir a instalação e executar os testes MCP no PowerShell:

```powershell
$env:UV_CACHE_DIR = Join-Path (Get-Location) '.uv-cache'
uv sync --extra mcp --extra dev
$testRoot = Join-Path (Get-Location) ('.suiteplay-test-' + [guid]::NewGuid().ToString('N'))
uv run --offline --extra mcp --extra dev python -m pytest -q tests\test_mcp_server.py -p no:cacheprovider --basetemp $testRoot
```

O servidor expõe `suiteplay_status`, `suiteplay_start_full_system_scan`, `suiteplay_start_target_scan`, `suiteplay_scan_status`, `suiteplay_cancel_scan`, `suiteplay_scan_alerts`, `suiteplay_frozen_items`, `suiteplay_watch_status` e `suiteplay_watch_alerts`. As varreduras são assíncronas: o início retorna um `scan_id`, e o cliente consulta o progresso e os resultados com esse identificador. A verificação individual continua bloqueada até o baseline. **O MCP somente audita:** não oferece ferramenta para congelar ou restaurar arquivos, e suas varreduras não movem arquivos. Os resultados MCP incluem caminho, regra, categoria, severidade e linha, sem enviar trechos nem conteúdo dos arquivos. O agente pode consultar os alertas recentes do monitor pelas ferramentas de leitura.

Para um teste local visível, execute da raiz do projeto:

```powershell
$env:UV_CACHE_DIR = Join-Path (Get-Location) '.uv-cache'
uv run --offline --extra mcp python scripts/test_mcp_local.py
```

Esse comando inicia um cliente MCP de teste, verifica o servidor real por stdio e usa uma pasta temporária para testar o baseline e um alerta. Ele imprime o resultado e salva `relatorio_mcp_local_*.json` na raiz do projeto. **Não varre o SO real nem altera seu baseline.** Em Linux/macOS, após instalar `.[mcp]`, execute `./.venv/bin/python scripts/test_mcp_local.py`.

### 3. Lista de bloqueio e exceções

No menu de texto, use `/rules`. Os comandos diretos equivalentes são:

```bash
# Visualizar as regras nativas protegidas e os indicadores locais
suiteplay rules list

# Adicionar um domínio suspeito personalizado
suiteplay rules add --id USR-DOM-10 --type domain --pattern dominio-suspeito.exemplo \
  --severity high --name "Domínio bloqueado internamente" --source "SecOps Local"

# Carregar listas de indicadores suspeitos em TXT, MD, CSV ou JSON
suiteplay rules import ./examples/lista_links_suspeitos.txt --source "Minha Lista TXT de Vírus"
suiteplay rules import ./examples/lista_ameacas_comunidade.md --source "Boletim Markdown"
suiteplay rules import ./examples/lista_dominios_exemplo.csv
suiteplay rules import ./examples/regras_personalizadas_exemplo.json

# Exportar suas regras e links personalizados em JSON, CSV, TXT ou MD
suiteplay rules export minhas_regras.json --format json
suiteplay rules export meus_links.txt --format txt
suiteplay rules export meus_links.md --format md

# Permitir apenas o domínio exato ou a URL exata indicada
suiteplay exceptions add domain exemplo.com --reason "Falso positivo revisado"
suiteplay exceptions add url https://exemplo.com/pagina --reason "URL homologada"
suiteplay exceptions list
suiteplay exceptions remove EXC-ID
```

As exceções ficam em `exceptions.json`. Uma exceção de domínio cobre somente aquele host, sem liberar automaticamente subdomínios; uma exceção de URL cobre somente o endereço completo. Elas suprimem apenas indicadores de link. Detecções de prompt injection, credenciais, exfiltração estrutural e execução continuam ativas. Links na lista de bloqueio são indícios para revisão, não prova de infecção.
Regras personalizadas antigas do tipo `regex` ou `literal` permanecem preservadas em `custom_rules.json`, mas deixam de ser aplicadas pelo scanner; a lista administrável aceita apenas domínios e URLs.

### 4. Interface Documentada para Plugins Python (Opcional e Desativada por Padrão)

Por segurança, o **Suite Play** **jamais executa scripts Python automaticamente**. Prefira sempre regras declarativas (JSON/CSV). Caso um auditor avançado deseje usar um script Python próprio (veja o modelo em `examples/plugin_exemplo_desativado.py`):

1. Copie o arquivo `.py` manualmente para a pasta `plugins/` exibida em `suiteplay rules plugins`.
2. Aprove explicitamente o hash SHA-256 exato do arquivo:
   ```bash
   suiteplay rules approve-plugin meu_plugin.py --consent ACEITO_EXECUTAR_PLUGINS_LOCAIS
   ```
3. Execute a varredura exigindo o token explícito em tempo de execução:
   ```bash
   suiteplay scan ./pasta --enable-plugins --plugin-consent ACEITO_EXECUTAR_PLUGINS_LOCAIS
   ```
*(Se um único byte do plugin for modificado depois da aprovação, a verificação SHA-256 bloqueia sua execução automaticamente).*

---

## 📦 Empacotamento, Antivírus e Distribuição (`suiteplay.app`)

O **Suite Play** foi projetado para passar limpo pelas verificações nativas do **Windows (Microsoft Defender / SmartScreen)**, **macOS (Gatekeeper / XProtect)** e **Linux (ClamAV)**:
- Zero chamadas a `subprocess`, `ctypes`, `winreg`, `socket`, `eval` ou `exec` no núcleo (validado via AST em `scripts/verify_security_hygiene.py`);
- Auto-varredura contínua (`Self-Scan`) garantindo zero assinaturas suspeitas no próprio código;
- Empacotamento limpo com `--onedir` e `--noupx` (sem compressão UPX e sem extração oculta em pastas temporárias) + metadados PE oficiais no Windows (`scripts/windows_version_info.txt`).

Consulte os guias completos:
- 👉 [Conformidade com Antivírus e Verificação dos SOs](docs/CONFORMIDADE_ANTIVIRUS_E_SO.md)
- 👉 [Guia de Empacotamento, Releases e Distribuição em `suiteplay.app`](docs/DISTRIBUICAO_E_RELEASES.md)

---

## 🔍 Limitações Conhecidas

- **Falsos Positivos:** Artigos educacionais sobre cibersegurança, testes de penetração ou exemplos de *prompt injection* (como o próprio arquivo `examples/skills_demonstracao/skill_suspeita_demonstracao.md`) contêm padrões reais de ataque e gerarão alertas legítimos que cabe à pessoa revisora contextualizar.
- **Falsos Negativos:** Ataques semânticos sutis escritos em linguagem natural pura sem gatilhos imperativos conhecidos, payloads divididos entre múltiplos arquivos ou criptografados com chave externa não são detectáveis apenas por expressões regulares estáticas.
- **Arquivos Não Textuais:** Arquivos binários (imagens compiladas, PDFs binários, executáveis, arquivos compactados `.zip`) são ignorados com aviso no resumo.

---

## 🤝 Como Contribuir

1. Faça um *fork* do repositório e crie uma *branch* descritiva (`git checkout -b feat/nova-regra-heuristica`).
2. Ao propor novas regras em `src/suiteplay/builtin_rules.py`, inclua sempre contexto suficiente na expressão regular para evitar falsos positivos em documentações comuns e adicione testes correspondentes em `tests/`.
3. Execute `pytest` localmente para garantir que toda a suíte passe.
4. Abra um *Pull Request* explicando o cenário coberto.

---

## 💙 Apoie o Projeto (Doação)

**Projeto independente brasileiro, criado por Marcelo Augusto Dias.**

Se o **Suite Play** ([suiteplay.app](https://suiteplay.app)) ajudou a proteger suas skills, agentes de IA e arquivos `.MD`, considere apoiar o desenvolvimento open source via **PayPal** utilizando a conta oficial:

- **PayPal:** `marcelo_augustodias@hotmail.com`
- Você também pode abrir o link oficial diretamente pela aba **Sobre e Segurança** do aplicativo ou executando `suiteplay about --open-donate`.
- *Privacidade:* O Suite Play nunca coleta, processa nem armazena informações financeiras ou pessoais.

---

## 📄 Licença

Distribuído sob a licença open source **MIT**. Veja o arquivo [LICENSE](LICENSE) para mais detalhes.
