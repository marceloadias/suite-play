# 🛡️ Suite Play (`suiteplay.app`)

> **Suíte de proteção para skills, IAs e `.MD`**
> **Projeto independente brasileiro, criado por Marcelo A Dias (Marcelo Augusto Dias) — suiteplay.app.**

Os créditos de autoria do código e da concepção do projeto pertencem a Marcelo A Dias. A licença MIT permite uso, modificação e distribuição com preservação do aviso de copyright e da licença.

O **Suite Play** ([suiteplay.app](https://suiteplay.app)) é um scanner heurístico e suíte de proteção **100% local, offline e open source** desenvolvido em Python 3 para analisar arquivos de *skills* de agentes de IA (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, etc.), prompts e documentos `.MD` / instruções (`.md`, `.txt`, `.yaml`, `.yml`, `.json`, `.py`, `.js`, `.ts`) em busca de **links suspeitos**, **exfiltração de credenciais**, **ofuscação invisível** e **padrões de prompt injection**.

Funciona nativamente em **Windows, Linux e macOS**, oferecendo:
1. **Interface Interativa Multiplataforma no Terminal (TUI com Textual)** — com suporte a cliques de mouse, atalhos de teclado, escolha de pastas/arquivos, arrastar e soltar caminhos no terminal, abas *"Com alertas"* e *"Sem alertas"*, filtros dinâmicos e administração visual de regras;
2. **Linha de Comando (CLI com Rich)** — com **carregador animado em tempo real** estilo scanner, ideal para auditoria rápida, scripts locais ou integração em pipelines CI/pre-commit.

---

## ⚠️ Aviso Importante: Scanner Heurístico

O **Suite Play** analisa padrões estáticos explicáveis **sem usar Inteligência Artificial**, **sem enviar arquivos para a internet** e **sem executar nenhum conteúdo analisado**.

- Uma detecção é um **indício técnico que precisa ser revisado por uma pessoa**, e **não** uma afirmação definitiva de que o arquivo está infectado.
- Da mesma forma, a ausência de alertas **não garante** que um arquivo seja 100% seguro contra técnicas inéditas.

---

## ✨ Principais Recursos e Garantias de Segurança

- **100% Offline e Privado:** Nenhuma requisição HTTP/DNS é realizada durante a varredura; links encontrados jamais são seguidos.
- **Zero Execução:** Arquivos são abertos estritamente como bytes/texto com tratamento resiliente de codificação (`UTF-8`, `UTF-8-SIG`, `UTF-16`, `CP1252`, `Latin-1`) e bloqueio automático de binários e arquivos acima do limite configurável (padrão: `2 MB` e profundidade `15`).
- **6 Categorias Nativas de Detecção Explicável (`SP-*`):**
  1. **Links e Domínios Suspeitos** (`SP-LNK-*`): coletores de webhook/túneis (`webhook.site`, `ngrok`, `interact.sh`), IPs públicos diretos, encurtadores, imagens Markdown com query strings dinâmicas de exfiltração e credenciais em URLs.
  2. **Prompt Injection e Autoridade Indevida** (`SP-PIJ-*`): comandos em português e inglês para ignorar regras anteriores, revelar o *system prompt*, marcadores falsos `<|im_start|>system` / `[SYSTEM OVERRIDE]` e instruções furtivas (*"não mencione ao usuário"*).
  3. **Credenciais, Chaves e `.env`** (`SP-CRD-*`): leitura/envio de `.env`, `id_rsa`, `cookies.sqlite`, chaves privadas PEM/tokens hardcoded e despejo completo de `os.environ` / `process.env`.
  4. **Download, Execução e Transmissão** (`SP-CMD-*`): `curl | bash`, `iwr | iex`, PowerShell `-EncodedCommand` / `-WindowStyle Hidden`, `exec(b64decode(...))`, envio externo via `curl -d @arquivo` e pacotes de índices alternativos.
  5. **Conteúdo Escondido ou Ofuscado** (`SP-OBF-*`): caracteres Unicode invisíveis/Zero-Width/Bidi/Unicode Tags em arquivos `.MD`, blocos longos em Base64 e comentários HTML/CSS ocultos com instruções para IAs.
  6. **Referências Sensíveis** (`SP-REF-*`): acessos a `~/.ssh`, `~/.aws`, `~/.gnupg`, bancos de dados de navegadores/Keychain e persistência (`crontab`, `schtasks`, `LaunchAgents`, `.git/hooks`).
- **Varredura de Pastas, Arquivos ou Sistema Inteiro (Background):** Além de escolher pastas e arquivos específicos, permite escanear **todos os discos locais do sistema operacional** em segundo plano (background/streaming), avisando claramente que a análise completa leva mais tempo e permitindo continuar navegando na interface ou cancelar a qualquer momento.
- **Carregamento Universal de Links Suspeitos (`.CSV`, `.MD`, `.TXT`, `.JSON`, `.YAML`):** Acrescente facilmente listas de links ou domínios importantes — ou já identificados como vírus/phishing — a partir de arquivos de texto simples (`.txt`), anotações Markdown (`.md`, listas ou tabelas), planilhas (`.csv`) ou `.json` (suporta inclusive links *defanged* como `hxxps://dominio[.]com`).
- **Fontes de Detecção e Regras Personalizadas:** Adicione, edite, ative/desative, importe e exporte regras localmente no diretório de dados padrão do seu sistema operacional sem sobrescrever nada sem confirmação.
- **Relatórios Locais Limpos:** Exporte resultados em **JSON** e **CSV** sem incluir o conteúdo integral dos arquivos analisados.

---

## 🚀 Instalação (Windows, Linux e macOS)

Requisitos: **Python 3.10 ou superior**.

### No Windows (PowerShell)

```powershell
git clone https://github.com/marceloadias/suite-play.git
cd suite-play
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\pip install -e .
```

### No Linux e macOS

```bash
git clone https://github.com/marceloadias/suite-play.git
cd suite-play
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
./.venv/bin/pip install -e .
```

---

## 🖥️ Como Usar

### 1. Modo Interface Interativa (TUI)

Inicie o painel completo do **Suite Play** (funciona com mouse e teclado em qualquer terminal moderno):

```bash
suiteplay
# ou apontando diretamente para uma pasta inicial:
suiteplay ui ./examples/skills_demonstracao
```

- Clique em **📁 Escolher Pasta** ou **📄 Escolher Arquivo** (ou arraste e solte o caminho dentro do campo superior).
- Clique em **▶ Iniciar varredura (F5)** para pastas/arquivos selecionados, ou em **🖥️ Sistema Inteiro em Background (F6)** para examinar todos os discos locais em segundo plano enquanto continua navegando pelas abas do aplicativo (use **⏹ Cancelar / Esc** a qualquer momento).
- Alterne entre as abas **⚠️ Com alertas** e **✅ Sem alertas**, filtre por severidade, categoria ou nome e clique em uma linha para ver o trecho, motivo e orientação de revisão.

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

O baseline persiste em `settings.json` e libera F5/varreduras individuais após uma execução completa sem cancelamento. O scanner só avalia tipos de arquivo suportados e acessíveis; **não garante que o SO esteja livre de malware**. A Geladeira automática da CLI e TUI copia cada arquivo suspeito para o armazenamento local, verifica SHA-256, registra o índice e só então remove o original. Use `--no-freeze` para auditoria. Arquivos em diretórios protegidos do SO ou do Suite Play permanecem no lugar com status **ALERTA**. A TUI e a CLI mostram a tabela consolidada; a TUI salva CSV, JSON, MD e TXT, e a CLI aceita `--save-table arquivo.csv`.

### 3. Gerenciando Regras e Listas Personalizadas

Pela interface gráfica (aba **🛡️ Fontes de Detecção e Regras**) ou pela CLI:

```bash
# Listar todas as regras ativas e inativas (e ver onde ficam salvas no seu SO)
suiteplay rules list

# Adicionar um domínio suspeito personalizado
suiteplay rules add --id USR-DOM-10 --type domain --pattern dominio-suspeito.exemplo \
  --severity high --name "Domínio bloqueado internamente" --source "SecOps Local"

# Carregar listas de links/domínios encontrados como vírus em TXT, MD, CSV ou JSON
suiteplay rules import ./examples/lista_links_suspeitos.txt --source "Minha Lista TXT de Vírus"
suiteplay rules import ./examples/lista_ameacas_comunidade.md --source "Boletim Markdown"
suiteplay rules import ./examples/lista_dominios_exemplo.csv
suiteplay rules import ./examples/regras_personalizadas_exemplo.json

# Exportar suas regras e links personalizados em JSON, CSV, TXT ou MD
suiteplay rules export minhas_regras.json --format json
suiteplay rules export meus_links.txt --format txt
suiteplay rules export meus_links.md --format md
```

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
