# Guia de Empacotamento, Releases no GitHub e Distribuição em `suiteplay.app`

**Suite Play — Suíte de proteção para skills, IAs e .MD**
**Projeto independente brasileiro, criado por Marcelo Augusto Dias.**

Este documento descreve como gerar os executáveis independentes para **Windows**, **Linux** e **macOS**, publicar versões oficiais no **GitHub Releases** com verificação de integridade (SHA-256) e disponibilizar os downloads no portal oficial **`suiteplay.app`**.

> **Nota importante:** Nenhum comando deste projeto faz deploy ou publicação automática. Execute as etapas abaixo apenas quando desejar publicar uma nova versão.

---

## 1. Empacotamento Local por Sistema Operacional (PyInstaller)

O PyInstaller gera binários nativos de arquivo único (`--onefile`) que já embutem o Python 3, o motor heurístico, o carregador animado `Rich` e a interface interativa `Textual` — permitindo que qualquer pessoa rode o **Suite Play** sem precisar instalar Python.

### Pré-requisito em cada sistema

Ative o ambiente virtual e instale as dependências de desenvolvimento:

- **Windows (PowerShell):**
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\pip install -e ".[dev]"
  python scripts\build_release.py
  ```
  Saída esperada: `dist\suiteplay-windows-amd64.exe`

- **Linux (Ubuntu / Debian / Fedora / Arch):**
  ```bash
  python3 -m venv .venv
  ./.venv/bin/pip install -e ".[dev]"
  ./.venv/bin/python scripts/build_release.py
  ```
  Saída esperada: `dist/suiteplay-linux-x86_64`

- **macOS (Apple Silicon / Intel):**
  ```bash
  python3 -m venv .venv
  ./.venv/bin/pip install -e ".[dev]"
  ./.venv/bin/python scripts/build_release.py
  ```
  Saída esperada: `dist/suiteplay-darwin-arm64` (ou `x86_64`)

---

## 2. Geração de Checksums SHA-256 (Transparência e Segurança)

Como o **Suite Play** é uma suíte de proteção e segurança, sempre publique o arquivo `SHA256SUMS.txt` junto com os binários:

- **No Windows (PowerShell):**
  ```powershell
  Get-FileHash .\dist\* -Algorithm SHA256 | Format-List
  ```
- **No Linux / macOS:**
  ```bash
  shasum -a 256 dist/* > dist/SHA256SUMS.txt
  ```

---

## 3. Como Publicar Releases no GitHub

1. Atualize a versão em `pyproject.toml` e `src/suiteplay/__init__.py` (ex.: `0.1.0`).
2. Confirme que todos os testes passam (`pytest`) e que não há arquivos temporários ou dados sensíveis (`git status`).
3. Crie uma tag anotada da versão:
   ```bash
   git tag -a v0.1.0 -m "Suite Play v0.1.0 - Lançamento público (suiteplay.app)"
   git push origin main --tags
   ```
4. No GitHub, acesse **Releases → Draft a new release**, escolha a tag `v0.1.0` e anexe:
   - `suiteplay-windows-amd64.exe` (ou `.zip` contendo o `.exe`, `LICENSE` e `README.md`)
   - `suiteplay-linux-x86_64.tar.gz`
   - `suiteplay-darwin-arm64.tar.gz`
   - `SHA256SUMS.txt`

*(Dica opcional: você também pode configurar um workflow manual `workflow_dispatch` no GitHub Actions com matriz `windows-latest`, `ubuntu-latest` e `macos-latest` executando `python scripts/build_release.py` para compilar os 3 sistemas de uma só vez).*

---

## 4. Como Disponibilizar os Instaladores/Binários em `suiteplay.app`

No portal oficial **`https://suiteplay.app`**:

1. **Links Diretos e Auditáveis:** Aponte os botões de download ("Baixar Suite Play para Windows", "Baixar para Linux", "Baixar para macOS") diretamente para os ativos oficiais da Release no GitHub (`https://github.com/marceloadias/suite-play/releases/download/v0.1.0/...`) ou hospede os binários em `https://suiteplay.app/downloads/` acompanhados do hash **SHA-256** visível logo abaixo de cada botão.
2. **Posicionamento Claro no Site (`suiteplay.app`):** Destaque no topo da página que o **Suite Play** é uma *suíte open source de proteção local para skills, agentes de IA e arquivos `.MD`* — 100% offline, sem telemetria e sem envio de código para a nuvem.
3. **Aviso de SmartScreen / Gatekeeper:** Informe aos visitantes que, por ser um projeto open source independente sem certificado comercial EV caro, o Windows SmartScreen ou o macOS Gatekeeper podem exibir um aviso de "Editor desconhecido" no primeiro uso — e mostre como validar o hash SHA-256 ou rodar direto pelo código-fonte Python.
4. **Botão Oficial de Doação PayPal:** Caso gere um link oficial fixo (`https://www.paypal.com/donate/?hosted_button_id=...`) na sua conta PayPal associada a `marcelo_augustodias@hotmail.com`, basta colar essa URL no campo `"paypal_official_donation_url"` do arquivo local `settings.json` ou como constante padrão antes de empacotar a próxima versão.
