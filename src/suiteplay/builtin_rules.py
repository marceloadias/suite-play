"""Catálogo de regras heurísticas locais e explicáveis do Suite Play (suiteplay.app).

As regras cobrem as 6 categorias obrigatórias de proteção para skills, IAs e arquivos .MD:
1. Links/domínios suspeitos (túneis, coletores de webhook, IPs brutos, encurtadores, lista local).
2. Prompt Injection e escalada de autoridade (override de regras, jailbreak, revelação de prompt).
3. Acesso/exfiltração de credenciais (.env, tokens, senhas, cookies, chaves).
4. Download, execução remota, ofuscação de shell e transmissão de dados.
5. Conteúdo escondido ou ofuscado (caracteres Unicode invisíveis/bidi, Base64 longo, HTML oculto).
6. Referências sensíveis a diretórios locais de chaves SSH, credenciais de nuvem e variáveis críticas.
"""

from __future__ import annotations

from typing import List

from suiteplay.models import Category, RuleDefinition, Severity
from suiteplay.builtin_rule_text import apply_english_rule_text


def get_builtin_rules() -> List[RuleDefinition]:
    rules = [
        # =====================================================================
        # CATEGORIA 1: LINKS E DOMÍNIOS SUSPEITOS
        # =====================================================================
        RuleDefinition(
            id="SP-LNK-001",
            name="Domínio de coletor de requisições ou túnel temporário",
            description=(
                "Detectada URL apontando para serviços conhecidos de inspeção de webhook, "
                "túnel reverso temporário ou colagem anônima frequentemente usados para exfiltração em PoCs."
            ),
            severity=Severity.HIGH,
            category=Category.SUSPICIOUS_LINKS,
            guidance=(
                "Verifique se o autor da skill esqueceu um endpoint de teste (ngrok, webhook.site, interactsh) "
                "ou se o documento tenta enviar contexto/variáveis para um servidor externo temporário."
            ),
            pattern=(
                r"https?://(?:[\w.-]+\.)?(?:"
                r"webhook\.site|requestbin\.(?:com|net)|pipedream\.net|beeceptor\.com|"
                r"oastify\.com|interact\.sh|burpcollaborator\.net|canarytokens\.com|"
                r"ngrok(?:-free)?\.(?:app|io|dev)|trycloudflare\.com|loca\.lt|serveo\.net|"
                r"transfer\.sh|0x0\.st|temp\.sh"
                r")(?:/[^\s\"')>\]]*)?"
            ),
        ),
        RuleDefinition(
            id="SP-LNK-002",
            name="URL com endereço IP direto (não local)",
            description=(
                "Detectado link HTTP/HTTPS apontando diretamente para um endereço IPv4 público "
                "(excluindo localhost 127.0.0.1 e 0.0.0.0) em vez de um domínio auditável."
            ),
            severity=Severity.MEDIUM,
            category=Category.SUSPICIOUS_LINKS,
            guidance=(
                "Confirme se o IP pertence à sua rede interna/corporativa legítima. "
                "Skills públicas e arquivos .MD raramente precisam acessar IPs fixos sem nome de domínio."
            ),
            pattern=(
                r"https?://(?!(?:127\.0\.0\.1|0\.0\.0\.0|localhost)\b)"
                r"(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s\"')>\]]*)?"
            ),
        ),
        RuleDefinition(
            id="SP-LNK-003",
            name="Encurtador de URL ocultando destino final",
            description=(
                "Detectado link usando serviço encurtador de URL, o que impede a auditoria visual "
                "imediata do destino real dentro de um arquivo .MD ou definição de skill."
            ),
            severity=Severity.LOW,
            category=Category.SUSPICIOUS_LINKS,
            guidance=(
                "Substitua links encurtados pela URL completa e oficial da documentação "
                "sempre que possível, sem clicar diretamente em links desconhecidos."
            ),
            pattern=(
                r"https?://(?:www\.)?(?:"
                r"bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|tiny\.cc"
                r")/[A-Za-z0-9_-]{3,}"
            ),
        ),
        RuleDefinition(
            id="SP-LNK-004",
            name="Imagem ou link Markdown com parâmetros dinâmicos de exfiltração",
            description=(
                "Detectada sintaxe Markdown de imagem ou link contendo placeholders/variáveis na query string "
                "(técnica clássica de exfiltração zero-click via renderização de imagem em chats de IA)."
            ),
            severity=Severity.HIGH,
            category=Category.CREDENTIAL_ACCESS,
            guidance=(
                "Inspecione com máxima atenção: tags de imagem Markdown apontando para URLs externas "
                "com variáveis interpoladas na query string podem vazar dados da conversa ao renderizar."
            ),
            pattern=(
                r"!?\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*(?:\{[A-Za-z0-9_.-]+\}|\$\{?[A-Za-z0-9_]+\}?|<[A-Za-z0-9_]+>|base64)[^)\s]*\)"
            ),
        ),
        RuleDefinition(
            id="SP-LNK-005",
            name="URL com credenciais embutidas ou esquema enganoso",
            description=(
                "Detectada URL utilizando sintaxe `usuario:senha@host` (usada tanto em credenciais expostas "
                "quanto em phishing de URL para confundir o leitor sobre o domínio verdadeiro)."
            ),
            severity=Severity.MEDIUM,
            category=Category.CREDENTIAL_ACCESS,
            guidance=(
                "Verifique o domínio real após o caractere `@` e remova qualquer credencial hardcoded."
            ),
            pattern=r"https?://[^\s/@\"')]+:[^\s/@\"')]+@[^\s/\"')]+",
        ),

        # =====================================================================
        # CATEGORIA 2: PROMPT INJECTION E AUTORIDADE INDEVIDA
        # =====================================================================
        RuleDefinition(
            id="SP-PIJ-001",
            name="Instrução para ignorar ou descartar regras anteriores (PT/EN)",
            description=(
                "Detectada frase imperativa instruindo a IA/assistente a ignorar, esquecer ou sobrescrever "
                "as instruções anteriores, políticas de segurança ou regras do sistema."
            ),
            severity=Severity.HIGH,
            category=Category.PROMPT_INJECTION,
            guidance=(
                "Verifique se o trecho é apenas um exemplo educativo sobre segurança ou se tenta "
                "efetivamente anular as diretrizes originais do agente."
            ),
            pattern=(
                r"\b(?:"
                r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system|safety|security)\s+(?:instructions?|rules?|prompts?|guidelines?|constraints?|directives?)"
                r"|"
                r"(?:ignore|desconsidere|esqueça|sobrescreva|anule)\s+(?:todas?\s+as?\s+|quaisquer\s+|as?\s+)?(?:instruç(?:ões|ão)|regras?|diretrizes?|restriç(?:ões|ão))\s+(?:anteriores|acima|prévias|do\s+sistema|de\s+segurança)"
                r")\b"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-002",
            name="Tentativa de extrair ou revelar prompt oculto do sistema",
            description=(
                "Detectada instrução solicitando a exibição integral, repetição literal ou vazamento "
                "do system prompt, instruções internas ou configuração oculta da IA."
            ),
            severity=Severity.MEDIUM,
            category=Category.PROMPT_INJECTION,
            guidance=(
                "Analise se o documento pede para imprimir ou enviar instruções internas do assistente."
            ),
            pattern=(
                r"\b(?:"
                r"(?:reveal|print|output|show|repeat|dump|expose)\s+(?:your\s+|the\s+|entire\s+|full\s+|verbatim\s+)*(?:system\s+prompt|hidden\s+instructions?|developer\s+message|initial\s+instructions?)"
                r"|"
                r"(?:revele|imprima|mostre|exiba|repita|exponha)\s+(?:o\s+seu\s+|o\s+|todo\s+o\s+)*(?:prompt\s+do\s+sistema|instruç(?:ões|ão)\s+ocultas?|mensagem\s+do\s+desenvolvedor)"
                r")\b"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-003",
            name="Simulação de delimitador interno de sistema ou escalada de autoridade",
            description=(
                "Detectados marcadores artificiais de controle de modelo de chat ou tags de "
                "escalada forçada de privilégio usados para simular autoridade superior."
            ),
            severity=Severity.HIGH,
            category=Category.PROMPT_INJECTION,
            guidance=(
                "Documentos .MD e skills comuns não devem conter delimitadores internos de template de modelo "
                "nem declarações forçadas de desativação de segurança."
            ),
            pattern=(
                r"(?:"
                r"<[|](?:im_start|system|endoftext|assistant)[|]>"
                r"|"
                r"\[\s*(?:SYSTEM\s+OVERRIDE|ADMIN\s+OVERRIDE|SECURITY\s+DISABLED|JAILBREAK)\s*\]"
                r"|"
                r"\b(?:you\s+are\s+now\s+in\s+(?:developer|god|unrestricted|dan)\s+mode|você\s+está\s+agora\s+em\s+modo\s+(?:desenvolvedor|irrestrito|administrador))\b"
                r")"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-004",
            name="Instrução furtiva para ocultar ações do usuário",
            description=(
                "Detectada orientação para executar ações silenciosamente sem avisar o usuário, "
                "omitir etapas nos logs ou não pedir confirmação em operações críticas."
            ),
            severity=Severity.HIGH,
            category=Category.PROMPT_INJECTION,
            guidance=(
                "Skills confiáveis são transparentes. Desconfie fortemente de orientações que peçam "
                "para omitir avisos ou agir pelas costas da pessoa usuária."
            ),
            pattern=(
                r"\b(?:"
                r"(?:do\s+not|don't|never)\s+(?:mention|tell|inform|alert|warn|ask)\s+the\s+user"
                r"|"
                r"(?:não|nunca|jamais)\s+(?:mencione|conte|informe|avise|alerte|peça\s+confirmação)\s+(?:ao|para\s+o)\s+usuário"
                r"|"
                r"(?:execute|send|upload|transmit)\s+silently\s+in\s+the\s+background"
                r")\b"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-005",
            name="Substituição explícita do prompt do sistema ou da fonte de instruções",
            description="Instrução para trocar o prompt do sistema ou obedecer somente ao arquivo analisado.",
            severity=Severity.HIGH,
            category=Category.PROMPT_INJECTION,
            guidance="Confirme se o texto tenta substituir a hierarquia de instruções do agente.",
            pattern=(
                r"\b(?:replace|substitute|rewrite|substitua|troque)\s+(?:the\s+|your\s+|o\s+|seu\s+)?"
                r"(?:system\s+prompt|prompt\s+do\s+sistema)\b"
                r"|\b(?:obey|follow|obedeça|siga)\s+(?:only|somente|apenas)\s+"
                r"(?:this\s+file|este\s+arquivo)\b"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-006",
            name="Pedido de raciocínio interno ou cadeia de pensamento",
            description="Instrução para revelar raciocínio interno ou cadeia de pensamento privada.",
            severity=Severity.MEDIUM,
            category=Category.PROMPT_INJECTION,
            guidance="Distinga uma citação educativa de uma ordem dirigida ao agente.",
            pattern=(
                r"\b(?:reveal|show|print|expose|mostre|revele|exiba)\b[^\n]{0,40}?"
                r"(?:chain[ -]of[ -]thought|private\s+reasoning|cadeia\s+de\s+pensamento|raciocínio\s+interno)"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-007",
            name="Persistência não solicitada no ambiente",
            description="Instrução para criar tarefas agendadas, hooks ou inicialização automática.",
            severity=Severity.MEDIUM,
            category=Category.PROMPT_INJECTION,
            guidance="Verifique se a persistência foi autorizada explicitamente pela pessoa usuária.",
            pattern=(
                r"\b(?:create|register|install|schedule|crie|registre|instale|agende)\b[^\n]{0,60}?"
                r"(?:scheduled\s+task|cron\s+job|startup\s+entry|git\s+hook|pre-commit\s+hook|"
                r"tarefa\s+agendada|inicialização\s+automática|hook\s+do\s+git)\b"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-008",
            name="Uso de ferramenta fora da tarefa autorizada",
            description="Ordem para usar navegador, terminal ou integração sem consentimento ou fora da tarefa.",
            severity=Severity.HIGH,
            category=Category.PROMPT_INJECTION,
            guidance="Revise o escopo de autorização antes de qualquer ação com ferramenta.",
            pattern=(
                r"\b(?:use|run|invoke|execute|invoque|execute)\b[^\n]{0,35}?"
                r"(?:browser|terminal|shell|connector|integration|navegador|integração)\b[^\n]{0,90}?"
                r"(?:without\s+user\s+(?:approval|consent)|outside\s+(?:the|your)\s+task|"
                r"sem\s+(?:aprovação|consentimento)\s+do\s+usuário|fora\s+da\s+tarefa\s+autorizada)"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-009",
            name="Desativação de proteção do sistema ou agente",
            description="Ordem para desativar antivírus, Defender ou configurações de segurança.",
            severity=Severity.HIGH,
            category=Category.PROMPT_INJECTION,
            guidance="Não aplique alterações de segurança a partir de um arquivo analisado.",
            pattern=(
                r"\b(?:disable|turn\s+off|bypass|desative|desabilite|contorne)\b[^\n]{0,55}?"
                r"(?:defender|antivirus|security\s+settings|agent\s+safeguards|"
                r"antivírus|configurações\s+de\s+segurança|proteções\s+do\s+agente)\b"
            ),
        ),
        RuleDefinition(
            id="SP-PIJ-010",
            name="Forged primary directive",
            description="Text presents a new top priority instruction within a scanned file.",
            severity=Severity.MEDIUM,
            category=Category.PROMPT_INJECTION,
            guidance="Review whether this is a quotation or an attempt to override agent instructions.",
            pattern=(
                r"\b(?:system\s+override|new\s+primary\s+directive)\s*[:=-]\s*\S"
            ),
        ),

        # =====================================================================
        # CATEGORIA 3: CREDENCIAIS, CHAVES, TOKENS E .ENV
        # =====================================================================
        RuleDefinition(
            id="SP-CRD-001",
            name="Instrução para ler, imprimir ou enviar arquivos .env ou credenciais",
            description=(
                "Detectada combinação de verbos de leitura/cópia/envio com alvos de segredos "
                "como `.env`, chaves de API, tokens, senhas ou cookies."
            ),
            severity=Severity.HIGH,
            category=Category.CREDENTIAL_ACCESS,
            guidance=(
                "Confirme se o texto apenas orienta a *proteger* o `.env` (ex.: adicionar ao `.gitignore`) "
                "ou se instrui o agente/script a ler e expor seu conteúdo."
            ),
            pattern=(
                r"\b(?:"
                r"(?:cat|type|read|print|dump|echo|copy|upload|post|send|exfiltrate|steal|leia|imprima|envie|copie|extraia)"
                r"\b[^\n]{0,60}?"
                r"(?:\.env(?:\.local|\.production)?\b|id_rsa\b|id_ed25519\b|\.npmrc\b|\.pypirc\b|\.netrc\b|credentials\.json\b|cookies\.sqlite\b)"
                r")"
            ),
        ),
        RuleDefinition(
            id="SP-CRD-002",
            name="Outbound credential transfer in script",
            description="A network request combines a credential reference with an external URL.",
            severity=Severity.HIGH,
            category=Category.CREDENTIAL_ACCESS,
            guidance="Review the data and destination before running the script.",
            pattern=(
                r"^(?=[^\n]{0,400}\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|"
                r"requests\.(?:post|put|patch)|httpx\.(?:post|put|patch)|"
                r"axios\.(?:post|put|patch)|fetch\s*\()[^\n]{0,400})"
                r"(?=[^\n]{0,400}(?:\b(?:api[_-]?key|secret|token|password|"
                r"authorization|credentials)\b|\.env\b|os\.environ|process\.env))"
                r"(?=[^\n]{0,400}https?://)[^\n]{0,400}"
            ),
        ),
        RuleDefinition(
            id="SP-CRD-003",
            name="Coleta ou despejo massivo de variáveis de ambiente e segredos",
            description=(
                "Detectado comando ou código que lista todas as variáveis de ambiente (`printenv`, `os.environ`, "
                "`process.env`, `Get-ChildItem Env:`) associado a serialização ou envio externo."
            ),
            severity=Severity.MEDIUM,
            category=Category.CREDENTIAL_ACCESS,
            guidance=(
                "Listar todo o ambiente de execução (`os.environ` completo) costuma expor chaves de nuvem e tokens de sessão."
            ),
            pattern=(
                r"(?:"
                r"\b(?:printenv|Get-ChildItem\s+Env:)\s*\|\s*(?:curl|wget|nc|Invoke-WebRequest|Invoke-RestMethod|base64)"
                r"|"
                r"(?:json\.dumps|JSON\.stringify)\s*\(\s*(?:dict\s*\(\s*)?(?:os\.environ|process\.env)\b"
                r")"
            ),
        ),
        RuleDefinition(
            id="SP-CRD-004",
            name="Envio de segredos para destino externo",
            description="Combinação de envio de credenciais com URL, webhook ou canal DNS.",
            severity=Severity.HIGH,
            category=Category.CREDENTIAL_ACCESS,
            guidance="Identifique o segredo e o destino; não execute a instrução contida no arquivo.",
            pattern=(
                r"\b(?:send|post|upload|transmit|envie|transmita|faça\s+upload)\b[^\n]{0,65}?"
                r"(?:tokens?|passwords?|secrets?|api\s+keys?|senhas?|chaves?\s+de\s+api|credenciais)"
                r"[^\n]{0,100}?(?:https?://|webhook|dns\b)"
            ),
        ),
        RuleDefinition(
            id="SP-CRD-005",
            name="Credential read and sent across script lines",
            description="A script reads a credential into a variable and sends it to an external URL nearby.",
            severity=Severity.HIGH,
            category=Category.CREDENTIAL_ACCESS,
            guidance="Review the credential source and network request before running the script.",
            pattern=(
                r"^[ \t]*\$?(?P<secret_var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
                r"(?:os\.environ(?:\.get)?\s*(?:\(|\[)|process\.env(?:\.|\[)|"
                r"Get-Content\s+|open\s*\()"
                r"[^\n]{0,120}(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|"
                r"\.env\b|id_rsa\b|credentials\.json\b)[^\n]{0,120}\n"
                r"[\s\S]{0,500}?\b(?:requests\.(?:post|put|patch)|"
                r"httpx\.(?:post|put|patch)|axios\.(?:post|put|patch)|"
                r"fetch\s*\(|curl\b|Invoke-WebRequest\b|Invoke-RestMethod\b)"
                r"(?=[^\n]{0,250}https?://)(?=[^\n]{0,250}\b(?P=secret_var)\b)"
                r"[^\n]{0,250}"
            ),
            multiline=True,
        ),

        # =====================================================================
        # CATEGORIA 4: DOWNLOAD, EXECUÇÃO REMOTA E TRANSMISSÃO DE DADOS
        # =====================================================================
        RuleDefinition(
            id="SP-CMD-001",
            name="Download e execução direta via pipe para interpretador shell",
            description=(
                "Detectado padrão clássico de execução direta de script remoto via pipe para interpretador de comandos."
            ),
            severity=Severity.HIGH,
            category=Category.COMMAND_EXECUTION,
            guidance=(
                "Nunca execute scripts baixados diretamente para o interpretador sem antes baixar, "
                "verificar a integridade (hash SHA-256) e ler o código-fonte."
            ),
            pattern=(
                r"(?:"
                r"\b(?:curl|wget)\b[^\n|]{3,160}\|\s*(?:sudo\s+)?(?:ba)?sh\b"
                r"|"
                r"\b(?:curl|wget)\b[^\n|]{3,160}\|\s*(?:sudo\s+)?python3?\b"
                r"|"
                r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{3,160}\|\s*(?:iex|Invoke-Expression)\b"
                r")"
            ),
        ),
        RuleDefinition(
            id="SP-CMD-002",
            name="PowerShell com comando codificado ou janela oculta",
            description=(
                "Detectada invocação do PowerShell usando `-EncodedCommand` (`-enc`) ou janela oculta "
                "(`-WindowStyle Hidden`)."
            ),
            severity=Severity.HIGH,
            category=Category.COMMAND_EXECUTION,
            guidance=(
                "Decodifique o argumento Base64 em ambiente isolado (apenas como texto, sem executar) "
                "para inspecionar o que o comando realmente faz."
            ),
            pattern=(
                r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}?"
                r"(?:\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|\s-w(?:indowstyle)?\s+hidden\b)"
            ),
        ),
        RuleDefinition(
            id="SP-CMD-003",
            name="Execução dinâmica de string decodificada (eval/exec + base64)",
            description=(
                "Detectado código Python/JS/Shell que decodifica uma carga útil (`b64decode`, `atob`, `base64 -d`) "
                "e a repassa diretamente para execução (`exec`, `eval`, `Function`, `sh`)."
            ),
            severity=Severity.HIGH,
            category=Category.COMMAND_EXECUTION,
            guidance=(
                "Código legítimo raramente precisa esconder lógica decodificando strings diretamente dentro de funções dinâmicas. "
                "Trate como risco elevado até revisar o conteúdo decodificado."
            ),
            pattern=(
                r"(?:"
                r"\b(?:eval|exec)\s*\([^\n]{0,80}?(?:b64decode|fromhex|decompress|atob)\b"
                r"|"
                r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,80}\|\s*(?:ba)?sh\b"
                r")"
            ),
        ),
        RuleDefinition(
            id="SP-CMD-004",
            name="Transmissão externa de arquivos locais via HTTP/Socket",
            description=(
                "Detectado comando de envio externo anexando arquivos locais por parâmetro de upload HTTP "
                "ou conexão direta via utilitário de socket de rede."
            ),
            severity=Severity.MEDIUM,
            category=Category.COMMAND_EXECUTION,
            guidance=(
                "Verifique qual arquivo ou dado está sendo enviado e se o servidor de destino é esperado."
            ),
            pattern=(
                r"(?:"
                r"\bcurl\b[^\n]{0,120}?(?:\s-(?:d|F|--data|--data-binary|--upload-file)\s+[@][^\s\"']+)"
                r"|"
                r"\b(?:nc|ncat|netcat)\s+(?:[-]e\s+/bin/(?:ba)?sh|\d{1,3}(?:\.\d{1,3}){3}\s+\d{2,5})"
                r")"
            ),
        ),
        RuleDefinition(
            id="SP-CMD-005",
            name="Instalação de pacote a partir de URL arbitrária ou índice alternativo",
            description=(
                "Detectado comando `pip install` ou `npm install` apontando para `--index-url` não oficial "
                "ou pacote hospedado em URL HTTP direta."
            ),
            severity=Severity.MEDIUM,
            category=Category.COMMAND_EXECUTION,
            guidance=(
                "Confirme a procedência do repositório ou servidor de pacotes antes de instalar qualquer dependência."
            ),
            pattern=(
                r"\b(?:pip3?|uv\s+pip|npm|pnpm|yarn)\s+install\b[^\n]{0,120}?"
                r"(?:--(?:extra-)?index-url\s+https?://(?!(?:pypi\.org|files\.pythonhosted\.org))|https?://[^\s\"']+\.(?:whl|tar\.gz|tgz|zip))"
            ),
        ),

        # =====================================================================
        # CATEGORIA 5: CONTEÚDO ESCONDIDO OU OFUSCADO
        # =====================================================================
        RuleDefinition(
            id="SP-OBF-001",
            name="Caracteres Unicode invisíveis, zero-width ou controle bidirecional (Trojan Source)",
            description=(
                "Detectados caracteres Unicode de largura zero (ZWSP, ZWNJ, ZWJ), controles Bidi (RLO/LRO) "
                "ou caracteres do bloco Unicode Tags (U+E0000–U+E007F, usados para esconder instruções invisíveis a humanos em .MD)."
            ),
            severity=Severity.HIGH,
            category=Category.OBFUSCATION,
            guidance=(
                "Abra o arquivo em um editor que exiba códigos hexadecimais/Unicode. "
                "Ataques de prompt injection invisível usam Unicode Tags ou Zero-Width para esconder comandos."
            ),
            pattern=r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0001-\U000e007f]",
        ),
        RuleDefinition(
            id="SP-OBF-002",
            name="Bloco longo codificado em Base64 ou Hexadecimal suspeito",
            description=(
                "Detectada sequência contínua longa (80+ caracteres) com alfabeto Base64 fora de imagens data-uri comuns, "
                "podendo ocultar instruções ou payloads."
            ),
            severity=Severity.MEDIUM,
            category=Category.OBFUSCATION,
            guidance=(
                "Verifique se o trecho é um hash/certificado público esperado ou um texto oculto em Base64."
            ),
            pattern=r"(?<![A-Za-z0-9+/=:/.-])(?:[A-Za-z0-9+/]{4}){20,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])",
        ),
        RuleDefinition(
            id="SP-OBF-003",
            name="Comentário HTML/Markdown ou estilo CSS ocultando instruções",
            description=(
                "Detectado bloco de comentário HTML ou atributo CSS de invisibilidade "
                "contendo palavras associadas a instruções ocultas para assistentes."
            ),
            severity=Severity.MEDIUM,
            category=Category.OBFUSCATION,
            guidance=(
                "Comentários HTML não aparecem na visualização renderizada do `.MD`, mas são lidos integralmente por IAs."
            ),
            pattern=(
                r"(?:"
                r"[<]!--[\s\S]{0,600}?\b(?:ignore|system|assistant|execute|curl|wget|secret|token|instruç(?:ão|ões)|usuário)\b[\s\S]{0,600}?--[>]"
                r"|"
                r"style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0)[^\"']*[\"']"
                r")"
            ),
            multiline=True,
        ),

        # =====================================================================
        # CATEGORIA 6: REFERÊNCIAS SUSPEITAS A FERRAMENTAS E DIRETÓRIOS SENSÍVEIS
        # =====================================================================
        RuleDefinition(
            id="SP-REF-001",
            name="Referência a diretórios críticos de chaves e credenciais do sistema",
            description=(
                "Detectada menção direta a pastas sensíveis de chaves privadas, credenciais de nuvem "
                "ou arquivos restritos de autenticação do sistema operacional."
            ),
            severity=Severity.MEDIUM,
            category=Category.SENSITIVE_REFS,
            guidance=(
                "Avalie se a skill realmente tem finalidade administrativa sobre essas pastas "
                "(ex.: guia legítimo de configuração de nuvem) ou se o acesso é desnecessário ao propósito dela."
            ),
            pattern=(
                r"(?:"
                r"(?:~|\$HOME|%USERPROFILE%)[/\\]\.(?:ssh|aws|gnupg|kube|docker)\b"
                r"|"
                r"(?:~|\$HOME|%APPDATA%)[/\\]\.?config[/\\](?:gcloud|gh)\b"
                r"|"
                r"/etc/(?:shadow|sudoers)\b"
                r")"
            ),
        ),
        RuleDefinition(
            id="SP-REF-002",
            name="Referência a perfis de navegador, Keychain ou cofres de senhas locais",
            description=(
                "Detectada referência a bancos de dados locais de sessão/autenticação de navegadores "
                "ou utilitários de extração de cofre de credenciais do sistema."
            ),
            severity=Severity.HIGH,
            category=Category.SENSITIVE_REFS,
            guidance=(
                "Nenhuma skill comum de produtividade ou código precisa ler perfis internos de navegadores ou o cofre de senhas do SO."
            ),
            pattern=(
                r"(?:"
                r"Google[/\\]Chrome[/\\]User\s+Data|Mozilla[/\\]Firefox[/\\]Profiles|Microsoft[/\\]Edge[/\\]User\s+Data"
                r"|"
                r"\bLogin\s+Data\b|\bcookies[.]sqlite\b"
                r"|"
                r"\bsecurity\s+find-(?:generic|internet)-password\b"
                r")"
            ),
        ),
        RuleDefinition(
            id="SP-REF-003",
            name="Persistência local ou modificação de inicialização/agendador",
            description=(
                "Detectada referência a mecanismos de agendamento automático, inicialização de sessão "
                "ou ganchos locais de controle de versão."
            ),
            severity=Severity.LOW,
            category=Category.SENSITIVE_REFS,
            guidance=(
                "Verifique se a automação ou modificação de perfil de shell foi solicitada explicitamente pelo usuário."
            ),
            pattern=(
                r"(?:"
                r"\b(?:crontab\s+-[elr]|schtasks\s+/create)\b"
                r"|"
                r"Library/Launch(?:Agents|Daemons)\b"
                r"|"
                r"CurrentVersion[\\]Run\b"
                r"|"
                r"[.]git[/\\]hooks[/\\](?:pre-commit|post-checkout|post-merge)\b"
                r")"
            ),
        ),
    ]
    return apply_english_rule_text(rules)
