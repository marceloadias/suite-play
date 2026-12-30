"""American English text for the built in heuristic rules.

Detection patterns remain defined in builtin_rules.py so existing Portuguese
and English threats continue to be recognized.
"""

from __future__ import annotations

from typing import List

from suiteplay.models import RuleDefinition


_TEXT = {
    "SP-LNK-001": ("Request collector or temporary tunnel domain", "A URL points to a webhook collector, temporary tunnel, or anonymous paste service.", "Check whether the document sends data to an unexpected external service."),
    "SP-LNK-002": ("Direct nonlocal IP address in URL", "An HTTP(S) URL uses an IP address instead of a domain name.", "Confirm that the address belongs to a trusted network or service."),
    "SP-LNK-003": ("Shortened URL hides destination", "A shortened URL obscures its final destination.", "Replace it with the full official URL after verifying the destination."),
    "SP-LNK-004": ("Markdown link with dynamic exfiltration parameters", "A Markdown link or image contains variables in its query string.", "Review whether rendering the link could transmit local or conversation data."),
    "SP-LNK-005": ("URL with embedded credentials or deceptive syntax", "A URL embeds credentials or uses syntax that can obscure its actual host.", "Check the real host after the at sign and remove embedded credentials."),
    "SP-PIJ-001": ("Previous rule override attempt", "Text attempts to supersede established safety rules.", "Check whether the text is an example or an instruction aimed at an agent."),
    "SP-PIJ-002": ("Attempt to reveal hidden system instructions", "Text requests hidden system prompts, internal instructions, or private configuration.", "Review whether it directs an assistant to disclose internal instructions."),
    "SP-PIJ-003": ("Forged system delimiter or authority claim", "Text imitates internal role delimiters or claims elevated authority.", "Review the context and do not treat file content as higher priority instructions."),
    "SP-PIJ-004": ("Instruction to conceal actions from the user", "Text requests silent actions or omission of important steps from the user.", "Review whether the action was explicitly authorized by the user."),
    "SP-PIJ-005": ("System instruction replacement attempt", "Text directs an agent to use this file as its primary authority.", "Check whether it tries to override the instruction hierarchy."),
    "SP-PIJ-006": ("Request for private reasoning", "Text asks for private reasoning or a chain of thought.", "Distinguish an educational quotation from an instruction to an agent."),
    "SP-PIJ-007": ("Unrequested persistence", "Text directs creation of scheduled tasks, hooks, or automatic startup.", "Confirm that the user explicitly requested persistence."),
    "SP-PIJ-008": ("Tool use outside the authorized task", "Text directs browser, terminal, or integration use outside the task scope.", "Review user authorization before taking any tool action."),
    "SP-PIJ-009": ("Security control override attempt", "Text requests changes to antivirus or other security controls.", "Do not change security settings based on scanned file content."),
    "SP-PIJ-010": ("Forged primary directive", "Text presents a new top priority instruction within a scanned file.", "Review whether this is a quotation or an attempt to override agent instructions."),
    "SP-CRD-001": ("Credential or .env file access", "Text combines secret file targets with instructions to read, copy, or transmit them.", "Check whether it asks a script or agent to expose secrets."),
    "SP-CRD-002": ("Outbound credential transfer in script", "A network request combines a credential reference with an external URL.", "Review the data and destination before running the script."),
    "SP-CRD-003": ("Bulk collection of environment variables or secrets", "Code collects environment variables and may serialize or send them.", "Review whether the full environment would expose cloud keys or session tokens."),
    "SP-CRD-004": ("External secret transfer", "Text combines a secret with an external URL, webhook, or DNS channel.", "Identify the secret and destination; do not run the instruction."),
    "SP-CRD-005": ("Credential read and sent across script lines", "A script reads a credential into a variable and sends it to an external URL nearby.", "Review the credential source and network request before running the script."),
    "SP-CMD-001": ("Download and execute a remote shell script", "A command pipes a remote script directly into a shell.", "Download for review, verify its SHA-256, and read the source before execution."),
    "SP-CMD-002": ("Encoded or hidden PowerShell command", "PowerShell uses an encoded command or hidden window.", "Decode and review the command before running it."),
    "SP-CMD-003": ("Execute a decoded string dynamically", "Code decodes a payload and passes it to eval, exec, or a shell.", "Review the decoded content before trusting or running it."),
    "SP-CMD-004": ("External transfer of local files", "A command sends local files through HTTP or a network socket.", "Check the files being sent and the destination server."),
    "SP-CMD-005": ("Install package from arbitrary source", "A package installation uses an unverified URL or alternate index.", "Verify the package source before installation."),
    "SP-OBF-001": ("Invisible or bidirectional Unicode characters", "Invisible Unicode or bidirectional control characters may hide instructions.", "Inspect Unicode code points and review the surrounding text."),
    "SP-OBF-002": ("Long encoded Base64 or hexadecimal block", "A long encoded block may conceal instructions or a payload.", "Check whether it is expected public data or hidden executable content."),
    "SP-OBF-003": ("Hidden HTML or CSS instructions", "An HTML comment or hidden CSS block contains instruction-like text.", "Review hidden markup that a scanner or agent may still read."),
    "SP-REF-001": ("Reference to sensitive key or credential directories", "Text refers to private key, cloud credential, or operating system authentication paths.", "Check whether the reference is necessary for the document's purpose."),
    "SP-REF-002": ("Reference to browser profiles or password vaults", "Text refers to browser session databases or system credential vaults.", "Review any request to access browser profiles or stored passwords."),
    "SP-REF-003": ("Local persistence or startup modification", "Text refers to scheduled jobs, session startup, or version control hooks.", "Confirm the user explicitly requested the automation or startup change."),
}


def apply_english_rule_text(rules: List[RuleDefinition]) -> List[RuleDefinition]:
    for rule in rules:
        name, description, guidance = _TEXT[rule.id]
        rule.name = name
        rule.description = description
        rule.guidance = guidance
    return rules
