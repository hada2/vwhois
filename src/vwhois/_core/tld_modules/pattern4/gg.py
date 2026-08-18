field_matchers = [
    # Domain
    ("domain_name", [r"Domain:\s*\r?\n\s*([^\s]+)"]),
    ("domain_status", [r"Domain Status:\s*((?:\r?\n[ \t]+[^\r\n]+)+)(?=\r?\n\s*\r?\n|^\S|\Z)"]),
    ("domain_creation_date", [r"Relevant dates:\s*(?:[\s\S]*?)\r?\n[ \t]*Registered on\s+([^\r\n]+)"]),
    ("domain_registration_status", [r"Registration status:\s*((?:\r?\n[ \t]+[^\r\n]+)+)(?=\r?\n\s*\r?\n|^\S|\Z)"]),

    # Name Server
    ("name_server", [r"Name servers:\s*((?:\r?\n[ \t]*(?!(?i:WHOIS lookup made\b))\S[^\r\n]*)+)(?=\r?\n\s*\r?\n|(?i:\r?\nWHOIS lookup made\b)|$)"]),

    # Registry
    ("extra_registry_fee_due", [r"Relevant dates:\s*(?:[\s\S]*?)\r?\n[ \t]*Registry fee due on\s+([^\r\n]+)"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*\r?\n\s*([^\r\n(]+?)\s*(?:\(|$)"]),
    ("registrar_url", [r"Registrar:\s*\r?\n\s*[^\r\n]*\(\s*(https?://[^\s)]+)\s*\)"]),

    # Registrant
    ("registrant_name", [r"(?m)^Registrant:[ \t]*\r?\n([^\n]*\S[^\n]*)$"]),
]
