field_matchers = [
    # Domain
    ("domain_name", [r"Domain:\s*\n\s*([^\s]+)"]),
    ("domain_status", [r"Domain Status:\s*((?:\r?\n\s+(?![A-Za-z ]+:)[^\r\n]+)+)"]),
    ("domain_creation_date", [r"Relevant dates:\s*\n\s*Registered on\s+([0-9]{1,2}(?:st|nd|rd|th)\s+[A-Za-z]+\s+[0-9]{4}(?:\s+at\s+[0-9:.]+)?)"]),
    ("domain_registration_status", [r"Registration status:\s*((?:\r?\n\s+(?![A-Za-z ]+:)[^\r\n]+)+)"]),

    # Name Server
    ("name_server", [r"Name servers:\s*((?:\r?\n[ \t]*(?!(?i:WHOIS lookup made\b))\S[^\r\n]*)+)(?=\r?\n\s*\r?\n|(?i:\r?\nWHOIS lookup made\b)|$)"]),

    # Registry
    ("extra_registry_fee_due", [r"Relevant dates:\s*(?:[\s\S]*?)\r?\n\s*Registry fee due on\s+([^\r\n]+)"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*\n\s*([^\n(]+)"]),
    ("registrar_url", [r"Registrar:\s*(?:\n\s*[^\n]*\()\s*(https?://[^\s)]+)\s*\)"]),

    # Registrant
    ("registrant_name", [r"(?m)^Registrant:[ \t]*\r?\n([^\n]*\S[^\n]*)$"]),
]
