field_matchers = [
    # Domain
    ("domain_name", [r"(?m)^domain:[ \t]*([^\n]+)"]),
    ("domain_status", [r"(?m)^status:[ \t]*([^\n]+)"]),
    ("domain_creation_date", [r"(?m)^created:[ \t]*([^\n]+)"]),

    # Domain Metadata
    ("whois_source", [r"(?m)^source:[ \t]*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?m)^nameserver:[ \t]*([^\s(]+)(?:[ \t]*\([^)]+\))?[ \t]*$"]),
    ("name_server_ip", [r"(?m)(?:\(|,)([0-9A-Fa-f:.]+)(?=,|\))"]),

    # Registry
    ("registry_expiry_date", [r"(?m)^expire:[ \t]*([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?m)^registrar:[ \t]*([^\n]+)"]),
    ("registrar_url", [r"(?m)^registrar-url:[ \t]*([^\n]+)"]),

    # Registrant
    ("registrant_id", [r"(?m)^registrant:[ \t]*([^\n]+)"]),
    ("registrant_name", [r"(?m)^Domain holder:\s*\n([^\n]+)"]),

    # Tech
    ("tech_name", [r"(?m)^Tech:\s*\n([^\n]+)"]),
]
