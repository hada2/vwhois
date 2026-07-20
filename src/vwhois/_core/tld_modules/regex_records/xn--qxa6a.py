field_matchers = [
    # Domain
    ("domain_name", [r"(?m)^Domain:\s*([^\s]+)"]),
    ("domain_status", [r"(?m)^Status:\s*([^\r\n]+)"]),

    # Name Server
    ("name_server", [r"(?ms)^Name servers:\s*\n((?:(?!^\s*Please visit\b)\s*[^\r\n]+\n?)*)"]),

    # IDN
    ("idn_name_ace", [r"(?m)^IDNA Domain:\s*([^\r\n]+)"]),
    ("idn_script", [r"(?m)^Script:\s*([^\r\n]+)"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*(?:[\s\S]*?)\bName:\s*([^\r\n]+)"]),
    ("registrar_url", [r"Registrar:\s*(?:[\s\S]*?)\bWebsite:\s*([^\r\n]+)"]),

    # Registrant
    ("registrant_name", [r"Registrant:\s*\r?\n\s*(NOT DISCLOSED!)"]),

    # Tech
    ("tech_organization", [r"Technical:\s*(?:[\s\S]*?)\bOrganisation:\s*([^\r\n]+)"]),
    ("tech_email", [r"Technical:\s*(?:[\s\S]*?)\bEmail:\s*([^\r\n]+)"]),
    ("extra_tech_language", [r"Technical:\s*(?:[\s\S]*?)\bLanguage:\s*([^\r\n]+)"]),

    # Others
    ("extra_on_site", [r"On-site\(s\):\s*\r?\n\s*(NOT DISCLOSED!)"]),
]
