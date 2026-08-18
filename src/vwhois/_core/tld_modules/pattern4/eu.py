field_matchers = [
    # Domain
    ("domain_name", [r"Domain:\s*([^\s]+)"]),
    ("domain_status", [r"Status:\s*([^\r\n]+)"]),

    # Name Server
    ("name_server", [r"(?ms)^Name servers:\s*\n((?:(?!^\s*(?:Keys:|Please visit\b))\s*[^\r\n]+\n?)*)"]),

    # IDN
    ("idn_script", [r"Script:\s*([^\r\n]+)"]),

    # DNSSEC
    ("dnssec_key", [r"(?ms)^Keys:\s*\n((?:(?!^\s*Please visit\b)\s*[^\r\n]+\n?)*)"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*(?:[\s\S]*?)\bName:\s*([^\r\n]+)"]),
    ("registrar_url", [r"Registrar:\s*(?:[\s\S]*?)\bWebsite:\s*([^\r\n]+)"]),

    # Reseller
    ("reseller_name", [r"Reseller:\s*(?:[\s\S]*?)\bOrganisation:\s*([^\r\n]+)"]),
    ("reseller_email", [r"Reseller:\s*(?:[\s\S]*?)\bEmail:\s*([^\r\n]+)"]),
    ("extra_reseller_language", [r"Reseller:\s*(?:[\s\S]*?)\bLanguage:\s*([^\r\n]+)"]),

    # Registrant
    ("registrant_name", [r"Registrant:\s*\r?\n\s*(NOT DISCLOSED!)"]),

    # Tech
    ("tech_organization", [r"Technical:\s*(?:[\s\S]*?)\bOrganisation:\s*([^\r\n]+)"]),
    ("tech_email", [r"Technical:\s*(?:[\s\S]*?)\bEmail:\s*([^\r\n]+)"]),
    ("extra_tech_language", [r"Technical:\s*(?:[\s\S]*?)\bLanguage:\s*([^\r\n]+)"]),

    # Others
    ("extra_on_site", [r"On-site\(s\):\s*\r?\n\s*(NOT DISCLOSED!)"]),
]
