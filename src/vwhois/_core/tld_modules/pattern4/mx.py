field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^Domain Name:\s+([^\n]+)"]),
    ("domain_status", [r"(?im)^Domain Status:\s+([^\n]+)"]),
    ("domain_updated_date", [r"(?im)^Last Updated On:\s+([^\n]+)"]),
    ("domain_creation_date", [r"(?im)^Created On:\s+([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?im)^\s*DNS:\s+([A-Za-z0-9._-]+)"]),
    ("name_server_ip", [r"(?im)^\s*DNS:\s+[A-Za-z0-9._-]+\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*)\s*$"]),

    # DNSSEC
    ("dnssec", [r"(?im)^DNSSEC:\s+([^\n]+)"]),
    ("dnssec_ds_data", [r"(?im)^\s*DS Record:\s+([^\n]+)"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^Expiration Date:\s+([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?im)^Registrar:\s+([^\n]+)"]),
    ("registrar_url", [r"(?im)^URL:\s+([^\n]+)"]),
    ("registrar_whois_server", [r"(?im)^Whois TCP URI:\s+([^\n]+)"]),
    ("whois_referral_url", [r"(?im)^Whois Web URL:\s+([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?im)^Registrant:\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s+([^\n]+)"]),
    ("registrant_city", [r"(?im)^Registrant:\s*\n(?:^[ \t].*\n)*?^[ \t]*City:\s+([^\n]+)"]),
    ("registrant_state_province", [r"(?im)^Registrant:\s*\n(?:^[ \t].*\n)*?^[ \t]*State:\s+([^\n]+)"]),
    ("registrant_country", [r"(?im)^Registrant:\s*\n(?:^[ \t].*\n)*?^[ \t]*Country:\s+([^\n]+)"]),

    # Admin
    ("admin_name", [r"(?im)^Administrative Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s+([^\n]+)"]),
    ("admin_city", [r"(?im)^Administrative Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*City:\s+([^\n]+)"]),
    ("admin_state_province", [r"(?im)^Administrative Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*State:\s+([^\n]+)"]),
    ("admin_country", [r"(?im)^Administrative Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*Country:\s+([^\n]+)"]),

    # Billing
    ("billing_name", [r"(?im)^Billing Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s+([^\n]+)"]),
    ("billing_city", [r"(?im)^Billing Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*City:\s+([^\n]+)"]),
    ("billing_state_province", [r"(?im)^Billing Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*State:\s+([^\n]+)"]),
    ("billing_country", [r"(?im)^Billing Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*Country:\s+([^\n]+)"]),

    # Tech
    ("tech_name", [r"(?im)^Technical Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s+([^\n]+)"]),
    ("tech_city", [r"(?im)^Technical Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*City:\s+([^\n]+)"]),
    ("tech_state_province", [r"(?im)^Technical Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*State:\s+([^\n]+)"]),
    ("tech_country", [r"(?im)^Technical Contact:\s*\n(?:^[ \t].*\n)*?^[ \t]*Country:\s+([^\n]+)"]),
]
