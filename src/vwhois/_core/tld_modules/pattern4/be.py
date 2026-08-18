field_matchers = [
    # Domain
    ("domain_name", [r"Domain:\s*([^\s]+)"]),
    ("domain_status", [
        r"Status:\s*([^\n]+)",
    ]),
    ("extra_domain_prohibit_status", [
        r"Flags:[ \t]*([^\n]+)",
        r"Flags:\s*((?:\n[ \t]+[^\n]+)+)",
    ]),
    ("extra_domain_status_reason", [r"Message:\s*([^\n]+)"]),
    ("domain_creation_date", [r"Registered:\s*([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{4})"]),

    # Name Server
    ("name_server", [r"(?im)^\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*(?:\([0-9A-Fa-f:.]+\))?\s*$"]),
    ("name_server_ip", [r"(?im)^\s*[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*\(([0-9A-Fa-f:.]+)\)\s*$"]),

    # DNSSEC
    ("dnssec_key", [r"Keys:\s*((?:\n[ \t]+[^\n]+)+)"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*Name:\s*([^\n]+)"]),
    ("registrar_url", [r"Registrar:\s*(?:.|\n)*?Website:\s*([^\s]+)"]),
    ("registrar_phone", [r"(?ims)^Registrar Technical Contacts:\s*\n(?:^[ \t].*\n)*?^[ \t]*Phone:\s*([^\n]+)"]),
    ("extra_registrar_organization", [r"(?ims)^Registrar Technical Contacts:\s*\n(?:^[ \t].*\n)*?^[ \t]*Organisation:\s*([^\n]+)"]),
    ("extra_registrar_language", [r"(?ims)^Registrar Technical Contacts:\s*\n(?:^[ \t].*\n)*?^[ \t]*Language:\s*([^\n]+)"]),

    # Reseller
    ("reseller_name", [r"(?im)^Reseller:\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)\n(?:^[ \t].*\n)*?^\s*$"]),
    ("reseller_url", [r"(?im)^Reseller:\s*\n(?:^[ \t].*\n)*?^[ \t]*Website:\s*([^\s]+)\n(?:^[ \t].*\n)*?^\s*$"]),
]
