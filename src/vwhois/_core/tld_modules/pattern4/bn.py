field_matchers = [
    # Domain
    ("domain_name", [r"Domain Name:\s*([^\s]+)"]),
    ("domain_status", [r"Domain Status:\s*([^\r\n]+)"]),
    ("domain_creation_date", [r"Creation Date:\s*([0-9]{2}-[A-Za-z]{3}-[0-9]{4}\s+[0-9:]{8})"]),
    ("domain_updated_date", [r"Modified Date:\s*([0-9]{2}-[A-Za-z]{3}-[0-9]{4}\s+[0-9:]{8})"]),

    # Name Servers
    ("name_server", [r"(?im)^\s*([A-Z0-9-]+(?:\.[A-Z0-9-]+)+)\s*(?:\(\d{1,3}(?:\.\d{1,3}){3}\))?\s*$"]),
    ("name_server_ip", [r"(?im)^\s*[A-Z0-9-]+(?:\.[A-Z0-9-]+)+\s*\((\d{1,3}(?:\.\d{1,3}){3})\)\s*$"]),

    # Registry
    ("registry_expiry_date",[r"Expiration Date:\s*([0-9]{2}-[A-Za-z]{3}-[0-9]{4}\s+[0-9:]{8})"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*([^\r\n]+)"]),

    # Registrant
    ("registrant_name", [r"Registrant:\s*[\r\n]+(?:[ \t]*\r?\n)*[ \t]*Name:\s*([^\r\n]+)"]),
    ("registrant_email", [r"Registrant:\s*[\r\n]+(?:[\s\S]*?)\n[ \t]*Email:\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"]),

    # Admin
    ("admin_name", [r"Administrative Contact:\s*[\r\n]+(?:[ \t]*\r?\n)*[ \t]*Name:\s*([^\r\n]+)"]),
    ("admin_email", [r"Administrative Contact:\s*[\s\S]*?\n[ \t]*Email:\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"]),

    # Tech
    ("tech_name", [r"Technical Contact:\s*[\r\n]+(?:[ \t]*\r?\n)*[ \t]*Name:\s*([^\r\n]+)"]),
    ("tech_email", [r"Technical Contact:\s*[\s\S]*?\n[ \t]*Email:\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"]),
]
