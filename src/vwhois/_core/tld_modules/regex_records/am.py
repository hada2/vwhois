field_matchers = [
    # Domain
    ("domain_name", [r"Domain name:\s*([^\s]+)"]),
    ("domain_status", [r"Status:\s*(.+)"]),
    ("domain_creation_date", [r"Registered:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})"]),
    ("domain_updated_date", [r"Last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})"]),

    # Name Servers
    ("name_server", [r"(?msi)^\s*DNS servers:\s*\n((?:\s*[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*(?:-\s*[^\n]+)?\s*\n)+)"]),
    ("name_server_ip", [r"(?msi)^\s*DNS servers:\s*\n(?:\s*[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*-\s*([0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*)\s*\n)+" ]),

    # Registry
    ("registry_expiry_date", [r"Expires:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*(.+)"]),

    # Registrant
    ("registrant_organization", [r"Registrant:\s*\n\s*([^\n]+)"]),
    ("registrant_street_address", [
        r"(?ms)Registrant:\s*\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}\s*(?=\n\s*\n|^\s*(?:Administrative contact:|Private contact:|Technical contact:|DNS servers:|Registered:|Last modified:|Expires:)|\Z)",
        r"(?ms)Registrant:\s*\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}\s*(?=\n\s*\n|^\s*(?:Administrative contact:|Private contact:|Technical contact:|DNS servers:|Registered:|Last modified:|Expires:)|\Z)",
    ]),
    ("registrant_city", [
        r"(?ms)Registrant:\s*(?:\n\s*[^\n]+){2}\n\s*((?!REDACTED FOR PRIVACY\b)[^,\n]+),\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}\s*(?=\n\s*\n|^\s*(?:Administrative contact:|Private contact:|Technical contact:|DNS servers:|Registered:|Last modified:|Expires:)|\Z)",
        r"(?ms)Registrant:\s*(?:\n\s*[^\n]+){2}\n\s*((?!REDACTED FOR PRIVACY\b)[^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}\s*(?=\n\s*\n|^\s*(?:Administrative contact:|Private contact:|Technical contact:|DNS servers:|Registered:|Last modified:|Expires:)|\Z)",
    ]),
    ("registrant_state_province", [r"(?ms)Registrant:\s*(?:\n\s*[^\n]+){2}\n\s*[^,\n]+,\s*([^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}\s*(?=\n\s*\n|^\s*(?:Administrative contact:|Private contact:|Technical contact:|DNS servers:|Registered:|Last modified:|Expires:)|\Z)"]),
    ("registrant_postal_code", [
        r"(?ms)Registrant:\s*(?:\n\s*[^\n]+){2}\n\s*[^,\n]+,\s*[^,\n]+,\s*([0-9A-Za-z\- ]+)\n\s*[A-Z]{2,}\s*(?=\n\s*\n|^\s*(?:Administrative contact:|Private contact:|Technical contact:|DNS servers:|Registered:|Last modified:|Expires:)|\Z)",
        r"(?ms)Registrant:\s*(?:\n\s*[^\n]+){2}\n\s*[^,\n]+,\s*([0-9A-Za-z\- ]+)\n\s*[A-Z]{2,}\s*(?=\n\s*\n|^\s*(?:Administrative contact:|Private contact:|Technical contact:|DNS servers:|Registered:|Last modified:|Expires:)|\Z)"
    ]),
    ("registrant_country", [r"Registrant:\s*(?:\n\s*[^\n]+){3}\n\s*([A-Z]{2,})"]),

    # Admin
    ("admin_name", [
        r"Administrative contact:\s*\n\s*([^\n]+)",
        r"Private contact:\s*\n\s*([^\n]+)",
    ]),
    ("admin_organization", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^\n]+\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^\n]+\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
    ]),
    ("admin_street_address", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
    ]),
    ("admin_city", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*((?!REDACTED FOR PRIVACY\b)[^,\n]+),\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*([^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*((?!REDACTED FOR PRIVACY\b)[^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*((?!REDACTED FOR PRIVACY\b)[^,\n]+),\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*((?!REDACTED FOR PRIVACY\b)[^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
    ]),
    ("admin_state_province", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*([^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*([^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
    ]),
    ("admin_postal_code", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*[^,\n]+,\s*([0-9A-Za-z\- ]+)\n\s*[A-Z]{2,}",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*([0-9A-Za-z\- ]+)\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*[^,\n]+,\s*([0-9A-Za-z\- ]+)\n\s*[A-Z]{2,}",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*([0-9A-Za-z\- ]+)\n\s*[A-Z]{2,}",
    ]),
    ("admin_country", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*([A-Z]{2,})",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*([A-Z]{2,})",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*([A-Z]{2,})",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*([A-Z]{2,})",
    ]),
    ("admin_email", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
    ]),
    ("admin_phone", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*([0-9 +().\-]+)",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*([0-9 +().\-]+)",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*([0-9 +().\-]+)",
        r"Private contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*([0-9 +().\-]+)",
    ]),
    ("admin_fax", [
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*[0-9 +().\-]+\n\s*([0-9 +().\-]+)",
        r"Administrative contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*[0-9 +().\-]+\n\s*([0-9 +().\-]+)",
    ]),

    # Tech
    ("tech_name", [r"Technical contact:\s*\n\s*([^\n]+)"]),
    ("tech_organization", [r"Technical contact:\s*\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^\n]+\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}"]),
    ("tech_street_address", [
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Technical contact:\s*\n\s*[^\n]+\n\s*([^\n]+)\n\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
    ]),
    ("tech_city", [
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*((?!REDACTED FOR PRIVACY\b)[^,\n]+),\s*[^,\n]+,\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*((?!REDACTED FOR PRIVACY\b)[^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}",
    ]),
    ("tech_state_province", [r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*([^,\n]+),\s*[0-9A-Za-z\- ]+\n\s*[A-Z]{2,}"]),
    ("tech_postal_code", [
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*[^,\n]+,\s*([0-9A-Za-z\- ]+)\n\s*[A-Z]{2,}",
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^,\n]+,\s*([0-9A-Za-z\- ]+)\n\s*[A-Z]{2,}",
    ]),
    ("tech_country", [
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*([A-Z]{2,})",
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*([A-Z]{2,})",
    ]),
    ("tech_email", [
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
    ]),
    ("tech_phone", [
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*([0-9 +().\-]+)",
        r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*([0-9 +().\-]+)",
    ]),
    ("tech_fax", [r"Technical contact:\s*\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]+\n\s*[A-Z]{2,}\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*[0-9 +().\-]+\n\s*([0-9 +().\-]+)"]),
]
