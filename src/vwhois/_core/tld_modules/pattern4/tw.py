field_matchers = [
    # Domain
    ("domain_name", [r"Domain Name:\s*([^\s]+)"]),
    ("domain_status", [r"Domain Status:\s*([^\n]+)"]),
    ("domain_creation_date", [r"(?m)^\s*Record created on\s*([^\n]+?)\s*$"]),

    # Name Servers
    ("name_server", [r"(?m)^\s*([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?:\s+[0-9A-Fa-f.:,\s]+)?\s*$"]),
    ("name_server_ip", [
        r"(?m)^\s*[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\s+((?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]{2,})(?:\s*,\s*(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]{2,}))*)\s*$",
        r"(?m)^\s*[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\s+.*?,\s*((?:\d{1,3}(?:\.\d{1,3}){3}))\b",
        r"(?m)^\s*[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\s+.*\s+([0-9A-Fa-f:]{2,})\s*$",
    ]),

    # Registry
    ("registry_expiry_date", [r"(?m)^\s*Record expires on\s*([^\n]+?)\s*$"]),

    # Registrar
    ("registrar_name", [
        r"(?m)^Registration Service Provider:\s*([^\n]+)",
        r"(?m)^Ministry of Education Computer Center\s*$",
    ]),
    ("registrar_street_address", [
        r"(?ms)^Ministry of Education Computer Center\s*$\n\s*([^\n]+\n\s*[^\n]+\n\s*[^\n]+)\n",
    ]),
    ("registrar_url", [r"Registration Service URL:\s*(https?://[^\s]+)"]),
    ("registrar_email", [r"Registrar Abuse Contact Email:\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"]),

    # Registrant
    ("registrant_organization", [
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*((?!Translation Failed\b)[^\s\n][^\n]*\n\s*(?!Translation Failed\b)[^\s\n][^\n]*)\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*((?!Translation Failed\b)[^\s\n][^\n]*)\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*[A-Za-z]{2}\b",
    ]),
    ("registrant_name", [
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*([^\n]*?)\s+[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*\+\d[\d.]+\s*\n",
    ]),
    ("registrant_email", [
        r"(?ms)Registrant:\s*\n(?:\s*\n)?(?:\s*[^\n]+\n){1,3}\s*(?:[^\n]*\s)?([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"
    ]),
    ("registrant_phone", [
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*(\+\d[\d.]+)\s*\n",
    ]),
    ("registrant_fax", [
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*\+\d[\d.]+\s*\n\s*(\+\d[\d.]+)\s*\n",
    ]),
    ("registrant_street_address", [
        # One phone and no fax, with the blank line TWNIC leaves under it,
        # and a city line that names the region after the comma.
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*\+\d[\d.]+\s*\n(?:\s*\+\d[\d.]+\s*\n)?(?:[ \t]*\n)?\s*([^\n]+)\n\s*[^\n,]+,\s*[^\n]*\n\s*[A-Za-z]{2}\b",
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*\+\d[\d.]+\s*\n\s*\+\d[\d.]+\s*\n\s*([^\n]+)\n\s*[^\n,]+,\s*\n\s*[A-Z]{2}\b",
    ]),
    ("registrant_city", [
        # One phone and no fax, with the blank line TWNIC leaves under it,
        # and a city line that names the region after the comma.
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*\+\d[\d.]+\s*\n(?:\s*\+\d[\d.]+\s*\n)?(?:[ \t]*\n)?\s*[^\n]+\n\s*([^\n,]+),\s*[^\n]*\n\s*[A-Za-z]{2}\b",
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*\+\d[\d.]+\s*\n\s*\+\d[\d.]+\s*\n\s*[^\n]+\n\s*([^\n,]+),\s*\n\s*[A-Z]{2}\b",
    ]),
    ("registrant_country", [
        # One phone and no fax, with the blank line TWNIC leaves under it,
        # and a city line that names the region after the comma.
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*\+\d[\d.]+\s*\n(?:\s*\+\d[\d.]+\s*\n)?(?:[ \t]*\n)?\s*[^\n]+\n\s*[^\n,]+,\s*[^\n]*\n\s*([A-Za-z]{2})\b",
        r"(?ms)Registrant:\s*\n(?:\s*\n)?(?:\s*[^\n]+\n){1,2}\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*([A-Za-z]{2})\s*(?:\n\s*\(Redacted for privacy\)|\n\s*$)",
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\n\s*([A-Za-z]{2})\s*(?:\n\s*\(Redacted for privacy\)|\n\s*$)",
        r"(?ms)Registrant:\s*\n(?:\s*\n)?\s*[^\n]+\n\s*[^\n]+\n\s*[^\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\n]*\n\s*\+\d[\d.]+\s*\n\s*\+\d[\d.]+\s*\n\s*[^\n]+\n\s*[^\n,]+,\s*\n\s*([A-Za-z]{2})\b",
    ]),
    
    # Admin
    ("admin_name", [
        r"(?ms)Administrative Contact:\s*\n\s*((?:\(Redacted for privacy\)|[^\n]+))",
        r"(?m)^\s*Contact:\s*$\n\s*([^@\n]+?)\s{2,}[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*$",
    ]),
    ("admin_email", [r"(?m)^\s*Contact:\s*$\n\s*[^@\n]*\s{2,}([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*$"]),
    ("admin_phone", [r"(?m)^\s*Contact:\s*$\n(?:\s*[^\n]+\n)?\s*([0-9][0-9\-]+)\s*$"]),

    # Tech
    ("tech_name", [r"(?ms)Technical Contact:\s*\n\s*((?:\(Redacted for privacy\)|[^\n]+))"]),
]
