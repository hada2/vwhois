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
    # Line-anchored rather than scoped to the section, because "Technical:"
    # can head more than one contact and a section-scoped expression stops
    # at the first. EURid discloses no registrant on port 43, and the
    # registrar block below uses "Name:" and "Website:", so these three keys
    # belong to the technical contacts alone.
    ("tech_organization", [r"(?m)^[ \t]+Organisation:\s*([^\r\n]+)"]),
    ("tech_email", [r"(?m)^[ \t]+Email:\s*([^\r\n]+)"]),
    ("extra_tech_language", [r"(?m)^[ \t]+Language:\s*([^\r\n]+)"]),

    # Others
    ("extra_on_site", [r"On-site\(s\):\s*\r?\n\s*(NOT DISCLOSED!)"]),
]
