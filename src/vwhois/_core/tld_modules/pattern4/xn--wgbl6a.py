field_matchers = [
    # Domain
    ("domain_name", [r"(?m)^Domain Name:\s*([^<\r\n]+?)(?:\s*<[^>\r\n]+>)?\s*$"]),
    ("idn_name_ace", [r"(?m)^Domain Name:\s*[^<\r\n]+<([^>\r\n]+)>\s*$"]),
    ("idn_variant_name", [r"(?m)^Domain Variant:\s*([^<\r\n]+?)(?:\s*<[^>\r\n]+>)?\s*$"]),
    ("idn_variant_name_ace", [r"(?m)^Domain Variant:\s*[^<\r\n]+<([^>\r\n]+)>\s*$"]),
    ("domain_updated_date", [r"(?m)^Last Modified:\s*([^\r\n]+)"]),
    ("domain_status", [
        r"(?ms)^Status:\s*([^\r\n]+(?:\n(?!\s*\S+\s*:)[^\r\n]+)*)",
        r"(?mi)^The Domain name is\s+([^\r\n]+)\s*$",
        r"(?mi)^(No Data Found)\s*$",
    ]),

    # Name Server
    ("name_server", [r"(?m)^Name Server:\s*([^\r\n]+)"]),
    ("name_server_ip", [r"(?m)^Name Server IP:\s*([^\r\n]+)"]),

    # Registrar
    ("registrar_id", [r"(?m)^Registrar ID:\s*([^\r\n]+)"]),
    ("registrar_name", [r"(?m)^Registrar Name:\s*([^\r\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?m)^Registrant:\s*([^\r\n]+)"]),

    # Eligibility
    ("eligibility_type", [r"(?m)^Eligibility Type:\s*([^\r\n]+)"]),
    ("eligibility_id", [r"(?m)^Eligibility ID:\s*([^\r\n]+)"]),
]
