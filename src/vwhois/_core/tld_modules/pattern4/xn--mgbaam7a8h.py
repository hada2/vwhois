field_matchers = [
    # Domain
    ("domain_name", [
        r"(?m)^Domain Name:\s*([^<\r\n]+?)(?:\s*<[^>\r\n]+>)?\s*$",
        r"(?m)^Domain\s+([^\r\n]+?)\s+has been reserved by aeDA Regulator\s*$",
    ]),
    ("domain_status", [
        r"(?m)^Status:\s*([^\r\n]+)",
        r"(?m)^Domain\s+[^\r\n]+?\s+has been\s+([^\r\n]+)\s*$",
    ]),

    # Name Server
    ("name_server", [r"(?m)^Name Server:\s*([^\r\n]+)"]),

    # Registrar
    ("registrar_id", [r"(?m)^Registrar ID:\s*([^\r\n]+)"]),
    ("registrar_name", [r"(?m)^Registrar Name:\s*([^\r\n]+)"]),

    # Registrant
    ("registrant_id", [r"(?m)^Registrant Contact ID:\s*([^\r\n]+)"]),
    ("registrant_name", [r"(?m)^Registrant Contact Name:\s*([^\r\n]+)"]),
    ("registrant_organization", [r"(?m)^Registrant Contact Organisation:\s*([^\r\n]+)"]),

    # Tech
    ("tech_id", [r"(?m)^Tech Contact ID:\s*([^\r\n]+)"]),
    ("tech_name", [r"(?m)^Tech Contact Name:\s*([^\r\n]+)"]),
    ("tech_organization", [r"(?m)^Tech Contact Organisation:\s*([^\r\n]+)"]),

    # IDN
    ("idn_name_ace", [r"(?m)^Domain Name:\s*[^<\r\n]+<([^>\r\n]+)>\s*$"]),
    ("idn_variant_name", [r"(?m)^Domain Variant:\s*([^<\r\n]+?)(?:\s*<[^>\r\n]+>)?\s*$"]),
    ("idn_variant_name_ace", [r"(?m)^Domain Variant:\s*[^<\r\n]+<([^>\r\n]+)>\s*$"]),
]
