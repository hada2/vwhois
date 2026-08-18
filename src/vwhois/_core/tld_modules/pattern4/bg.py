field_matchers = [
    # Domain
    ("domain_name", [r"DOMAIN NAME:\s*([^\s]+)"]),
    ("idn_name_ace", [r"DOMAIN NAME:\s*[^\s]+\s+\(([^)]+)\)"]),
    ("domain_status", [r"registration status:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"NAME SERVER INFORMATION:\s*((?:\r?\n[ \t]*\S[^\r\n]*)+)(?=\n\s*\n)"]),

    # DNSSEC
    ("dnssec", [r"DNSSEC:\s*([^\n]+)"]),
]
