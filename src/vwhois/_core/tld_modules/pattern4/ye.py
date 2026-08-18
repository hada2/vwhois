field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^Domain Name:\s*(.+)$"]),
    ("domain_updated_date", [r"(?im)^Updated Date:[ \t]*([^\n]+)$"]),
    ("domain_status", [r"(?im)^NOT FOUND$"]),

    # Name Server
    ("name_server", [r"(?im)^Name Server:\s*([^\s(]+)"]),
    (
        "name_server_ip",
        [r"(?im)(?:^Name Server:\s+[^\s(]+\s+\(|,\s*)([0-9A-Fa-f:.]+)(?=[,)])"],
    ),

    # Registrar
    ("registrar_name", [r"(?im)^Registrar:\s*(.+)$"]),
]
