field_matchers = [
    # Domain
    ("domain_name", [r"(?m)^Domain name:[ \t]*([^\n]+)"]),
    ("domain_status", [r"(?m)^Status:[ \t]*([^\n]+)"]),
    ("domain_creation_date", [r"(?m)^Creation date:[ \t]*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?m)^Name server:[ \t]*([^\s(]+)(?:[ \t]*\([0-9A-Fa-f:.]+\))?[ \t]*$"]),
    ("name_server_ip", [r"(?m)^Name server:[ \t]*[^\s(]+[ \t]*\(([0-9A-Fa-f:.]+)\)[ \t]*$"]),

    # Registry
    ("registry_expiry_date", [r"(?m)^Expiration date:[ \t]*([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?m)^Registrar name:[ \t]*([^\n]+)"]),
    ("registrar_url", [r"(?m)^Registrar URL:[ \t]*([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?m)^Registrant name:[ \t]*([^\n]+)"]),
    ("registrant_organization", [r"(?m)^Registrant organisation:[ \t]*([^\n]+)"]),
]
