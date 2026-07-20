tuple_modes = {
    "name_server_ip": "extend",
}

field_matchers = [
    # Domain
    ("domain_name", [r"Domain Name\.{5,}:\s*([A-Za-z0-9.-]+)"]),
    ("domain_status", [r"(?m)^Domain status\s*:\s*([^\n]+(?:\n[ \t]+(?!Registar created:|Current Registar:)[^\n]+)*)"]),
    ("domain_creation_date", [r"Domain created:\s*([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]+)"]),
    ("domain_updated_date", [r"Last modified\s*:\s*([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]+)"]),

    # Name Server
    ("name_server", [r"(?:Primary|Secondary) server\.{5,}:\s*([^\n]+)"]),
    ("name_server_ip", [r"(?im)^(?:Primary|Secondary) ip address\.{3,}:[ \t]*([0-9A-Fa-f:.]+)(?:,\s*([0-9A-Fa-f:.]+))?\s*$"]),

    # Registrar
    ("registrar_name", [r"Current Registar:\s*([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?ms)^Organization Using Domain Name\s*$.*?^Name\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("registrant_organization", [r"(?m)^Organization Name\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("registrant_street_address", [r"(?m)^Street Address\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("registrant_city", [r"(?m)^City\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("registrant_state_province", [r"(?m)^State\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("registrant_postal_code", [r"(?m)^Postal Code\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("registrant_country", [r"(?m)^Country\.{5,}:[ \t]*(\S[^\n]*)$"]),

    # Admin
    ("admin_id", [r"(?ms)^Administrative Contact/Agent\s*$.*?^NIC Handle\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("admin_name", [r"(?ms)^Administrative Contact/Agent\s*$.*?^Name\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("admin_phone", [r"(?ms)^Administrative Contact/Agent\s*$.*?^Phone Number\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("admin_fax", [r"(?ms)^Administrative Contact/Agent\s*$.*?^Fax Number\.{5,}:[ \t]*(\S[^\n]*)$"]),
    ("admin_email", [r"(?ms)^Administrative Contact/Agent\s*$.*?^Email Address\.{5,}:[ \t]*(\S[^\n]*)$"]),
]
