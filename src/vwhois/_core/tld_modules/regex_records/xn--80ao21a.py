field_matchers = [
    # Domain
    ("domain_name", [r"(?m)^Domain Name\.{5,}:\s*([^\n]+)"]),
    ("domain_creation_date", [r"(?m)^Domain created:\s*([^\n]+)"]),
    ("domain_updated_date", [r"(?m)^Last modified\s*:\s*([^\n]+)"]),
    ("domain_status", [r"(?ms)^Domain status\s*:\s*([^\n]+(?:\n[ \t]+(?!Registar created:|Current Registar:)[^\n]+)*)"]),

    # IDN
    ("idn_name", [r"(?m)^IDN \(unicode\) form\.{5,}:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?m)^(?:Primary|Secondary) server\.{5,}:\s*([^\n]+)"]),
    ("name_server_ip", [r"(?m)^(?:Primary|Secondary) ip address\.{3,}:\s*([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?m)^Current Registar:\s*([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?ms)^Organization Using Domain Name\s*\nName\.{5,}:\s*([^\n]+)"]),
    ("registrant_organization", [r"(?m)^Organization Name\.{5,}:[ \t]*(\S[^\n]*)[ \t]*$"]),
    ("registrant_street_address", [r"(?m)^Street Address\.{5,}:\s*([^\n]+)"]),
    ("registrant_city", [r"(?m)^City\.{5,}:\s*([^\n]+)"]),
    ("registrant_state_province", [r"(?m)^State\.{5,}:\s*([^\n]+)"]),
    ("registrant_postal_code", [r"(?m)^Postal Code\.{5,}:\s*([^\n]+)"]),
    ("registrant_country", [r"(?m)^Country\.{5,}:\s*([^\n]+)"]),

    # Admin
    ("admin_id", [r"(?ms)^Administrative Contact/Agent\s*\nNIC Handle\.{5,}:\s*([^\n]+)"]),
    ("admin_name", [r"(?ms)^Administrative Contact/Agent\s*(?:[\s\S]*?)Name\.{5,}:\s*([^\n]+)"]),
    ("admin_phone", [r"(?ms)^Administrative Contact/Agent\s*(?:[\s\S]*?)Phone Number\.{5,}:\s*([^\n]+)"]),
    ("admin_fax", [r"(?ms)^Administrative Contact/Agent\s*(?:[\s\S]*?)Fax Number\.{5,}:[ \t]*([^\n]*\S[^\n]*)"]),
    ("admin_email", [r"(?ms)^Administrative Contact/Agent\s*(?:[\s\S]*?)Email Address\.{5,}:\s*([^\n]+)"]),
]
