"""KazNIC's response format, shared by ``.kz`` and ``.қаз``.

One registry, one format, and until now two copies of it that had drifted
apart in opposite directions: ``.kz``'s knew ``Registar created`` -- KazNIC's
spelling, not a typo here -- and not the Unicode form of an IDN, and
``.қаз``'s the reverse. Each was the other's missing line.

The copies differed in two more places, both of them ``.kz``'s expression
being narrower than the format needs. ``Last modified`` was required to carry
a date in one particular shape, which cost 14 of 135 captures their
``domain_updated_date``, and the IP address expression missed one nameserver.
This list takes the wider of each pair.

Both TLDs re-export from here rather than one importing the other, because
``xn--80ao21a`` is not a Python identifier.
"""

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
    ("extra_registrar_creator_name", [r"(?m)^Registar created:\s*([^\n]+)"]),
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
