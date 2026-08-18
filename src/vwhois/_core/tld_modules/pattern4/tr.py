tuple_modes = {
    # A nameserver line prints the IPv4 and the IPv6 side by side.
    "name_server_ip": "extend",
}


field_matchers = [
    # Domain
    ("domain_name", [r"\*\*\s*Domain Name:\s*([^\s]+)"]),
    ("domain_status", [r"(?m)^Domain Status:\s*([^\n]+)"]),
    ("domain_creation_date", [r"\*\*\s*Additional Info:\s*(?:[\s\S]*?)Created on\.*:\s*([0-9]{4}-[A-Za-z]{3}-[0-9]{2})\."]),
    ("extra_domain_frozen_status", [r"(?m)^Frozen Status:\s*([^\n]+)"]),
    ("extra_domain_transfer_status", [r"(?m)^Transfer Status:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?m)^\s*([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?:\s+[0-9A-Fa-f:.]+)*\s*$"]),
    ("name_server_ip", [r"(?m)^\s*[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\s+([0-9A-Fa-f:.]+)(?:\s+([0-9A-Fa-f:.]+))?\s*$"]),

    # Registry
    ("registry_expiry_date", [r"\*\*\s*Additional Info:\s*(?:[\s\S]*?)Expires on\.*:\s*([0-9]{4}-[A-Za-z]{3}-[0-9]{2})\."]),

    # Registrar
    ("registrar_name", [r"\*\*\s*Registrar:\s*(?:\n.*\n)?\s*Organization Name\s*:\s*([^\n]+)"]),
    ("registrar_street_address", [r"\*\*\s*Registrar:\s*(?:[\s\S]*?)Address\s*:\s*([\s\S]*?)\n\s*Phone"]),
    ("registrar_phone", [r"(?m)^\s*Phone\s*:\s*([^\n]+?)\s*$"]),
    ("registrar_fax", [r"(?m)^\s*Fax\s*:\s*([^\n]+?)\s*$"]),
    ("registrar_id", [r"\*\*\s*Registrar:\s*(?:[\s\S]*?)NIC Handle\s*:\s*([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?ms)\*\*\s*Registrant:\s*\n(?:\s*\n)?\s*([^\n]+)"]),
    # Recognised by its shape rather than its position: the rest of the
    # block is "Hidden upon user request" and the e-mail can be any line.
    ("registrant_email", [
        r"(?ms)\*\*\s*Registrant:\s*\n(?:(?!\*\*)[^\n]*\n)*?[ \t]*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})[ \t]*$"
    ]),
]
