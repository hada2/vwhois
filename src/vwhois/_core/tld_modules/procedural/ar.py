import re

from vwhois._core.tld_modules._shared.procedural import add_field, dedupe_inplace, findall, first, normalize
from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    info = WhoisDataExt()
    text = normalize(whois_result)

    if "no se encuentra registrado" in text.lower():
        add_field(info, "domain_status", "El dominio no se encuentra registrado")
        add_field(info, "whois_source", "NIC Argentina")
        return info

    domain_match = re.search(
        r"(?ms)^domain:\s*(?P<name>[^\n]+)\n(?P<body>.*?)(?=^\s*contact:\s*|\Z)",
        text,
    )
    if not domain_match:
        return info

    add_field(info, "domain_name", domain_match.group("name"))
    domain_body = domain_match.group("body")

    add_field(info, "registrant_id", first(r"^registrant:\s*(.+)$", domain_body))
    add_field(info, "registrar_name", first(r"^registrar:\s*(.+)$", domain_body))
    add_field(info, "domain_creation_date", first(r"^registered:\s*(.+)$", domain_body))
    add_field(info, "domain_updated_date", first(r"^changed:\s*(.+)$", domain_body))
    add_field(info, "registry_expiry_date", first(r"^expire:\s*(.+)$", domain_body))

    for status in findall(r"^status:\s*(.+)$", domain_body):
        add_field(info, "domain_status", status)

    for ns in findall(r"^nserver:\s*(.+)$", text):
        add_field(info, "name_server", ns.split()[0].strip().lower())
        for ip in re.findall(r"\(([0-9A-Fa-f:.]+)(?:/\d+)?\)", ns):
            add_field(info, "name_server_ip", ip)

    contact_match = re.search(
        r"(?ms)^contact:\s*(?P<id>[^\n]+)\n(?P<body>.*?)(?=^\s*nserver:\s*|\Z)",
        text,
    )
    if contact_match:
        contact_id = contact_match.group("id").strip()
        contact_body = contact_match.group("body")
        add_field(info, "registrant_id", contact_id)

        contact_name = first(r"^name:\s*(.+)$", contact_body)
        if contact_name:
            add_field(info, "registrant_name", contact_name)

        for created in findall(r"^created:\s*(.+)$", contact_body):
            add_field(info, "contact_created_date", created)
        for changed in findall(r"^changed:\s*(.+)$", contact_body):
            add_field(info, "contact_changed_date", changed)

    # .ar often places nameserver object metadata after the contact block.
    # Keep those timestamps separate from contact-specific dates.
    trailing_text = text
    nserver_match = re.search(r"(?m)^\s*nserver:\s*", text)
    if nserver_match:
        trailing_text = text[nserver_match.start() :]

    for created in findall(r"^created:\s*(.+)$", trailing_text):
        add_field(info, "registrar_created_date", created)
    for changed in findall(r"^changed:\s*(.+)$", trailing_text):
        add_field(info, "extra_registry_object_changed_date", changed)

    dedupe_inplace(info)
    return info
