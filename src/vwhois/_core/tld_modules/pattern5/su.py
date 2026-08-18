import re
from typing import Optional

from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n").replace("\r", "\n")
    info = WhoisDataExt()

    def add(field: str, value: Optional[str]) -> None:
        if not value or not hasattr(info, field):
            return
        value = value.strip()
        if not value or value == "-" or value in getattr(info, field):
            return
        getattr(info, field).append(value)

    def first(pattern: str) -> Optional[str]:
        match = re.search(pattern, text, re.MULTILINE)
        return match.group(1).strip() if match else None

    def all_values(pattern: str) -> list[str]:
        return [m.group(1).strip() for m in re.finditer(pattern, text, re.MULTILINE) if m.group(1).strip()]

    add("domain_name", first(r"^domain:\s*(.+)$"))
    add("domain_creation_date", first(r"^created:\s*(.+)$"))
    add("registrar_name", first(r"^registrar:\s*(.+)$"))
    add("registry_expiry_date", first(r"^paid-till:\s*(.+)$"))
    add("extra_domain_free_date", first(r"^free-date:\s*(.+)$"))
    add("whois_source", first(r"^source:\s*(.+)$"))
    add("registrant_organization", first(r"^org:\s*(.+)$"))
    # TCI's free-text line about the registration, and it is free text: a
    # project name on one domain, "Domain for client" on another, a trademark
    # on a third, and on one an address across three of them. "org:" already
    # holds the organisation, and nothing here is reliably one, so these go
    # where .arpa and .il put the same kind of line.
    for description in all_values(r"^descr:\s*(.+)$"):
        add("whois_remark", description)
    add("registrant_name", first(r"^person:\s*(.+)$"))

    for match in re.finditer(r"^state:\s*(.+)$", text, re.MULTILINE):
        add("domain_status", match.group(1))

    for match in re.finditer(r"^phone:\s*(.+)$", text, re.MULTILINE):
        add("registrant_phone", match.group(1))

    for match in re.finditer(r"^fax:\s*(.+)$", text, re.MULTILINE):
        add("registrant_fax", match.group(1))

    for value in all_values(r"^e-mail:\s*(.+)$"):
        add("registrant_email", value)

    for match in re.finditer(r"^nserver:\s*(.+)$", text, re.MULTILINE):
        value = match.group(1).strip()
        parts = value.split()
        if not parts:
            continue
        add("name_server", parts[0])
        for token in parts[1:]:
            for ip in token.split(","):
                add("name_server_ip", ip.strip())

    return info
