import re
from typing import Dict, List

from vwhois._core.tld_modules._shared.procedural import add_field, dedupe_inplace, first, normalize
from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    text = normalize(whois_result)
    info = WhoisDataExt()

    def parse_kv_block(source: str) -> Dict[str, List[str]]:
        kv: Dict[str, List[str]] = {}
        for line in source.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            kv.setdefault(key, [])
            if value:
                kv[key].append(value)
        return kv

    domain_match = re.search(r"(?ms)^domain:\s*.+?(?=^\[[a-z_]+\]\s*$|\Z)", text)
    domain_section = domain_match.group(0).strip() if domain_match else text
    domain_kv = parse_kv_block(domain_section)

    domain_name = first(r"^domain:\s*([^\s]+)$", domain_section)
    add_field(info, "domain_name", domain_name)
    # "NO OBJECT FOUND!" is what JWhoisServer prints for anything it was asked
    # for and does not hold, and a response can say it about the domain or
    # about a contact. Where the domain is missing there is no "domain:" line
    # and "object:" names it, which is the case this reads. Where the domain
    # exists and its contacts are withheld the same two lines appear per
    # contact block, and "object:" is a numeric handle: 7 captures, each of
    # which had that handle filed as a second domain name and the domain
    # reported as not found.
    if not domain_name and "NO OBJECT FOUND!" in text:
        add_field(info, "domain_name", first(r"^object:\s*([^\s]+)$", text))
        add_field(info, "domain_status", "NO OBJECT FOUND!")
    add_field(info, "domain_updated_date", first(r"^changed:\s*(.+)$", domain_section))
    for mntnr in domain_kv.get("mntnr", []):
        add_field(info, "extra_maintainer", mntnr)

    for host in domain_kv.get("nameserver", []):
        add_field(info, "name_server", host.lower())

    section_to_prefix = {
        "holder": "registrant",
        "admin_c": "admin",
        "tech_c": "tech",
        "zone_c": "zone",
    }

    for match in re.finditer(r"(?ms)^\[([a-z_]+)\]\s*\n(?P<body>.*?)(?=^\[[a-z_]+\]\s*$|\Z)", text):
        section_name = match.group(1).strip().lower()
        prefix = section_to_prefix.get(section_name)
        if not prefix:
            continue

        kv = parse_kv_block(match.group("body"))
        mntnr = (kv.get("mntnr") or [None])[0]
        contact_type = ((kv.get("type") or [None])[0] or "").upper()
        name = (kv.get("name") or [None])[0]
        address = (kv.get("address") or [None])[0]
        postal_code = (kv.get("pcode") or [None])[0]
        country = (kv.get("country") or [None])[0]
        phone = (kv.get("phone") or [None])[0]
        fax = (kv.get("fax") or [None])[0]
        email = (kv.get("email") or [None])[0]
        changed = (kv.get("changed") or [None])[0]

        # The handle, however the block names it. A published contact is
        # identified by its maintainer; a withheld one prints "NO OBJECT
        # FOUND!" and the registry's own object number, which is all the
        # identification the response has left and was read by nothing.
        add_field(info, f"{prefix}_id", mntnr or (kv.get("object") or [None])[0])
        # What kind of contact it is. The block says so even where it says
        # nothing else, and the module read it only to decide whether the name
        # was also an organisation's.
        if contact_type:
            add_field(info, f"{prefix}_ext", f"type: {contact_type.lower()}")

        if name:
            add_field(info, f"{prefix}_name", name)
            if contact_type == "ORGANISATION":
                add_field(info, f"{prefix}_organization", name)

        add_field(info, f"{prefix}_street_address", address)
        add_field(info, f"{prefix}_postal_code", postal_code)
        add_field(info, f"{prefix}_country", country)
        add_field(info, f"{prefix}_phone", phone)
        add_field(info, f"{prefix}_fax", fax)
        add_field(info, f"{prefix}_email", email)
        add_field(info, f"{prefix}_changed_date", changed)

    dedupe_inplace(info)
    return info
