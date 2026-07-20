import re
from typing import Dict, List, Optional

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

    domain_blocks = [block.strip() for block in re.split(r"\n\s*\n+", text) if block.strip().startswith("domain:")]
    if not domain_blocks:
        domain_blocks = [text]

    primary_domain_block = domain_blocks[-1]
    primary_domain_kv = parse_kv_block(primary_domain_block)

    add_field(
        info,
        "domain_name",
        first(r"^domain:\s*([^\s]+)$", primary_domain_block) or first(r"^domain:\s*([^\s]+)$", text),
    )
    add_field(info, "idn_canonical_name", (primary_domain_kv.get("ascii") or [None])[0])
    add_field(info, "domain_creation_date", (primary_domain_kv.get("created") or [None])[0])
    add_field(
        info,
        "domain_updated_date",
        (primary_domain_kv.get("last-updated") or primary_domain_kv.get("changed") or [None])[0],
    )
    add_field(
        info,
        "registry_expiry_date",
        (primary_domain_kv.get("expire-date") or primary_domain_kv.get("expires") or [None])[0],
    )
    for status in primary_domain_kv.get("status", []):
        add_field(info, "domain_status", status)
    for remark in primary_domain_kv.get("remarks", []):
        add_field(info, "whois_remark", remark)
    for nameserver in primary_domain_kv.get("nserver", []):
        add_field(info, "name_server", nameserver.lower())
    for source_value in primary_domain_kv.get("source", []):
        add_field(info, "whois_source", source_value)

    holder_id = (primary_domain_kv.get("holder-c") or [None])[0]
    admin_id = (primary_domain_kv.get("admin-c") or [None])[0]
    tech_id = (primary_domain_kv.get("tech-c") or [None])[0]

    handle_map: Dict[str, Dict[str, List[str]]] = {}
    for match in re.finditer(r"(?ms)^nic-hdl:\s*([^\n]+)\n(?P<body>.*?)(?=^\s*(?:nic-hdl:|domain:|\Z))", text):
        handle = match.group(1).strip()
        kv = parse_kv_block(match.group(0))
        handle_map[handle] = kv

    def fill_contact(prefix: str, handle: Optional[str]) -> None:
        if not handle:
            return
        add_field(info, f"{prefix}_id", handle)
        kv = handle_map.get(handle)
        if not kv:
            return

        person = (kv.get("person") or [None])[0]
        org = (kv.get("org") or [None])[0]
        email = (kv.get("e-mail") or [None])[0]
        phone = (kv.get("phone") or [None])[0]
        fax = (kv.get("fax-no") or kv.get("fax") or [None])[0]
        created = (kv.get("created") or [None])[0]
        updated = (kv.get("last-updated") or kv.get("changed") or [None])[0]
        addresses = kv.get("address") or []

        if prefix == "registrant":
            add_field(info, "registrant_name", person)
            add_field(info, "registrant_organization", org)
            add_field(info, "registrant_email", email)
            add_field(info, "registrant_phone", phone)
            add_field(info, "registrant_fax", fax)
            add_field(info, "registrant_created_date", created)
            add_field(info, "registrant_updated_date", updated)
            for address in addresses:
                add_field(info, "registrant_street_address", address)
        elif prefix == "admin":
            add_field(info, "admin_name", person)
            add_field(info, "admin_organization", org)
            add_field(info, "admin_email", email)
            add_field(info, "admin_phone", phone)
            add_field(info, "admin_fax", fax)
            add_field(info, "admin_created_date", created)
            add_field(info, "admin_updated_date", updated)
            for address in addresses:
                add_field(info, "admin_street_address", address)
        elif prefix == "tech":
            add_field(info, "tech_name", person)
            add_field(info, "tech_organization", org)
            add_field(info, "tech_email", email)
            add_field(info, "tech_phone", phone)
            add_field(info, "tech_fax", fax)
            add_field(info, "tech_created_date", created)
            add_field(info, "tech_updated_date", updated)
            for address in addresses:
                add_field(info, "tech_street_address", address)

    fill_contact("registrant", holder_id)
    fill_contact("admin", admin_id)
    fill_contact("tech", tech_id)

    dedupe_inplace(info)
    return info
