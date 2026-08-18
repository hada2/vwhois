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

    # Every block naming the domain, not the last of them. IRNIC answers about
    # one name twice where it has something to add: the registration record
    # first, then a block carrying only a remark -- "This domain is only
    # available for registration under certain conditions". Reading the last
    # block alone took the remark and left the record, so a domain served by
    # four nameservers parsed with none. Blocks about a different name are not
    # merged in, though no capture has ever held one.
    primary_domain_block = domain_blocks[-1]
    primary_domain_name = first(r"^domain:\s*([^\s]+)$", primary_domain_block)
    primary_domain_kv: Dict[str, List[str]] = {}
    for block in domain_blocks:
        if first(r"^domain:\s*([^\s]+)$", block) != primary_domain_name:
            continue
        for key, values in parse_kv_block(block).items():
            primary_domain_kv.setdefault(key, []).extend(values)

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
    # As IRNIC prints them. Most of its captures are lower case already, which
    # is why folding the rest looked free, but the four that are not -- ".ir"
    # writes "NS7.MEHRDC.COM" for two domains -- lost what the registry said
    # and read as unextracted against a result holding the same name folded.
    for nameserver in primary_domain_kv.get("nserver", []):
        add_field(info, "name_server", nameserver)
    for source_value in primary_domain_kv.get("source", []):
        add_field(info, "whois_source", source_value)

    holder_id = (primary_domain_kv.get("holder-c") or [None])[0]
    admin_id = (primary_domain_kv.get("admin-c") or [None])[0]
    tech_id = (primary_domain_kv.get("tech-c") or [None])[0]
    bill_id = (primary_domain_kv.get("bill-c") or [None])[0]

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

        add_field(info, f"{prefix}_name", (kv.get("person") or [None])[0])
        add_field(info, f"{prefix}_organization", (kv.get("org") or [None])[0])
        add_field(info, f"{prefix}_email", (kv.get("e-mail") or [None])[0])
        add_field(info, f"{prefix}_phone", (kv.get("phone") or [None])[0])
        add_field(info, f"{prefix}_fax", (kv.get("fax-no") or kv.get("fax") or [None])[0])
        add_field(info, f"{prefix}_created_date", (kv.get("created") or [None])[0])
        add_field(info, f"{prefix}_updated_date", (kv.get("last-updated") or kv.get("changed") or [None])[0])
        for address in kv.get("address") or []:
            add_field(info, f"{prefix}_street_address", address)

    fill_contact("registrant", holder_id)
    fill_contact("admin", admin_id)
    fill_contact("tech", tech_id)
    fill_contact("billing", bill_id)

    dedupe_inplace(info)
    return info
