import re
from vwhois._core.whois_data import WhoisDataExt


PLACEHOLDER_VALUES = set()


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n")
    info = WhoisDataExt()

    def add(field: str, value):
        if value is None or not hasattr(info, field):
            return
        values = value if isinstance(value, list) else [value]
        target = getattr(info, field)
        for item in values:
            item = item.strip()
            if not item or item in PLACEHOLDER_VALUES:
                continue
            if item not in target:
                target.append(item)

    def first(pattern: str, s: str):
        match = re.search(pattern, s, re.M)
        return match.group(1).strip() if match else None

    def allfind(pattern: str, s: str):
        return [m.strip() for m in re.findall(pattern, s, re.M)]

    def parse_contact_blocks(s: str):
        blocks = {}
        chunk_pattern = re.compile(
            r"(?ms)^\s*personname:\s*(.*?)^\s*source:\s*AT-DOM\s*$"
        )

        for match in chunk_pattern.finditer(s):
            block = match.group(0)
            line_map = {}
            street_lines = []
            for raw_line in block.splitlines():
                line = raw_line.strip()
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                key = key.strip().lower()
                value = value.strip()
                if key == "street address":
                    street_lines.append(value)
                elif key not in line_map:
                    line_map[key] = value

            handle = line_map.get("nic-hdl")
            if not handle:
                continue
            blocks[handle] = {
                "personname": line_map.get("personname"),
                "organization": line_map.get("organization"),
                "street_address": ", ".join([x for x in street_lines if x]),
                "postal_code": line_map.get("postal code"),
                "city": line_map.get("city"),
                "country": line_map.get("country"),
                "phone": line_map.get("phone"),
                "fax": line_map.get("fax-no"),
                "email": line_map.get("e-mail"),
                "changed": line_map.get("changed"),
                "source": line_map.get("source"),
            }
        return blocks

    def fill_contact(prefix: str, handle: str, blocks):
        if not handle or handle in PLACEHOLDER_VALUES:
            return
        add(f"{prefix}_id", handle)
        block = blocks.get(handle)
        if not block:
            return

        add(f"{prefix}_name", block["personname"])
        add(f"{prefix}_organization", block["organization"])
        add(f"{prefix}_street_address", block["street_address"])
        add(f"{prefix}_postal_code", block["postal_code"])
        add(f"{prefix}_city", block["city"])
        add(f"{prefix}_country", block["country"])
        add(f"{prefix}_phone", block["phone"])
        add(f"{prefix}_fax", block["fax"])
        add(f"{prefix}_email", block["email"])
        if block["changed"]:
            add(f"{prefix}_changed_date", block["changed"])
        if block["source"]:
            add("whois_source", block["source"])

    domain_block_match = re.search(r"(?ms)^\s*domain:\s*.+?(?=^\s*personname:|\Z)", text)
    domain_block = domain_block_match.group(0) if domain_block_match else text

    add("domain_name", first(r"^\s*domain:\s*([^\s]+)$", domain_block))
    add("registrar_name", first(r"^\s*registrar:[ \t]*(.*?)[ \t]*(?:\(|$)", domain_block))
    add("registrar_url", first(r"^\s*registrar:[ \t]*[^\(\n]*\(\s*(https?://[^\s\)]+)\s*\)", domain_block))
    add("name_server", allfind(r"^\s*nserver:\s*([A-Za-z0-9.-]+)", domain_block))
    add("name_server_ip", allfind(r"^\s*remarks:\s*([0-9A-Fa-f:.]+)$", domain_block))
    add("dnssec", first(r"^\s*DNSSEC:\s*(.+)$", domain_block))
    add("domain_creation_date", first(r"^\s*created?:\s*(.+)$", domain_block))
    add("domain_status", allfind(r"^\s*status:\s*(.+)$", domain_block))
    add("whois_source", allfind(r"^\s*source:\s*(.+)$", domain_block))

    domain_changed = first(r"^\s*changed:\s*([0-9]{8}\s[0-9]{2}:[0-9]{2}:[0-9]{2})$", domain_block)
    add("domain_updated_date", domain_changed)

    ds_lines = allfind(r"^\s*(?:DS key tag|algorithm|digest type|digest)\s+\d+:\s+.+$", domain_block)
    add("dnssec_ds_data", ds_lines)

    registrant_handle = first(r"^\s*registrant:\s*(.+)$", domain_block)
    tech_handles = allfind(r"^\s*tech-c:\s*(.+)$", domain_block)

    blocks = parse_contact_blocks(text)

    fill_contact("registrant", registrant_handle, blocks)
    for handle in tech_handles:
        fill_contact("tech", handle, blocks)

    return info
