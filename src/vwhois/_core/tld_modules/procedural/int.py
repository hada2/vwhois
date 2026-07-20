import re

from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n").replace("\r", "\n")
    info = WhoisDataExt()

    def add(field: str, value):
        if value is None or not hasattr(info, field):
            return
        values = value if isinstance(value, list) else [value]
        target = getattr(info, field)
        for item in values:
            item = item.strip()
            if not item:
                continue
            if item not in target:
                target.append(item)

    def first(pattern: str, s: str):
        match = re.search(pattern, s, re.M)
        return match.group(1).strip() if match else None

    def allfind(pattern: str, s: str):
        return [item.strip() for item in re.findall(pattern, s, re.M)]

    def parse_address_lines(address_lines):
        cleaned = [line.strip() for line in address_lines if line.strip()]
        if not cleaned:
            return [], None, None, None

        country = cleaned[-1] if len(cleaned) >= 1 else None
        city = None
        postal_code = None
        street_lines = cleaned[:-1]

        if len(cleaned) >= 2:
            city_postal = cleaned[-2]
            street_lines = cleaned[:-2]
            match = re.match(
                r"^(?P<city>.+?)\s+(?P<postal>(?:[A-Z]{1,3}(?:[\s-]+))?[0-9]{4,}[A-Za-z0-9 -]*)$",
                city_postal,
            )
            if match:
                city = match.group("city").strip()
                postal_code = match.group("postal").strip()
            else:
                city = city_postal if "p.o. box" not in city_postal.lower() else None
                if city is None:
                    street_lines = cleaned[:-1]

        return street_lines, city, postal_code, country

    def parse_contact_block(role: str, block: str):
        prefix = "admin" if role == "administrative" else "tech"
        add(f"{prefix}_name", first(r"^name:\s*(.+)$", block))
        add(f"{prefix}_organization", first(r"^organisation:\s*(.+)$", block))
        address_lines = allfind(r"^address:\s*(.+)$", block)
        street_lines, city, postal_code, country = parse_address_lines(address_lines)
        add(f"{prefix}_street_address", street_lines)
        add(f"{prefix}_city", city)
        add(f"{prefix}_postal_code", postal_code)
        add(f"{prefix}_country", country)
        add(f"{prefix}_phone", first(r"^phone:\s*(.+)$", block))
        add(f"{prefix}_fax", first(r"^fax-no:\s*(.+)$", block))
        add(f"{prefix}_email", first(r"^e-mail:\s*(.+)$", block))

    domain_block_match = re.search(
        r"(?ms)^domain:\s*.+?(?=^\s*created:\s+|\Z)",
        text,
    )
    domain_block = domain_block_match.group(0) if domain_block_match else text
    registrant_block_match = re.search(
        r"(?ms)^organisation:\s*.+?(?=^\s*contact:\s+|^\s*nserver:\s+|^\s*created:\s+|\Z)",
        text,
    )
    registrant_block = registrant_block_match.group(0) if registrant_block_match else domain_block

    add("domain_name", first(r"^domain:\s*([^\n]+)$", text))
    if "this server does not have" in text.lower():
        add("domain_name", first(r"(?im)^% You queried for\s+([^\s]+)\s+but this server does not have$" , text))
        add("domain_status", "this server does not have any data")
    add("domain_creation_date", first(r"^created:\s*([^\n]+)$", text))
    add("domain_updated_date", first(r"^changed:\s*([^\n]+)$", text))
    add("whois_source", first(r"^source:\s*([^\n]+)$", text))
    add("dnssec_ds_data", allfind(r"^ds-rdata:\s*([^\n]+)$", text))
    add("name_server", allfind(r"^nserver:\s*([A-Za-z0-9.-]+)", text))
    for ns_line in allfind(r"^nserver:\s*(.+)$", text):
        parts = ns_line.split()
        for ip in parts[1:]:
            add("name_server_ip", ip)

    add("registrant_organization", first(r"^organisation:\s*([^\n]+)$", registrant_block))
    registrant_address_lines = allfind(r"^address:\s*(.+)$", registrant_block)
    street_lines, city, postal_code, country = parse_address_lines(registrant_address_lines)
    add("registrant_street_address", street_lines)
    add("registrant_city", city)
    add("registrant_postal_code", postal_code)
    add("registrant_country", country)

    contact_pattern = re.compile(
        r"(?ms)^contact:\s*(administrative|technical)\s*\n(.*?)(?=^\s*contact:\s+|^\s*nserver:\s+|^\s*created:\s+|\Z)"
    )
    for match in contact_pattern.finditer(text):
        parse_contact_block(match.group(1), match.group(2))

    return info
