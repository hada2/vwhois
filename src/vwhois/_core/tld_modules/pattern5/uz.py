import re
from collections import defaultdict
from typing import DefaultDict, Dict, List, Optional

from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n").replace("\r", "\n")
    info = WhoisDataExt()

    def add(field: str, value: Optional[str]) -> None:
        if value is None or not hasattr(info, field):
            return
        value = value.strip()
        if not value or value in {"<no value>"}:
            return
        getattr(info, field).append(value)

    def first(pattern: str, source: str, flags: int = re.M) -> Optional[str]:
        match = re.search(pattern, source, flags)
        return match.group(1).strip() if match else None

    def all_values(pattern: str, source: str, flags: int = re.M) -> List[str]:
        return [m.strip() for m in re.findall(pattern, source, flags) if m.strip()]

    def dedup(field: str) -> None:
        values = getattr(info, field)
        seen = set()
        uniq = []
        for value in values:
            if value not in seen:
                seen.add(value)
                uniq.append(value)
        setattr(info, field, uniq)

    def split_email_from_line(value: str) -> tuple[str, Optional[str]]:
        value = (value or "").strip()
        match = re.search(r"\(([^()]*\[at\][^()]*)\)", value)
        if not match:
            return value, None
        email = match.group(1).strip()
        name = re.sub(r"\([^()]*\[at\][^()]*\)", "", value).strip()
        return name, email

    def parse_country_postal(value: str) -> tuple[str, str]:
        value = (value or "").strip()
        if not value:
            return "", ""
        if "," in value:
            country, postal = [part.strip() for part in value.rsplit(",", 1)]
            return country, postal
        return value, ""

    def parse_city_state(value: str) -> tuple[str, str]:
        value = (value or "").strip()
        if not value:
            return "", ""
        if "," in value:
            city, state = [part.strip() for part in value.split(",", 1)]
            return city, state
        return value, ""

    # What .uz writes where a domain has fewer nameservers than the four slots
    # its record keeps. The trailing tokens were already declined; the host
    # itself was not, so 118 captures were credited with a nameserver called
    # "not.defined." and 6 with one called "<no", neither of which is a name
    # the registry is reporting.
    ABSENT_HOST = {"not.defined.", "not.defined", "<no"}

    def parse_name_server_line(value: str) -> None:
        parts = value.split()
        if not parts:
            return
        host = parts[0].strip()
        if host.lower() in ABSENT_HOST:
            return
        add("name_server", host)
        for token in parts[1:]:
            if token.lower() in {"<no", "value>", "<no", "value>", "defined.", "defined"}:
                continue
            if re.match(r"^[0-9a-fA-F:.]+$", token):
                add("name_server_ip", token)

    def parse_tomas_contact_block(prefix: str, lines: List[str]) -> None:
        cleaned = [line.strip() for line in lines if line.strip()]
        if not cleaned:
            return

        contact_lines = []
        for line in cleaned:
            if line.startswith("Tel."):
                phone = line.split("Tel.", 1)[1].strip()
                if phone and phone != ".":
                    add(f"{prefix}_phone", phone)
            elif line.startswith("Fax."):
                fax = line.split("Fax.", 1)[1].strip()
                if fax and fax != ".":
                    add(f"{prefix}_fax", fax)
            else:
                contact_lines.append(line)
        cleaned = contact_lines
        if not cleaned:
            return

        dropped_name = False
        if cleaned[0].lower() == "not.defined.":
            cleaned = cleaned[1:]
            dropped_name = True
        if not cleaned:
            return

        idx = 0
        if not dropped_name:
            name = cleaned[0]
            add(f"{prefix}_organization", name)
            add(f"{prefix}_name", name)
            idx = 1

            if idx < len(cleaned) and "(" in cleaned[idx] and "[at]" in cleaned[idx]:
                person, email = split_email_from_line(cleaned[idx])
                if person and person.lower() != "not.defined.":
                    add(f"{prefix}_name", person)
                if email:
                    add(f"{prefix}_email", email)
                idx += 1
        elif idx < len(cleaned) and "(" in cleaned[idx] and "[at]" in cleaned[idx]:
            _, email = split_email_from_line(cleaned[idx])
            if email:
                add(f"{prefix}_email", email)
            idx += 1

        if idx < len(cleaned):
            add(f"{prefix}_street_address", cleaned[idx])
            idx += 1

        if idx < len(cleaned):
            city, state = parse_city_state(cleaned[idx])
            if city:
                add(f"{prefix}_city", city)
            if state:
                add(f"{prefix}_state_province", state)
            idx += 1

        if idx < len(cleaned):
            country, postal = parse_country_postal(cleaned[idx])
            if country:
                add(f"{prefix}_country", country)
            if postal:
                add(f"{prefix}_postal_code", postal)
            idx += 1

        if idx < len(cleaned) and re.fullmatch(r"[A-Z]{2}", cleaned[idx]):
            add(f"{prefix}_country", cleaned[idx])
            idx += 1

    def parse_euracom_labeled_block(prefix: str, body: str, label: str) -> None:
        mapping = {
            f"{label} name": f"{prefix}_name",
            f"{label} organization": f"{prefix}_organization",
            f"{label} address": f"{prefix}_street_address",
            f"{label} city": f"{prefix}_city",
            f"{label} postal code": f"{prefix}_postal_code",
            f"{label} country": f"{prefix}_country",
            f"{label} phone": f"{prefix}_phone",
            f"{label} fax": f"{prefix}_fax",
            f"{label} email": f"{prefix}_email",
        }
        for raw_key, field in mapping.items():
            value = first(rf"(?im)^\s*{re.escape(raw_key)}\s*:\s*(.+)$", body)
            if value and value != ".":
                add(field, value)

    # The two answers .uz gives instead of a record, both of them a sentence
    # about the name's lifecycle rather than an EPP code -- which is what
    # domain_registration_status is for and domain_status is not.
    no_match = first(r'(?im)^Sorry,\s*but domain:\s*"([^"]+)"\s*,\s*not found in database', text)
    if no_match:
        add("domain_name", no_match.lower())
        add("domain_registration_status", "not found in database")
        whois_server = first(r"(?im)^\s*WHOIS Server\s*:\s*(.+)$", text)
        if whois_server:
            add("registrar_whois_server", whois_server)
        return info

    # A name that exists but is not for sale is the whole of the response: one
    # line, no record under it, and the module answered nothing at all.
    unavailable = re.search(r'(?im)^\s*Domain\s+"([^"]+)"\s+is\s+(not available for registration)\s*$', text)
    if unavailable:
        add("domain_name", unavailable.group(1))
        add("domain_registration_status", unavailable.group(2))
        return info

    add("domain_name", first(r"(?im)^\s*Domain Name\s*:\s*(.+)$", text))
    add("registrar_name", first(r"(?im)^\s*Registrar\s*:\s*(.+)$", text))
    add("registrar_whois_server", first(r"(?im)^\s*Whois Server\s*:\s*(.+)$", text))
    add("whois_referral_url", first(r"(?im)^\s*Referral URL\s*:\s*(.+)$", text))
    add("domain_updated_date", first(r"(?im)^\s*Updated Date\s*:\s*(.+)$", text))
    add("domain_creation_date", first(r"(?im)^\s*Creation Date\s*:\s*(.+)$", text))
    add("registry_expiry_date", first(r"(?im)^\s*Expiration Date\s*:\s*(.+)$", text))
    add("whois_source", first(r"(?im)^\s*%\s*Registration Service Provided By\s*:\s*(.+)$", text))

    for status in all_values(r"(?im)^\s*(?:Domain Status|Status|STATUS)\s*:\s*(.+)$", text):
        add("domain_status", status)

    for value in all_values(r"(?im)^\s*Name Server\s*:\s*(.+)$", text):
        parse_name_server_line(value)

    for value in all_values(r"(?im)^\s*Domain servers in listed order:\s*$([\s\S]+?)(?=^\s*(?:Administrative Contact:|Technical Contact:|Billing Contact:|Status:|%|\Z))", text, re.M | re.S):
        for line in value.splitlines():
            parse_name_server_line(line.strip())

    # EURACOM labeled contact format
    if "Registrant name:" in text or "Admin name:" in text:
        reg_match = re.search(r"(?ims)^Registrant:\s*(?P<body>.*?)(?=^\s*Creation Date\s*:|\Z)", text)
        if reg_match:
            parse_euracom_labeled_block("registrant", reg_match.group("body"), "Registrant")

        admin_match = re.search(r"(?ims)^Administrative Contact:\s*(?P<body>.*?)(?=^\s*Technical Contact:|\Z)", text)
        if admin_match:
            parse_euracom_labeled_block("admin", admin_match.group("body"), "Admin")

        tech_match = re.search(r"(?ims)^Technical Contact:\s*(?P<body>.*?)(?=^\s*Billing Contact:|^\s*STATUS\s*:|\Z)", text)
        if tech_match:
            parse_euracom_labeled_block("tech", tech_match.group("body"), "Tech")

        billing_match = re.search(r"(?ims)^Billing Contact:\s*(?P<body>.*?)(?=^\s*STATUS\s*:|\Z)", text)
        if billing_match:
            parse_euracom_labeled_block("billing", billing_match.group("body"), "Billing")

    # Tomas / UZINFOCOM block format
    else:
        def block_lines(header: str, stop_headers: List[str]) -> List[str]:
            pattern = rf"(?ms)^\s*{re.escape(header)}\s*:\s*\n(?P<body>.*?)(?=^\s*(?:{'|'.join(re.escape(h) for h in stop_headers)})\s*:|\Z)"
            match = re.search(pattern, text)
            if not match:
                return []
            return [line.rstrip() for line in match.group("body").splitlines()]

        parse_tomas_contact_block(
            "registrant",
            block_lines("Registrant", ["Creation Date", "Administrative Contact", "Technical Contact", "Billing Contact", "Status"]),
        )
        parse_tomas_contact_block(
            "admin",
            block_lines("Administrative Contact", ["Technical Contact", "Billing Contact", "Status"]),
        )
        parse_tomas_contact_block(
            "tech",
            block_lines("Technical Contact", ["Billing Contact", "Status"]),
        )
        parse_tomas_contact_block(
            "billing",
            block_lines("Billing Contact", ["Status"]),
        )

    for field, values in info.__dict__.items():
        if isinstance(values, list) and values:
            seen = set()
            uniq = []
            for value in values:
                value = (value or "").strip()
                if not value or value in seen:
                    continue
                seen.add(value)
                uniq.append(value)
            setattr(info, field, uniq)

    return info
