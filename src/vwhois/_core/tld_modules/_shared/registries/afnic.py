import re
from typing import Dict, List, Optional

from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n")
    info = WhoisDataExt()
    remarked_handles = set()

    def add(field: str, value: Optional[str]) -> None:
        if value is None:
            return
        if isinstance(value, str):
            value = value.strip()
            if not value:
                return
        if hasattr(info, field):
            getattr(info, field).append(value)

    def first(pattern: str, source: str) -> Optional[str]:
        match = re.search(pattern, source, re.M)
        return match.group(1).strip() if match else None

    def allfind(pattern: str, source: str) -> List[str]:
        return [match.strip() for match in re.findall(pattern, source, re.M)]

    def assign_address_with_name(prefix: str, addrs: List[str], country: Optional[str], name_hint: Optional[str]) -> None:
        norm = lambda s: re.sub(r"\s+", " ", (s or "")).strip().lower().strip(",")
        name_norm = norm(name_hint)
        doubled_name_norm = f"{name_norm} {name_norm}".strip()

        cleaned: List[str] = []
        for addr in addrs:
            token = re.sub(r"\s+", " ", addr or "").strip()
            if not token or token.lower() == "array":
                continue
            cleaned.append(token.rstrip(","))

        addr_candidates = [addr for addr in cleaned if norm(addr) not in {name_norm, doubled_name_norm}]
        if not addr_candidates:
            if country:
                add(f"{prefix}_country", country)
            return

        def split_postal_city(line: str) -> Optional[tuple[str, str, Optional[str]]]:
            patterns = [
                r"^\s*(\d{4,6}(?:\s+[A-Z]{1,3})?)\s+([A-Za-zÀ-ÿ][A-Za-zÀ-ÿ \-']+)\s*$",
                r"^\s*([A-Z0-9]{2,6}\s+[A-Z0-9]{1,4})\s+([A-Za-zÀ-ÿ][A-Za-zÀ-ÿ \-']+)\s*$",
                r"^\s*(\d{5})\s+([A-Za-zÀ-ÿ][A-Za-zÀ-ÿ .'-]+),\s*([A-Za-zÀ-ÿ][A-Za-zÀ-ÿ .'-]+)\s*$",
            ]
            for pattern in patterns:
                match = re.match(pattern, line)
                if match:
                    if len(match.groups()) == 3:
                        return match.group(1).strip(), match.group(2).strip(), match.group(3).strip()
                    return match.group(1).strip(), match.group(2).strip(), None
            return None

        city_line = None
        city_parts = None
        if addr_candidates:
            last_line = addr_candidates[-1]
            city_parts = split_postal_city(last_line)
            if city_parts:
                city_line = last_line
                addr_candidates = addr_candidates[:-1]

        for line in addr_candidates:
            add(f"{prefix}_street_address", line)

        if city_parts:
            add(f"{prefix}_postal_code", city_parts[0])
            add(f"{prefix}_city", city_parts[1])
            if city_parts[2]:
                state_field = "registrar_state_province" if prefix == "registrar" else f"{prefix}_state_province"
                add(state_field, city_parts[2])
        elif city_line:
            add(f"{prefix}_city", city_line.strip(" ,"))

        if country:
            add(f"{prefix}_country", country)

    domain_match = re.search(r"(?ms)^domain:\s*.+?(?=^\s*$)", text)
    domain_section = domain_match.group(0) if domain_match else ""
    domain_name = first(r"^domain:\s*(.+)$", domain_section)
    if not domain_name:
        return info

    add("domain_name", domain_name)
    for status in allfind(r"^status:\s*(.+)$", domain_section):
        add("domain_registration_status", status)
    for eppstatus in allfind(r"^eppstatus:\s*(.+)$", domain_section):
        add("domain_status", eppstatus)
    for hold in allfind(r"^hold:\s*(.+)$", domain_section):
        add("domain_hold_status", hold)

    add("domain_creation_date", first(r"^created:\s*([0-9T:\.\-Z]+)$", domain_section))
    add("domain_updated_date", first(r"^last-update:\s*([0-9T:\.\-Z]+)$", domain_section))
    add("registry_expiry_date", first(r"^Expiry Date:\s*([0-9T:\.\-Z]+)$", domain_section))

    holder_handle = first(r"^holder-c:\s*([A-Z0-9\-]+)$", domain_section)
    admin_handle = first(r"^admin-c:\s*([A-Z0-9\-]+)$", domain_section)
    tech_handle = first(r"^tech-c:\s*([A-Z0-9\-]+)$", domain_section)

    registrar_name = first(r"^registrar:\s*(.+)$", domain_section)
    if registrar_name:
        add("registrar_name", registrar_name)
    if holder_handle:
        add("registrant_id", holder_handle)
    if admin_handle:
        add("admin_id", admin_handle)
    if tech_handle:
        add("tech_id", tech_handle)

    for ns in allfind(r"^nserver:\s*([^\s]+)", text):
        add("name_server", ns)

    dnssec_groups: Dict[str, Dict[str, str]] = {}
    dnssec_order: List[str] = []
    for line in text.splitlines():
        match = re.match(r"^(key\d+)-(tag|algo|dgst-t|dgst):\s*(.+)$", line.strip())
        if not match:
            continue
        key_id, part_name, part_value = match.groups()
        if key_id not in dnssec_groups:
            dnssec_groups[key_id] = {}
            dnssec_order.append(key_id)
        dnssec_groups[key_id][part_name] = part_value.strip()

    for key_id in dnssec_order:
        parts = dnssec_groups[key_id]
        if not all(name in parts for name in ("tag", "algo", "dgst-t", "dgst")):
            continue
        add(
            "dnssec_ds_data",
            "\n".join(
                [
                    f"{key_id}-tag: {parts['tag']}",
                    f"{key_id}-algo: {parts['algo']}",
                    f"{key_id}-dgst-t: {parts['dgst-t']}",
                    f"{key_id}-dgst: {parts['dgst']}",
                ]
            ),
        )

    reg_blocks = list(
        re.finditer(
            r"(?ms)^registrar:\s*([^\n]+)\n(?P<body>.*?)(?=^\s*(?:domain:|nserver:|key1-tag:|nic-hdl:|registrar:|>>>|\Z))",
            text,
        )
    )
    for match in reg_blocks:
        reg_body = match.group("body")
        reg_addrs = allfind(r"^\s*address:\s*(.+)$", reg_body)
        reg_country = first(r"^\s*country:\s*(.+)$", reg_body)
        reg_phone = first(r"^\s*phone:\s*(.+)$", reg_body)
        reg_email = first(r"^\s*e-mail:\s*(.+)$", reg_body)
        reg_site = first(r"^\s*website:\s*(.+)$", reg_body)
        reg_fax = first(r"^\s*fax-no:\s*(.+)$", reg_body)
        reg_registered = first(r"^\s*registered:\s*(.+)$", reg_body)
        reg_anonymous = first(r"^\s*anonymous:\s*(.+)$", reg_body)
        if not any([reg_addrs, reg_country, reg_phone, reg_email, reg_site, reg_fax, reg_registered, reg_anonymous]):
            continue

        assign_address_with_name("registrar", reg_addrs, reg_country, registrar_name)
        if reg_phone:
            add("registrar_phone", reg_phone)
        if reg_email:
            add("registrar_email", reg_email)
        if reg_site:
            add("registrar_url", reg_site)
        if reg_fax:
            add("registrar_fax", reg_fax)
        if reg_registered:
            add("registrar_created_date", reg_registered)
        if reg_anonymous:
            add("registrar_customer_contact", f"anonymous: {reg_anonymous}")
        break

    if not info.registrar_url:
        fallback_site = first(r"^website:\s*(.+)$", text)
        if fallback_site:
            add("registrar_url", fallback_site)

    contact_map: Dict[str, Dict[str, object]] = {}
    for match in re.finditer(r"(?ms)^nic-hdl:\s*([A-Z0-9\-]+)\s*\n(?P<body>.*?)(?=^\s*(?:nic-hdl:|>>>|\Z))", text):
        handle = match.group(1).strip()
        body = match.group("body")
        ctype = first(r"^type:\s*(.+)$", body) or ""
        contact = first(r"^contact:\s*(.+)$", body)
        email = first(r"^\s*e-mail:\s*(.+)$", body)
        phone = first(r"^\s*phone:\s*(.+)$", body)
        fax = first(r"^\s*fax-no:\s*(.+)$", body)
        addrs = allfind(r"^\s*address:\s*(.+)$", body)
        country = first(r"^\s*country:\s*(.+)$", body)
        created = first(r"^\s*created:\s*(.+)$", body)
        changed = first(r"^\s*changed:\s*(.+)$", body)
        epp_list = allfind(r"^\s*eppstatus:\s*(.+)$", body)
        elig_status = allfind(r"^\s*eligstatus:\s*(.+)$", body)
        elig_source = allfind(r"^\s*eligsource:\s*(.+)$", body)
        elig_date = first(r"^\s*eligdate:\s*(.+)$", body)
        reach_status = allfind(r"^\s*reachstatus:\s*(.+)$", body)
        reach_media = allfind(r"^\s*reachmedia:\s*(.+)$", body)
        reach_source = allfind(r"^\s*reachsource:\s*(.+)$", body)
        reach_date = first(r"^\s*reachdate:\s*(.+)$", body)
        anonymous = first(r"^\s*anonymous:\s*(.+)$", body)
        obsoleted = first(r"^\s*obsoleted:\s*(.+)$", body)
        remarks = allfind(r"^\s*remarks:\s*(.+)$", body)

        contact_map[handle] = {
            "type": ctype.upper(),
            "contact": contact,
            "email": email,
            "phone": phone,
            "fax": fax,
            "addresses": addrs,
            "country": country,
            "created": created,
            "changed": changed,
            "epp_list": epp_list,
            "elig_status": elig_status,
            "elig_source": elig_source,
            "elig_date": elig_date,
            "reach_status": reach_status,
            "reach_media": reach_media,
            "reach_source": reach_source,
            "reach_date": reach_date,
            "anonymous_flag": anonymous,
            "obsoleted_flag": obsoleted,
            "remarks": remarks,
        }

    def fill_contact(prefix: str, handle: Optional[str]) -> None:
        if not handle:
            return
        contact = contact_map.get(handle)
        if not contact:
            return

        ctype = (contact.get("type") or "").upper()
        cname = contact.get("contact")
        addrs = contact.get("addresses") or []
        country = contact.get("country")

        name_hint = None
        if ctype == "ORGANIZATION":
            if cname:
                add(f"{prefix}_organization", cname)
                add(f"{prefix}_name", cname)
                name_hint = cname
        elif cname:
            add(f"{prefix}_name", cname)
            name_hint = cname

        if contact.get("email"):
            add(f"{prefix}_email", contact["email"])
        if contact.get("phone"):
            add(f"{prefix}_phone", contact["phone"])
        if contact.get("fax"):
            add(f"{prefix}_fax", contact["fax"])
        if contact.get("created"):
            add(f"{prefix}_created_date", contact["created"])
        if contact.get("changed"):
            add(f"{prefix}_changed_date", contact["changed"])

        for epp in contact.get("epp_list", []) or []:
            add(f"{prefix}_contact_status", epp)
        for status in contact.get("elig_status", []) or []:
            add(f"{prefix}_ext", f"eligstatus={status}")
        for src in contact.get("elig_source", []) or []:
            add(f"{prefix}_ext", f"eligsource={src}")
        if contact.get("elig_date"):
            add(f"{prefix}_ext", f"eligdate={contact['elig_date']}")
        for status in contact.get("reach_status", []) or []:
            add(f"{prefix}_ext", f"reachstatus={status}")
        for media in contact.get("reach_media", []) or []:
            add(f"{prefix}_ext", f"reachmedia={media}")
        for src in contact.get("reach_source", []) or []:
            add(f"{prefix}_ext", f"reachsource={src}")
        if contact.get("reach_date"):
            add(f"{prefix}_ext", f"reachdate={contact['reach_date']}")
        if contact.get("anonymous_flag"):
            add(f"{prefix}_ext", f"anonymous={contact['anonymous_flag']}")
        if contact.get("obsoleted_flag"):
            add(f"{prefix}_ext", f"obsoleted={contact['obsoleted_flag']}")
        if contact.get("remarks") and handle not in remarked_handles:
            add("whois_remark", "\n".join(contact["remarks"]))
            remarked_handles.add(handle)

        assign_address_with_name(prefix, addrs, country, name_hint)

    fill_contact("registrant", holder_handle)
    fill_contact("admin", admin_handle)
    fill_contact("tech", tech_handle)

    for src in allfind(r"^\s*source:\s*(.+)$", text):
        add("whois_source", src)

    for field, values in info.__dict__.items():
        if isinstance(values, list) and values:
            deduped: List[str] = []
            seen = set()
            for value in values:
                value = (value or "").strip()
                if not value or value in seen:
                    continue
                seen.add(value)
                deduped.append(value)
            setattr(info, field, deduped)

    return info
