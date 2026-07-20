import re
from collections import defaultdict
from typing import DefaultDict, Dict, List, Tuple

from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r", "")
    info = WhoisDataExt()

    if "% Domain Record:" in text and "nic-handle:" in text:
        return _parse_uanic(text)
    return _parse_uaepp(text)


def _append_unique(target: List[str], value: str) -> None:
    value = (value or "").strip()
    if value and value not in target:
        target.append(value)


def _parse_city_state(value: str) -> Tuple[str, str]:
    value = (value or "").strip()
    if not value:
        return "", ""
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if len(parts) >= 2:
        return ", ".join(parts[:-1]), parts[-1]
    return value, ""


def _parse_abuse_postal(value: str) -> Tuple[str, str, str, str]:
    value = (value or "").strip()
    if not value:
        return "", "", "", ""
    m = re.match(r"^(?P<country>[A-Z]{2})\s+(?P<postal>[A-Za-z0-9 -]{3,12})\s+(?P<rest>.+)$", value)
    if not m:
        return "", "", "", ""
    country = m.group("country").strip()
    postal = m.group("postal").strip()
    rest = m.group("rest").strip()
    city_match = re.match(r"^(?P<city>[^,]+),\s*(?P<tail>.+)$", rest)
    if city_match:
        city = city_match.group("city").strip()
        tail = city_match.group("tail").strip()
        street_match = re.match(r"^(?P<state>[A-Za-z.\- ]+?)\s+(?P<street>\d.+)$", tail)
        if street_match:
            street = street_match.group("street").strip()
            return street, city, postal, country
        return tail, city, postal, country

    parts = [part.strip() for part in rest.split(",") if part.strip()]
    if len(parts) >= 2:
        return ", ".join(parts[1:]), parts[0], postal, country
    return "", parts[0] if parts else "", postal, country


def _split_uanic_actor_dt(value: str) -> Tuple[str, str]:
    value = (value or "").strip()
    if not value:
        return "", ""
    m = re.match(r"^(?P<actor>\S+)\s+(?P<dt>\d{14})$", value)
    if m:
        return m.group("actor").strip(), m.group("dt").strip()
    return "", value


def _apply_address_fields(info: WhoisDataExt, prefix: str, sec: Dict[str, List[str]]) -> None:
    address_loc_values = [part.strip() for part in sec.get("address-loc", []) if part.strip()]
    address_values = [part.strip() for part in sec.get("address", []) if part.strip()]
    raw_address = address_loc_values + address_values
    parts = list(raw_address)

    city = (sec.get("city-loc") or sec.get("city") or [""])[0].strip()
    state = (sec.get("state-loc") or sec.get("state") or [""])[0].strip()
    postal = (sec.get("postal-code-loc") or sec.get("postal-code") or [""])[0].strip()
    country = (sec.get("country-loc") or sec.get("country") or [""])[0].strip()

    can_infer_city_state = not any(
        value.lower() in {"n/a", "not published", "registrant information is not published"}
        for value in raw_address
    )

    if can_infer_city_state and not city and len(parts) >= 2:
        city = parts[-1]
        parts = parts[:-1]
    if can_infer_city_state and not state and len(parts) >= 2:
        state = parts[-1]
        parts = parts[:-1]

    street = ", ".join(parts)
    if street:
        getattr(info, f"{prefix}_street_address").append(street)
    if city:
        getattr(info, f"{prefix}_city").append(city)
    if state:
        state_field = "registrar_state_province" if prefix == "registrar" else f"{prefix}_state_province"
        getattr(info, state_field).append(state)
    if postal:
        getattr(info, f"{prefix}_postal_code").append(postal)
    if country:
        getattr(info, f"{prefix}_country").append(country)


def _apply_common_contact_fields(info: WhoisDataExt, prefix: str, sec: Dict[str, List[str]]) -> None:
    for name in sec.get("person-loc", []) + sec.get("person", []):
        name = name.strip()
        if name:
            _append_unique(getattr(info, f"{prefix}_name"), name)
    for org in sec.get("organization-loc", []) + sec.get("organization", []):
        org = org.strip()
        if org:
            _append_unique(getattr(info, f"{prefix}_organization"), org)
    email = (sec.get("e-mail") or [""])[0].strip()
    phone = (sec.get("phone") or [""])[0].strip()
    fax = (sec.get("fax") or sec.get("fax-no") or [""])[0].strip()

    if email:
        getattr(info, f"{prefix}_email").append(email)
    if phone:
        getattr(info, f"{prefix}_phone").append(phone)
    if fax:
        getattr(info, f"{prefix}_fax").append(fax)
    for value in sec.get("license", []):
        value = value.strip()
        if value:
            _append_unique(getattr(info, f"{prefix}_public_id"), value)

    _apply_address_fields(info, prefix, sec)

    statuses = [value.strip() for value in sec.get("status", []) if value.strip()]
    if statuses:
        for status in statuses:
            getattr(info, f"{prefix}_contact_status").append(status)

    created = (sec.get("created") or [""])[0].strip()
    modified = (sec.get("modified") or [""])[0].strip()
    changed = (sec.get("changed") or [""])[0].strip()
    if created:
        getattr(info, f"{prefix}_created_date").append(created)
    if modified:
        getattr(info, f"{prefix}_updated_date").append(modified)
    if changed:
        getattr(info, f"{prefix}_changed_date").append(changed)

    ext_values: List[str] = []
    for key in ("mnt-by", "source", "org-id"):
        for value in sec.get(key, []):
            value = value.strip()
            if value:
                ext_values.append(f"{key}: {value}")
    if ext_values:
        ext_field = getattr(info, f"{prefix}_ext")
        for value in ext_values:
            _append_unique(ext_field, value)


def _parse_uaepp(text: str) -> WhoisDataExt:
    section_map: Dict[str, DefaultDict[str, List[str]]] = {
        "header": defaultdict(list),
        "registrar": defaultdict(list),
        "registrant": defaultdict(list),
        "admin": defaultdict(list),
        "tech": defaultdict(list),
    }
    current = "header"

    for line in text.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("% registrar"):
            current = "registrar"
            continue
        if lower.startswith("% registrant"):
            current = "registrant"
            continue
        if lower.startswith("% administrative contacts"):
            current = "admin"
            continue
        if lower.startswith("% technical contacts"):
            current = "tech"
            continue
        if stripped.startswith("%") or not stripped or ":" not in line:
            continue

        key, value = line.split(":", 1)
        section_map[current][key.strip().lower()].append(value.strip())

    info = WhoisDataExt()
    head = section_map["header"]

    domain_name = (head.get("domain") or [""])[0].strip().lower()
    if domain_name:
        info.domain_name.append(domain_name)

    for key, field in (
        ("created", "domain_creation_date"),
        ("modified", "domain_updated_date"),
        ("expires", "registry_expiry_date"),
    ):
        value = (head.get(key) or [""])[0].strip()
        if value:
            getattr(info, field).append(value)

    for value in head.get("status", []):
        _append_unique(info.domain_status, value)
    for value in head.get("nserver", []):
        _append_unique(info.name_server, value.lower())
    for value in head.get("mnt-by", []):
        _append_unique(info.extra_maintainer, value)
    for value in head.get("dom-public", []):
        _append_unique(info.domain_public, value)
    for value in head.get("license", []):
        _append_unique(info.registrant_public_id, value)
    for value in head.get("source", []):
        _append_unique(info.whois_source, value)

    glue_ns = ""
    in_glue = False
    for line in text.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("% glue record") or lower.startswith("% glue records"):
            in_glue = True
            glue_ns = ""
            continue
        if in_glue and stripped.startswith("%") and "====" not in stripped:
            continue
        if in_glue and not stripped:
            glue_ns = ""
            continue
        if in_glue and lower.startswith("% registrar"):
            in_glue = False
            continue
        if not in_glue or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "nserver":
            glue_ns = value.lower()
        elif key == "ip-address" and glue_ns:
            _append_unique(info.name_server_ip, value)

    reg = section_map["registrar"]
    registrar_id = (reg.get("registrar") or [""])[0].strip()
    registrar_organizations = [value.strip() for value in reg.get("organization-loc", []) + reg.get("organization", []) if value.strip()]
    registrar_city = (reg.get("city-loc") or reg.get("city") or [""])[0].strip()
    registrar_country = (reg.get("country-loc") or reg.get("country") or [""])[0].strip()
    registrar_url = (reg.get("url") or [""])[0].strip()
    abuse_email = (reg.get("abuse-email") or [""])[0].strip()
    abuse_phone = (reg.get("abuse-phone") or [""])[0].strip()
    abuse_postals = [value.strip() for value in reg.get("abuse-postal-loc", []) + reg.get("abuse-postal", []) if value.strip()]

    if registrar_id:
        info.registrar_id.append(registrar_id)
    if registrar_organizations:
        for registrar_organization in registrar_organizations:
            _append_unique(info.registrar_name, registrar_organization)
    elif registrar_id:
        info.registrar_name.append(registrar_id)
    for registrar_organization in registrar_organizations:
        _append_unique(info.extra_registrar_organization, registrar_organization)
    if registrar_city:
        city, state = _parse_city_state(registrar_city)
        if city:
            info.registrar_city.append(city)
        if state:
            info.registrar_state_province.append(state)
    if registrar_country:
        info.registrar_country.append(registrar_country)
    if registrar_url:
        info.registrar_url.append(registrar_url)
    if abuse_email:
        info.registrar_email.append(abuse_email)
    if abuse_phone:
        info.registrar_phone.append(abuse_phone)
    for abuse_postal in reg.get("abuse-postal-loc", []):
        abuse_postal = abuse_postal.strip()
        if abuse_postal:
            _append_unique(info.registrar_ext, f"abuse-postal-loc: {abuse_postal}")
    for abuse_postal in reg.get("abuse-postal", []):
        abuse_postal = abuse_postal.strip()
        if abuse_postal:
            _append_unique(info.registrar_ext, f"abuse-postal: {abuse_postal}")
    for abuse_postal in abuse_postals:
        street, city, postal, country = _parse_abuse_postal(abuse_postal)
        if street:
            _append_unique(info.registrar_street_address, street)
        if city and not info.registrar_city:
            info.registrar_city.append(city)
        if postal:
            _append_unique(info.registrar_postal_code, postal)
        if country and not info.registrar_country:
            info.registrar_country.append(country)

    for value in reg.get("source", []):
        _append_unique(info.whois_source, value)

    if section_map["registrant"]:
        _apply_common_contact_fields(info, "registrant", section_map["registrant"])
    if section_map["admin"]:
        _apply_common_contact_fields(info, "admin", section_map["admin"])
    if section_map["tech"]:
        _apply_common_contact_fields(info, "tech", section_map["tech"])

    return _dedup_info(info)


def _extract_contact_blocks(text: str) -> List[Tuple[str, str]]:
    markers = list(re.finditer(r"(?m)^% (Administrative|Technical) Contact:\s*$", text))
    blocks: List[Tuple[str, str]] = []
    for idx, marker in enumerate(markers):
        title = marker.group(1).lower()
        start = marker.end()
        end = markers[idx + 1].start() if idx + 1 < len(markers) else len(text)
        blocks.append((title, text[start:end]))
    return blocks


def _parse_uanic(text: str) -> WhoisDataExt:
    info = WhoisDataExt()

    m = re.search(
        r"(?ms)^% Domain Record:\s*$.*?^domain:\s*(?P<domain>\S+)(?P<body>.*?)(?:^\s*$|^% Administrative Contact:)",
        text,
    )
    if not m:
        return info

    body = m.group("body")
    info.domain_name.append(m.group("domain").strip().lower())

    admin_ids = re.findall(r"(?m)^admin-c:\s*(.+)$", body)
    tech_ids = re.findall(r"(?m)^tech-c:\s*(.+)$", body)
    for value in admin_ids:
        _append_unique(info.admin_id, value)
    for value in tech_ids:
        _append_unique(info.tech_id, value)

    for value in re.findall(r"(?m)^status:\s*(.+)$", body):
        _append_unique(info.domain_status, value)
    for value in re.findall(r"(?m)^nserver:\s*(.+)$", body):
        _append_unique(info.name_server, value.lower())

    created = re.findall(r"(?m)^created:\s*(.+)$", body)
    changed = re.findall(r"(?m)^changed:\s*(.+)$", body)
    if created:
        actor, dt = _split_uanic_actor_dt(created[0])
        if dt:
            info.domain_creation_date.append(dt)
        if actor:
            info.extra_registry_object_created_by.append(actor)
    if changed:
        actor, dt = _split_uanic_actor_dt(changed[0])
        if dt:
            info.domain_updated_date.append(dt)
        if actor:
            info.extra_registry_object_changed_by.append(actor)
    for value in re.findall(r"(?m)^source:\s*(.+)$", body):
        _append_unique(info.whois_source, value)
    for value in re.findall(r"(?m)^remark:\s*(.+)$", body):
        _append_unique(info.whois_remark, value)

    glue_records = re.findall(r"(?ms)^% Glue Record:\s*$.*?^nserver:\s*(.+?)\s*$.*?^ip-addr:\s*(.+?)\s*$", text)
    for host, ip in glue_records:
        _append_unique(info.name_server, host.strip().lower())
        _append_unique(info.name_server_ip, ip.strip())

    blocks = _extract_contact_blocks(text)
    for title, block in blocks:
        prefix = "admin" if title == "administrative" else "tech"
        section: DefaultDict[str, List[str]] = defaultdict(list)
        for line in block.splitlines():
            if ":" not in line or line.strip().startswith("%"):
                continue
            key, value = line.split(":", 1)
            section[key.strip().lower()].append(value.strip())

        nic_handle = (section.get("nic-handle") or [""])[0].strip()
        if nic_handle:
            _append_unique(getattr(info, f"{prefix}_id"), nic_handle)

        org_values = [value.strip() for value in section.get("organization", []) if value.strip()]
        if org_values:
            getattr(info, f"{prefix}_organization").append(org_values[0])
        email = (section.get("e-mail") or [""])[0].strip()
        if email:
            getattr(info, f"{prefix}_email").append(email)
        phone = (section.get("phone") or [""])[0].strip()
        if phone:
            getattr(info, f"{prefix}_phone").append(phone)
        fax = (section.get("fax-no") or [""])[0].strip()
        if fax:
            getattr(info, f"{prefix}_fax").append(fax)

        address_values = [value.strip() for value in section.get("address", []) if value.strip()]
        street_parts: List[str] = []
        city = ""
        postal = ""
        country = ""
        for value in address_values:
            if re.match(r"^[A-Z]{2}$", value):
                country = value
                continue
            m_addr = re.match(r"^(?P<postal>\d{4,6})\s+(?P<city>.+)$", value)
            if m_addr and not postal:
                postal = m_addr.group("postal").strip()
                city = m_addr.group("city").strip()
                continue
            street_parts.append(value)

        if street_parts:
            getattr(info, f"{prefix}_street_address").append(", ".join(street_parts))
        if city:
            getattr(info, f"{prefix}_city").append(city)
        if postal:
            getattr(info, f"{prefix}_postal_code").append(postal)
        if country:
            getattr(info, f"{prefix}_country").append(country)

        changed_values = [value.strip() for value in section.get("changed", []) if value.strip()]
        for value in changed_values:
            actor, dt = _split_uanic_actor_dt(value)
            if dt:
                _append_unique(getattr(info, f"{prefix}_changed_date"), dt)
            if actor:
                _append_unique(getattr(info, f"{prefix}_ext"), f"changed-by: {actor}")
        modified_values = [value.strip() for value in section.get("modified", []) if value.strip()]
        for value in modified_values:
            actor, dt = _split_uanic_actor_dt(value)
            if dt:
                _append_unique(getattr(info, f"{prefix}_updated_date"), dt)
            if actor:
                _append_unique(getattr(info, f"{prefix}_ext"), f"modified-by: {actor}")
        created_values = [value.strip() for value in section.get("created", []) if value.strip()]
        for value in created_values:
            actor, dt = _split_uanic_actor_dt(value)
            if dt:
                _append_unique(getattr(info, f"{prefix}_created_date"), dt)
            if actor:
                _append_unique(getattr(info, f"{prefix}_ext"), f"created-by: {actor}")

        for key in ("source", "mnt-by", "org-id", "remark", "url"):
            for value in section.get(key, []):
                value = value.strip()
                if not value:
                    continue
                target = getattr(info, f"{prefix}_ext")
                _append_unique(target, f"{key}: {value}")

    return _dedup_info(info)


def _dedup_info(info: WhoisDataExt) -> WhoisDataExt:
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
