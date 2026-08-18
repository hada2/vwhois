from vwhois._core.whois_data import WhoisDataExt


def _add(info: WhoisDataExt, field: str, value: str) -> None:
    value = value.strip().rstrip(".")
    if not value:
        return
    target = getattr(info, field)
    if value not in target:
        target.append(value)


def _split_city_postal(value: str) -> tuple[str, str]:
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if not parts:
        return "", ""
    if len(parts) == 1:
        return parts[0], ""
    return parts[0], parts[-1]


def _looks_like_address(value: str) -> bool:
    token = value.strip()
    if not token:
        return False
    return bool(any(ch.isdigit() for ch in token) or "," in token or "-" in token)


def _is_separator(value: str) -> bool:
    token = value.strip()
    return bool(token) and set(token) <= {"-"}


def _is_privacy_registrant(lines: list[str]) -> bool:
    if not lines:
        return False
    first = lines[0].strip()
    return first == "Domain Privacy"


def _parse_registrant(info: WhoisDataExt, lines: list[str]) -> None:
    if not lines:
        return

    lines = [line for line in lines if not _is_separator(line)]
    if not lines:
        return

    if len(lines) >= 2 and len(lines[-1].strip()) <= 3:
        _add(info, "registrant_country", lines[-1])
        lines = lines[:-1]

    idx = 0
    if _is_privacy_registrant(lines):
        _add(info, "registrant_name", lines[0])
    else:
        _add(info, "registrant_organization", lines[0])
    idx += 1

    if len(lines) - idx >= 3 and not _looks_like_address(lines[idx]) and len(lines[idx].strip()) > 1:
        _add(info, "registrant_organization", lines[idx])
        idx += 1

    if len(lines) > idx:
        _add(info, "registrant_street_address", lines[idx])
        idx += 1
    if len(lines) > idx:
        city, postal = _split_city_postal(lines[idx])
        _add(info, "registrant_city", city)
        _add(info, "registrant_postal_code", postal)
        idx += 1
    if len(lines) > idx:
        _add(info, "registrant_country", lines[idx])


def _parse_contact(info: WhoisDataExt, prefix: str, lines: list[str]) -> None:
    if not lines:
        return

    lines = [line for line in lines if not _is_separator(line)]
    if not lines:
        return

    idx = 0
    _add(info, f"{prefix}_name", lines[idx])
    idx += 1

    if len(lines) - idx >= 5 and not _looks_like_address(lines[idx]):
        _add(info, f"{prefix}_organization", lines[idx])
        idx += 1

    if len(lines) > idx:
        _add(info, f"{prefix}_street_address", lines[idx])
        idx += 1
    if len(lines) > idx and len(lines[idx].strip()) > 3:
        city, postal = _split_city_postal(lines[idx])
        _add(info, f"{prefix}_city", city)
        _add(info, f"{prefix}_postal_code", postal)
        idx += 1
    if len(lines) > idx and len(lines[idx].strip()) <= 3:
        _add(info, f"{prefix}_country", lines[idx])
        idx += 1

    remaining = lines[idx:]
    emails = [line for line in remaining if "@" in line]
    numbers = [line for line in remaining if "@" not in line]

    if emails:
        _add(info, f"{prefix}_email", emails[0])
    if numbers:
        _add(info, f"{prefix}_phone", numbers[0])
    if len(numbers) >= 2:
        _add(info, f"{prefix}_fax", numbers[1])


def parse(whois_result: str) -> WhoisDataExt:
    info = WhoisDataExt()
    lines = [line.rstrip() for line in whois_result.replace("\r", "").splitlines()]

    current_section = "header"
    sections: dict[str, list[str]] = {
        "header": [],
        "registrant": [],
        "admin": [],
        "private": [],
        "tech": [],
        "dns": [],
    }

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if lower == "registrant:":
            current_section = "registrant"
            continue
        if lower == "administrative contact:":
            current_section = "admin"
            continue
        if lower == "private contact:":
            current_section = "private"
            continue
        if lower == "technical contact:":
            current_section = "tech"
            continue
        if lower.startswith("dns servers"):
            current_section = "dns"
            continue
        sections[current_section].append(stripped)

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("Domain name:"):
            _add(info, "domain_name", stripped.split(":", 1)[1])
        elif stripped.startswith("Registrar:"):
            _add(info, "registrar_name", stripped.split(":", 1)[1])
        elif stripped.startswith("Status:"):
            _add(info, "domain_status", stripped.split(":", 1)[1])
        elif stripped.startswith("Registered:"):
            _add(info, "domain_creation_date", stripped.split(":", 1)[1])
        elif stripped.startswith("Last modified:"):
            _add(info, "domain_updated_date", stripped.split(":", 1)[1])
        elif stripped.startswith("Expires:"):
            _add(info, "registry_expiry_date", stripped.split(":", 1)[1])

    _parse_registrant(info, sections["registrant"])
    _parse_contact(info, "admin", sections["admin"] or sections["private"])
    _parse_contact(info, "tech", sections["tech"])

    for line in sections["dns"]:
        host = line.strip().rstrip(".")
        if "." in host:
            _add(info, "name_server", host)

    return info
