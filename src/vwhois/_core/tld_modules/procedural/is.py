import re
from typing import Dict, List, Optional, Tuple
from vwhois._core.whois_data import WhoisDataExt

def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n")
    info = WhoisDataExt()

    def add(field: str, value: Optional[str]) -> None:
        if value is None:
            return
        if isinstance(value, str):
            v = value.strip()
            if not v:
                return
        else:
            v = value
        if hasattr(info, field):
            getattr(info, field).append(v)

                               
    def first(pat: str, s: str) -> Optional[str]:
        m = re.search(pat, s, re.M)
        return m.group(1).strip() if m else None

    def allfind(pat: str, s: str) -> List[str]:
        return [m.strip() for m in re.findall(pat, s, re.M)]

    def normalize_block(block: str) -> str:
        lines = block.splitlines()
        normalized: List[str] = []
        for line in lines:
            if normalized and line and not re.match(r"^\S[^:]*:\s*", line) and not re.match(r"^(role|nic-hdl)\s*:\s*", line):
                normalized[-1] = normalized[-1] + " " + line.strip()
            else:
                normalized.append(line)
        return "\n".join(normalized)

    def looks_like_organization(value: str) -> bool:
        text = value.strip()
        lowered = text.lower()
        markers = (
            "inc", "llc", "ltd", "limited", "gmbh", "sarl", "s.r.o", "s.r.l", "sia",
            "corp", "corporation", "company", "co.", "pbc", "as", "a/s", "gmbh", "ehf",
            "hostmaster", "noc", "route 53", "google", "amazon", "namecheap",
        )
        if any(marker in lowered for marker in markers):
            return True
        words = [w for w in re.split(r"\s+", text) if w]
        if len(words) >= 4:
            return True
        return False

                            
    def parse_address_lines(lines: List[str]) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str], Optional[str], List[str]]:
        lines = [l.strip() for l in lines if l and l.strip()]
        if not lines:
            return None, None, None, None, None, []

        country = None
        if re.fullmatch(r"[A-Za-z]{2,3}", lines[-1]):
            country = lines.pop(-1).upper()
        else:
            for idx, line in enumerate(lines):
                m = re.match(r"^([A-Z]{2})--\s*no code\s*-\s*(.+)$", line, re.I)
                if m:
                    country = m.group(1).upper()
                    lines[idx] = m.group(2).strip()
                    break

        if not lines:
            return None, None, None, None, country, []

        postal = None
        city = None
        state = None

        for idx in range(len(lines) - 1, -1, -1):
            line = lines[idx]
            m = re.match(r"^(.*?),\s*([A-Za-z.-]+)\s+(\d{3,10}(?:-\d{2,4})?)$", line)
            if m:
                city = m.group(1).strip()
                state = m.group(2).strip()
                postal = m.group(3).strip()
                lines.pop(idx)
                break
            m = re.match(r"^(.*?),\s*([A-Za-z .-]+)\s+(\d{3,10}(?:-\d{2,4})?)$", line)
            if m:
                city = m.group(1).strip()
                state = m.group(2).strip()
                postal = m.group(3).strip()
                lines.pop(idx)
                break
            m = re.match(r"^(?:(?P<country>[A-Z]{2})-)?(?:[A-Z]{2}-)?(?P<postal>\d{3,10}(?:-\d{2,4})?)\s+(?P<city>.+)$", line)
            if m:
                if m.group("country") and country is None:
                    country = m.group("country").strip().upper()
                postal = m.group("postal").strip()
                city = m.group("city").strip()
                lines.pop(idx)
                break

        if postal is None:
            for idx in range(len(lines) - 1, -1, -1):
                country_prefix = re.match(r"^([A-Z]{2})-(\d{3,10}(?:-\d{2,4})?)\s+(.+)$", lines[idx])
                if country_prefix:
                    if country is None:
                        country = country_prefix.group(1).upper()
                    postal = country_prefix.group(2).strip()
                    city = country_prefix.group(3).strip()
                    lines.pop(idx)
                    break
                m = re.search(r"\b(?:[A-Z]{2}-)?(\d{3,7}(?:-\d{2,4})?)\b", lines[idx])
                if m:
                    postal = m.group(1)
                    city_candidate = lines[idx][:m.start()].strip(" ,")
                    city_candidate = re.sub(r"^[A-Z]{2}-", "", city_candidate).strip()
                    if city_candidate.lower().startswith("room "):
                        city_candidate = None
                    if not city_candidate:
                        city_candidate = re.sub(r"\b\d+(?:-\d+)?\b", "", lines[idx]).strip(" ,") or None
                        city_candidate = re.sub(r"^[A-Z]{2}-", "", city_candidate).strip() if city_candidate else None
                        if city_candidate and city_candidate.lower().startswith("room "):
                            city_candidate = None
                    city = city_candidate
                    lines.pop(idx)
                    break

        street = None
        street_tokens = (" st", " street", " road", " rd", " ave", " avenue", " blvd", " suite")
        for l in lines:
            ll = " " + l.lower()
            if any(tok in ll for tok in street_tokens) or re.search(r"\d", l):
                street = l
                break
        if street is None and lines:
            street = lines[0] if len(lines) > 1 else None

        if city is None:
            for l in reversed(lines):
                if l != street:
                    city = l
                    break

        if city and city.lower() == "room":
            for l in reversed(lines):
                candidate = re.sub(r"^[A-Z]{2}--\s*no code\s*-\s*", "", l, flags=re.I).strip()
                if candidate and candidate.lower() != "room":
                    city = candidate
                    break

        if city and "," in city and state is None:
            left, right = [part.strip() for part in city.split(",", 1)]
            if left and right:
                city = left
                state = right

        remaining = [
            l for l in lines
            if l != street and l != city and not re.fullmatch(r"[A-Za-z]{2,3}", l)
        ]

        return street, postal, city, state, country, remaining

              
    add("domain_name", first(r"^domain:\s*([^\s]+)$", text))
    add("domain_creation_date", first(r"^created:\s*(.+)$", text))
    add("domain_updated_date", first(r"^changed:\s*(.+)$", text))
    add("registry_expiry_date", first(r"^expires:\s*(.+)$", text))
    top_org = first(r"^organisation:\s*(.+)$", text)
    if top_org:
        add("registrant_organization", top_org)
    for source_value in allfind(r"^source:\s*(.+)$", text):
        add("whois_source", source_value)
    dnssec_val = first(r"^dnssec:\s*(.+)$", text)
    if dnssec_val:
        add("dnssec", dnssec_val)
    for ns_line in allfind(r"^nserver:\s*(.+)$", text):
        parts = ns_line.split()
        if not parts:
            continue
        add("name_server", parts[0])
        for ip in parts[1:]:
            add("name_server_ip", ip)

    # handle
    registrant_id = first(r"^registrant:\s*([A-Z0-9\-]+)$", text)
    admin_id      = first(r"^admin-c:\s*([A-Z0-9\-]+)$", text)
    tech_id       = first(r"^tech-c:\s*([A-Z0-9\-]+)$", text)
    billing_id    = first(r"^billing-c:\s*([A-Z0-9\-]+)$", text)
    zone_id       = first(r"^zone-c:\s*([A-Z0-9\-]+)$", text)

    if registrant_id:
        add("registrant_id", registrant_id)
    if admin_id:
        add("admin_id", admin_id)
    if tech_id:
        add("tech_id", tech_id)
    if billing_id:
        add("billing_id", billing_id)
    if zone_id:
        add("zone_id", zone_id)

    # contacts
    contacts: Dict[str, Dict[str, Optional[str]]] = {}
    for block in re.split(r"\n\s*\n+", text):
        block = normalize_block(block.strip())
        if not block:
            continue
        if not any(block.startswith(prefix) for prefix in ("role:", "person:", "nic-hdl:")):
            continue

        role_name = first(r"^role:\s*(.+)$", block)
        person = first(r"^person:\s*(.+)$", block)
        handle = first(r"^nic-hdl:\s*([A-Z0-9\-]+)$", block)
        if not handle:
            continue

        addrs = allfind(r"^address:\s*(.+)$", block)
        phone = first(r"^phone:\s*(.+)$", block)
        mail = first(r"^e-mail:\s*(.+)$", block)
        created = first(r"^created:\s*(.+)$", block)
        street, postal, city, state, country, extras = parse_address_lines(addrs)
        contacts[handle] = {
            "organization": role_name if role_name and looks_like_organization(role_name) else None,
            "name": person or role_name,
            "street": street,
            "addresses": extras,
            "postal": postal,
            "city": city,
            "state_province": state,
            "country": country,
            "phone": phone,
            "email": mail,
            "created": created,
        }
              
    def fill(prefix: str, handle: Optional[str]):
        if not handle:
            return
        info_dict = contacts.get(handle, {})
        add(f"{prefix}_id", handle)
        for k, v in info_dict.items():
            if not v:
                continue
            if k == "postal":
                add(f"{prefix}_postal_code", v)
            elif k == "street":
                add(f"{prefix}_street_address", v)
            elif k == "addresses":
                for extra in v:
                    add(f"{prefix}_street_address", extra)
            elif k == "created":
                created_field = f"{prefix}_created_date"
                if hasattr(info, created_field):
                    add(created_field, v)
                else:
                    add("contact_created_date", v)
            else:
                add(f"{prefix}_{k}", v)

    fill("registrant", registrant_id)
    fill("admin", admin_id)
    fill("tech", tech_id)
    fill("billing", billing_id)
    fill("zone", zone_id)
    for field, values in info.__dict__.items():
        if isinstance(values, list) and values:
            seen: Dict[str, bool] = {}
            dedup: List[str] = []
            for val in values:
                if val not in seen:
                    seen[val] = True
                    dedup.append(val)
            setattr(info, field, dedup)

    return info
