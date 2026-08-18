import re
from typing import Dict, List, Optional

from vwhois._core.whois_data import WhoisDataExt


def _get1(pat: str, text: str, flags=re.M) -> Optional[str]:
    m = re.search(pat, text, flags)
    return m.group(1).strip() if m else None


def _getall(pat: str, text: str, flags=re.M) -> List[str]:
    return [g.strip() for g in re.findall(pat, text, flags)]


def _parse_contact_block(block: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for key, pat in [
        ("name", r"(?mi)^\s*name:\s*(.+)$"),
        ("org", r"(?mi)^\s*org:\s*(.+)$"),
        ("phone", r"(?mi)^\s*phone:\s*(.+)$"),
        ("fax", r"(?mi)^\s*fax-no:\s*(.+)$"),
        ("email", r"(?mi)^\s*e-mail:\s*(.+)$"),
        ("created", r"(?mi)^\s*created:\s*(.+)$"),
        ("changed", r"(?mi)^\s*changed:\s*(.+)$"),
        # Every FRED object names the registrar sponsoring it, and for a
        # contact that is not the domain's: a contact created by one registrar
        # is reused by whichever others the holder goes to next.
        ("registrar", r"(?mi)^\s*registrar:\s*([^\s]+)$"),
    ]:
        v = _get1(pat, block)
        if v:
            out[key] = v

    addrs = [a.strip() for a in _getall(r"(?mi)^\s*address:\s*(.+)$", block) if a.strip()]
    if addrs:
        values = list(addrs)
        country = values.pop() if values else None
        postal = None

        for i in range(len(values) - 1, -1, -1):
            token = values[i]
            compact = token.replace(" ", "")
            if re.fullmatch(r"[A-Za-z]{0,3}-?\d{3,10}(?:-\d{2,4})?[A-Za-z]{0,3}", compact):
                postal = token
                values.pop(i)
                break

        state = None
        if len(values) >= 3 and re.fullmatch(r"[A-Za-z .-]{1,40}", values[-1]) and not re.search(r"\d", values[-1]):
            state = values.pop()

        city = values.pop() if values else None
        street_lines = values

        if street_lines:
            out["street"] = "\n".join(street_lines)
        if city:
            out["city"] = city
        if postal:
            out["postal"] = postal
        if state:
            out["state"] = state
        if country:
            out["country"] = country

    return out


def _apply_contact(prefix: str, c: Dict[str, str], add) -> None:
    mapping = {
        "name": "name",
        "org": "organization",
        "email": "email",
        "phone": "phone",
        "fax": "fax",
        "street": "street_address",
        "city": "city",
        "postal": "postal_code",
        "state": "state_province",
        "country": "country",
        "created": "created_date",
        "changed": "changed_date",
        "registrar": "registrar",
    }
    for src, dst in mapping.items():
        val = c.get(src)
        if val:
            add(f"{prefix}_{dst}", val)


def parse(
    whois_result: str,
    *,
    domain_creation_date_format: Optional[str] = None,
    domain_updated_date_format: Optional[str] = None,
    registry_expiry_date_format: Optional[str] = None,
    support_keyset: bool = False,
) -> WhoisDataExt:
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

    add("domain_name", _get1(r"(?mi)^\s*domain:\s*([^\s]+)$", text))

    registered_raw = _get1(r"(?mi)^\s*registered:\s*(.+)$", text)
    changed_raw = _get1(r"(?mi)^\s*changed:\s*(.+)$", text)
    expire_raw = _get1(r"(?mi)^\s*expire:\s*(.+)$", text)
    add("domain_creation_date", registered_raw)
    add("registry_expiry_date", expire_raw)

    if registered_raw and domain_creation_date_format:
        add("extra_domain_creation_date_format", domain_creation_date_format)
    if changed_raw and domain_updated_date_format:
        add("extra_domain_updated_date_format", domain_updated_date_format)
    if expire_raw and registry_expiry_date_format:
        add("extra_registry_expiry_date_format", registry_expiry_date_format)

    for status in _getall(r"(?mi)^\s*status:\s*(.+)$", text):
        add("domain_status", status)

    registrar = _get1(r"(?mi)^\s*registrar:\s*([^\s]+)$", text)
    if registrar:
        add("registrar_name", registrar)

    registrant_id = _get1(r"(?mi)^\s*registrant:\s*([^\s]+)$", text)
    # Every admin, not the first: FRED prints one line per handle and a domain
    # can name several. Reading one left the rest of the contact blocks below
    # referenced by nothing, so each printed its address and dates for no field
    # -- 13 .mw captures, 7 .cz.
    admin_ids = _getall(r"(?mi)^\s*admin-c:\s*([^\s]+)$", text)
    tech_id = _get1(r"(?mi)^\s*tech-c:\s*([^\s]+)$", text)
    if registrant_id:
        add("registrant_id", registrant_id)
    for admin_id in admin_ids:
        add("admin_id", admin_id)
    if tech_id:
        add("tech_id", tech_id)

    for host in _getall(r"(?mi)^\s*nserver:\s*([A-Za-z0-9._:-]+)", text):
        add("name_server", host)

    ns_ips = _getall(r"(?mi)^\s*nserver:\s*[A-Za-z0-9._:-]+\s*\(([^)]+)\)", text)
    for ip_group in ns_ips:
        for ip in [part.strip() for part in ip_group.split(",")]:
            if ip:
                add("name_server_ip", ip)

    for nsset in _getall(r"(?mi)^\s*nsset:\s*([^\s]+)$", text):
        add("extra_nsset", nsset)
        add("name_server_id", nsset)

    keyset_ids = []
    if support_keyset:
        keyset_ids = _getall(r"(?mi)^\s*keyset:\s*([^\s]+)$", text)
        for keyset in keyset_ids:
            add("extra_keyset", keyset)

    contact_map: Dict[str, Dict[str, str]] = {}
    for m in re.finditer(r"(?ms)^\s*contact:\s*(\S+)\s*\n(.*?)(?=\n{2,}(?:contact:|nsset:|domain:)|\Z)", text):
        handle = m.group(1).strip()
        block = m.group(2)
        contact_map[handle] = _parse_contact_block(block)

    nsset_blocks: Dict[str, str] = {}
    for m in re.finditer(r"(?ms)^\s*nsset:\s*(\S+)\s*\n(.*?)(?=\n{2,}(?:contact:|nsset:|domain:)|\Z)", text):
        ident = m.group(1).strip()
        block = m.group(2)
        if re.search(r"(?mi)^\s*nserver:\s*", block) or re.search(r"(?mi)^\s*tech-c:\s*", block):
            nsset_blocks[ident] = block

    keyset_blocks: Dict[str, str] = {}
    if support_keyset:
        for m in re.finditer(r"(?ms)^\s*keyset:\s*(\S+)\s*\n(.*?)(?=\n{2,}(?:contact:|nsset:|keyset:|domain:)|\Z)", text):
            ident = m.group(1).strip()
            keyset_blocks[ident] = m.group(2)

    # An nsset or keyset names every technical contact answerable for it, one
    # line each, and reading one of them was the same loss as above: 11 .cz
    # nssets, 3 .cr, and one .cz keyset print two.
    for ident, block in nsset_blocks.items():
        created = _get1(r"(?mi)^\s*created:\s*(.+)$", block)
        changed = _get1(r"(?mi)^\s*changed:\s*(.+)$", block)
        if created:
            add("extra_nsset_created_date", f"{ident}: {created}")
        if changed:
            add("extra_nsset_changed_date", f"{ident}: {changed}")
        add("extra_nsset_registrar", _get1(r"(?mi)^\s*registrar:\s*([^\s]+)$", block))
        for raw_ns in _getall(r"(?mi)^\s*nserver:\s*(.+)$", block):
            host = raw_ns.split()[0].split("(")[0].strip()
            if host:
                add("name_server", host)
            for ip in re.findall(r"\(([0-9A-Fa-f:.]+)\)", raw_ns):
                add("name_server_ip", ip.strip())
        for tech_c in _getall(r"(?mi)^\s*tech-c:\s*([^\s]+)$", block):
            add("tech_id", tech_c)

    for ident, block in keyset_blocks.items():
        created = _get1(r"(?mi)^\s*created:\s*(.+)$", block)
        changed = _get1(r"(?mi)^\s*changed:\s*(.+)$", block)
        if created:
            add("extra_keyset_created_date", f"{ident}: {created}")
        if changed:
            add("extra_keyset_changed_date", f"{ident}: {changed}")
        add("extra_keyset_registrar", _get1(r"(?mi)^\s*registrar:\s*([^\s]+)$", block))
        for dnskey in _getall(r"(?mi)^\s*dnskey:\s*(.+)$", block):
            add("dnssec_key", dnskey)
        for tech_c in _getall(r"(?mi)^\s*tech-c:\s*([^\s]+)$", block):
            add("tech_id", tech_c)

    if registrant_id and registrant_id in contact_map:
        _apply_contact("registrant", contact_map[registrant_id], add)
    for admin_id in getattr(info, "admin_id", []):
        if admin_id in contact_map:
            _apply_contact("admin", contact_map[admin_id], add)
    tech_ids = []
    for tech in getattr(info, "tech_id", []):
        if tech and tech not in tech_ids:
            tech_ids.append(tech)
    for tech_id in tech_ids:
        if tech_id in contact_map:
            _apply_contact("tech", contact_map[tech_id], add)

    # The domain's own line, never the latest timestamp in the response. Every
    # FRED object carries its own "changed:", and taking the newest of them put
    # an nsset's last edit in the domain's updated date -- 121 of 200 .cz
    # captures, 14 .tz, 13 .cr -- while the line the registry wrote for the
    # domain reached no field at all. Object timestamps have their own fields
    # above; choosing between them is not this parser's business.
    add("domain_updated_date", changed_raw)

    for src in _getall(r"(?mi)^\s*source:\s*(.+)$", text):
        add("whois_source", src)

    for field, values in info.__dict__.items():
        if isinstance(values, list) and values:
            seen = set()
            dedup = []
            for val in values:
                if val not in seen:
                    seen.add(val)
                    dedup.append(val)
            setattr(info, field, dedup)

    return info
