import re
from datetime import datetime
from typing import Dict, List, Optional
from vwhois._core.whois_data import WhoisDataExt

def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n").replace("\r", "\n")
    info = WhoisDataExt()

    # ---------- helpers ----------
    def first(rex: str, s: str, flags=re.M) -> Optional[str]:
        m = re.search(rex, s, flags)
        return m.group(1).strip() if m else None

    def allfind(rex: str, s: str, flags=re.M) -> List[str]:
        return [m.strip() for m in re.findall(rex, s, flags)]

    def normalize_ns(v: str) -> str:
        v = v.strip()
        v = v.split()[0]
        v = v.split("(")[0]
        return v.strip().rstrip(".")

    def extract_ns_ips(v: str) -> List[str]:
        ips: List[str] = []
        m = re.search(r"\(([^)]+)\)", v)
        if not m:
            return ips
        for item in m.group(1).split(","):
            token = item.strip()
            if token:
                ips.append(token)
        return ips

    POSTAL_PATTERNS = [
        re.compile(r"^\d{5}$"),                  
        re.compile(r"^\d{3}\s?\d{2}$"),                              
        re.compile(r"^\d{4,6}$"),                   
    ]
    STATE_PAT = re.compile(r"^[A-Z]{2}$")                

    def split_address(lines: List[str]) -> Dict[str, str]:
        parts = [x.strip() for x in lines if x and x.strip()]
        if not parts:
            return {}
        country = parts[-1]
        state = ""
        if len(parts) >= 2 and STATE_PAT.match(parts[-2]) and parts[-2] != country:
            state = parts[-2]

        postal = ""
        postal_idx = -1
        for i, val in enumerate(parts):
            if any(p.match(val) for p in POSTAL_PATTERNS):
                postal = val
                postal_idx = i
                break

        city = ""
        if postal and postal_idx > 0:
            city = parts[postal_idx - 1]
        else:
            tail = parts[:-1]
            if state and tail and tail[-1] == state:
                tail = tail[:-1]
            if tail:
                city = tail[-1]

        if city and city in parts:
            city_pos = parts.index(city)
            street_parts = parts[:city_pos]
        else:
            exclude = {country}
            if state:
                exclude.add(state)
            if postal:
                exclude.add(postal)
            street_parts = [p for p in parts if p not in exclude]

        street = ", ".join(street_parts) if street_parts else ""
        return {"street": street, "city": city, "postal": postal, "state": state, "country": country}

    def assign_address_fields(info: WhoisDataExt, prefix: str, lines: List[str]):
        addr = split_address(lines)
        if not addr:
            return
        if addr.get("street"):
            getattr(info, f"{prefix}_street_address").append(addr["street"])
        if addr.get("city"):
            getattr(info, f"{prefix}_city").append(addr["city"])
        if addr.get("postal"):
            getattr(info, f"{prefix}_postal_code").append(addr["postal"])
        if addr.get("state"):
            getattr(info, f"{prefix}_state_province").append(addr["state"])
        if addr.get("country"):
            getattr(info, f"{prefix}_country").append(addr["country"])

    def parse_timestamp(value: str) -> Optional[datetime]:
        try:
            return datetime.strptime(value.strip(), "%d.%m.%Y %H:%M:%S")
        except ValueError:
            return None

    # ---------- domain block ----------
    m_domain = re.search(r"(?ms)^domain:\s*(?P<d>[^\n]+)\n(?P<body>.*?)(?=^-{10,}|\Z)", text)
    if not m_domain:
        return info

    domain_name = m_domain.group("d").strip()
    body = m_domain.group("body")

    if domain_name:
        info.domain_name.append(domain_name)

    registrant_handle = first(r"^registrant:\s*(.+)$", body)
    admin_handles = allfind(r"^admin-c:\s*(.+)$", body)
    nsset_handle = first(r"^nsset:\s*(.+)$", body)
    keyset_handle = first(r"^keyset:\s*(.+)$", body)
    registrar = first(r"^registrar:\s*(.+)$", body)
    statuses = allfind(r"^status:\s*(.+)$", body)
    registered_full = first(r"^registered:\s*([0-9.:\s]+)", body)
    changed_full = first(r"^changed:\s*([0-9.:\s]+)", body)
    expire_full = first(r"^expire:\s*([0-9.:\s]+)", body)
    domain_dnssec = first(r"^dnssec:\s*([^\n]+)$", body, flags=re.M | re.I)
    updated_candidates: List[str] = []

    if registrar:
        info.registrar_name.append(registrar)
    if statuses:
        info.domain_status.extend(statuses)
    if registered_full:
        info.domain_creation_date.append(registered_full)
        info.extra_domain_creation_date_format.append("dd.mm.yyyy HH:MM:SS")
    if changed_full:
        updated_candidates.append(changed_full)
    if expire_full:
        info.registry_expiry_date.append(expire_full)
        info.extra_registry_expiry_date_format.append("dd.mm.yyyy")

    # ---------- contacts ----------
    contacts: Dict[str, Dict[str, object]] = {}
    for cm in re.finditer(
        r"(?ms)^contact:\s*(?P<h>[^\n]+)\n(?P<b>.*?)(?=^\s*(?:contact:|nsset:|keyset:|domain:|^-{10,}|\Z))",
        text
    ):
        h = cm.group("h").strip()
        b = cm.group("b")
        reg = {
            "id": h,
            "org": first(r"^org:\s*(.+)$", b),
            "person": first(r"^name:\s*(.+)$", b),
            "email": first(r"^e-mail:\s*(.+)$", b),
            "phone": first(r"^phone:\s*(.+)$", b),
            "addresses": allfind(r"^address:\s*(.+)$", b),
            "created": first(r"^created:\s*([0-9.:\s]+)$", b),
            "changed": first(r"^changed:\s*([0-9.:\s]+)$", b),
        }
        contacts[h] = reg

    # ---------- nsset / keyset ----------
    nssets: Dict[str, Dict[str, object]] = {}
    for nm in re.finditer(
        r"(?ms)^nsset:\s*(?P<h>[^\n]+)\n(?P<b>.*?)(?=^\s*(?:contact:|nsset:|keyset:|domain:|^-{10,}|\Z))",
        text
    ):
        h = nm.group("h").strip()
        b = nm.group("b")
        raw_nservers = allfind(r"^nserver:\s*(.+)$", b)
        nservers = [normalize_ns(x) for x in raw_nservers]
        nserver_ips: List[str] = []
        for item in raw_nservers:
            nserver_ips.extend(extract_ns_ips(item))
        tech_cs = allfind(r"^tech-c:\s*(.+)$", b)        
        created_ns = first(r"^created:\s*([0-9.:\s]+)$", b)
        changed_ns = first(r"^changed:\s*([0-9.:\s]+)$", b)
        nssets[h] = {"nservers": nservers, "nserver_ips": nserver_ips, "tech_cs": tech_cs, "created": created_ns, "changed": changed_ns}

    keysets: Dict[str, Dict[str, object]] = {}
    for km in re.finditer(
        r"(?ms)^keyset:\s*(?P<h>[^\n]+)\n(?P<b>.*?)(?=^\s*(?:contact:|nsset:|keyset:|domain:|^-{10,}|\Z))",
        text
    ):
        h = km.group("h").strip()
        b = km.group("b")
        dnskeys = allfind(r"^dnskey:\s*(.+)$", b)             
        tech_cs = allfind(r"^tech-c:\s*(.+)$", b)
        created_ks = first(r"^created:\s*([0-9.:\s]+)$", b)
        changed_ks = first(r"^changed:\s*([0-9.:\s]+)$", b)
        keysets[h] = {"dnskeys": dnskeys, "tech_cs": tech_cs, "created": created_ks, "changed": changed_ks}

    # Name servers（from nsset）
    if nsset_handle and nsset_handle in nssets:
        info.extra_nsset.append(nsset_handle)
        info.name_server_id.append(nsset_handle)
        nss = nssets[nsset_handle].get("nservers") or []
        if nss:
            info.name_server.extend(nss)
        ns_ips = nssets[nsset_handle].get("nserver_ips") or []
        if ns_ips:
            info.name_server_ip.extend(ns_ips)
        if nssets[nsset_handle].get("created"):
            info.extra_nsset_created_date.append(f"{nsset_handle}: {nssets[nsset_handle]['created']}")
        if nssets[nsset_handle].get("changed"):
            info.extra_nsset_changed_date.append(f"{nsset_handle}: {nssets[nsset_handle]['changed']}")
            updated_candidates.append(str(nssets[nsset_handle]["changed"]))

    # ---- DNSSEC ----
    dnssec_set = False
    if domain_dnssec:
        v = domain_dnssec.strip().lower()
        if any(k in v for k in ["signed", "yes", "active", "on", "enabled"]):
            info.dnssec.append("signed")
            dnssec_set = True
        elif any(k in v for k in ["no", "unsigned", "inactive", "off", "disabled"]):
            info.dnssec.append("unsigned")
            dnssec_set = True

                                                    
    if keyset_handle:
        info.extra_keyset.append(keyset_handle)
        ks_meta = keysets.get(keyset_handle, {})
        if ks_meta.get("created"):
            info.extra_keyset_created_date.append(f"{keyset_handle}: {ks_meta['created']}")
        if ks_meta.get("changed"):
            info.extra_keyset_changed_date.append(f"{keyset_handle}: {ks_meta['changed']}")
            updated_candidates.append(str(ks_meta["changed"]))
        ks_dnskeys = ks_meta.get("dnskeys") or []
        if len(ks_dnskeys) == 0:
            pass
        else:
            info.dnssec_key.extend(ks_dnskeys)

                                            
    tech_handles: List[str] = []
    if nsset_handle and nsset_handle in nssets:
        tech_handles.extend(nssets[nsset_handle].get("tech_cs") or [])
    seen = set()
    tech_handles = [h for h in tech_handles if not (h in seen or seen.add(h))]

            
    def fill_contact(prefix: str, handle: Optional[str]):
        if not handle:
            return
        c = contacts.get(handle.strip())
        if not c:
            return
        getattr(info, f"{prefix}_id").append(c.get("id"))
        if c.get("person"):
            getattr(info, f"{prefix}_name").append(c["person"])
        if c.get("org"):
            getattr(info, f"{prefix}_organization").append(c["org"])
        if c.get("email"):
            getattr(info, f"{prefix}_email").append(c["email"])
        if c.get("phone"):
            getattr(info, f"{prefix}_phone").append(c["phone"])
        if c.get("created"):
            getattr(info, f"{prefix}_created_date").append(c["created"])
        if c.get("changed"):
            getattr(info, f"{prefix}_changed_date").append(c["changed"])
            updated_candidates.append(str(c["changed"]))
        addrs = c.get("addresses") or []
        if addrs:
            assign_address_fields(info, prefix, addrs)

                                       
    fill_contact("registrant", registrant_handle)
    for ah in admin_handles:
        fill_contact("admin", ah)
    for th in tech_handles:
        fill_contact("tech", th)

    info.whois_source.append("CZ.NIC")

    if updated_candidates:
        latest = max(
            updated_candidates,
            key=lambda value: parse_timestamp(value) or datetime.min,
        )
        info.domain_updated_date.append(latest)
        info.extra_domain_updated_date_format.append("dd.mm.yyyy HH:MM:SS")

    # de-dup
    for field, val in list(info.__dict__.items()):
        if isinstance(val, list) and val:
            seen, dedup = set(), []
            for x in val:
                if x not in seen:
                    seen.add(x)
                    dedup.append(x)
            setattr(info, field, dedup)

    return info
