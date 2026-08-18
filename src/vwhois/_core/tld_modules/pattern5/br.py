import re
from typing import Dict, List, Optional
from vwhois._core.whois_data import WhoisDataExt

def parse(whois_result: str) -> WhoisDataExt:
    info = WhoisDataExt()
    text = whois_result.replace("\r\n", "\n").replace("\r", "\n")

    def add(field: str, value: Optional[str]):
        if value and hasattr(info, field):
            getattr(info, field).append(value.strip())

    # --- domain name ---
    m = re.search(r"(?m)^domain:\s*(.+)$", text)
    if m:
        add("domain_name", m.group(1))

    # --- owner / registrant ---
    owner = re.search(r"(?m)^owner:\s*(.+)$", text)
    if owner:
        add("registrant_organization", owner.group(1))

    ownerid = re.search(r"(?m)^ownerid:\s*(.+)$", text)
    if ownerid:
        add("registrant_id", ownerid.group(1))

    responsible = re.search(r"(?m)^responsible:\s*(.+)$", text)
    if responsible:
        add("admin_name", responsible.group(1))

    country = re.search(r"(?m)^country:\s*(.+)$", text)
    if country:
        add("registrant_country", country.group(1))

    # --- handle references ---
    owner_c = re.findall(r"(?m)^owner-c:\s*(.+)$", text)
    tech_c  = re.findall(r"(?m)^tech-c:\s*(.+)$", text)
    admin_c = re.findall(r"(?m)^admin-c:\s*(.+)$", text)

    # --- nservers ---
    for nsline in re.findall(r"(?m)^nserver:\s*(.+)$", text):
        parts = nsline.split()
        if not parts:
            continue
        host = parts[0].strip()
        if host:
            add("name_server", host)
        for tok in parts[1:]:
            if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", tok) or ":" in tok:
                add("name_server_ip", tok)

    for nsstat in re.findall(r"(?m)^nsstat:\s*(.+)$", text):
        add("extra_nsstat", nsstat)
    for nslastaa in re.findall(r"(?m)^nslastaa:\s*(.+)$", text):
        add("extra_nslastaa", nslastaa)

    # --- domain-level dates ---
    # The date as written, whatever registro.br wrote. It dates the domains it
    # registered before it kept the day as "before 19950101", and a pattern
    # that only admitted eight digits dropped that outright rather than storing
    # what the registry said. The "#serial" it appends is a second concept and
    # keeps its own field.
    created = re.search(r"(?m)^created:\s*(.+?)(?:\s+#(\S+))?\s*$", text)
    if created:
        add("domain_creation_date", created.group(1))
        if created.group(2):
            add("domain_id", created.group(2))
    changed = re.search(r"(?m)^changed:\s*([0-9]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2})", text)
    if changed:
        add("domain_updated_date", changed.group(1))
    expires = re.search(r"(?m)^expires:\s*([0-9]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2})", text)
    if expires:
        add("registry_expiry_date", expires.group(1))

    for st in re.findall(r"(?m)^status:\s*(.+)$", text):
        add("domain_status", st)

    # --- contact blocks (nic-hdl-br) ---
    contacts: Dict[str, Dict[str, str]] = {}
    for blk in re.finditer(r"(?ms)^nic-hdl-br:\s*(?P<h>[^\n]+)\n(?P<body>.*?)(?=^\s*nic-hdl-br:|^%|\Z)", text):
        handle = blk.group("h").strip()
        body = blk.group("body")

        def g(pat: str) -> Optional[str]:
            mm = re.search(pat, body, flags=re.M | re.I)
            return mm.group(1).strip() if mm else None

        contacts[handle] = {
            "person":   g(r"^person:\s*(.+)$"),
            "email":    g(r"^e-mail:\s*(.+)$"),
            "country":  g(r"^country:\s*(.+)$"),
            "phone":    g(r"^phone:\s*(.+)$"),
            "created":  g(r"^created:\s*([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{8})"),
            "changed":  g(r"^changed:\s*([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{8})"),
            "source":   g(r"^source:\s*(.+)$"),
        }

    # --- resolve handles ---
    def fill_contact(prefix: str, handles: List[str]):
        for h in handles:
            h = h.strip()
            if not h:
                continue
            add(f"{prefix}_id", h)
            c = contacts.get(h)
            if not c:
                continue
            if c.get("person"): add(f"{prefix}_name", c["person"])
            if c.get("email"):  add(f"{prefix}_email", c["email"])
            if c.get("country"):add(f"{prefix}_country", c["country"])
            if c.get("phone"):  add(f"{prefix}_phone", c["phone"])
            if c.get("created"): add(f"{prefix}_created_date", c["created"])
            if c.get("changed"): add(f"{prefix}_changed_date", c["changed"])
            if c.get("source"): add("whois_source", c["source"])

    def fill_registrant_from_owner_handles(handles: List[str]):
        for h in handles:
            h = h.strip()
            if not h:
                continue
            add("registrant_contact", h)
            c = contacts.get(h)
            if not c:
                continue
            if c.get("person"):
                add("registrant_name", c["person"])
            if c.get("email"):
                add("registrant_email", c["email"])
            if c.get("country"):
                add("registrant_country", c["country"])
            if c.get("phone"):
                add("registrant_phone", c["phone"])
            if c.get("created"):
                add("registrant_created_date", c["created"])
            if c.get("changed"):
                add("registrant_changed_date", c["changed"])
            if c.get("source"):
                add("whois_source", c["source"])

    fill_registrant_from_owner_handles(owner_c)
    fill_contact("admin", admin_c)
    fill_contact("tech", tech_c)

    # Prefer the owner contact person as registrant_name when available.
    # Keep the legal owner name as registrant_organization.
    if not info.registrant_name and info.registrant_organization:
        add("registrant_name", info.registrant_organization[0])

    # --- DS records ---
    # As printed. The key tag, the algorithm and the digest arrive joined in
    # one value, and parsers.md leaves values joined the way the registry sent
    # them: rewriting them as "keytag=...;algorithm=...;digest=..." invented a
    # format nothing else in the corpus uses, and the line registro.br wrote
    # then matched no field. Matching the whole value also stores a dsrecord
    # whose shape the old three-token pattern would have rejected outright.
    for rec in re.findall(r"(?im)^dsrecord:\s*(.+?)\s*$", text):
        add("dnssec_ds_data", rec)
    for dsstatus in re.findall(r"(?im)^dsstatus:\s*(.+)$", text):
        add("extra_dsstatus", dsstatus)
    for dslastok in re.findall(r"(?im)^dslastok:\s*(.+)$", text):
        add("extra_dslastok", dslastok)
    for saci in re.findall(r"(?im)^saci:\s*(.+)$", text):
        add("extra_saci", saci)

    # registro.br is the only registrar for .br, so the outfit it names here is
    # the one actually running the domain -- "LOCAWEB (2)", the hosting company
    # and its provider number. That is what extra_registrar_service_provider
    # already holds for .st and .ug, and the value is stored with the number
    # the registry attached to the name rather than split from it.
    for provider in re.findall(r"(?im)^provider:\s*(.+)$", text):
        add("extra_registrar_service_provider", provider)

    # --- source (global fallback) ---
    for s in re.findall(r"(?im)^source:\s*(.+)$", text):
        add("whois_source", s)

    # --- de-duplication ---
    for field, val in list(info.__dict__.items()):
        if isinstance(val, list) and val:
            if field in {"extra_nsstat", "extra_nslastaa", "extra_dsstatus", "extra_dslastok"}:
                continue
            seen, dedup = set(), []
            for x in val:
                if x not in seen:
                    seen.add(x)
                    dedup.append(x)
            setattr(info, field, dedup)

    return info
