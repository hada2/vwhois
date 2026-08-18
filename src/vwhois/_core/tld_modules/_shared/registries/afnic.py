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

    def assign_address(prefix: str, addrs: List[str], country: Optional[str]) -> None:
        # Every address line, including the one that repeats the contact's own
        # name. AFNIC writes the name at the top of the postal address the way
        # an envelope does, and dropping that line as a duplicate held only
        # while it was one: 337 of the 352 blocks that have it print the name
        # exactly as "contact:" does, but 15 differ in case or spacing, and
        # there the string the registry printed was left nowhere in the result.
        # No block in the corpus is addressed by its name alone, so keeping the
        # line costs a repetition rather than standing in for a street.
        cleaned: List[str] = []
        for addr in addrs:
            # Stored as printed. ".fr" writes "15  rue de Vaugirard" with the
            # columns it aligned by and ".tf" writes "Asker,", and collapsing
            # the run or trimming the comma filed a value the response does not
            # contain. "Array" is the exception: that one is not text AFNIC
            # meant to send, and the module declines it by name.
            token = (addr or "").strip()
            if not token or re.sub(r"\s+", " ", token).lower() == "array":
                continue
            cleaned.append(token)

        addr_candidates = cleaned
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
    # What the registry has queued against the name. A domain in redemption
    # prints "pending: DELETE" under its own heading, next to a status of
    # REDEMPTION and an eppstatus list that also holds pendingDelete; AFNIC
    # gives each of those its own line and this module gives each its own field.
    for pending in allfind(r"^pending:\s*(.+)$", domain_section):
        add("extra_domain_pending_status", pending)

    add("domain_creation_date", first(r"^created:\s*([0-9T:\.\-Z]+)$", domain_section))
    add("domain_updated_date", first(r"^last-update:\s*([0-9T:\.\-Z]+)$", domain_section))
    add("registry_expiry_date", first(r"^Expiry Date:\s*([0-9T:\.\-Z]+)$", domain_section))

    # Every handle a role names. A domain answerable to two technical contacts
    # prints "tech-c:" twice, and reading one of them left the second contact's
    # whole block below -- its address, its phone, its reachability -- printed
    # and read by nothing.
    holder_handles = allfind(r"^holder-c:\s*([A-Z0-9\-]+)$", domain_section)
    admin_handles = allfind(r"^admin-c:\s*([A-Z0-9\-]+)$", domain_section)
    tech_handles = allfind(r"^tech-c:\s*([A-Z0-9\-]+)$", domain_section)

    registrar_name = first(r"^registrar:\s*(.+)$", domain_section)
    if registrar_name:
        add("registrar_name", registrar_name)
    for handle in holder_handles:
        add("registrant_id", handle)
    for handle in admin_handles:
        add("admin_id", handle)
    for handle in tech_handles:
        add("tech_id", handle)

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
        if not any([reg_addrs, reg_country, reg_phone, reg_email, reg_site, reg_fax, reg_registered]):
            continue

        assign_address("registrar", reg_addrs, reg_country)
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
        break

    if not info.registrar_url:
        fallback_site = first(r"^website:\s*(.+)$", text)
        if fallback_site:
            add("registrar_url", fallback_site)

    # One entry per block, not per handle. AFNIC prints a contact once for each
    # role that names it, and the blocks are not copies of each other: a
    # holder-c and an admin-c that are the same anonymous handle carry
    # different changed, eligdate and reachdate lines. Keying by handle let the
    # second block overwrite the first, so both roles reported the older of the
    # two timestamps and the newer one reached no field -- 66 lines, and where
    # they disagreed the value stored was the wrong one rather than a missing
    # one. 67 captures print a handle twice, and every one of them names it
    # exactly twice, so the blocks are consumed in the order they were printed.
    contact_map: Dict[str, List[Dict[str, object]]] = {}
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

        contact_map.setdefault(handle, []).append({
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
        })

    taken: Dict[str, int] = {}

    def fill_contact(prefix: str, handle: Optional[str]) -> None:
        if not handle:
            return
        blocks = contact_map.get(handle)
        if not blocks:
            return
        # The block this reference was printed for. A handle named more often
        # than it is printed falls back to the last one, which is what every
        # role shared before.
        index = min(taken.get(handle, 0), len(blocks) - 1)
        taken[handle] = index + 1
        contact = blocks[index]

        ctype = (contact.get("type") or "").upper()
        cname = contact.get("contact")
        addrs = contact.get("addresses") or []
        country = contact.get("country")

        if ctype == "ORGANIZATION":
            if cname:
                add(f"{prefix}_organization", cname)
                add(f"{prefix}_name", cname)
        elif cname:
            add(f"{prefix}_name", cname)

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
            add(f"{prefix}_eligibility_status", status)
        for src in contact.get("elig_source", []) or []:
            add(f"{prefix}_eligibility_source", src)
        if contact.get("elig_date"):
            add(f"{prefix}_eligibility_date", contact["elig_date"])
        for status in contact.get("reach_status", []) or []:
            add(f"{prefix}_reachability_status", status)
        for media in contact.get("reach_media", []) or []:
            add(f"{prefix}_reachability_media", media)
        for src in contact.get("reach_source", []) or []:
            add(f"{prefix}_reachability_source", src)
        if contact.get("reach_date"):
            add(f"{prefix}_reachability_date", contact["reach_date"])
        if contact.get("anonymous_flag"):
            add(f"{prefix}_anonymous", contact["anonymous_flag"])
        if contact.get("obsoleted_flag"):
            add(f"{prefix}_obsoleted", contact["obsoleted_flag"])
        if contact.get("remarks") and handle not in remarked_handles:
            add("whois_remark", "\n".join(contact["remarks"]))
            remarked_handles.add(handle)

        assign_address(prefix, addrs, country)

    for handle in holder_handles:
        fill_contact("registrant", handle)
    for handle in admin_handles:
        fill_contact("admin", handle)
    for handle in tech_handles:
        fill_contact("tech", handle)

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
