import re
from typing import Dict, List, Optional, Tuple
from vwhois._core.whois_data import WhoisDataExt


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "19-02-2009", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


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

    def clean_email(x: Optional[str]) -> Optional[str]:
        if not x:
            return None
        return x.strip()

    def split_city_code(x: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        """A city line, and the country code ISOC-IL writes after it.

        "Holon IL" is a city and a country, printed as one line beside another
        line that says "Israel". Both belong to the record, so the code is
        returned rather than rubbed out; the caller files it as a country.

        The hyphens stay. "Tel-Aviv", "Kfar-Saba" and "Modiin-Maccabim-Reut"
        were being respelled with spaces, which is how nothing writes them and
        left eight city lines matching no field in the result.
        """
        if not x:
            return None, None
        city = x.strip()
        match = re.search(r"\s+([A-Z]{2})$", city)
        if match:
            return city[: match.start()].strip() or None, match.group(1)
        return city or None, None

    def looks_like_street(x: str) -> bool:
        token = x.strip()
        if not token:
            return False
        if re.search(r"\d", token):
            return True
        lowered = token.lower()
        return bool(
            re.search(
                r"\b(?:st|street|road|rd|ave|avenue|blvd|lane|parkway|drive|dr|way|boulevard)\b",
                lowered,
            )
        )

    def looks_like_organization(x: str) -> bool:
        token = x.strip().lower()
        return bool(
            re.search(r"\b(?:ltd|limited|inc|llc|corp|company|gmbh|group|university|association)\b", token)
        )

    def ddmmy_to_iso(d: Optional[str]) -> Optional[str]:
        # '05-06-1999' -> '1999-06-05'
        if not d:
            return None
        m = re.match(r"(\d{2})-(\d{2})-(\d{4})$", d.strip())
        if not m:
            return None
        dd, mm, yyyy = m.group(1), m.group(2), m.group(3)
        return f"{yyyy}-{mm}-{dd}"

    def parse_addresses(
        addr_lines: List[str],
    ) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str], List[str], Optional[str]]:
        if not addr_lines:
            return None, None, None, None, [], None

               
        cand = []
        for a in addr_lines:
            token = a.strip()
            if not token:
                continue
            token = re.sub(r",?\s*send SPAM and ABUSE complaints to .*$", "", token, flags=re.I).strip(" ,")
            if token:
                cand.append(token)
        country = None
                 
        if cand and re.fullmatch(r"[A-Za-z .'-]{2,}", cand[-1]) and cand[-1].lower() in (
            "usa", "united states", "united states of america", "israel", "u.s.a.", "us", "u.s."
        ):
            country = cand.pop(-1)

        street = None
        postal = None
        city = None

                
        for i in range(len(cand) - 1, -1, -1):
            token = cand[i].strip().replace(" ", "")
            if re.fullmatch(r"\d{4,7}", token):
                postal = cand[i].strip()
                cand.pop(i)
                break

              
        for a in cand:
            if any(x in a.lower() for x in ("st", "street", "road", "rd", "ave", "avenue", "blvd", "lane", "suite", "parkway")) or re.search(r"\d", a):
                street = a
                break
        if street is None and cand:
            street = cand[0]

                 
        try:
            if postal and cand:
                postal_idx = next((i for i, a in enumerate(cand) if a.strip() == postal), None)
                if postal_idx is not None:
                    if postal_idx > 0:
                        city = cand[postal_idx - 1]
                    elif postal_idx + 1 < len(cand):
                        city = cand[postal_idx + 1]
            if not city and len(cand) > 1:
                                  
                city = cand[-1] if cand[-1] != street else (cand[-2] if len(cand) >= 2 else None)
        except Exception:
            pass

        city, city_country_code = split_city_code(city)
        extras = []
        for token in cand:
            if token == street or token == postal:
                continue
            if city and split_city_code(token)[0] == city:
                continue
            extras.append(token)

        return street, postal, city, country, extras, city_country_code

                                  
    domain_name = first(r"^domain:\s*([^\s]+)$", text)
    dns_name = first(r"^dns-name:\s*([^\s]+)$", text)
    query_name = first(r"^query:\s*([^\s]+)$", text)
    status = first(r"^status:\s*(.+)$", text)
    dnssec = first(r"^DNSSEC:\s*(.+)$", text)
    add("domain_name", domain_name)
    add("idn_name_ace", dns_name or query_name)
    add("domain_status", status)
    add("dnssec", dnssec)
    # What ISOC-IL has to say about the registration beside its status:
    # "Domain not renewed. Being revoked." on a name in its last weeks.
    for remark in allfind(r"^remarks:\s*(.+)$", text):
        add("whois_remark", remark)

    assigned = first(r"^assigned:\s*([^\n]+)$", text)
    validity = first(r"^validity:\s*([^\n]+)$", text)
    add("domain_creation_date", assigned)
    add("registry_expiry_date", validity)
    if assigned:
        add("extra_domain_creation_date_format", "dd-mm-yyyy")
    if validity:
        add("extra_registry_expiry_date_format", "dd-mm-yyyy")

    domain_header = text.split("\nperson:", 1)[0]
    for changed_val in allfind(r"^changed:\s*(.+)$", domain_header):
        add("extra_registry_object_changed_date", changed_val)

            
    for line in allfind(r"^nserver:\s*(.+)$", text):
        ns_name = line.split()[0]
        add("name_server", ns_name)

               
    admin_hdl = first(r"^admin-c:\s*([A-Z0-9\-]+)$", text)
    tech_hdl  = first(r"^tech-c:\s*([A-Z0-9\-]+)$", text)
    zone_hdl  = first(r"^zone-c:\s*([A-Z0-9\-]+)$", text)             

    if admin_hdl:
        add("admin_id", admin_hdl)
    if tech_hdl:
        add("tech_id", tech_hdl)
    if zone_hdl:
        add("zone_id", zone_hdl)

                         
    descrs = allfind(r"^descr:\s*(.+)$", domain_header)
    reg_phone = first(r"^phone:\s*(.+)$", domain_header)
    reg_fax   = first(r"^fax-no:\s*(.+)$", domain_header)
    reg_mail  = first(r"^e-mail:\s*(.+)$", domain_header)

    if descrs:
                                            
        registrant_label = descrs[0]
        registrant_addr = descrs[1:]
        street, postal, city, country, addr_parts, city_country_code = parse_addresses(registrant_addr)
        if looks_like_organization(registrant_label):
            add("registrant_organization", registrant_label)
        else:
            add("registrant_name", registrant_label)
        if street:  add("registrant_street_address", street)
        for extra in addr_parts:
            if extra != street:
                add("registrant_street_address", extra)
        if postal:  add("registrant_postal_code", postal)
        if city:    add("registrant_city", city)
        if country: add("registrant_country", country)
        # ISOC-IL writes "Holon IL" for the town and "Israel" for the country
        # on the line below it. Both are the registry's answer, so the code
        # joins the name rather than being rubbed off the town.
        if city_country_code and city_country_code != country:
            add("registrant_country", city_country_code)
        if reg_phone: add("registrant_phone", reg_phone)
        if reg_fax:   add("registrant_fax", reg_fax)
        if reg_mail:  add("registrant_email", clean_email(reg_mail))

                                           
                                          
    persons = {}
    person_pattern = re.compile(r"(?m)^\s*person:\s*(.+)$")
    person_matches = list(person_pattern.finditer(text))
    block_end_pattern = re.compile(r"(?m)^\s*(?:person:|registrar name:|% Rights)")

    for idx, m in enumerate(person_matches):
        person_name = m.group(1).strip()
        body_start = m.end()
        end_candidates = []

        if idx + 1 < len(person_matches):
            end_candidates.append(person_matches[idx + 1].start())

        block_end = block_end_pattern.search(text, body_start)
        if block_end:
            end_candidates.append(block_end.start())

        body_end = min(end_candidates) if end_candidates else len(text)
        body = text[body_start:body_end]

        handle = first(r"^nic-hdl:\s*([A-Z0-9\-]+)$", body)
        if not handle:
            continue
        addrs = allfind(r"^address\s+(.+)$", body)
        phone = first(r"^phone:\s*(.+)$", body)
        fax   = first(r"^fax-no:\s*(.+)$", body)
        mail  = first(r"^e-mail:\s*(.+)$", body)
        changed_list = allfind(r"^changed:\s*(.+)$", body)

        organization = None
        contact_addrs = addrs
        if addrs and len(addrs) > 1 and (
            looks_like_organization(addrs[0])
            or not looks_like_street(addrs[0])
        ):
            organization = addrs[0]
            contact_addrs = addrs[1:]
        street, postal, city, country, addr_parts, city_country_code = parse_addresses(contact_addrs)

        persons[handle] = {
            "name": person_name,
            "organization": organization,
            "street": street,
            "postal": postal,
            "city": city,
            "country": country,
            "country_code": city_country_code,
            "phone": phone,
            "fax": fax,
            "email": clean_email(mail),
            "addresses": addr_parts,
            "changed": changed_list,
        }

                    
    def fill_contact(prefix: str, handle: Optional[str]):
        if not handle:
            return
        p = persons.get(handle)
                              
        add(f"{prefix}_id", handle)
        if not p:
            return
        if p.get("organization"):
            add(f"{prefix}_organization", p["organization"])
        if p.get("name"):
            add(f"{prefix}_name", p["name"])
        if p.get("email"):
            add(f"{prefix}_email", p["email"])
        if p.get("phone"):
            add(f"{prefix}_phone", p["phone"])
        if p.get("fax"):
            add(f"{prefix}_fax", p["fax"])
        if p.get("street"):
            add(f"{prefix}_street_address", p["street"])
            for extra in p.get("addresses", []) or []:
                if extra != p["street"]:
                    add(f"{prefix}_street_address", extra)
        if p.get("postal"):
            add(f"{prefix}_postal_code", p["postal"])
        if p.get("city"):
            add(f"{prefix}_city", p["city"])
        if p.get("country"):
            add(f"{prefix}_country", p["country"])
        if p.get("country_code") and p["country_code"] != p.get("country"):
            add(f"{prefix}_country", p["country_code"])
        for changed_val in p.get("changed", []) or []:
            add(f"{prefix}_changed_date", changed_val)

    fill_contact("admin", admin_hdl)
    fill_contact("tech", tech_hdl)
    fill_contact("zone", zone_hdl)

    # Some .il records keep the registrant address coarse at the top level
    # and the precise street in the referenced admin handle block.
    if (
        info.registrant_street_address
        and not re.search(r"\d", info.registrant_street_address[0])
        and admin_hdl
        and admin_hdl == tech_hdl == zone_hdl
        and persons.get(admin_hdl)
        and persons[admin_hdl].get("street")
        and re.search(r"\d", persons[admin_hdl]["street"])
    ):
        # In front of the coarse line, not instead of it. "D.N. Menashe" is
        # how post reaches a regional council and the registry printed it;
        # replacing it left that line matching no field at all.
        precise = persons[admin_hdl]["street"]
        info.registrant_street_address = [precise] + [
            line for line in info.registrant_street_address if line != precise
        ]

                                 
    reg_name = first(r"^registrar name:\s*(.+)$", text)
    reg_info = first(r"^registrar info:\s*(.+)$", text)
    if reg_name:
        add("registrar_name", reg_name)
    if reg_info:
                         
        add("registrar_url", reg_info.strip())
    preserve_duplicates = {
        "extra_registry_object_changed_date",
        "registrant_changed_date",
        "admin_changed_date",
        "tech_changed_date",
        "zone_changed_date",
    }
    for field, values in info.__dict__.items():
        if field in preserve_duplicates:
            continue
        if isinstance(values, list) and values:
            seen: Dict[str, bool] = {}
            dedup: List[str] = []
            for val in values:
                if val not in seen:
                    seen[val] = True
                    dedup.append(val)
            setattr(info, field, dedup)

    return info
