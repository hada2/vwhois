"""arpa: IANA and the RIRs answer for the .arpa zones, in four response shapes.

These registries write their names in upper case -- ``domain: HOME.ARPA``,
``nserver: BLACKHOLE-1.IANA.ORG`` -- and that is how the names are stored. Case
folding them showed a reader nothing and lost what the registry said: 49 of the
101 captures name a server in mixed case, and each of those lines read as
unextracted against a result that held the same name lowercased.
"""

import re
from collections import defaultdict
from typing import Dict, List

from vwhois._core.whois_data import WhoisDataExt


def _parse_simple_kv(lines: List[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = defaultdict(list)
    for line in lines:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if value:
            out[key].append(value)
    return out


def _join_address(kv: Dict[str, List[str]]) -> str:
    values = [v.strip() for v in kv.get("address", []) if v.strip()]
    return ", ".join(values)


def _parse_nserver(value: str) -> Dict[str, List[str]]:
    value = (value or "").strip()
    if not value:
        return {"hosts": [], "ips": []}
    parts = value.split()
    host = parts[0].strip().rstrip(".")
    ips = [part.strip() for part in parts[1:] if part.strip()]
    return {"hosts": [host] if host else [], "ips": ips}


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n").replace("\r", "\n")
    info = WhoisDataExt()

    def add(field: str, value: str) -> None:
        if not value:
            return
        if hasattr(info, field):
            getattr(info, field).append(value.strip())

    lines = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s:
            lines.append("")
            continue
        if s.startswith("%") or s.startswith("#"):
            continue
        lines.append(ln.rstrip())

    filtered_text = "\n".join(lines)

    # No-match cases (ARIN)
    no_match = re.search(r"(?im)^No match found for\s+([^\.\n]+(?:\.[^\.\n]+)*)\.?\s*$", filtered_text)
    if no_match:
        add("domain_name", no_match.group(1).strip())
        add("domain_status", "not_registered")
        add("whois_source", "ARIN")
        return info

    # No-data cases (IANA)
    iana_no_data = re.search(r"(?im)^%+\s*You queried for\s+([^\s]+)\s+but this server does not have\s*$", text)
    if iana_no_data:
        add("domain_name", iana_no_data.group(1).strip().rstrip("."))
        add("domain_status", "not_registered")
        add("whois_source", "IANA")
        return info

    # -------- IANA style: contact: administrative / technical --------
    # Example keys: domain, organisation, address, contact, name, nserver, created, changed, source.
    if re.search(r"(?im)^contact:\s+(administrative|technical)\b", filtered_text):
        paragraphs = [p for p in re.split(r"\n\s*\n+", filtered_text) if p.strip()]

        header = defaultdict(list)
        contact_blocks: Dict[str, Dict[str, List[str]]] = {}
        for para in paragraphs:
            kv = _parse_simple_kv([x for x in para.splitlines() if x.strip()])
            if not kv:
                continue

            if kv.get("contact"):
                contact_kind = kv["contact"][0].strip().lower()
                contact_blocks[contact_kind] = kv
            else:
                for k, vals in kv.items():
                    header[k].extend(vals)

        domain_name = (header.get("domain") or [""])[0].strip().rstrip(".")
        if domain_name:
            add("domain_name", domain_name)

        if header.get("created"):
            add("domain_creation_date", header["created"][0])
        if header.get("changed"):
            add("domain_updated_date", header["changed"][0])
        if header.get("organisation"):
            add("registrant_organization", header["organisation"][0])
            add("registrant_name", header["organisation"][0])
        reg_addr = _join_address(header)
        if reg_addr:
            add("registrant_street_address", reg_addr)

        for ns in header.get("nserver", []):
            parsed = _parse_nserver(ns)
            for host in parsed["hosts"]:
                add("name_server", host)
            for ip in parsed["ips"]:
                add("name_server_ip", ip)

        for ds in header.get("ds-rdata", []):
            add("dnssec_ds_data", ds)
        for remark in header.get("remarks", []):
            add("whois_remark", remark)

        for src in header.get("source", []):
            add("whois_source", src)

        admin = contact_blocks.get("administrative")
        if admin:
            add("admin_name", (admin.get("name") or admin.get("organisation") or [""])[0])
            if admin.get("organisation"):
                add("admin_organization", admin["organisation"][0])
            admin_addr = _join_address(admin)
            if admin_addr:
                add("admin_street_address", admin_addr)
            if admin.get("country"):
                add("admin_country", admin["country"][0])
            if admin.get("phone"):
                add("admin_phone", admin["phone"][0])
            if admin.get("fax-no"):
                add("admin_fax", admin["fax-no"][0])
            if admin.get("e-mail"):
                add("admin_email", admin["e-mail"][0])

        tech = contact_blocks.get("technical")
        if tech:
            add("tech_name", (tech.get("name") or tech.get("organisation") or [""])[0])
            if tech.get("organisation"):
                add("tech_organization", tech["organisation"][0])
            tech_addr = _join_address(tech)
            if tech_addr:
                add("tech_street_address", tech_addr)
            if tech.get("country"):
                add("tech_country", tech["country"][0])
            if tech.get("phone"):
                add("tech_phone", tech["phone"][0])
            if tech.get("fax-no"):
                add("tech_fax", tech["fax-no"][0])
            if tech.get("e-mail"):
                add("tech_email", tech["e-mail"][0])

    # -------- APNIC style: admin-c / tech-c + nic-hdl pointer --------
    # Example keys: domain, admin-c, tech-c, nserver, last-modified, source, role, nic-hdl, ...
    elif re.search(r"(?im)^nic-hdl:\s+\S+", filtered_text) or re.search(r"(?im)^admin-c:\s+\S+", filtered_text):
        paragraphs = [p for p in re.split(r"\n\s*\n+", filtered_text) if p.strip()]
        domain_kv = defaultdict(list)
        handle_map: Dict[str, Dict[str, List[str]]] = {}

        for para in paragraphs:
            kv = _parse_simple_kv([x for x in para.splitlines() if x.strip()])
            if not kv:
                continue
            if kv.get("nic-hdl"):
                handle_map[kv["nic-hdl"][0]] = kv
            elif kv.get("domain"):
                for k, vals in kv.items():
                    domain_kv[k].extend(vals)

        domain_name = (domain_kv.get("domain") or [""])[0].strip().rstrip(".")
        if domain_name:
            add("domain_name", domain_name)
        for descr in domain_kv.get("descr", []):
            add("whois_remark", descr)
        if domain_kv.get("last-modified"):
            add("domain_updated_date", domain_kv["last-modified"][0])
        for maint in domain_kv.get("mnt-by", []):
            add("extra_maintainer", maint)
        for maint in domain_kv.get("mnt-lower", []):
            add("extra_maintainer", maint)
        for src in domain_kv.get("source", []):
            add("whois_source", src)
        for ns in domain_kv.get("nserver", []):
            add("name_server", ns.strip().rstrip("."))
        for handle in domain_kv.get("zone-c", []):
            add("zone_id", handle)

        def map_handle(prefix: str, handle: str) -> None:
            add(f"{prefix}_id", handle)
            kv = handle_map.get(handle)
            if not kv:
                return
            name = (kv.get("role") or kv.get("person") or [""])[0]
            if name:
                add(f"{prefix}_name", name)
                add(f"{prefix}_organization", name)
            addr = _join_address(kv)
            if addr:
                add(f"{prefix}_street_address", addr)
            if kv.get("country"):
                add(f"{prefix}_country", kv["country"][0])
            if kv.get("phone"):
                add(f"{prefix}_phone", kv["phone"][0])
            if kv.get("fax-no"):
                add(f"{prefix}_fax", kv["fax-no"][0])
            if kv.get("e-mail"):
                add(f"{prefix}_email", kv["e-mail"][0])
            for handle_ref in kv.get("admin-c", []):
                add("admin_contact", handle_ref)
            for handle_ref in kv.get("tech-c", []):
                add("tech_contact", handle_ref)
            for maint in kv.get("mnt-by", []):
                add("extra_maintainer", maint)
            if kv.get("last-modified"):
                add("contact_changed_date", kv["last-modified"][0])

        for handle in domain_kv.get("admin-c", []):
            map_handle("admin", handle)
        for handle in domain_kv.get("tech-c", []):
            map_handle("tech", handle)

    # -------- IANA lightweight delegation style --------
    # Example keys: domain, organisation, nserver, whois, changed, source.
    elif re.search(r"(?im)^domain:\s+\S+", filtered_text) and re.search(r"(?im)^source:\s+\S+", filtered_text):
        flat = _parse_simple_kv([x for x in filtered_text.splitlines() if x.strip()])
        domain_name = (flat.get("domain") or [""])[0].strip().rstrip(".")
        if domain_name:
            add("domain_name", domain_name)
        if flat.get("organisation"):
            add("registrant_organization", flat["organisation"][0])
        for ns in flat.get("nserver", []):
            parsed = _parse_nserver(ns)
            for host in parsed["hosts"]:
                add("name_server", host)
            for ip in parsed["ips"]:
                add("name_server_ip", ip)
        for ds in flat.get("ds-rdata", []):
            add("dnssec_ds_data", ds)
        for remark in flat.get("remarks", []):
            add("whois_remark", remark)
        if flat.get("whois"):
            add("registrar_whois_server", flat["whois"][0])
        # A delegation record dates itself with two "changed:" lines and no
        # "created:" at all, and the first of them is when the delegation was
        # made. Read as a change history that would be a guess; read as the
        # created and changed dates IANA keeps elsewhere it is what the rest of
        # the corpus says. All 54 of these records print exactly two, never one
        # and never three; in all 54 the first is the older; in all 54 the
        # first is a month ("1991-09") and the second a day ("2025-10-14"),
        # which is how IANA dates a registration made before it kept the day.
        # The other IANA format in the corpus prints "created:" and "changed:"
        # under their own keys, so the registry does hold both.
        changed_values = flat.get("changed") or []
        if flat.get("created"):
            add("domain_creation_date", flat["created"][0])
        elif len(changed_values) > 1:
            add("domain_creation_date", changed_values[0])
        if changed_values:
            add("domain_updated_date", changed_values[-1])
        for src in flat.get("source", []):
            add("whois_source", src)

    # -------- ARIN style --------
    # Example keys: Name, Updated, NameServer
    else:
        flat = _parse_simple_kv([x for x in filtered_text.splitlines() if x.strip()])
        name = (flat.get("name") or [""])[0].strip().rstrip(".")
        if name:
            add("domain_name", name)
        if flat.get("updated"):
            add("domain_updated_date", flat["updated"][0])
        for ns in flat.get("nameserver", []):
            add("name_server", ns.strip().rstrip("."))
        for ref in flat.get("ref", []):
            add("whois_referral_url", ref)

    # Deduplicate list fields
    for field, values in info.__dict__.items():
        if isinstance(values, list) and values:
            seen = set()
            uniq = []
            for v in values:
                if v not in seen:
                    seen.add(v)
                    uniq.append(v)
            setattr(info, field, uniq)

    return info
