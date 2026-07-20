import re
from collections import defaultdict
from typing import Dict, List, Optional

from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r\n", "\n").replace("\r", "\n")
    info = WhoisDataExt()

    def add(field: str, value: Optional[str]) -> None:
        if value is None:
            return
        v = str(value).strip()
        if not v:
            return
        if hasattr(info, field):
            getattr(info, field).append(v)

    def parse_dt(value: str):
        value = (value or "").strip()
        for fmt in ("%d.%m.%Y %H:%M:%S", "%d.%m.%Y"):
            try:
                from datetime import datetime
                return datetime.strptime(value, fmt)
            except ValueError:
                pass
        return None

    filtered_lines = []
    for ln in text.splitlines():
        if ln.lstrip().startswith("%"):
            continue
        filtered_lines.append(ln.rstrip())
    filtered_text = "\n".join(filtered_lines)
    paragraphs = [p for p in re.split(r"\n\s*\n+", filtered_text) if p.strip()]

    header = defaultdict(list)
    blocks: List[Dict[str, object]] = []

    for para in paragraphs:
        para_lines = [x for x in para.splitlines() if x.strip()]
        if not para_lines:
            continue

        first_key = None
        first_value = None
        if ":" in para_lines[0]:
            k0, v0 = para_lines[0].split(":", 1)
            first_key = k0.strip().lower()
            first_value = v0.strip()

        is_block = first_key in ("contact", "nsset", "keyset")
        block_obj = None
        if is_block:
            block_obj = {"type": first_key, "id": first_value, "kv": defaultdict(list)}
            blocks.append(block_obj)

        for ln in para_lines:
            if ":" not in ln:
                continue
            key, value = ln.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            if not value:
                continue

            if is_block:
                block_obj["kv"][key].append(value)
            else:
                header[key].append(value)

    domain_name = (header.get("domain") or [""])[0].lower().strip()
    if not domain_name:
        return info
    add("domain_name", domain_name)

    if header.get("status"):
        for v in header["status"]:
            add("domain_registration_status", v)
    if header.get("eppstatus"):
        for v in header["eppstatus"]:
            add("domain_status", v)
    if header.get("hold"):
        for v in header["hold"]:
            add("domain_hold_status", v)

    if header.get("registered"):
        add("domain_creation_date", header["registered"][0])
        add("extra_domain_creation_date_format", "dd.mm.yyyy HH:MM:SS")
    if header.get("expire"):
        add("registry_expiry_date", header["expire"][0])
        add("extra_registry_expiry_date_format", "dd.mm.yyyy")
    if header.get("registrar"):
        add("registrar_name", header["registrar"][0])

    contact_map: Dict[str, Dict[str, List[str]]] = {}
    nsset_map: Dict[str, Dict[str, List[str]]] = {}
    keyset_map: Dict[str, Dict[str, List[str]]] = {}

    for block in blocks:
        btype = block["type"]
        bid = block["id"]
        kv = block["kv"]
        for registrar in kv.get("registrar", []):
            add("registrar_name", registrar)
        if btype == "contact":
            contact_map[bid] = kv
        elif btype == "nsset":
            nsset_map[bid] = kv
        elif btype == "keyset":
            keyset_map[bid] = kv

    def assign_contact(prefix: str, handle: str) -> None:
        kv = contact_map.get(handle)
        if not kv:
            return

        name = (kv.get("name") or kv.get("person") or kv.get("contact-name") or [""])
        org = (kv.get("organization") or kv.get("org") or kv.get("company") or [""])
        if name and name[0]:
            add(f"{prefix}_name", name[0])
        if org and org[0]:
            add(f"{prefix}_organization", org[0])

        if kv.get("address"):
            add(f"{prefix}_street_address", ", ".join([x for x in kv["address"] if x]))
        if kv.get("country"):
            add(f"{prefix}_country", kv["country"][0])
        if kv.get("phone"):
            add(f"{prefix}_phone", kv["phone"][0])
        if kv.get("fax"):
            add(f"{prefix}_fax", kv["fax"][0])
        if kv.get("fax-no"):
            add(f"{prefix}_fax", kv["fax-no"][0])
        if kv.get("e-mail"):
            add(f"{prefix}_email", kv["e-mail"][0])
        if kv.get("email"):
            add(f"{prefix}_email", kv["email"][0])

        if kv.get("changed"):
            add(f"{prefix}_changed_date", kv["changed"][0])
        if kv.get("created"):
            add(f"{prefix}_created_date", kv["created"][0])

    registrant_ids = header.get("registrant", [])
    admin_ids = header.get("admin-c", [])
    tech_ids = list(header.get("tech-c", []))

    for rid in registrant_ids:
        add("registrant_id", rid)
        assign_contact("registrant", rid)
    for aid in admin_ids:
        add("admin_id", aid)
        assign_contact("admin", aid)

    for nsset_id in header.get("nsset", []):
        add("name_server_id", nsset_id)
        kv = nsset_map.get(nsset_id, {})
        for ns in kv.get("nserver", []):
            host = ns.split()[0].strip()
            if host:
                add("name_server", host.lower())
            ip_match = re.search(r"\(([^)]+)\)", ns)
            if ip_match:
                for token in ip_match.group(1).split(","):
                    ip = token.strip()
                    if ip:
                        add("name_server_ip", ip)
        tech_ids.extend(kv.get("tech-c", []))
        if kv.get("created"):
            add("extra_nsset_created_date", f"{nsset_id}: {kv['created'][0]}")
        if kv.get("changed"):
            add("extra_nsset_changed_date", f"{nsset_id}: {kv['changed'][0]}")

    for keyset_id in header.get("keyset", []):
        add("extra_keyset", keyset_id)
        kv = keyset_map.get(keyset_id, {})
        for dnskey in kv.get("dnskey", []):
            add("dnssec_key", dnskey)
        tech_ids.extend(kv.get("tech-c", []))
        if kv.get("created"):
            add("extra_keyset_created_date", f"{keyset_id}: {kv['created'][0]}")
        if kv.get("changed"):
            add("extra_keyset_changed_date", f"{keyset_id}: {kv['changed'][0]}")

    all_changed = []
    if header.get("changed"):
        all_changed.extend(header["changed"])
    for nsset_id in header.get("nsset", []):
        all_changed.extend(nsset_map.get(nsset_id, {}).get("changed", []))
    for keyset_id in header.get("keyset", []):
        all_changed.extend(keyset_map.get(keyset_id, {}).get("changed", []))
    if all_changed:
        latest_changed = max(all_changed, key=lambda item: parse_dt(item) or parse_dt("01.01.1900 00:00:00"))
        add("domain_updated_date", latest_changed)
        add("extra_domain_updated_date_format", "dd.mm.yyyy HH:MM:SS")

    for tid in tech_ids:
        add("tech_id", tid)
        assign_contact("tech", tid)

    for src in header.get("source", []):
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
