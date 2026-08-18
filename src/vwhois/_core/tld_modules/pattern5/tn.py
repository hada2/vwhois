import re
from typing import Dict, Any, List
from vwhois._core.whois_data import WhoisDataExt


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "22-10-2019 17:00:02 GMT+1", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


def parse(whois_result: str) -> WhoisDataExt:
    def strip_fillers_value(s: str) -> str:
        return re.sub(r"^[\.\s]+", "", (s or "")).strip()

    def normalize_key(k: str) -> str:
        k = k.replace(".", " ")
        k = re.sub(r"\s+", " ", k).strip().lower()
        return k

    def kv_line(line: str):
        if ":" not in line:
            return None, None
        k, v = line.split(":", 1)
        k = normalize_key(k)
        v = strip_fillers_value(v)
        return k, v

    def parse_block(lines: List[str]) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for ln in lines:
            if ":" not in ln:
                continue
            k, v = kv_line(ln)
            if not k:
                continue
            out.setdefault(k, []).append(v)
        return out

    lines_all = [ln.rstrip() for ln in whois_result.splitlines()]
    source_items: List[str] = []

    no_object = next((ln.strip() for ln in lines_all if ln.strip() == "NO OBJECT FOUND!"), "")
    if no_object:
        object_line = next((ln for ln in lines_all if ln.strip().lower().startswith("object:")), "")
        if object_line:
            _, value = object_line.split(":", 1)
            domain_name = strip_fillers_value(value).lower()
            if domain_name:
                info = WhoisDataExt()
                info.domain_name.append(domain_name)
                info.domain_status.append(no_object)
                return info

               
    def find_idx(prefix: str):
        prefix = prefix.lower()
        for i, ln in enumerate(lines_all):
            if ln.strip().lower().startswith(prefix):
                return i
        return None

    idx_owner = find_idx("owner contact")
    idx_admin = find_idx("administrativ contact")             
    idx_tech  = find_idx("technical contact")
    idx_dns   = find_idx("dns servers")

           
    header_end_candidates = [i for i in [idx_owner, idx_admin, idx_tech, idx_dns] if i is not None]
    header_end = min(header_end_candidates) if header_end_candidates else len(lines_all)
    header_lines = [ln for ln in lines_all[:header_end] if ln.strip()]
    header_kv = parse_block(header_lines)

          
    def section_lines(start_idx: int, next_idxs: List[int]) -> List[str]:
        end_idx = min([i for i in next_idxs if i is not None and i > start_idx] or [len(lines_all)])
        return [ln for ln in lines_all[start_idx+1:end_idx] if ln.strip()]

    def add_dns_meta(lines: List[str]) -> None:
        current_ns = None
        for raw in lines:
            if ":" not in raw:
                continue
            key, val = raw.split(":", 1)
            key_norm = normalize_key(key)
            val_norm = strip_fillers_value(val)
            if key_norm == "name":
                current_ns = val_norm.rstrip(".")
            elif key_norm.startswith("ip n") and current_ns:
                label = key.strip()
                meta = f"{current_ns} {label}: {val_norm}"
                if meta not in source_items:
                    source_items.append(meta)

    owner_lines = section_lines(idx_owner, [idx_admin, idx_tech, idx_dns]) if idx_owner is not None else []
    admin_lines = section_lines(idx_admin, [idx_tech, idx_dns])            if idx_admin is not None else []
    tech_lines  = section_lines(idx_tech,  [idx_dns])                      if idx_tech  is not None else []
    dns_lines   = section_lines(idx_dns,   [])                             if idx_dns  is not None else []

    owner_kv = parse_block(owner_lines) if owner_lines else {}
    admin_kv = parse_block(admin_lines) if admin_lines else {}
    tech_kv  = parse_block(tech_lines)  if tech_lines  else {}
    dns_kv   = parse_block(dns_lines)   if dns_lines   else {}

    if dns_lines:
        add_dns_meta(dns_lines)

           
    domain_name = (header_kv.get("domain name") or [""])[0].strip().lower()
    if not domain_name:
        return WhoisDataExt()

    out: Dict[str, Any] = {"domain_name": domain_name}

            
    if "creation date" in header_kv:
        out["domain_creation_date"] = header_kv["creation date"][0]
                     
    if "expiration date" in header_kv:
        out["registry_expiry_date"] = header_kv["expiration date"][0]
    if "domain status" in header_kv:
        statuses = []
        for s in header_kv["domain status"]:
            statuses += [p.strip() for p in s.split(",") if p.strip()]
        if statuses:
            out["domain_status"] = statuses
    if "registrar" in header_kv:
        out["registrar_name"] = header_kv["registrar"][0]

          
    def join_address(kv: Dict[str, List[str]]) -> str:
        parts: List[str] = []
        seen = set()
        for key in ("address", "address2", "city", "stateprovince", "zip code", "country"):
            for val in kv.get(key, []):
                cleaned = val.strip(" ,")
                if not cleaned or cleaned in seen:
                    continue
                seen.add(cleaned)
                parts.append(cleaned)
        return ", ".join(parts)

                 
    def map_contact(prefix: str, kv: Dict[str, List[str]]):
        last_name = (kv.get("name") or [""])[0].strip()
        first_name = (kv.get("first name") or [""])[0].strip()
        if last_name or first_name:
            parts = [part for part in (first_name, last_name) if part]
            out[f"{prefix}_name"] = " ".join(parts) if parts else last_name
        if "city" in kv and kv["city"][0].strip():
            out[f"{prefix}_city"] = kv["city"][0].strip()
        if "stateprovince" in kv and kv["stateprovince"][0].strip():
            out[f"{prefix}_state_province"] = kv["stateprovince"][0].strip()
        # "Zip code" is the padded key ATI writes in most blocks; "zip" is the
        # bare one it writes under the address of a few, beside a bare "city"
        # the module already reads. Same field either way.
        for key in ("zip code", "zip"):
            if key in kv and kv[key][0].strip():
                out[f"{prefix}_postal_code"] = kv[key][0].strip()
                break
        if "country" in kv and kv["country"][0].strip():
            out[f"{prefix}_country"] = kv["country"][0].strip()

        address_parts: List[str] = []
        for key in ("address", "address2"):
            for val in kv.get(key, []):
                cleaned = val.strip(" ,")
                if cleaned and cleaned not in address_parts:
                    address_parts.append(cleaned)
        addr = ", ".join(address_parts) if address_parts else join_address(kv)
        if addr:
            out[f"{prefix}_street_address"] = addr
        if "phone" in kv and kv["phone"][0].strip():
            out[f"{prefix}_phone"] = kv["phone"][0].strip()
        if "fax" in kv and kv["fax"][0].strip():
            out[f"{prefix}_fax"] = kv["fax"][0].strip()
        if "email" in kv and kv["email"][0].strip():
            out[f"{prefix}_email"] = kv["email"][0].strip()

    if owner_kv:
        map_contact("registrant", owner_kv)
    if admin_kv:
        map_contact("admin", admin_kv)
    if tech_kv:
        map_contact("tech", tech_kv)

                             
    if "dnssec" in tech_kv:
        out["dnssec"] = tech_kv["dnssec"][0]

    # When ATI has scheduled the name to go it says when, on the line above
    # dnssec: "cancelDue...........: 2026-07-03T12:01:02+01:00". One capture
    # carries it, and extra_domain_delete_date is where a scheduled delete goes.
    if "canceldue" in tech_kv and tech_kv["canceldue"][0].strip():
        out["extra_domain_delete_date"] = tech_kv["canceldue"][0].strip()

            
    ns_vals: List[str] = []
    for key in ("name", "nameserver", "name server"):
        if key in dns_kv:
            ns_vals.extend(dns_kv[key])
    ns_vals = [x.lower() for x in ns_vals if x.strip()]
    if ns_vals:
        seen = {}
        out["name_server"] = [seen.setdefault(x, x) for x in ns_vals if x not in seen]

          
    cleaned = {}
    for k, v in out.items():
        if v is None:
            continue
        if isinstance(v, list):
            v2 = [x for x in v if str(x).strip()]
            if v2:
                cleaned[k] = v2
        else:
            if str(v).strip():
                cleaned[k] = v

    info = WhoisDataExt()
    for key, value in cleaned.items():
        if not hasattr(info, key):
            continue
        target = getattr(info, key)
        if isinstance(value, list):
            for item in value:
                if item not in target:
                    target.append(item)
        else:
            if value not in target:
                target.append(value)

    if source_items:
        for item in source_items:
            if item not in info.whois_source:
                info.whois_source.append(item)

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
