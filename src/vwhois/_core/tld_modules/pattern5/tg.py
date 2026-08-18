import re
from collections import defaultdict
from typing import Dict, Any, List
from vwhois._core.whois_data import WhoisDataExt

def parse(whois_result: str) -> WhoisDataExt:
    whois_result = whois_result.replace("\r\n", "\n").replace("\r", "\n")

    def _strip_fillers(s: str) -> str:
        return re.sub(r"^[\.\s]+", "", s or "").strip()

    def _norm_kv_line(line: str):
        if ":" not in line:
            return None, None
        k, v = line.split(":", 1)
        k = k.replace(".", "").strip().lower()
        # As printed, entities and all. JWhoisServer escapes its French for
        # HTML and sends it down a plain-text protocol -- "Activ&eacute;" for
        # every active domain, "Transf&eacute;r&eacute;" for a transferred one
        # -- and decoding it here filed a value the response does not contain.
        # parsers.md keeps the registry's own bytes and leaves the decoding to
        # whoever displays them.
        v = _strip_fillers(v)
        return k, v

    def _parse_block(block_text: str) -> Dict[str, List[str]]:
        kv = defaultdict(list)
        last_key = None
        for raw in block_text.splitlines():
            raw = raw.rstrip("\n\r")
            if not raw:
                continue
                     
            if raw.startswith(("This is JWhoisServer", "Java Whois Server", "All rights reserved", "Copyright")):
                continue

            if ":" in raw:
                k, v = _norm_kv_line(raw)
                if not k:
                    last_key = None
                    continue
                kv[k].append(v)
                last_key = k
            else:
                if last_key in ("address",):
                    cont = _strip_fillers(raw)
                    if cont:
                        kv[last_key].append(cont)
                            
        return kv

    def _set(out: Dict[str, Any], key: str, value):
        if value is None:
            return
        if isinstance(value, list):
            v = [x for x in value if x and str(x).strip()]
            if v:
                out[key] = v
        else:
            if str(value).strip():
                out[key] = value

    def _join_addresses(vals: List[str]) -> str:
        parts: List[str] = []
        seen = set()
        for raw in vals:
            if not raw:
                continue
            part = raw.strip(" ,")
            if not part:
                continue
            if part in seen:
                continue
            seen.add(part)
            parts.append(part)
        return ", ".join(parts)

    def _extract_contact(kv: Dict[str, List[str]]) -> Dict[str, Any]:
        contact: Dict[str, Any] = {}

        first = (kv.get("first name") or [""])[0].strip()
        last = (kv.get("last name") or [""])[0].strip()
        if "||" in last:
            last = " ".join(part.strip() for part in last.split("||") if part.strip())
        if first and last and first == last:
            name = first
        else:
            name = " ".join([part for part in (first, last) if part]).strip()
        if name:
            contact["name"] = name
        if first and re.search(r"\b(?:tribunal|caisse|ministere|minist[eè]re|universit[eé]|commission|office|agence|soci[eé]t[eé])\b", first, re.I):
            contact["organization"] = first

        if "address" in kv:
            address = _join_addresses(kv["address"])
            if address:
                contact["street_address"] = address

        # NIC Togo writes the postal code inside the address block, under a key
        # of its own rather than as a continuation line: "BP:" for a box number
        # and "CP:" for a code, the latter with the town after a comma. Both
        # are what the registrant gave for a postal code, so both are stored as
        # given -- separating the town would be reading the comma as a field
        # boundary the registry never called one.
        for key_src in ("bp", "cp"):
            if key_src in kv:
                value = (kv[key_src][0] or "").strip()
                if value:
                    contact["postal_code"] = value

        for key_src, key_dst in (("tel", "phone"), ("fax", "fax"), ("e-mail", "email")):
            if key_src in kv:
                value = (kv[key_src][0] or "").strip()
                if value:
                    contact[key_dst] = value

        return contact

    def _merge_contact(store: Dict[str, Dict[str, List[str]]], prefix: str, data: Dict[str, Any]) -> None:
        if not data:
            return
        slot = store.setdefault(prefix, {})
        for key, value in data.items():
            values = slot.setdefault(key, [])
            items = value if isinstance(value, list) else [value]
            for item in items:
                if item and item not in values:
                    values.append(item)

    blocks = re.split(r"\n-{10,}\n", whois_result.strip())
    blocks = [b for b in blocks if b and b.strip() and b.strip().lower() != "none"]

    by_domain: Dict[str, Dict[str, Any]] = {}
                                   
    contact_prefix = {
        "owner": "registrant",
        "administrative": "admin",
        "technical": "tech",
        "[privee]": "registrant",
        "privee": "registrant",
        "[private]": "registrant",
        "private": "registrant",
    }

    for block in blocks:
        kv = _parse_block(block)
        domain = (kv.get("domain") or [""])[0].strip().lower()
        if not domain and "no object found!" in block.lower():
            domain = (kv.get("object") or [""])[0].strip().lower()
        if not domain:
            continue

        out = by_domain.setdefault(domain, {"domain_name": domain, "_contacts": {}})

        if "no object found!" in block.lower():
            statuses = out.get("domain_status", [])
            out["domain_status"] = list(dict.fromkeys(statuses + ["NO OBJECT FOUND!"]))
            continue

        # Every distinct date, the way the statuses, the nameservers and the
        # contacts beside them already accumulate. Two .tg captures answer one
        # domain with two records -- a different holder, a different activation
        # and a different expiry, repeated six times each -- and keeping the
        # first meant the registry stated a date that reached no field. Which
        # of the two is current is not something the response says.
        for key_src, field_name in (("activation", "domain_creation_date"), ("expiration", "registry_expiry_date")):
            for value in kv.get(key_src, []):
                value = (value or "").strip()
                if value and value not in out.get(field_name, []):
                    out[field_name] = out.get(field_name, []) + [value]
        if "status" in kv:
            statuses = [s for s in kv["status"] if s]
            if statuses:
                exist = out.get("domain_status", [])
                out["domain_status"] = list(dict.fromkeys(exist + statuses))

        # Each registrar named, like the dates above: awa.tg was transferred
        # and the response carries the record from either side of it, so the
        # registrar that holds it now was the one being dropped.
        for value in kv.get("registrar", []):
            value = (value or "").strip()
            if value and value not in out.get("registrar_name", []):
                out["registrar_name"] = out.get("registrar_name", []) + [value]

        if "name server (db)" in kv:
            ns = out.get("name_server", [])
            ns_new = ns + [s.lower() for s in kv["name server (db)"] if s]
            out["name_server"] = list(dict.fromkeys([n.strip() for n in ns_new if n.strip()]))

        ctype = (kv.get("contact type") or [""])[0].strip().lower()
        ctype = _strip_fillers(ctype)
        ctype = re.sub(r"\s+", " ", ctype)
        ctype = ctype.strip()
        ctype_stripped = ctype.strip("[]")
        mapped_prefix = (
            contact_prefix.get(ctype)
            or contact_prefix.get(ctype_stripped)
        )
        if not mapped_prefix and ctype_stripped in ("privee", "private"):
            mapped_prefix = "registrant"
        if mapped_prefix:
            contact_data = _extract_contact(kv)
            if ctype:
                contact_data.setdefault("ext", []).append(f"contact_type={ctype}")
            if first := (kv.get("first name") or [""])[0].strip():
                contact_data.setdefault("ext", []).append(f"first_name={first}")
            if last := (kv.get("last name") or [""])[0].strip():
                contact_data.setdefault("ext", []).append(f"last_name={last}")
            _merge_contact(out["_contacts"], mapped_prefix, contact_data)

    for d, out in list(by_domain.items()):
        contacts = out.pop("_contacts", {})
        for prefix, fields in contacts.items():
            for field_name, values in fields.items():
                if field_name == "ext":
                    key = f"{prefix}_ext"
                    _set(out, key, values)
                    continue
                key = f"{prefix}_{field_name}"
                _set(out, key, values)

        cleaned = {}
        for k, v in out.items():
            if v is None:
                continue
            if isinstance(v, list):
                v2 = [x for x in v if x and str(x).strip()]
                if v2:
                    cleaned[k] = v2
            else:
                if str(v).strip():
                    cleaned[k] = v

        by_domain[d] = cleaned

    info = WhoisDataExt()
    if by_domain:
        domain_data = next(iter(by_domain.values()))
        for key, value in domain_data.items():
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
