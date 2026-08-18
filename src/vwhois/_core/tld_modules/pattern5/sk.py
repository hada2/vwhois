import re
from typing import Dict, Any, List
from collections import defaultdict
from vwhois._core.whois_data import WhoisDataExt

def parse(whois_result: str) -> WhoisDataExt:
    def split_domain_chunks(text: str) -> List[str]:
        its = list(re.finditer(r"(?m)^Domain:\s+\S+", text))
        if not its:
            return []
        chunks = []
        for i, m in enumerate(its):
            start = m.start()
            end = its[i+1].start() if i + 1 < len(its) else len(text)
            chunks.append(text[start:end].strip())
        return chunks

    def parse_simple_kv(lines: List[str]) -> Dict[str, List[str]]:
        out = defaultdict(list)
        for ln in lines:
            if ":" not in ln:
                continue
            k, v = ln.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            if v:
                out[k].append(v)
        return out

    def collect_section(lines: List[str], start_idx: int) -> (List[str], int):
        block = []
        j = start_idx + 1
        while j < len(lines):
            low = lines[j].strip().lower()
                          
            if (low.startswith("domain registrant:") or
                low.startswith("registrar:") or
                low.startswith("administrative contact:") or
                low.startswith("technical contact:") or
                low.startswith("domain:")):
                break
                                           
            block.append(lines[j])
            j += 1
        return block, j

    def set_if(out: Dict[str, Any], key: str, value: Any):
        if value is None:
            return
        if isinstance(value, list):
            value = [x for x in value if x and str(x).strip()]
            if not value:
                return
            out[key] = value
        else:
            if str(value).strip():
                out[key] = value

    def addr_join(kv: Dict[str, List[str]]) -> str:
        parts = [p for p in kv.get("street", []) if p and p.strip()]
        return ", ".join(parts)

    def map_contact(prefix: str, kv: Dict[str, List[str]], out: Dict[str, Any], handle_id: str | None = None):
               
        name = (kv.get("name") or [""])[0]
        org  = (kv.get("organization") or [""])[0]
        set_if(out, f"{prefix}_name", name)
        # The registrar the contact is registered through, which is not always
        # the one sponsoring the domain: 8 of the 141 name a different one, and
        # this was being read as the domain's registrar id. Every response that
        # prints it also prints a Registrar: block, so the domain's own id
        # comes from there and loses nothing.
        if "authorised registrar" in kv:
            set_if(out, f"{prefix}_registrar", kv["authorised registrar"][0])
        if org:
                                     
            set_if(out, f"{prefix}_organization", org)

                                                                                
        street = addr_join(kv)
        if street:
            set_if(out, f"{prefix}_street_address", street)
        if "city" in kv:
            set_if(out, f"{prefix}_city", kv["city"][0])
        if "postal code" in kv:
            set_if(out, f"{prefix}_postal_code", kv["postal code"][0])

                                          
        if "country code" in kv:
            set_if(out, f"{prefix}_country", kv["country code"][0])

             
        if "phone" in kv:
            set_if(out, f"{prefix}_phone", kv["phone"][0])
        if "email" in kv:
            set_if(out, f"{prefix}_email", kv["email"][0])

                          
                                                                                     
                                                                    
        if handle_id:
            set_if(out, f"{prefix}_id", handle_id)
        if "organization id" in kv:
            set_if(out, f"{prefix}_public_id", kv["organization id"][0])

        if "organization id" in kv:
            org_id = kv["organization id"][0]
            if handle_id and org_id != handle_id:
                set_if(out, f"{prefix}_public_id", org_id)

                        
        if kv.get("created"):
            out.setdefault(f"{prefix}_created_date", []).extend(kv["created"])
        if kv.get("updated"):
            out.setdefault(f"{prefix}_updated_date", []).extend(kv["updated"])

    info = WhoisDataExt()

    for chunk in split_domain_chunks(whois_result):
                                                     
        raw_lines = [ln.rstrip() for ln in chunk.splitlines() if ln.strip()]
                                        
                              
        lines = raw_lines

                            
        flat_all = parse_simple_kv(lines)
        domain_name = (flat_all.get("domain") or [""])[0]
        if not domain_name:
            continue

        out: Dict[str, Any] = {}
        out["domain_name"] = domain_name

                   
                                                              
        if "created" in flat_all:
                                                                   
                                  
            set_if(out, "domain_creation_date", flat_all["created"][0])
        if "valid until" in flat_all:
            set_if(out, "registry_expiry_date", flat_all["valid until"][0])
        if "updated" in flat_all:
                                                   
            set_if(out, "domain_updated_date", flat_all["updated"][0])

                                    
        if "domain status" in flat_all:
            statuses = []
            for s in flat_all["domain status"]:
                                             
                for part in [p.strip() for p in s.split(",")]:
                    if part:
                        statuses.append(part)
            if statuses:
                set_if(out, "domain_status", statuses)

        if "dnssec" in flat_all:
            set_if(out, "dnssec", flat_all["dnssec"][0].strip())

                        
        if "nameserver" in flat_all:
            set_if(out, "name_server", flat_all["nameserver"])

                   
                               
        i = 0
        n = len(lines)
                                                                 
        pending_ids = {"registrant": None, "admin": None, "tech": None, "registrar_code": None}

        while i < n:
            low = lines[i].strip().lower()
            if low.startswith("domain registrant:"):
                                                                 
                m = re.match(r"^Domain registrant:\s*(.+)$", lines[i], flags=re.I)
                if m:
                    pending_ids["registrant"] = m.group(1).strip()
                block, i = collect_section(lines, i)
                kv = parse_simple_kv(block)
                map_contact("registrant", kv, out, pending_ids.get("registrant"))
                pending_ids["registrant"] = None
                continue

            if low.startswith("registrar:"):
                                                                                                                                    
                m = re.match(r"^Registrar:\s*(.+)$", lines[i], flags=re.I)
                if m:
                    pending_ids["registrar_code"] = m.group(1).strip()
                block, i = collect_section(lines, i)
                kv = parse_simple_kv(block)
                                           
                reg_name = (kv.get("name") or kv.get("organization") or [None])[0]
                if reg_name:
                    set_if(out, "registrar_name", reg_name)
                # Both lines. SK-NIC prints "Name:" and "Organization:" for the
                # registrar and they are not always the same string -- 30 of
                # the 68 blocks differ, usually in case ("WebSupport s.r.o."
                # against "Websupport s.r.o.") and once as a person against the
                # company they work for, "Markus Germann" over "Key-Systems
                # GmbH". Keeping only the first left the other matching nothing.
                if "organization" in kv:
                    set_if(out, "registrar_organization", kv["organization"][0])
                     
                if "email" in kv:
                    set_if(out, "registrar_email", kv["email"][0])
                if "phone" in kv:
                    set_if(out, "registrar_phone", kv["phone"][0])
                if "city" in kv:
                    set_if(out, "registrar_city", kv["city"][0])
                     
                street = [s for s in kv.get("street", []) if s and s.strip()]
                if street:
                    set_if(out, "registrar_street_address", ", ".join(street))
                   
                if "country code" in kv:
                    set_if(out, "registrar_country", kv["country code"][0])
                                         
                if "postal code" in kv:
                    set_if(out, "registrar_postal_code", kv["postal code"][0])
                if "organization id" in kv:
                    set_if(out, "registrar_public_id", kv["organization id"][0])
                if kv.get("created"):
                    out.setdefault("registrar_created_date", []).extend(kv["created"])
                if kv.get("updated"):
                    out.setdefault("registrar_changed_date", []).extend(kv["updated"])
                if pending_ids.get("registrar_code"):
                    set_if(out, "registrar_id", pending_ids["registrar_code"])
                    pending_ids["registrar_code"] = None
                continue

            if low.startswith("administrative contact:"):
                m = re.match(r"^Administrative Contact:\s*(.+)$", lines[i], flags=re.I)
                if m:
                    pending_ids["admin"] = m.group(1).strip()
                block, i = collect_section(lines, i)
                kv = parse_simple_kv(block)
                map_contact("admin", kv, out, pending_ids.get("admin"))
                pending_ids["admin"] = None
                continue

            if low.startswith("technical contact:"):
                m = re.match(r"^Technical Contact:\s*(.+)$", lines[i], flags=re.I)
                if m:
                    pending_ids["tech"] = m.group(1).strip()
                block, i = collect_section(lines, i)
                kv = parse_simple_kv(block)
                map_contact("tech", kv, out, pending_ids.get("tech"))
                pending_ids["tech"] = None
                continue

            i += 1                 

                  
        cleaned = {}
        for k, v in out.items():
            if v is None:
                continue
            if isinstance(v, list):
                v2 = [x for x in v if x and str(x).strip()]
                if not v2:
                    continue
                cleaned[k] = v2
            else:
                if str(v).strip():
                    cleaned[k] = v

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
        break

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
