from collections import defaultdict
from typing import DefaultDict, Dict, List

from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    def _clean_lines(text: str) -> List[str]:
        return [line.rstrip("\r\n") for line in text.splitlines() if not line.lstrip().startswith("%")]

    def _is_blank(text: str) -> bool:
        return not text.strip()

    def _kv_dict(block_lines: List[str]) -> Dict[str, List[str]]:
        values: DefaultDict[str, List[str]] = defaultdict(list)
        for line in block_lines:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            values[key.strip().lower()].append(value.strip())
        return values

    def _collect_blocks(lines: List[str], head_key: str) -> Dict[str, Dict[str, List[str]]]:
        blocks: Dict[str, Dict[str, List[str]]] = {}
        idx = 0
        head = f"{head_key.lower()}:"
        while idx < len(lines):
            line = lines[idx]
            if line.lower().startswith(head):
                ident = line.split(":", 1)[1].strip()
                block_lines: List[str] = []
                idx += 1
                while idx < len(lines):
                    current = lines[idx]
                    low = current.lower()
                    if _is_blank(current) or low.startswith(("contact:", "nsset:", "domain:")):
                        break
                    block_lines.append(current)
                    idx += 1
                blocks[ident] = _kv_dict(block_lines)
                while idx < len(lines) and _is_blank(lines[idx]):
                    idx += 1
                continue
            idx += 1
        return blocks

    def _split_domains(lines: List[str]) -> List[List[str]]:
        indices = [i for i, line in enumerate(lines) if line.lower().startswith("domain:")]
        chunks: List[List[str]] = []
        for pos, start in enumerate(indices):
            end = indices[pos + 1] if pos + 1 < len(indices) else len(lines)
            chunks.append(lines[start:end])
        return chunks

    def _append_unique(target: List[str], value: str) -> None:
        value = (value or "").strip()
        if value and value not in target:
            target.append(value)

    def _parse_address_parts(values: List[str]) -> Dict[str, str]:
        parts = [item.strip(" ,") for item in values if item and item.strip()]
        parsed = {
            "street": "",
            "city": "",
            "postal_code": "",
            "state": "",
            "country": "",
        }
        if not parts:
            return parsed
        if parts and len(parts[-1]) in (2, 3):
            parsed["country"] = parts.pop(-1).upper()
        if parts and parts[-1].replace(" ", "").isalpha() and not any(ch.isdigit() for ch in parts[-1]):
            parsed["state"] = parts.pop(-1)
        if parts and any(ch.isdigit() for ch in parts[-1]) and len(parts[-1]) <= 12:
            parsed["postal_code"] = parts.pop(-1)
        if parts:
            parsed["city"] = parts.pop(-1)
        if parts:
            parsed["street"] = ", ".join(parts)
        return parsed

    def _parse_nserver(value: str) -> Dict[str, List[str]]:
        raw = (value or "").strip()
        if not raw:
            return {"host": [], "ips": []}
        if "(" in raw and raw.endswith(")"):
            host, rest = raw.rsplit("(", 1)
            ips = [item.strip() for item in rest[:-1].split(",") if item.strip()]
            return {"host": [host.strip().lower().rstrip(".")], "ips": ips}
        return {"host": [raw.lower().rstrip(".")], "ips": []}

    lines = _clean_lines(whois_result)
    contact_map = _collect_blocks(lines, "contact")
    nsset_map = _collect_blocks(lines, "nsset")
    info = WhoisDataExt()

    for domain_chunk in _split_domains(lines):
        header: List[str] = []
        idx = 0
        while idx < len(domain_chunk):
            if domain_chunk[idx].lower().startswith("contact:"):
                break
            header.append(domain_chunk[idx])
            idx += 1
        head = _kv_dict(header)

        domain_name = (head.get("domain") or [""])[0].strip().lower()
        if not domain_name:
            continue

        _append_unique(info.domain_name, domain_name)
        _append_unique(info.domain_creation_date, (head.get("registered") or [""])[0])
        _append_unique(info.registry_expiry_date, (head.get("expire") or [""])[0])
        _append_unique(info.domain_updated_date, (head.get("changed") or [""])[0])
        _append_unique(info.registrar_name, (head.get("registrar") or [""])[0])

        registrant_id = (head.get("registrant") or [""])[0].strip()
        admin_id = (head.get("admin-c") or [""])[0].strip()
        nsset_id = (head.get("nsset") or [""])[0].strip()

        if registrant_id:
            _append_unique(info.registrant_id, registrant_id)
        if admin_id:
            _append_unique(info.admin_id, admin_id)
        if nsset_id:
            _append_unique(info.extra_nsset, nsset_id)
            _append_unique(info.name_server_id, nsset_id)

        for status in head.get("status", []):
            _append_unique(info.domain_status, status)
        for source in head.get("source", []):
            _append_unique(info.whois_source, source)

        tech_id = ""
        if nsset_id and nsset_id in nsset_map:
            nsset_values = nsset_map[nsset_id]
            for nserver in nsset_values.get("nserver", []):
                parsed = _parse_nserver(nserver)
                for host in parsed["host"]:
                    _append_unique(info.name_server, host)
                for ip in parsed["ips"]:
                    _append_unique(info.name_server_ip, ip)
            tech_id = (nsset_values.get("tech-c") or [""])[0].strip()
            if tech_id:
                _append_unique(info.tech_id, tech_id)
            for created in nsset_values.get("created", []):
                _append_unique(info.extra_registry_object_created_date, f"{nsset_id}: {created}")
            for changed in nsset_values.get("changed", []):
                _append_unique(info.extra_registry_object_changed_date, f"{nsset_id}: {changed}")

        for line in domain_chunk:
            if line.lower().startswith("nserver:"):
                parsed = _parse_nserver(line.split(":", 1)[1])
                for host in parsed["host"]:
                    _append_unique(info.name_server, host)
                for ip in parsed["ips"]:
                    _append_unique(info.name_server_ip, ip)

        def map_contact(prefix: str, contact_id: str) -> None:
            if not contact_id:
                return
            values = contact_map.get(contact_id)
            if not values:
                return

            org = (values.get("org") or [""])[0].strip()
            if org and org.upper() != "NO APLICA":
                _append_unique(getattr(info, f"{prefix}_organization"), org)
                _append_unique(getattr(info, f"{prefix}_name"), org)

            parsed_addr = _parse_address_parts(values.get("address", []))
            if parsed_addr["street"]:
                _append_unique(getattr(info, f"{prefix}_street_address"), parsed_addr["street"])
            if parsed_addr["city"]:
                _append_unique(getattr(info, f"{prefix}_city"), parsed_addr["city"])
            if parsed_addr["postal_code"]:
                _append_unique(getattr(info, f"{prefix}_postal_code"), parsed_addr["postal_code"])
            if parsed_addr["state"]:
                _append_unique(getattr(info, f"{prefix}_state_province"), parsed_addr["state"])
            if parsed_addr["country"]:
                _append_unique(getattr(info, f"{prefix}_country"), parsed_addr["country"])

            if "phone" in values:
                _append_unique(getattr(info, f"{prefix}_phone"), values["phone"][0])
            if "fax" in values:
                _append_unique(getattr(info, f"{prefix}_fax"), values["fax"][0])
            if "email" in values:
                _append_unique(getattr(info, f"{prefix}_email"), values["email"][0])

            for created in values.get("created", []):
                _append_unique(getattr(info, f"{prefix}_created_date"), created)
            for changed in values.get("changed", []):
                _append_unique(getattr(info, f"{prefix}_changed_date"), changed)

        map_contact("registrant", registrant_id)
        map_contact("admin", admin_id)
        map_contact("tech", tech_id)
        break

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
