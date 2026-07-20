import re
from typing import Callable, Dict, List, Optional

from vwhois._core.tld_modules._shared.procedural import add_field as _add
from vwhois._core.tld_modules._shared.procedural import dedupe_inplace as _dedupe_inplace
from vwhois._core.tld_modules._shared.procedural import findall as _findall
from vwhois._core.tld_modules._shared.procedural import first as _first
from vwhois._core.tld_modules._shared.procedural import normalize as _normalize
from vwhois._core.whois_data import WhoisDataExt


def extract_contact_ids(whois_result: str) -> List[str]:
    text = _normalize(whois_result)
    contact_ids: List[str] = []
    contact_ids.extend(_findall(r"(?im)^m\.\s*\[Administrative Contact\][ \t]*([A-Z0-9]+JP)\s*$", text))
    contact_ids.extend(_findall(r"(?im)^n\.\s*\[Technical Contact\][ \t]*([A-Z0-9]+JP)\s*$", text))

    deduped: List[str] = []
    seen = set()
    for contact_id in contact_ids:
        if contact_id in seen:
            continue
        seen.add(contact_id)
        deduped.append(contact_id)
    return deduped


def _parse_bracket_fields(text: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    current_key = None

    for line in text.splitlines():
        m = re.match(r"^\s*(?:[a-z]\.\s*)?\[([^\]]+)\]\s*(.*)\s*$", line, re.I)
        if m:
            key = m.group(1).strip().lower()
            value = m.group(2).strip()
            current_key = key
            out.setdefault(key, [])
            if value:
                out[key].append(value)
            continue

        if current_key is None:
            continue

        cont = line.strip()
        if cont:
            out[current_key].append(cont)

    return out


def _get_field_values(fields: Dict[str, List[str]], *keys: str) -> List[str]:
    values: List[str] = []
    for key in keys:
        values.extend(fields.get(key.lower(), []))
    return [v for v in values if v and v.strip()]


def _extract_signing_keys(text: str) -> List[str]:
    values: List[str] = []
    pattern = re.compile(
        r"(?im)^(?:s\.\s*)?\[Signing Key\][ \t]*([^\n\r]*(?:\n[ \t]{2,}[^\[\n\r]+)*)"
    )

    for match in pattern.findall(text):
        lines = [line.strip() for line in str(match).splitlines() if line.strip()]
        if not lines:
            continue
        values.append(" ".join(lines))

    return values


def _looks_like_organization(value: str) -> bool:
    text = (value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    markers = [
        "inc", "corp", "corporation", "co.", "co,", "ltd", "limited", "llc",
        "g.k.", "gk", "holdings", "group", "company", "industries", "services",
    ]
    if any(marker in lowered for marker in markers):
        return True
    if any(ch in text for ch in [",", ".", "&"]):
        return True
    return False


def _parse_contact_record(text: str) -> Dict[str, List[str]]:
    fields = _parse_bracket_fields(_normalize(text))
    return {
        "id": _get_field_values(fields, "jpnic handle", "handle", "contact id"),
        "name": _get_field_values(fields, "last, first", "name", "contact name"),
        "organization": _get_field_values(fields, "organization"),
        "email": _get_field_values(fields, "e-mail", "email"),
        "phone": _get_field_values(fields, "phone", "tel"),
        "fax": _get_field_values(fields, "fax"),
        "postal_code": _get_field_values(fields, "postal code", "zip code"),
        "street_address": _get_field_values(fields, "address", "postal address"),
        "country": _get_field_values(fields, "country"),
    }


def _put_contact(info: WhoisDataExt, prefix: str, contact: Dict[str, List[str]]) -> None:
    for field in ("id", "name", "organization", "email", "phone", "fax", "postal_code", "country"):
        for value in contact.get(field, []):
            _add(info, f"{prefix}_{field}", value)
    for value in contact.get("street_address", []):
        _add(info, f"{prefix}_street_address", value)


def parse(whois_result: str, contact_lookup: Optional[Callable[[str], str]] = None) -> WhoisDataExt:
    text = _normalize(whois_result)
    info = WhoisDataExt()

    _add(info, "domain_name", _first(r"(?im)^a\.\s*\[Domain Name\][ \t]*(.+)$", text))
    _add(info, "domain_name", _first(r"(?im)^\[Domain Name\][ \t]*(.+)$", text))

    top_org = _first(r"(?im)^g\.\s*\[Organization\][ \t]*(.+)$", text)
    top_registrant = _first(r"(?im)^\[Registrant\][ \t]*(.+)$", text)
    if top_org:
        _add(info, "registrant_organization", top_org)
    if top_registrant:
        _add(info, "registrant_name", top_registrant)
        if _looks_like_organization(top_registrant):
            _add(info, "registrant_organization", top_registrant)

    org_type = _first(r"(?im)^l\.\s*\[Organization Type\][ \t]*(.+)$", text)
    if org_type:
        _add(info, "extra_registrant_organization_type", org_type)

    network_service = _first(r"(?im)^d\.\s*\[Network Service Name\][ \t]*(.+)$", text)
    if network_service:
        _add(info, "extra_domain_network_service_name", network_service)

    admin_ids = _findall(r"(?im)^m\.\s*\[Administrative Contact\][ \t]*([A-Z0-9]+JP)\s*$", text)
    tech_ids = _findall(r"(?im)^n\.\s*\[Technical Contact\][ \t]*([A-Z0-9]+JP)\s*$", text)
    for contact_id in admin_ids:
        _add(info, "admin_id", contact_id)
    for contact_id in tech_ids:
        _add(info, "tech_id", contact_id)

    for ns in _findall(r"(?im)^p\.\s*\[Name Server\][ \t]*([^\s]+)\s*$", text):
        _add(info, "name_server", ns.lower())
    for ns in _findall(r"(?im)^\[Name Server\][ \t]*([^\s]+)\s*$", text):
        _add(info, "name_server", ns.lower())

    for state in _findall(r"(?im)^\[State\][ \t]*(.+)$", text):
        _add(info, "domain_status", state)
        expiry_m = re.search(r"\((\d{4}/\d{2}/\d{2})\)", state)
        if expiry_m:
            _add(info, "registry_expiry_date", expiry_m.group(1))
    for status in _findall(r"(?im)^\[Status\][ \t]*(.+)$", text):
        _add(info, "domain_status", status)
    for lock_status in _findall(r"(?im)^\[Lock Status\][ \t]*(.+)$", text):
        _add(info, "extra_domain_lock_status", lock_status)

    _add(info, "domain_creation_date", _first(r"(?im)^\[Created on\][ \t]*([^\n\r]+)$", text))
    _add(info, "registry_expiry_date", _first(r"(?im)^\[Expires on\][ \t]*([^\n\r]+)$", text))
    _add(info, "domain_creation_date", _first(r"(?im)^\[Registered Date\][ \t]*([^\n\r]+)$", text))
    connected_date = _first(r"(?im)^\[Connected Date\][ \t]*([^\n\r]+)$", text)
    if connected_date:
        _add(info, "extra_domain_connected_date", connected_date)
    _add(info, "domain_updated_date", _first(r"(?im)^\[Last Updated\][ \t]*([^\n\r]+)$", text))
    _add(info, "domain_updated_date", _first(r"(?im)^\[Last Update\][ \t]*([^\n\r]+)$", text))

    for signing_key in _extract_signing_keys(text):
        _add(info, "dnssec_ds_data", signing_key)

    contact_block_match = re.search(r"(?ims)^Contact Information:\s*(.+)$", text)
    if contact_block_match:
        fields = _parse_bracket_fields(contact_block_match.group(1))
        if not info.registrant_name:
            for value in _get_field_values(fields, "name"):
                _add(info, "registrant_name", value)
        if not info.registrant_organization:
            for value in _get_field_values(fields, "name"):
                if _looks_like_organization(value):
                    _add(info, "registrant_organization", value)
        for value in _get_field_values(fields, "email", "e-mail"):
            _add(info, "registrant_email", value)
        for value in _get_field_values(fields, "postal code"):
            _add(info, "registrant_postal_code", value)
        for value in _get_field_values(fields, "postal address"):
            _add(info, "registrant_street_address", value)
        for value in _get_field_values(fields, "phone"):
            _add(info, "registrant_phone", value)
        for value in _get_field_values(fields, "fax"):
            _add(info, "registrant_fax", value)
        for value in _get_field_values(fields, "web page"):
            _add(info, "extra_registrant_url", value)

    if contact_lookup:
        for role, ids in (("admin", admin_ids), ("tech", tech_ids)):
            for contact_id in ids:
                raw = contact_lookup(contact_id)
                if not raw:
                    continue
                contact = _parse_contact_record(raw)
                if not contact.get("id"):
                    contact["id"] = [contact_id]
                _put_contact(info, role, contact)

    _dedupe_inplace(info)
    return info
