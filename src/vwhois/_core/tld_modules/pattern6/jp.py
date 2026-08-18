import re
from typing import Callable, Dict, List, Optional

from vwhois._core.tld_modules._shared.procedural import add_field as _add
from vwhois._core.tld_modules._shared.procedural import dedupe_inplace as _dedupe_inplace
from vwhois._core.tld_modules._shared.procedural import findall as _findall
from vwhois._core.tld_modules._shared.procedural import first as _first
from vwhois._core.tld_modules._shared.procedural import normalize as _normalize
from vwhois._core.whois_data import WhoisDataExt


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
    pattern = re.compile(r"(?im)^(?:s\.\s*)?\[Signing Key\][ \t]*([^\n\r]*(?:\n[ \t]{2,}[^\[\n\r]+)*)")

    for match in pattern.findall(text):
        lines = [line.strip() for line in str(match).splitlines() if line.strip()]
        if not lines:
            continue
        values.append(_join_ds_data(" ".join(lines)))

    return values


def _join_ds_data(value: str) -> str:
    """Rejoin the DS record JPRS printed across lines.

    JPRS wraps the digest -- ``17280 13 2 (``, two indented hex lines, then
    ``)`` -- so joining the lines leaves a space in the middle of the digest and
    the parentheses around it. Neither is part of a DS record, and the result is
    unusable as one, so drop the parentheses and concatenate the digest back
    into a single string. Anything that is not key tag / algorithm / digest type
    / digest keeps its words as printed.
    """
    tokens = value.replace("(", " ").replace(")", " ").split()
    if len(tokens) < 4:
        return " ".join(tokens)
    return " ".join(tokens[:3]) + " " + "".join(tokens[3:])


# A contact record read from the English answer, and the local-script headings
# only the bilingual one carries. Both are folded into the same dict: the values
# under _ROLE_FIELDS land on the role itself, the rest on extra_<role>_*.
_ROLE_FIELDS = (
    "id",
    "name",
    "organization",
    "email",
    "phone",
    "fax",
    "postal_code",
    "country",
    "street_address",
    "updated_date",
)
_ROLE_EXTRA_FIELDS = (
    "division",
    "title",
    "reply_email",
    "name_local",
    "organization_local",
    "division_local",
    "title_local",
    "street_address_local",
)


def _parse_contact_record(text: str) -> Dict[str, List[str]]:
    fields = _parse_bracket_fields(_normalize(text))
    return {
        "id": _get_field_values(fields, "jpnic handle", "jpnicハンドル", "handle", "contact id"),
        "name": _get_field_values(fields, "last, first", "name", "contact name"),
        "organization": _get_field_values(fields, "organization"),
        "email": _get_field_values(fields, "e-mail", "email", "電子メイル", "電子メール"),
        "phone": _get_field_values(fields, "phone", "tel", "電話番号"),
        "fax": _get_field_values(fields, "fax", "fax番号"),
        "postal_code": _get_field_values(fields, "postal code", "zip code", "郵便番号"),
        "street_address": _get_field_values(fields, "address", "postal address"),
        "country": _get_field_values(fields, "country"),
        "division": _get_field_values(fields, "division"),
        "title": _get_field_values(fields, "title"),
        "reply_email": _get_field_values(fields, "reply mail", "通知アドレス"),
        "name_local": _get_field_values(fields, "氏名", "名前"),
        "organization_local": _get_field_values(fields, "組織名"),
        "division_local": _get_field_values(fields, "部署"),
        "title_local": _get_field_values(fields, "肩書"),
        "street_address_local": _get_field_values(fields, "住所"),
        # The heading carries a second line, form@dom.jprs.jp, which is where
        # JPRS takes change requests -- the same address under every contact in
        # the registry, and not a fact about this one. Only the date is read.
        "updated_date": [
            value
            for value in _get_field_values(fields, "last update", "最終更新")
            if re.match(r"^\d{4}/\d{2}/\d{2}", value)
        ],
    }


def _put_contact(info: WhoisDataExt, prefix: str, contact: Dict[str, List[str]]) -> None:
    for field in _ROLE_FIELDS:
        for value in contact.get(field, []):
            _add(info, f"{prefix}_{field}", value)
    for field in _ROLE_EXTRA_FIELDS:
        for value in contact.get(field, []):
            _add(info, f"extra_{prefix}_{field}", value)


def _extract_local(info: WhoisDataExt, text: str) -> None:
    """Read the headings that exist only in the bilingual answer.

    Everything else that answer carries, the English one carries too: measured
    across all three response shapes, it holds no value the `/e` copy lacks. So
    only the local-script spellings are read here, and the merge does not lean
    on the dedupe to clear away a second copy of every field.
    """
    _add(info, "extra_registrant_organization_kana", _first(r"(?im)^e\.\s*\[そしきめい\][ \t]*(.+)$", text))
    _add(info, "extra_registrant_organization_local", _first(r"(?im)^f\.\s*\[組織名\][ \t]*(.+)$", text))
    _add(info, "extra_registrant_organization_type_local", _first(r"(?im)^k\.\s*\[組織種別\][ \t]*(.+)$", text))
    _add(info, "extra_registrant_name_local", _first(r"(?im)^\[登録者名\][ \t]*(.+)$", text))

    contact_block_match = re.search(r"(?ims)^Contact Information:\s*(.+)$", text)
    if contact_block_match:
        fields = _parse_bracket_fields(contact_block_match.group(1))
        for value in _get_field_values(fields, "名前"):
            _add(info, "extra_admin_name_local", value)
        for value in _get_field_values(fields, "住所"):
            _add(info, "extra_admin_street_address_local", value)


def _extract_domain(info: WhoisDataExt, text: str) -> tuple:
    _add(info, "domain_name", _first(r"(?im)^a\.\s*\[Domain Name\][ \t]*(.+)$", text))
    _add(info, "domain_name", _first(r"(?im)^\[Domain Name\][ \t]*(.+)$", text))

    # An attribute-type response labels the registrant "Organization"; a
    # general-use one labels it "Registrant" and says nothing about whether it
    # names a person or a company. Store each where the registry put it -- one
    # raw value does not fill both fields.
    top_org = _first(r"(?im)^g\.\s*\[Organization\][ \t]*(.+)$", text)
    top_registrant = _first(r"(?im)^\[Registrant\][ \t]*(.+)$", text)
    if top_org:
        _add(info, "registrant_organization", top_org)
    if top_registrant:
        _add(info, "registrant_name", top_registrant)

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
        _add(info, "name_server", ns)
    for ns in _findall(r"(?im)^\[Name Server\][ \t]*([^\s]+)\s*$", text):
        _add(info, "name_server", ns)

    for state in _findall(r"(?im)^\[State\][ \t]*(.+)$", text):
        _add(info, "domain_status", state)
        # The parenthesised date is the registration expiry while the name is
        # live or lapsed, but a Deleted state prints the date the name is
        # scheduled to be removed -- a different fact, so it is not lifted here.
        expiry_m = re.match(r"(?i)(?:Connected|Suspended)\b.*?\((\d{4}/\d{2}/\d{2})\)", state)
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

    # A general-use response's "Contact Information" block is the published
    # point of contact, not the registrant's own details: in 25 of the 36
    # captured general-use records its [Name] is the registrar (SAKURA, GMO
    # Pepabo, KAGOYA) or a privacy proxy, so filing the address and phone under
    # registrant_* asserted something the registry never said. It is the
    # general-use counterpart of the attribute-type m. [Administrative Contact]
    # handle, so both land under admin_*.
    contact_block_match = re.search(r"(?ims)^Contact Information:\s*(.+)$", text)
    if contact_block_match:
        fields = _parse_bracket_fields(contact_block_match.group(1))
        for value in _get_field_values(fields, "name"):
            _add(info, "admin_name", value)
        for value in _get_field_values(fields, "email", "e-mail"):
            _add(info, "admin_email", value)
        for value in _get_field_values(fields, "postal code"):
            _add(info, "admin_postal_code", value)
        for value in _get_field_values(fields, "postal address"):
            _add(info, "admin_street_address", value)
        for value in _get_field_values(fields, "phone"):
            _add(info, "admin_phone", value)
        for value in _get_field_values(fields, "fax"):
            _add(info, "admin_fax", value)
        for value in _get_field_values(fields, "web page"):
            _add(info, "extra_admin_url", value)

    return admin_ids, tech_ids


def parse(whois_result: str, contact_lookup: Optional[Callable[..., str]] = None) -> WhoisDataExt:
    info = WhoisDataExt()
    text = _normalize(whois_result)

    admin_ids, tech_ids = _extract_domain(info, text)

    if not contact_lookup:
        _dedupe_inplace(info)
        return info

    # JPRS answers a query carrying the server's `/e` convention in English, and
    # the same query without it bilingually -- the second copy is where the kanji
    # organization name, the kana that says how to read it, and the local-script
    # address live. Both halves of the record are the registry's answer about one
    # domain, so both are read into one object.
    domain = _first(r"(?im)^(?:a\.\s*)?\[Domain Name\][ \t]*(.+)$", text)
    if domain:
        _extract_local(info, _normalize(contact_lookup(domain, apply_conventions=False)))

    for role, ids in (("admin", admin_ids), ("tech", tech_ids)):
        for contact_id in ids:
            for apply_conventions in (True, False):
                raw = contact_lookup(contact_id, apply_conventions=apply_conventions)
                if not raw:
                    continue
                contact = _parse_contact_record(raw)
                if not contact.get("id"):
                    contact["id"] = [contact_id]
                _put_contact(info, role, contact)

    _dedupe_inplace(info)
    return info
