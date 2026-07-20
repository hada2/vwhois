"""Parse an RDAP domain response (RFC 9083) into ``WhoisDataExt``.

RDAP responses share one standardized JSON schema across registries, so a
single generic parser covers every RDAP TLD — there are no per-TLD modules and
no TLD branches here. Values are stored verbatim (no normalization), matching
the WHOIS parsing policy in docs/design.md §5; privacy placeholders such as
``REDACTED FOR PRIVACY`` are preserved when they are the registry's answer.
"""

from vwhois._core.whois_data import WhoisDataExt

# RDAP event actions (RFC 9083 §10.2.3) -> WhoisData date fields.
_EVENT_FIELDS = {
    "registration": "domain_creation_date",
    "last changed": "domain_updated_date",
    "expiration": "registry_expiry_date",
    "deletion": "extra_domain_delete_date",
    "registrar expiration": "registrar_expiry_date",
}

# RDAP entity roles (RFC 9083 §10.2.4) -> WhoisData contact field prefix.
# ``registrar`` is handled separately (it carries the IANA id and an abuse
# sub-entity); these are the plain contact roles.
_ROLE_PREFIX = {
    "registrant": "registrant",
    "administrative": "admin",
    "technical": "tech",
    "billing": "billing",
}


def parse(rdap_json):
    data = WhoisDataExt()
    if not isinstance(rdap_json, dict):
        return data

    _append(data, "domain_name", rdap_json.get("ldhName"))
    _append(data, "domain_id", rdap_json.get("handle"))
    _append(data, "whois_server_name", rdap_json.get("port43"))

    for status in rdap_json.get("status") or []:
        _append(data, "domain_status", status)

    for event in rdap_json.get("events") or []:
        field = _EVENT_FIELDS.get(event.get("eventAction"))
        if field:
            _append(data, field, event.get("eventDate"))

    for nameserver in rdap_json.get("nameservers") or []:
        _append(data, "name_server", nameserver.get("ldhName"))

    secure = rdap_json.get("secureDNS")
    if isinstance(secure, dict) and "delegationSigned" in secure:
        _append(data, "dnssec", "signedDelegation" if secure["delegationSigned"] else "unsigned")
        for ds in secure.get("dsData") or []:
            _append(data, "dnssec_ds_data", _format_ds(ds))

    for entity in rdap_json.get("entities") or []:
        _apply_entity(data, entity)

    return data


def _apply_entity(data, entity):
    roles = entity.get("roles") or []
    if "registrar" in roles:
        _apply_registrar(data, entity)
    for role, prefix in _ROLE_PREFIX.items():
        if role in roles:
            _apply_contact(data, prefix, entity)


def _apply_contact(data, prefix, entity):
    """Map a jCard contact entity onto the ``<prefix>_*`` WhoisData fields."""
    vcard = _vcard_map(entity.get("vcardArray"))
    _append(data, f"{prefix}_name", _as_text(vcard.get("fn")))
    _append(data, f"{prefix}_organization", _as_text(vcard.get("org")))
    _append(data, f"{prefix}_email", _strip_scheme(_as_text(vcard.get("email"))))
    _append(data, f"{prefix}_phone", _strip_scheme(_as_text(vcard.get("tel"))))

    adr = vcard.get("adr")
    if isinstance(adr, list) and len(adr) >= 7:
        _append(data, f"{prefix}_street_address", _as_text(adr[2]))
        _append(data, f"{prefix}_city", _as_text(adr[3]))
        _append(data, f"{prefix}_state_province", _as_text(adr[4]))
        _append(data, f"{prefix}_postal_code", _as_text(adr[5]))
        _append(data, f"{prefix}_country", _as_text(adr[6]))


def _apply_registrar(data, entity):
    _apply_contact(data, "registrar", entity)

    vcard = _vcard_map(entity.get("vcardArray"))
    _append(data, "registrar_url", _strip_scheme(_as_text(vcard.get("url"))))

    for public_id in entity.get("publicIds") or []:
        if isinstance(public_id, dict) and "iana registrar id" in str(public_id.get("type", "")).lower():
            _append(data, "registrar_iana_id", _as_text(public_id.get("identifier")))

    # The abuse contact is a nested entity under the registrar.
    for sub in entity.get("entities") or []:
        if "abuse" in (sub.get("roles") or []):
            sub_vcard = _vcard_map(sub.get("vcardArray"))
            _append(data, "registrar_email", _strip_scheme(_as_text(sub_vcard.get("email"))))
            _append(data, "registrar_phone", _strip_scheme(_as_text(sub_vcard.get("tel"))))


def _vcard_map(vcard_array):
    """Return a ``{property: value}`` map from a jCard ``vcardArray``.

    A jCard is ``["vcard", [[name, params, type, value], ...]]``. The first
    occurrence of each property wins; ``value`` is returned untouched (a string
    for most properties, a structured list for ``adr``).
    """
    result = {}
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return result
    for item in vcard_array[1]:
        if isinstance(item, list) and len(item) >= 4:
            result.setdefault(item[0], item[3])
    return result


def _format_ds(ds):
    if not isinstance(ds, dict):
        return None
    parts = [ds.get("keyTag"), ds.get("algorithm"), ds.get("digestType"), ds.get("digest")]
    if any(part is None for part in parts):
        return None
    return " ".join(str(part) for part in parts)


def _as_text(value):
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts = [str(part).strip() for part in value if not isinstance(part, (list, dict)) and str(part).strip()]
        return ", ".join(parts) if parts else None
    return str(value)


def _strip_scheme(value):
    if value is None:
        return None
    for scheme in ("tel:", "mailto:"):
        if value.startswith(scheme):
            return value[len(scheme) :]
    return value


def _append(data, field, value):
    if not isinstance(value, str):
        return
    text = value.strip()
    if not text:
        return
    bucket = getattr(data, field, None)
    if bucket is None or text in bucket:
        return
    bucket.append(text)
