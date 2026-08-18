"""Which normaliser, if any, owns a given ``WhoisData`` field.

The mapping is by field name rather than by a per-field table, because the
field set already encodes the concept in its suffix: every ``*_date`` holds a
date and every ``*_country`` a country. That keeps this file from having to
list ~500 fields, and means a field added later is covered the day it lands.

Only the exceptions are spelled out: names that end in a normalisable suffix
without holding that kind of value, and the two concepts (`dnssec`,
`domain_status`) that are single fields rather than a family.
"""

# Hostname fields. Deliberately just these two: they are the ones callers join
# and deduplicate on. ``registrar_whois_server`` and friends name a host too,
# but they are read, not matched, and leaving them alone keeps this list to
# the fields where case actually costs something.
_HOST_FIELDS = frozenset({"domain_name", "name_server"})

# ``dnssec`` alone. ``dnssec_key`` and ``dnssec_ds_data`` carry key material,
# not a signed/unsigned answer.
_DNSSEC_FIELDS = frozenset({"dnssec"})

# The EPP status list. The other status-like fields (``domain_hold_status``,
# ``extra_domain_state``, ...) carry registry-defined vocabularies with no
# ICANN URL to strip; see docs/whois_data_fields.md.
_STATUS_FIELDS = frozenset({"domain_status"})


def kind_for_field(field):
    """The normaliser kind for ``field``, or None when nothing normalises it."""
    if field in _HOST_FIELDS:
        return "host"
    if field in _DNSSEC_FIELDS:
        return "dnssec"
    if field in _STATUS_FIELDS:
        return "status"
    if field.endswith("_country"):
        return "country"
    # ``extra_*_date_format`` holds a format hint ("dd.mm.yyyy HH:MM:SS") for a
    # date left raw, not a date; it ends in ``_format``, so this test skips it.
    if field.endswith("_date"):
        return "date"
    return None
