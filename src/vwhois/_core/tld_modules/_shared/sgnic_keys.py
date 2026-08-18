"""SGNIC's response format, shared by ``.sg`` and the two Singaporean IDN TLDs.

The registry answers identically for all three; the IDN TLDs add the variant
name it holds alongside the registered one. They re-export from here rather
than one importing another, because ``xn--yfro4i67o`` is not a Python
identifier.
"""

field_matchers = [
    # Domain
    ("domain_name", ["Domain Name"]),
    ("domain_status", ["Domain Status"]),
    ("domain_updated_date", ["Updated Date"]),
    ("domain_creation_date", ["Creation Date"]),
    # Name Server
    ("name_server", ["Name Server"]),
    # DNSSEC
    ("dnssec", ["DNSSEC"]),
    # Registry
    ("registry_expiry_date", ["Registry Expiry Date"]),
    # Registrar
    ("registrar_name", ["Registrar"]),
    # Registrant
    ("registrant_name", ["Registrant Name"]),
    # Admin
    ("admin_name", ["Admin Name"]),
    # Tech
    ("tech_name", ["Tech Name"]),
    ("tech_email", ["Tech Email"]),
    # IDN
    ("idn_name", ["Unicode Name"]),
    # Extra
    ("extra_verifiedid_status", ["VerifiedID Status"]),
    ("extra_registry_lock", ["Registry Lock"]),
]

idn_field_matchers = field_matchers + [
    # Only the IDN TLDs carry the variant pair.
    ("idn_variant_name_ace", ["Variant"]),
    ("idn_variant_name", ["Variant Unicode Name"]),
]
