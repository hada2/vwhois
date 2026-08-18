"""CNNIC's response format, shared by ``.中国`` and ``.中國``.

One registry serves the simplified and traditional forms of the Chinese TLD
in one format. Neither label is a Python identifier, so neither module can
import the other and the list lives here.
"""

field_matchers = [
    # Domain
    ("domain_id", ["ROID"]),
    ("domain_name", ["Domain Name"]),
    ("domain_status", ["Domain Status"]),
    ("domain_creation_date", ["Registration Time"]),

    # Name Server
    ("name_server", ["Name Server"]),

    # DNSSEC
    ("dnssec", ["DNSSEC"]),

    # Registry
    ("registry_expiry_date", ["Expiration Time"]),

    # Registrar
    ("registrar_name", ["Sponsoring Registrar"]),

    # Registrant
    ("registrant_name", ["Registrant"]),
    ("registrant_email", ["Registrant Contact Email"]),

    # IDN
    ("idn_name_ace", ["Puny Name"]),
]
