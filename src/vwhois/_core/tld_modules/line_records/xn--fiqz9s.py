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
