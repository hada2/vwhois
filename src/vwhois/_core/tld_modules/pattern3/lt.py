field_matchers = [
    # Domain
    ("domain_name", ["Domain"]),
    ("domain_status", ["Status"]),
    ("domain_creation_date", ["Registered"]),

    # Name Server
    ("name_server", ["Nameserver"]),

    # DNSSEC
    ("dnssec_ds_data", ["DS"]),

    # Registry
    ("registry_expiry_date", ["Expires"]),

    # Registrar
    ("registrar_name", ["Registrar"]),
    ("registrar_url", ["Registrar website"]),
    ("registrar_email", ["Registrar email"]),

    # Registrant
    ("registrant_organization", ["Contact organization"]),
    ("registrant_email", ["Contact email"]),
]
