field_matchers = [
    # Domain
    ("domain_name", ["domain"]),
    ("domain_status", ["state"]),
    ("domain_creation_date", ["created"]),

    # Name Server
    ("name_server", ["nserver"]),

    # Registry
    ("registry_expiry_date", ["paid-till"]),

    # Registrar
    ("registrar_name", ["registrar"]),

    # Registrant
    ("registrant_organization", ["org"]),
    ("registrant_name", ["person"]),

    # Admin
    ("admin_contact", ["admin-contact"]),

    # Others
    ("extra_domain_free_date", ["free-date"]),
    ("whois_source", ["source"]),
    ("extra_registrant_tax_id", ["taxpayer-id"]),
]
