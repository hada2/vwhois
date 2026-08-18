field_matchers = [
    # Domain
    ("domain_name", ["domain"]),
    ("domain_status", ["state"]),
    ("domain_creation_date", ["created"]),
    ("extra_domain_free_date", ["free-date"]),

    # Domain Metadata
    ("whois_source", ["source"]),

    # Name Server
    ("name_server", ["nserver"]),

    # Registry
    ("registry_expiry_date", ["paid-till"]),

    # Registrar
    ("registrar_name", ["registrar"]),

    # Registrant
    ("registrant_name", ["person"]),
    ("registrant_organization", ["org"]),
    ("extra_registrant_tax_id", ["taxpayer-id"]),

    # Admin
    ("admin_contact", ["admin-contact"]),
]
