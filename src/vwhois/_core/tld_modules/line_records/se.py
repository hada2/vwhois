field_matchers = [
    # Domain
    ("domain_name", ["domain"]),
    ("domain_status", ["status"]),
    ("domain_updated_date", ["modified"]),
    ("domain_creation_date", ["created"]),
    ("extra_domain_state", ["state"]),
    ("extra_domain_transferred_date", ["transferred"]),

    # Name Server
    ("name_server", ["nserver"]),

    # DNSSEC
    ("dnssec", ["dnssec"]),

    # Registry
    ("registry_expiry_date", ["expires"]),

    # Registrar
    ("registrar_name", ["registrar"]),

    # Registrant
    ("registrant_id", ["holder"]),

    # Extra
    ("extra_registry_lock", ["registry-lock"]),
]
