field_matchers = [
    # Domain
    ("domain_name", [
            r"(?im)^\s*Domain name:[ \t]+([^\n]+)",
            r"(?im)^\s*Domain Name:[ \t]+([^\n]+)",
        ]),
    ("domain_status", [
            r"(?im)^\s*Status:[ \t]+([^\n]+)",
            r"(?im)^\s*>>>\s*(Domain not Found)\s*$",
        ]),
    ("domain_creation_date", [r"(?im)^\s*Registered On:[ \t]+([^\n]+)"]),
    ("domain_updated_date", [r"(?im)^\s*Information Last Updated:[ \t]+([^\n]+)"]),
    ("extra_domain_lock_status", [r"(?im)^\s*Locked:[ \t]+([^\n]+)"]),
    ("extra_domain_renewal_date", [r"(?im)^\s*Renewed On:[ \t]+([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?im)^\s*Nameserver:[ \t]+([^\n]+)"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^\s*Expires On:[ \t]+([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?im)^\s*Registrar:[ \t]+([^\n]+)"]),
    ("registrar_url", [r"(?im)^\s*Registrar URL:[ \t]+([^\n]+)"]),
    ("extra_registrar_service_provider", [r"(?im)^\s*c/o[ \t]+([^\n]+)"]),
    ("registrar_street_address", [r"(?ims)^\s*Address:[ \t]+([^\n]+(?:\n(?!\s*(?:Registrar:|Registrant Organization:|Registrant State/? ?Province:|Domain Name:|Domain name:)\s*)[^\n]+)*)"]),

    # Registrant
    ("registrant_name", [r"(?im)^\s*Registrant Name:[ \t]+([^\n]+)"]),
    ("registrant_organization", [r"(?im)^\s*Registrant Organization:[ \t]+([^\n]+)"]),
    ("registrant_street_address", [r"(?im)^\s*Registrant Address:[ \t]+([^\n]+)"]),
    ("registrant_city", [r"(?im)^\s*Registrant City:[ \t]+([^\n]+)"]),
    ("registrant_state_province", [
            r"(?im)^\s*Registrant State / Province:[ \t]+([^\n]+)",
            r"(?ims)^\s*Registrant State/Province:[ \t]+([^\n]+(?:\n(?!\s*\S+?:)[^\n]+)*)",
            r"(?ims)^\s*Registrant State/? ?Province:[ \t]+([^\n]+(?:\n(?!\s*(?:Registrar:|Registrant Organization:|Address:|Domain Name:|Domain name:)\s*)[^\n]+)*)",
        ]),
    ("registrant_postal_code", [r"(?im)^\s*Registrant Postal Code:[ \t]+([^\n]+)"]),
    ("registrant_country", [r"(?im)^\s*Registrant Country:[ \t]+([^\n]+)"]),
    ("registrant_email", [r"(?im)^\s*Registrant Email:[ \t]+([^\n]+)"]),
    ("registrant_phone", [r"(?im)^\s*Registrant Phone:[ \t]+([^\n]+)"]),

    # Admin
    ("admin_name", [r"(?im)^\s*Admin Name:[ \t]+([^\n]+)"]),
    ("admin_organization", [r"(?im)^\s*Admin Organization:[ \t]+([^\n]+)"]),
    ("admin_street_address", [r"(?im)^\s*Admin Address:[ \t]+([^\n]+)"]),
    ("admin_city", [r"(?im)^\s*Admin City:[ \t]+([^\n]+)"]),
    ("admin_state_province", [r"(?im)^\s*Admin State / Province:[ \t]+([^\n]+)"]),
    ("admin_postal_code", [r"(?im)^\s*Admin Postal Code:[ \t]+([^\n]+)"]),
    ("admin_country", [r"(?im)^\s*Admin Country:[ \t]+([^\n]+)"]),
    ("admin_email", [r"(?im)^\s*Admin Email:[ \t]+([^\n]+)"]),
    ("admin_phone", [r"(?im)^\s*Admin Phone:[ \t]+([^\n]+)"]),

    # Tech
    ("tech_name", [r"(?im)^\s*Tech Name:[ \t]+([^\n]+)"]),
    ("tech_organization", [r"(?im)^\s*Tech Organization:[ \t]+([^\n]+)"]),
    ("tech_street_address", [r"(?im)^\s*Tech Address:[ \t]+([^\n]+)"]),
    ("tech_city", [r"(?im)^\s*Tech City:[ \t]+([^\n]+)"]),
    ("tech_state_province", [r"(?im)^\s*Tech State / Province:[ \t]+([^\n]+)"]),
    ("tech_postal_code", [r"(?im)^\s*Tech Postal Code:[ \t]+([^\n]+)"]),
    ("tech_country", [r"(?im)^\s*Tech Country:[ \t]+([^\n]+)"]),
    ("tech_email", [r"(?im)^\s*Tech Email:[ \t]+([^\n]+)"]),
    ("tech_phone", [r"(?im)^\s*Tech Phone:[ \t]+([^\n]+)"]),
]
