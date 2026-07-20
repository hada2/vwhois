field_matchers = [
    # Domain
    ("domain_id", ["Registry Domain ID"]),
    ("domain_name", ["Domain Name"]),
    ("domain_status", ["Status"]),
    ("domain_updated_date", ["Last Modified"]),
    ("extra_domain_status_reason", ["Status Reason"]),

    # Name Server
    ("name_server", ["Name Server"]),
    ("name_server_ip", ["Name Server IP"]),

    # DNSSEC
    ("dnssec", ["DNSSEC"]),

    # Registrar
    ("registrar_name", ["Registrar Name"]),
    ("registrar_url", ["Registrar URL"]),
    ("registrar_whois_server", ["Registrar WHOIS Server"]),
    ("registrar_email", ["Registrar Email", "Registrar Abuse Contact Email"]),
    ("registrar_phone", ["Registrar Phone", "Registrar Abuse Contact Phone"]),

    # Reseller
    ("reseller_name", ["Reseller Name"]),

    # Registrant
    ("registrant_name", ["Registrant Contact Name"]),
    ("registrant_organization", ["Registrant"]),
    ("registrant_id", ["Registrant ID"]),
    ("extra_registrant_contact_id", ["Registrant Contact ID"]),

    # Tech
    ("tech_id", ["Tech Contact ID"]),
    ("tech_name", ["Tech Contact Name"]),

    # Eligibility
    ("eligibility_type", ["Eligibility Type"]),
    ("eligibility_name", ["Eligibility Name"]),
    ("eligibility_id", ["Eligibility ID"]),
]
