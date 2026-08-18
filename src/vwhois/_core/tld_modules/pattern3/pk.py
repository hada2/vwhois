field_matchers = [
    # Domain
    ("domain_name", ["Domain"]),
    ("domain_status", ["Status"]),
    ("domain_creation_date", ["Creation Date"]),
    ("extra_domain_availability", ["Available"]),
    ("extra_domain_inactive", ["Inactive"]),

    # Name Server
    ("name_server", ["Name Server"]),

    # DNS
    # PKNIC hosts the zone for some registrations instead of taking a
    # delegation: those responses carry the records themselves and no
    # "Name Server" line at all.
    ("extra_dns_a_record", ["DNS A-Record"]),
    ("extra_dns_cname", ["DNS CNAME"]),

    # Registry
    ("registry_expiry_date", ["Expiry Date"]),
]
