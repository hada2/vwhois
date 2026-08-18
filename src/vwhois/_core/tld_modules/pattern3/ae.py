field_matchers = [
    # Domain
    ("domain_name", ["Domain Name"]),
    ("domain_status", ["Status"]),

    # Name Server
    ("name_server", ["Name Server"]),

    # Registrar
    ("registrar_id", ["Registrar ID"]),
    ("registrar_name", ["Registrar Name"]),

    # Registrant
    # aeDA names the holder on its own line and the person who answers for it
    # under "Contact". The two agree in three of the five captures that carry
    # both, and where they do not -- "Adnoc Human Resources and
    # Administration" against "ABUDHABI NATIONAL OIL CO ADNOC" -- each is an
    # organisation, so both are kept and identical values collapse.
    ("registrant_name", ["Registrant Contact Name"]),
    ("registrant_organization", ["Registrant", "Registrant Contact Organisation"]),
    # "Registrant ID" is the holder's trade licence, "Registrant Contact ID"
    # the registrar's handle for the contact. .au keeps them apart, the second
    # in extra_registrant_contact_id; here they share a field, because moving
    # the handle would change what registrant_id holds for all 136 captures to
    # settle what one of them prints.
    ("registrant_id", ["Registrant Contact ID", "Registrant ID"]),
    ("registrant_email", ["Registrant Contact Email"]),

    # Tech
    ("tech_id", ["Tech Contact ID"]),
    ("tech_name", ["Tech Contact Name"]),
    ("tech_organization", ["Tech Contact Organisation"]),
    ("tech_email", ["Tech Contact Email"]),

    # Eligibility
    ("eligibility_type", ["Eligibility Type"]),
    ("eligibility_name", ["Eligibility Name"]),
]
