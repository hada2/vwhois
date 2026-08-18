field_matchers = [
    # Domain
    ("domain_id", [r"Domain ID:\s*([^\n]+)"]),
    ("domain_name", [r"Nom de domaine:\s*([^\s]+)"]),
    ("domain_creation_date", [r"Date de création:\s*([0-9T:\-\.Z]+)"]),
    ("domain_updated_date", [r"(?ms)^Domain ID:.*?^Dernière modification:\s*([0-9T:\-\.Z]+)"]),
    ("domain_status", [r"Statut:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?m)^Serveur de noms:\s*([^\s]+)\s*$"]),

    # DNSSEC
    ("dnssec", [r"DNSSEC:\s*([^\n]+)"]),

    # Registry
    ("registry_expiry_date", [r"Date d'expiration:\s*([0-9T:\-\.Z]+)"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*([^\n]+)"]),

    # Registrant
    ("registrant_id", [r"(?ms)^\[HOLDER\]\s*$\n^ID Contact:\s*([^\n]+)\s*$"]),
    ("registrant_contact_status", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){1}^Type:\s*([^\n]+)\s*$"]),
    ("registrant_name", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){1}^Type:\s*Personne Physique\s*$\n^Nom:\s*([^\n]+)\s*$"]),
    ("registrant_organization", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){1}^Type:\s*Organisation\s*$\n^Nom:\s*([^\n]+)\s*$"]),
    ("registrant_street_address", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){3}^Adresse:\s*([^\n]+)\s*$"]),
    ("registrant_postal_code", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){4}^Code postal:\s*([^\n]+)\s*$"]),
    ("registrant_city", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){5}^Ville:\s*([^\n]+)\s*$"]),
    ("registrant_country", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){6}^Pays:\s*([^\n]+)\s*$"]),
    ("registrant_phone", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){7}^Téléphone:\s*([^\n]+)\s*$"]),
    ("registrant_fax", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){8}^Fax:\s*([^\n]+)\s*$"]),
    ("registrant_email", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){8}(?:^Fax:\s*[^\n]+\s*$\n)?^Courriel:\s*([^\n]+)\s*$"]),
    ("registrant_updated_date", [r"(?ms)^\[HOLDER\]\s*$\n(?:^[^\n]*\n){8}(?:^Fax:\s*[^\n]+\s*$\n)?^Courriel:\s*[^\n]+\s*$\n^Dernière modification:\s*([0-9T:\-\.Z]+)\s*$"]),

    # Admin
    ("admin_id", [r"(?ms)^\[ADMIN_C\]\s*$\n^ID Contact:\s*([^\n]+)\s*$"]),
    ("admin_contact_status", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){1}^Type:\s*([^\n]+)\s*$"]),
    ("admin_name", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){2}^Nom:\s*([^\n]+)\s*$"]),
    ("admin_street_address", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){3}^Adresse:\s*([^\n]+)\s*$"]),
    ("admin_postal_code", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){4}^Code postal:\s*([^\n]+)\s*$"]),
    ("admin_city", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){5}^Ville:\s*([^\n]+)\s*$"]),
    ("admin_country", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){6}^Pays:\s*([^\n]+)\s*$"]),
    ("admin_phone", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){7}^Téléphone:\s*([^\n]+)\s*$"]),
    ("admin_fax", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){8}^Fax:\s*([^\n]+)\s*$"]),
    ("admin_email", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){8}(?:^Fax:\s*[^\n]+\s*$\n)?^Courriel:\s*([^\n]+)\s*$"]),
    ("admin_updated_date", [r"(?ms)^\[ADMIN_C\]\s*$\n(?:^[^\n]*\n){8}(?:^Fax:\s*[^\n]+\s*$\n)?^Courriel:\s*[^\n]+\s*$\n^Dernière modification:\s*([0-9T:\-\.Z]+)\s*$"]),

    # Billing
    ("billing_id", [r"(?ms)^\[BILLING_C\]\s*$\n^ID Contact:\s*([^\n]+)\s*$"]),
    ("billing_contact_status", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){1}^Type:\s*([^\n]+)\s*$"]),
    ("billing_name", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){2}^Nom:\s*([^\n]+)\s*$"]),
    ("billing_street_address", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){3}^Adresse:\s*([^\n]+)\s*$"]),
    ("billing_postal_code", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){4}^Code postal:\s*([^\n]+)\s*$"]),
    ("billing_city", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){5}^Ville:\s*([^\n]+)\s*$"]),
    ("billing_country", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){6}^Pays:\s*([^\n]+)\s*$"]),
    ("billing_phone", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){7}^Téléphone:\s*([^\n]+)\s*$"]),
    ("billing_fax", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){8}^Fax:\s*([^\n]+)\s*$"]),
    ("billing_email", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){8}(?:^Fax:\s*[^\n]+\s*$\n)?^Courriel:\s*([^\n]+)\s*$"]),
    ("billing_updated_date", [r"(?ms)^\[BILLING_C\]\s*$\n(?:^[^\n]*\n){8}(?:^Fax:\s*[^\n]+\s*$\n)?^Courriel:\s*[^\n]+\s*$\n^Dernière modification:\s*([0-9T:\-\.Z]+)\s*$"]),

    # Tech
    ("tech_id", [r"(?ms)^\[TECH_C\]\s*$\n^ID Contact:\s*([^\n]+)\s*$"]),
    ("tech_contact_status", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){1}^Type:\s*([^\n]+)\s*$"]),
    ("tech_name", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){2}^Nom:\s*([^\n]+)\s*$"]),
    ("tech_street_address", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){3}^Adresse:\s*([^\n]+)\s*$"]),
    ("tech_postal_code", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){4}^Code postal:\s*([^\n]+)\s*$"]),
    ("tech_city", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){5}^Ville:\s*([^\n]+)\s*$"]),
    ("tech_country", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){6}^Pays:\s*([^\n]+)\s*$"]),
    ("tech_phone", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){7}^Téléphone:\s*([^\n]+)\s*$"]),
    ("tech_fax", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){8}^Fax:\s*([^\n]+)\s*$"]),
    ("tech_email", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){8}(?:^Fax:\s*[^\n]+\s*$\n)?^Courriel:\s*([^\n]+)\s*$"]),
    ("tech_updated_date", [r"(?ms)^\[TECH_C\]\s*$\n(?:^[^\n]*\n){8}(?:^Fax:\s*[^\n]+\s*$\n)?^Courriel:\s*[^\n]+\s*$\n^Dernière modification:\s*([0-9T:\-\.Z]+)\s*$"]),
]
