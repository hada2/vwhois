# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "17.06.2020", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^domain\.+:\s*([^\n]+)"]),
    ("domain_status", [r"(?im)^status\.+:\s*([^\n]+)"]),
    ("domain_updated_date", [r"(?im)^modified\.+:\s*([^\n]+)"]),
    ("domain_creation_date", [r"(?im)^created\.+:\s*([^\n]+)"]),
    ("extra_domain_availability", [r"(?im)^available\.+:\s*([^\n]+)"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^expires\.+:\s*([^\n]+)"]),
    ("extra_registry_lock", [r"(?im)^RegistryLock\.+:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?im)^nserver\.+:\s*([^\s]+)"]),

    # Registrar
    ("registrar_name", [
            r"(?ims)^Registrar\s*\n\s*registrar\.+:\s*([^\n]+)"
        ]),
    ("registrar_url", [
            r"(?ims)^Registrar\s*\n(?:.*\n)*?\s*www\.+:\s*([^\n]+)"
        ]),

    # Registrant
    ("registrant_name", [
            r"(?ims)^Holder\s*\n\s*name\.+:\s*([^\n]+)"
        ]),
    ("registrant_id", [
            r"(?ims)^Holder\s*\n(?:(?!^\s*(?:Registrar|Nameservers)\s*$).*\n)*?\s*register number\.+:\s*([^\n]+)"
        ]),
    ("registrant_street_address", [
            r"(?ims)^Holder\s*\n(?:(?!^\s*(?:Registrar|Nameservers)\s*$).*\n)*?\s*address\.+:\s*([^\n]+)\n\s*address\.+:\s*[^\n]+\n\s*address\.+:\s*[^\n]+"
        ]),
    ("registrant_city", [
            r"(?ims)^Holder\s*\n(?:(?!^\s*(?:Registrar|Nameservers)\s*$).*\n)*?\s*address\.+:\s*[^\n]+\n\s*address\.+:\s*[^\n]+\n\s*address\.+:\s*([^\n]+)"
        ]),
    ("registrant_postal_code", [
            r"(?ims)^Holder\s*\n(?:(?!^\s*(?:Registrar|Nameservers)\s*$).*\n)*?\s*address\.+:\s*[^\n]+\n\s*address\.+:\s*([^\n]+)\n\s*address\.+:\s*[^\n]+"
        ]),
    ("registrant_country", [
            r"(?im)^country\.+:\s*([^\n]+)"
        ]),
    ("registrant_email", [
            r"(?im)^holder email\.+:\s*([^\n]+)"
        ]),
    ("registrant_phone", [
            r"(?im)^phone\.+:\s*([^\n]+)"
        ]),
]
