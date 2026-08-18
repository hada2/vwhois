# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "22/10/2026 00:59:49", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^Domain Name:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?im)^Name Server:\s*([A-Za-z0-9.-]*[A-Za-z0-9-])\.?\s*$"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^Expiry Date:\s*([^\n]+)"]),

    # Registrant
    ("registrant_name", [
            r"(?ims)^Domain Owners / Registrant\s*\n(?:(?!^(?:Domain Managers|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Name:\s*([^\n]+)"
        ]),
    ("registrant_street_address", [
            r"(?ims)^Domain Owners / Registrant\s*\n(?:(?!^(?:Domain Managers|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s*\n([^\n]+)",
            r"(?ims)^Domain Owners / Registrant\s*\n(?:(?!^(?:Domain Managers|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s+([^\n]+)"
        ]),

    # Admin
    ("admin_name", [
            r"(?ims)^Administrative Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Name:\s*([^\n]+)"
        ]),
    ("admin_street_address", [
            r"(?ims)^Administrative Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s*\n([^\n]+)",
            r"(?ims)^Administrative Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s+([^\n]+)"
        ]),

    # Billing
    ("billing_name", [
            r"(?ims)^Billing Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Administrative Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Name:\s*([^\n]+)"
        ]),
    ("billing_street_address", [
            r"(?ims)^Billing Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Administrative Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s*\n([^\n]+)",
            r"(?ims)^Billing Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Administrative Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s+([^\n]+)"
        ]),

    # Tech
    ("tech_name", [
            r"(?ims)^Technical Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Administrative Contact|Billing Contact|Domain Details)\s*$).*\n)*?^Name:\s*([^\n]+)"
        ]),
    ("tech_street_address", [
            r"(?ims)^Technical Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Administrative Contact|Billing Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s*\n([^\n]+)",
            r"(?ims)^Technical Contact\s*\n(?:(?!^(?:Domain Managers|Domain Owners / Registrant|Administrative Contact|Billing Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s+([^\n]+)"
        ]),

    # Domain Manager
    ("extra_domain_manager_name", [
            r"(?ims)^Domain Managers\s*\n(?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Name:\s*([^\n]+)",
            # fire.im labels the field on a line of its own instead of before
            # a colon, the only capture in the corpus that does.
            r"(?ims)^Domain Managers\s*\n(?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$)[^\n]*\n)*?^Name[ \t]*\n([^\n]+)"
        ]),
    ("extra_domain_manager_street_address", [
            # The whole run under "Address", not its first line: fire.im's
            # manager is the registry itself and prints six.
            r"(?ims)^Domain Managers\s*\n(?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$)[^\n]*\n)*?^Address[ \t]*:?[ \t]*\n((?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$)[^\n]+\n)+)",
            r"(?ims)^Domain Managers\s*\n(?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s+([^\n]+)",
            r"(?ims)^Domain Managers\s*\n(?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*\n((?:[^\n]+\n)+?)(?=^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$|\Z)"
        ]),
]
