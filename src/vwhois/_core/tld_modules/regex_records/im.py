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
    ("domain_manager_name", [
            r"(?ims)^Domain Managers\s*\n(?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Name:\s*([^\n]+)"
        ]),
    ("domain_manager_street_address", [
            r"(?ims)^Domain Managers\s*\n(?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s*\n([^\n]+)",
            r"(?ims)^Domain Managers\s*\n(?:(?!^(?:Domain Owners / Registrant|Administrative Contact|Billing Contact|Technical Contact|Domain Details)\s*$).*\n)*?^Address\s*:?\s+([^\n]+)"
        ]),
]
