# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "20.04.2018 11:59:18", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^Domain name:\s*([^\n]+)"]),
    ("domain_status", [r"(?im)^Domain status:\s*([^\n]+)"]),
    ("domain_updated_date", [r"(?im)^Modification date:\s*([^\n]+)"]),
    ("domain_creation_date", [r"(?im)^Registration date:\s*([^\n]+)"]),
    ("extra_domain_confirmed_date", [r"(?im)^Confirmed:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?im)^DNS:\s*([A-Za-z0-9.-]+)\s*(?:-|$)"]),
    ("name_server_ip", [r"(?im)^DNS:\s*[A-Za-z0-9.-]+\s*-\s*([0-9A-Fa-f:.]+)\s*$"]),

    # DNSSEC
    ("dnssec", [r"(?im)^DNSSEC signed:\s*([^\n]+)"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^Expiration date:\s*([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?im)^Registrar:\s*([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?im)^Registrant:\s*([^\n]+)"]),
    ("registrant_id", [r"(?im)^Registrant:\s*[^\n]+\n(?:(?!^(?:Administrative contact:|Technical contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^ID Number:[ \t]*([^- \t\n][^\n]*)"]),
    ("registrant_street_address", [r"(?im)^Registrant:\s*[^\n]+\n(?:(?!^(?:Administrative contact:|Technical contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Address:[ \t]*([^\n]+)"]),
    ("registrant_postal_code", [r"(?im)^Registrant:\s*[^\n]+\n(?:(?!^(?:Administrative contact:|Technical contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Postal Code:[ \t]*([^- \t\n][^\n]*)"]),
    ("extra_registrant_tax_id", [r"(?im)^Registrant:\s*[^\n]+\n(?:(?!^(?:Administrative contact:|Technical contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Tax ID:[ \t]*([^- \t\n][^\n]*)"]),

    # Admin
    ("admin_id", [r"(?im)^Administrative contact:\s*[^\n]+\n(?:(?!^(?:Registrant:|Technical contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^ID Number:[ \t]*([^- \t\n][^\n]*)"]),
    ("admin_name", [r"(?im)^Administrative contact:\s*([^\n]+)"]),
    ("admin_street_address", [r"(?im)^Administrative contact:\s*[^\n]+\n(?:(?!^(?:Registrant:|Technical contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Address:[ \t]*([^\n]+)"]),
    ("admin_postal_code", [r"(?im)^Administrative contact:\s*[^\n]+\n(?:(?!^(?:Registrant:|Technical contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Postal Code:[ \t]*([^- \t\n][^\n]*)"]),
    ("extra_admin_tax_id", [r"(?im)^Administrative contact:\s*[^\n]+\n(?:(?!^(?:Registrant:|Technical contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Tax ID:[ \t]*([^- \t\n][^\n]*)"]),

    # Tech
    ("tech_id", [r"(?im)^Technical contact:\s*[^\n]+\n(?:(?!^(?:Registrant:|Administrative contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^ID Number:[ \t]*([^- \t\n][^\n]*)"]),
    ("tech_name", [r"(?im)^Technical contact:\s*([^\n]+)"]),
    ("tech_street_address", [r"(?im)^Technical contact:\s*[^\n]+\n(?:(?!^(?:Registrant:|Administrative contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Address:[ \t]*([^\n]+)"]),
    ("tech_postal_code", [r"(?im)^Technical contact:\s*[^\n]+\n(?:(?!^(?:Registrant:|Administrative contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Postal Code:[ \t]*([^- \t\n][^\n]*)"]),
    ("extra_tech_tax_id", [r"(?im)^Technical contact:\s*[^\n]+\n(?:(?!^(?:Registrant:|Administrative contact:|DNS:|DNSSEC signed:|Whois Timestamp:)).*\n)*?^Tax ID:[ \t]*([^- \t\n][^\n]*)"]),
]
