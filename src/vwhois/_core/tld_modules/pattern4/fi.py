# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "28.5.2009 13:11:00", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


tuple_modes = {
    "name_server_ip": "extend",
}


field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^domain\.+:\s*([^\n]+)"]),
    ("domain_status", [r"(?im)^status\.+:\s*([^\n]+)"]),
    ("domain_updated_date", [r"(?im)^modified\.+:\s*([^\n]+)"]),
    ("domain_creation_date", [r"(?im)^created\.+:\s*([^\n]+)"]),
    ("extra_domain_delete_date", [r"(?im)^removed\.+:\s*([^\n]+)"]),
    ("extra_domain_availability", [r"(?im)^available\.+:\s*([^\n]+)"]),
    ("extra_domain_transferred_date", [r"(?im)^holder transfer\.+:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?im)^nserver\.+:\s*([^\s\[]+)"]),
    ("name_server_ip", [
            r"(?im)^nserver\.+:\s*[^\n]*?\[([0-9a-fA-F:.]+)\](?:\s+\[([0-9a-fA-F:.]+)\])?",
        ]),

    # DNSSEC
    ("dnssec", [r"(?im)^DNSSEC\s*\n(?:(?!^\s*(?:Holder|Registrar|Reseller|Tech|Nameservers)\s*$)[^\n]*\n)*?\s*dnssec\.+:\s*([^\n]+)"]),
    ("dnssec_ds_data", [
            r"(?im)^((?:(?:DS Key Tag|Algorithm|Digest Type|Digest)\s+\d+\.+:\s*[^\n]*\n?)+)"
        ]),

    # Registry
    ("registry_expiry_date", [r"(?im)^expires\.+:\s*([^\n]+)"]),
    ("extra_registry_lock", [r"(?im)^RegistryLock\.+:\s*([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?im)^Registrar\s*\n(?:(?!^\s*(?:Reseller|Tech|Holder|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*registrar\.+:\s*([^\n]+)"]),
    ("registrar_url", [r"(?im)^Registrar\s*\n(?:(?!^\s*(?:Reseller|Tech|Holder|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*www\.+:\s*([^\n]+)"]),

    # Reseller
    ("reseller_name", [r"(?im)^Reseller\s*\n(?:(?!^\s*(?:Registrar|Tech|Holder|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*name\.+:\s*([^\n]+)"]),
    ("reseller_email", [r"(?im)^Reseller\s*\n(?:(?!^\s*(?:Registrar|Tech|Holder|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*email\.+:[ \t]*([^\n]+)"]),

    # Registrant
    ("registrant_name", [
        r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*name\.+:\s*([^\n]+)",
        r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*holder\.+:\s*([^\n]+)",
    ]),
    ("registrant_id", [r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*register number\.+:\s*([^\n]+)"]),
    ("registrant_street_address", [r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*address\.+:\s*([^\n]+)"]),
    ("registrant_city", [r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*city\.+:\s*([^\n]+)"]),
    ("registrant_postal_code", [r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*postal\.+:\s*([^\n]+)"]),
    ("registrant_country", [r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*country\.+:\s*([^\n]+)"]),
    ("registrant_email", [r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*holder email\.+:[ \t]*([^\n]*)"]),
    ("registrant_phone", [r"(?im)^Holder\s*\n(?:(?!^\s*(?:Registrar|Reseller|Tech|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*phone\.+:[ \t]*([^\n]*)"]),

    # Tech
    ("tech_name", [r"(?im)^Tech\s*\n(?:(?!^\s*(?:Registrar|Reseller|Holder|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*name\.+:\s*([^\n]+)"]),
    ("tech_email", [r"(?im)^Tech\s*\n(?:(?!^\s*(?:Registrar|Reseller|Holder|Nameservers|DNSSEC)\s*$)[^\n]*\n)*?\s*email\.+:[ \t]*([^\n]+)"]),
]
