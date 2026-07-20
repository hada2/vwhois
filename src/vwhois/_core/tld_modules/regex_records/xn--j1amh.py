field_matchers = [
    # Domain
    ("idn_name_ace", [r"(?mi)^\s*Domain Name \(PUNYCODE\):\s*([^\r\n]+)"]),
    ("domain_name", [r"(?mi)^\s*Domain name \(UTF8\):\s*([^\r\n]+)"]),
    ("domain_id", [r"(?mi)^\s*Registry Domain ID:\s*([^\r\n]+)"]),
    ("domain_updated_date", [r"(?mi)^\s*Updated Date:\s*([^\r\n]+)"]),
    ("domain_creation_date", [r"(?mi)^\s*Creation Date:\s*([^\r\n]+)"]),
    ("domain_status", [r"(?mi)^\s*Registry Status:\s*([^\r\n]+)"]),

    # Name Server
    ("name_server", [
        r"(?ms)^\s*Domain servers in listed order:\s*\n((?:\s*(?!URL of the ICANN WHOIS Data Problem Reporting System:|>>> Last update of WHOIS database:)\S[^\r\n]*\n)+)(?=\n\s*\n|^\s*URL of the ICANN WHOIS Data Problem Reporting System:|^\s*>>> Last update of WHOIS database:|\Z)"
    ]),

    # Registry
    ("registry_expiry_date", [r"(?mi)^\s*Expiration Date:\s*([^\r\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?mi)^\s*Registrar:\s*([^\r\n]+)"]),
    ("registrar_url", [r"(?mi)^\s*Registrar URL:\s*([^\r\n]+)"]),
    ("registrar_id", [r"(?mi)^\s*Registrar ID:\s*([^\r\n]+)"]),
    ("registrar_email", [r"(?mi)^\s*Registrar Abuse Contact Email:\s*([^\r\n]+)"]),
    ("registrar_phone", [r"(?mi)^\s*Registrar Abuse Contact Phone:\s*([^\r\n]+)"]),

    # Registrant
    ("registrant_id", [r"(?mi)^\s*Registry Registrant ID:\s*([^\r\n]+)"]),
    ("registrant_name", [
        r"(?mi)^\s*Registrant Name:\s*([^\r\n]+)",
        r"(?mi)^\s*Registrant Name \(Organization\):\s*([^\r\n]+)",
    ]),
    ("registrant_organization", [r"(?mi)^\s*Registrant Organization:\s*([^\r\n]+)"]),
    ("registrant_street_address", [r"(?mi)^\s*Registrant Street:\s*([^\r\n]+)"]),
    ("registrant_city", [r"(?mi)^\s*Registrant City:\s*([^\r\n]+)"]),
    ("registrant_postal_code", [r"(?mi)^\s*Registrant Postal Code:\s*([^\r\n]+)"]),
    ("registrant_country", [r"(?mi)^\s*Registrant Country:\s*([^\r\n]+)"]),
    ("registrant_phone", [r"(?mi)^\s*Registrant Phone:\s*([^\r\n]+)"]),
    ("registrant_phone_ext", [r"(?mi)^\s*Registrant Phone Ext:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("registrant_fax", [r"(?mi)^\s*Registrant Fax:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("registrant_fax_ext", [r"(?mi)^\s*Registrant Fax Ext:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("registrant_email", [r"(?mi)^\s*Registrant Email:\s*([^\r\n]+)"]),

    # Admin
    ("admin_id", [r"(?mi)^\s*Registry Admin ID:\s*([^\r\n]+)"]),
    ("admin_name", [r"(?mi)^\s*Admin Name:\s*([^\r\n]+)"]),
    ("admin_organization", [r"(?mi)^\s*Admin Organization:\s*([^\r\n]+)"]),
    ("admin_street_address", [r"(?mi)^\s*Admin Street:\s*([^\r\n]+)"]),
    ("admin_city", [r"(?mi)^\s*Admin City:\s*([^\r\n]+)"]),
    ("admin_postal_code", [r"(?mi)^\s*Admin Postal Code:\s*([^\r\n]+)"]),
    ("admin_country", [r"(?mi)^\s*Admin Country:\s*([^\r\n]+)"]),
    ("admin_phone", [r"(?mi)^\s*Admin Phone:\s*([^\r\n]+)"]),
    ("admin_phone_ext", [r"(?mi)^\s*Admin Phone Ext:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("admin_fax", [r"(?mi)^\s*Admin Fax:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("admin_fax_ext", [r"(?mi)^\s*Admin Fax Ext:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("admin_email", [r"(?mi)^\s*Admin Email:\s*([^\r\n]+)"]),

    # Tech
    ("tech_id", [r"(?mi)^\s*Registry Tech ID:\s*([^\r\n]+)"]),
    ("tech_name", [r"(?mi)^\s*Tech Name:\s*([^\r\n]+)"]),
    ("tech_organization", [r"(?mi)^\s*Tech Organization:\s*([^\r\n]+)"]),
    ("tech_street_address", [r"(?mi)^\s*Tech Street:\s*([^\r\n]+)"]),
    ("tech_city", [r"(?mi)^\s*Tech City:\s*([^\r\n]+)"]),
    ("tech_postal_code", [r"(?mi)^\s*Tech Postal Code:\s*([^\r\n]+)"]),
    ("tech_country", [r"(?mi)^\s*Tech Country:\s*([^\r\n]+)"]),
    ("tech_phone", [r"(?mi)^\s*Tech Phone:\s*([^\r\n]+)"]),
    ("tech_phone_ext", [r"(?mi)^\s*Tech Phone Ext:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("tech_fax", [r"(?mi)^\s*Tech Fax:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("tech_fax_ext", [r"(?mi)^\s*Tech Fax Ext:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("tech_email", [r"(?mi)^\s*Tech Email:\s*([^\r\n]+)"]),

    # Billing
    ("billing_id", [r"(?mi)^\s*Registry Billing ID:\s*([^\r\n]+)"]),
    ("billing_name", [r"(?mi)^\s*Billing Name:\s*([^\r\n]+)"]),
    ("billing_organization", [r"(?mi)^\s*Billing Organization:\s*([^\r\n]+)"]),
    ("billing_street_address", [r"(?mi)^\s*Billing Street:\s*([^\r\n]+)"]),
    ("billing_city", [r"(?mi)^\s*Billing City:\s*([^\r\n]+)"]),
    ("billing_postal_code", [r"(?mi)^\s*Billing Postal Code:\s*([^\r\n]+)"]),
    ("billing_country", [r"(?mi)^\s*Billing Country:\s*([^\r\n]+)"]),
    ("billing_phone", [r"(?mi)^\s*Billing Phone:\s*([^\r\n]+)"]),
    ("billing_phone_ext", [r"(?mi)^\s*Billing Phone Ext:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("billing_fax", [r"(?mi)^\s*Billing Fax:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("billing_fax_ext", [r"(?mi)^\s*Billing Fax Ext:[ \t]*([^\r\n]*\S[^\r\n]*)"]),
    ("billing_email", [r"(?mi)^\s*Billing Email:\s*([^\r\n]+)"]),
]
