field_matchers = [
    # Domain
    ("domain_name", [r"Domain Name:\s*([^\s]+)"]),
    ("domain_status", [r"Status:\s*([^\n]+)"]),
    ("domain_creation_date", [r"(?i)Registration date:\s*([0-9]{2}/[0-9]{2}/[0-9]{4})"]),

    # Name Servers
    ("name_server", [r"DNS Servers?:\s*((?:\r?\n[ \t]*\S[^\r\n]*)+)(?=\r?\n\s*\r?\n|$)"]),

    # Registrar
    ("registrar_email", [r"(?im)^Abuse Contact Email:\s*([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?m)^Owner:\s*\n\s*([^\n]+)"]),
    ("registrant_organization", [r"(?im)^Owner:\s*\n\s*([^\n]*\b(?:s\.?r\.?l\.?|s\.?p\.?a\.?|spa|ltd|llc|inc|gmbh|sas|sa|bv|doo|d\.o\.o\.|company|societa|studio|associazione|fondazione)\b[^\n]*)"]),
    ("registrant_street_address", [r"(?ms)^Owner:\s*\n\s*[^\n]+\n\s*(?!Technical Contact:|DNS Servers?:|Abuse Contact Email:)([^\n]+)"]),
    ("registrant_postal_code", [r"(?ms)^Owner:\s*\n\s*[^\n]+\n\s*(?!Technical Contact:|DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*([0-9A-Za-z]{3,10})(?=\s+[^\n]+)"]),
    ("registrant_city", [r"(?ms)^Owner:\s*\n\s*[^\n]+\n\s*(?!Technical Contact:|DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*[0-9A-Za-z]{3,10}\s+([^\n,]+)"]),
    ("registrant_state_province", [r"(?ms)^Owner:\s*\n\s*[^\n]+\n\s*(?!Technical Contact:|DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*[0-9A-Za-z]{3,10}\s+[^\n,]+,\s*([A-Z]{2})"]),
    ("registrant_country", [r"(?ms)^Owner:\s*\n\s*[^\n]+\n\s*(?!Technical Contact:|DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*[0-9A-Za-z]{3,10}\s+[^\n]+\n\s*([A-Z]{2})\s*(?=\n(?:Phone:|Fax:|Email:|Technical Contact:|DNS Servers?:|Abuse Contact Email:|$))"]),
    ("registrant_phone", [r"(?ms)^Owner:\s*\n(?:(?!^Technical Contact:|^DNS Servers?:|^Abuse Contact Email:).*\n)*?^\s*Phone:\s*([^\n]+)$"]),
    ("registrant_fax", [r"(?ms)^Owner:\s*\n(?:(?!^Technical Contact:|^DNS Servers?:|^Abuse Contact Email:).*\n)*?^\s*Fax:\s*([^\n]+)$"]),
    ("registrant_email", [r"(?ms)^Owner:\s*\n(?:(?!^Technical Contact:|^DNS Servers?:|^Abuse Contact Email:).*\n)*?^\s*Email:\s*([^\n]+)$"]),

    # Tech
    ("tech_name", [r"(?m)^Technical Contact:\s*\n\s*([^\n]+)"]),
    ("tech_organization", [r"(?im)^Technical Contact:\s*\n\s*([^\n]*\b(?:s\.?r\.?l\.?|s\.?p\.?a\.?|spa|ltd|llc|inc|gmbh|sas|sa|bv|doo|d\.o\.o\.|company|societa|studio|associazione|fondazione)\b[^\n]*)"]),
    ("tech_street_address", [r"(?ms)^Technical Contact:\s*\n\s*[^\n]+\n\s*(?!DNS Servers?:|Abuse Contact Email:)([^\n]+)"]),
    ("tech_postal_code", [r"(?ms)^Technical Contact:\s*\n\s*[^\n]+\n\s*(?!DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*([0-9A-Za-z]{3,10})(?=\s+[^\n]+)"]),
    ("tech_city", [r"(?ms)^Technical Contact:\s*\n\s*[^\n]+\n\s*(?!DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*[0-9A-Za-z]{3,10}\s+([^\n,]+)"]),
    ("tech_state_province", [r"(?ms)^Technical Contact:\s*\n\s*[^\n]+\n\s*(?!DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*[0-9A-Za-z]{3,10}\s+[^\n,]+,\s*([A-Z]{2})"]),
    ("tech_country", [r"(?ms)^Technical Contact:\s*\n\s*[^\n]+\n\s*(?!DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*[0-9A-Za-z]{3,10}\s+[^\n]+\n\s*([A-Z]{2})\s*$", r"(?ms)^Technical Contact:\s*\n\s*[^\n]+\n\s*(?!DNS Servers?:|Abuse Contact Email:)[^\n]+\n\s*[0-9A-Za-z]{3,10}\s+[^\n]+\n\s*([A-Z]{2})\s*\n\s*\*\* REDACTED FOR PRIVACY \*\*"]),
    ("tech_phone", [r"(?ms)^Technical Contact:\s*\n(?:(?!^DNS Servers?:|^Abuse Contact Email:).*\n)*?^\s*Phone:\s*([^\n]+)$"]),
    ("tech_fax", [r"(?ms)^Technical Contact:\s*\n(?:(?!^DNS Servers?:|^Abuse Contact Email:).*\n)*?^\s*Fax:\s*([^\n]+)$"]),
    ("tech_email", [r"(?ms)^Technical Contact:\s*\n(?:(?!^DNS Servers?:|^Abuse Contact Email:).*\n)*?^\s*Email:\s*([^\n]+)$"]),
]
