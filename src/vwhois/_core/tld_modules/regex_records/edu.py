field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^Domain Name:\s*([A-Z0-9.-]+)"]),
    ("domain_creation_date", [r"(?im)^Domain record activated:\s*([0-9]{2}-[A-Za-z]{3}-[0-9]{4})"]),
    ("domain_updated_date", [r"(?im)^Domain record last updated:\s*([0-9]{2}-[A-Za-z]{3}-[0-9]{4})"]),

    # Name Server
    ("name_server", [r"(?ims)^Name Servers:\s*((?:\r?\n[ \t]*\S[^\r\n]*)+)(?=\r?\n\s*Domain record activated:|$)"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^Domain expires:\s*([0-9]{2}-[A-Za-z]{3}-[0-9]{4})"]),

    # Registrant
    ("registrant_organization", [
        r"(?ims)^Registrant:\s*\n((?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)+)"
    ]),
    ("registrant_street_address", [
        r"(?ims)^Registrant:\s*\n(?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*$",
        r"(?ims)^Registrant:\s*\n(?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*[0-9-]+\s*\n\s*[A-Za-z][^\n]*$"
    ]),
    ("registrant_city", [r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*(?:\n|$)"]),
    ("registrant_city", [r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*[0-9-]+\s*\n\s*[A-Za-z][^\n]*\s*(?:\n|$)"]),
    ("registrant_state_province", [r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([A-Z]{2})\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*(?:\n|$)"]),
    ("registrant_postal_code", [r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*([0-9-]+)\s*\n\s*[A-Z]{2,}\s*(?:\n|$)"]),
    ("registrant_postal_code", [r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([0-9-]+)\s*\n\s*[A-Za-z][^\n]*\s*(?:\n|$)"]),
    ("registrant_country", [r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*([A-Z]{2,})\s*(?:\n|$)"]),
    ("registrant_country", [r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[0-9-]+\s*\n\s*([A-Za-z][^\n]*)\s*(?:\n|$)"]),

    # Admin
    ("admin_name", [r"(?ims)^Administrative Contact:\s*\n\s*([^\n]+)"]),
    ("admin_organization", [
        r"(?ims)^Administrative Contact:\s*\n\s*[^\n]+\n((?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)+)"
    ]),
    ("admin_street_address", [
        r"(?ims)^Administrative Contact:\s*\n\s*[^\n]+\n(?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?!\+?[0-9][0-9.() \-]+$)(?![A-Za-z0-9._%+-]+@)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*\n\s*\+?[0-9]",
        r"(?ims)^Administrative Contact:\s*\n\s*[^\n]+\n(?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?!\+?[0-9][0-9.() \-]+$)(?![A-Za-z0-9._%+-]+@)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*[0-9-]+\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("admin_city", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*\n\s*\+?[0-9]"]),
    ("admin_city", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*[0-9-]+\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"]),
    ("admin_state_province", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([A-Z]{2})\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*\n\s*\+?[0-9]"]),
    ("admin_postal_code", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*([0-9-]+)\s*\n\s*[A-Z]{2,}\s*\n\s*\+?[0-9]"]),
    ("admin_postal_code", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([0-9-]+)\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"]),
    ("admin_country", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*([A-Z]{2,})\s*\n\s*\+?[0-9]"]),
    ("admin_country", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[0-9-]+\s*\n\s*([A-Za-z][^\n]*)\s*\n\s*\+?[0-9]"]),
    ("admin_email", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"]),
    ("admin_phone", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*(\+?[0-9][0-9.() \-]+)\s*\n\s*[A-Za-z0-9._%+-]+@"]),

    # Tech
    ("tech_name", [r"(?ims)^Technical Contact:\s*\n\s*([^\n]+)"]),
    ("tech_organization", [
        r"(?ims)^Technical Contact:\s*\n\s*[^\n]+\n((?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)+)"
    ]),
    ("tech_street_address", [
        r"(?ims)^Technical Contact:\s*\n\s*[^\n]+\n(?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?!\+?[0-9][0-9.() \-]+$)(?![A-Za-z0-9._%+-]+@)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*\n\s*\+?[0-9]",
        r"(?ims)^Technical Contact:\s*\n\s*[^\n]+\n(?:\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*$)(?![A-Za-z .'-]+,\s*[0-9-]+\s*$)(?![A-Z]{2,}\s*$)(?!\+?[0-9][0-9.() \-]+$)(?![A-Za-z0-9._%+-]+@)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*[0-9-]+\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("tech_city", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*\n\s*\+?[0-9]"]),
    ("tech_city", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*[0-9-]+\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"]),
    ("tech_state_province", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([A-Z]{2})\s*[0-9-]+\s*\n\s*[A-Z]{2,}\s*\n\s*\+?[0-9]"]),
    ("tech_postal_code", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*([0-9-]+)\s*\n\s*[A-Z]{2,}\s*\n\s*\+?[0-9]"]),
    ("tech_postal_code", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([0-9-]+)\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"]),
    ("tech_country", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s*[0-9-]+\s*\n\s*([A-Z]{2,})\s*\n\s*\+?[0-9]"]),
    ("tech_country", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*[0-9-]+\s*\n\s*([A-Za-z][^\n]*)\s*\n\s*\+?[0-9]"]),
    ("tech_email", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"]),
    ("tech_phone", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*(\+?[0-9][0-9.() \-]+)\s*\n\s*[A-Za-z0-9._%+-]+@"]),
]
