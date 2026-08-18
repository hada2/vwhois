field_matchers = [
    # Domain
    ("domain_name", [r"Domain name:\s*([^\s]+)", r"(?m)^([A-Za-z0-9.-]+\.nl)\s+is free\s*$"]),
    ("domain_status", [r"Status:\s*([^\n]+)", r"(?m)^[A-Za-z0-9.-]+\.nl\s+is\s+(free)\s*$"]),
    ("domain_creation_date", [r"Creation Date:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})"]),
    ("domain_updated_date", [r"Updated Date:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})"]),
    ("extra_domain_free_date", [r"Date out of quarantine:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"Domain nameservers:\s*((?:\r?\n[ \t]*\S[^\r\n]*)+)(?=\r?\n\s*\r?\n|Creation Date:|Updated Date:|Record maintained by:|$)"]),

    # DNSSEC
    ("dnssec", [r"DNSSEC:\s*([^\n]+)"]),

    # Registrar
    #
    # Counted from the end of the block, not from the heading. SIDN prints the
    # registrar's postal address under it and the address is four lines on 141
    # captures and five on one -- E-nom's, which carries two street lines --
    # so counting down from "Registrar:" put Kirkland in the postal code and
    # "WA 98004 Bellevue" in the country. The country is the last line of the
    # block whatever its length, and the city line the one above it.
    #
    # "Last registrar:" is the same block on a name in quarantine, which is
    # when SIDN stops calling the registrar current.
    ("registrar_name", [r"(?:Last registrar|Registrar):[ \t]*\n[ \t]*([^\n]+)"]),
    (
        "registrar_street_address",
        [r"(?:Last registrar|Registrar):[ \t]*\n[ \t]*[^\n]+\n((?:[ \t]*[^\n]+\n)*?)[ \t]*[^\n]+\n[ \t]*[^\n]+\n(?=\s*\n)"],
    ),
    (
        "registrar_postal_code",
        [r"(?:Last registrar|Registrar):[ \t]*\n(?:[ \t]*[^\n]+\n)*?[ \t]*([0-9A-Za-z]{2,})\b[^\n]*\n[ \t]*[^\n]+\n(?=\s*\n)"],
    ),
    (
        "registrar_city",
        [r"(?:Last registrar|Registrar):[ \t]*\n(?:[ \t]*[^\n]+\n)*?[ \t]*[0-9A-Za-z]{2,}\s+([^\n]+)\n[ \t]*[^\n]+\n(?=\s*\n)"],
    ),
    ("registrar_country", [r"(?:Last registrar|Registrar):[ \t]*\n(?:[ \t]*[^\n]+\n)*?[ \t]*([^\n]+)\n(?=\s*\n)"]),
    ("registrar_phone", [r"Abuse Contact:\s*\n\s*([+0-9][0-9+().\-\s]+)", r"Abuse Contact:\s*([+0-9][0-9+().\-\s]+)"]),
    ("registrar_email", [r"Abuse Contact:\s*\n\s*(?:[+0-9][0-9+().\-\s]+\n\s*)?([A-Za-z0-9._%+-]+@[^\s]+)", r"Abuse Contact:\s*([A-Za-z0-9._%+-]+@[^\s]+)"]),

    # Reseller
    #
    # The same block as the registrar's, under its own heading, and read the
    # same way. One expression over the whole block put the street, the postal
    # code and the country into reseller_name -- four values in a name field,
    # on all 49 captures that name a reseller.
    ("reseller_name", [r"Reseller:[ \t]*\n[ \t]*([^\n]+)"]),
    (
        "reseller_street_address",
        [r"Reseller:[ \t]*\n[ \t]*[^\n]+\n((?:[ \t]*[^\n]+\n)*?)[ \t]*[^\n]+\n[ \t]*[^\n]+\n(?=\s*\n)"],
    ),
    (
        "reseller_postal_code",
        [r"Reseller:[ \t]*\n(?:[ \t]*[^\n]+\n)*?[ \t]*([0-9A-Za-z]{2,})\b[^\n]*\n[ \t]*[^\n]+\n(?=\s*\n)"],
    ),
    (
        "reseller_city",
        [r"Reseller:[ \t]*\n(?:[ \t]*[^\n]+\n)*?[ \t]*[0-9A-Za-z]{2,}\s+([^\n]+)\n[ \t]*[^\n]+\n(?=\s*\n)"],
    ),
    ("reseller_country", [r"Reseller:[ \t]*\n(?:[ \t]*[^\n]+\n)*?[ \t]*([^\n]+)\n(?=\s*\n)"]),

    # Others
    ("whois_source", [r"Record maintained by:\s*([^\n]+)"]),
]
