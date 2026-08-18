"""edu: EDUCAUSE prints one postal address shape, not two.

The module used to carry a US expression and a non-US one for every address
field -- "City, ST 12345" over "UNITED STATES", and "City, 12345" over a
country in mixed case -- and a registrant outside those two shapes fell
through both. .edu is chartered for US institutions but not restricted to
them: srcc.edu writes "New Delhi, DELHI 110007", where the state is five
letters rather than two; ubi.edu "Brussels, B-1000", where the postal code
starts with one; hkac.edu "New Territories, New Territories 852".

One expression covers all four. The city is what precedes the comma, the
postal code is the last piece and carries a digit, and anything between them
is the state -- of any length, in any case. Checked against every address in
the corpus: 219 blocks, all matched.

Three records change rather than fill in, and in each the old value was the
wrong line. ubi.edu's registrant reported "Avenue Louise" as its city and
"Brussels, B-1050" as its country, because the only shape that matched ran a
line late. hkac.edu's reported "Sai Kung" -- the end of "1111 Clearwater Bay
Road, Sai Kung", which is the street.
"""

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
        r"(?ims)^Registrant:\s*\n((?:\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)(?![^\n]*\d)[^\n]+\n)+)"
    ]),
    ("registrant_street_address", [
        r"(?ims)^Registrant:\s*\n(?:\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*(?:\n|$)"
    ]),
    ("registrant_city", [
        r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*(?:\n|$)"
    ]),
    ("registrant_state_province", [
        r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([A-Za-z][A-Za-z .'-]*)\s+[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*(?:\n|$)"
    ]),
    ("registrant_postal_code", [
        r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?([0-9A-Za-z-]*[0-9][0-9A-Za-z-]*)\s*\n\s*[A-Za-z][^\n]*\s*(?:\n|$)"
    ]),
    ("registrant_country", [
        r"(?ims)^Registrant:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*([A-Za-z][^\n]*)\s*(?:\n|$)"
    ]),

    # Admin
    ("admin_name", [r"(?ims)^Administrative Contact:\s*\n\s*([^\n]+)"]),
    ("admin_organization", [
        r"(?ims)^Administrative Contact:\s*\n\s*[^\n]+\n((?:\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)(?![^\n]*\d)[^\n]+\n)+)"
    ]),
    ("admin_street_address", [
        r"(?ims)^Administrative Contact:\s*\n\s*[^\n]+\n(?:\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)(?!\+?[0-9][0-9.() \-]+$)(?![A-Za-z0-9._%+-]+@)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("admin_city", [
        r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("admin_state_province", [
        r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([A-Za-z][A-Za-z .'-]*)\s+[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("admin_postal_code", [
        r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?([0-9A-Za-z-]*[0-9][0-9A-Za-z-]*)\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("admin_country", [
        r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*([A-Za-z][^\n]*)\s*\n\s*\+?[0-9]"
    ]),
    ("admin_email", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"]),
    ("admin_phone", [r"(?ims)^Administrative Contact:\s*(?:[\s\S]*?)\n\s*(\+?[0-9][0-9.() \-]+)\s*\n\s*[A-Za-z0-9._%+-]+@"]),

    # Tech
    ("tech_name", [r"(?ims)^Technical Contact:\s*\n\s*([^\n]+)"]),
    ("tech_organization", [
        r"(?ims)^Technical Contact:\s*\n\s*[^\n]+\n((?:\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)(?![^\n]*\d)[^\n]+\n)+)"
    ]),
    ("tech_street_address", [
        r"(?ims)^Technical Contact:\s*\n\s*[^\n]+\n(?:\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)(?![^\n]*\d)[^\n]+\n)*(\s*[^\n]*\d[^\n]*(?:\n\s*(?![A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*$)(?!\+?[0-9][0-9.() \-]+$)(?![A-Za-z0-9._%+-]+@)[^\n]+)?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("tech_city", [
        r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z .'-]+),\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("tech_state_province", [
        r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*([A-Za-z][A-Za-z .'-]*)\s+[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("tech_postal_code", [
        r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?([0-9A-Za-z-]*[0-9][0-9A-Za-z-]*)\s*\n\s*[A-Za-z][^\n]*\s*\n\s*\+?[0-9]"
    ]),
    ("tech_country", [
        r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*[A-Za-z .'-]+,\s*(?:[A-Za-z][A-Za-z .'-]*\s+)?[0-9A-Za-z-]*[0-9][0-9A-Za-z-]*\s*\n\s*([A-Za-z][^\n]*)\s*\n\s*\+?[0-9]"
    ]),
    ("tech_email", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"]),
    ("tech_phone", [r"(?ims)^Technical Contact:\s*(?:[\s\S]*?)\n\s*(\+?[0-9][0-9.() \-]+)\s*\n\s*[A-Za-z0-9._%+-]+@"]),
]
