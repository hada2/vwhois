field_matchers = [
    # Domain
    ("domain_name", ["Domain Name................"]),
    ("domain_updated_date", ["Last updated"]),
    ("domain_creation_date", ["Created"]),

    # Name Server
    ("name_server_id", ["Name Server Handle........."]),

    # DNSSEC
    ("dnssec", ["DNSSEC....................."]),
    ("dnssec_ds_data", [
            "DS Key Tag     1...........",
            "DS Key Tag     2...........",
            "DS Key Tag     3...........",
            "DS Key Tag     4...........",
            "Algorithm      1...........",
            "Algorithm      2...........",
            "Algorithm      3...........",
            "Algorithm      4...........",
            "Digest         1...........",
            "Digest         2...........",
            "Digest         3...........",
            "Digest         4...........",
            "Digest Type    1...........",
            "Digest Type    2...........",
            "Digest Type    3...........",
            "Digest Type    4...........",
        ]),
    ("dnssec_key", [
            "Key Flags      1...........",
            "Key Flags      2...........",
            "Key Flags      3...........",
            "Key Flags      4...........",
            "Key Protocol   1...........",
            "Key Protocol   2...........",
            "Key Protocol   3...........",
            "Key Protocol   4...........",
            "Key Algorithm  1...........",
            "Key Algorithm  2...........",
            "Key Algorithm  3...........",
            "Key Algorithm  4...........",
            "Key Public     1...........",
            "Key Public     2...........",
            "Key Public     3...........",
            "Key Public     4...........",
        ]),

    # Registrar
    ("registrar_id", ["Registrar Handle..........."]),

    # Registrant
    ("registrant_id", ["NORID Handle..............."]),

    # Tech
    ("tech_id", ["Tech-c Handle.............."]),

    # IDN
    # Norid prints the name twice for an IDN registration, Unicode above ACE.
    # "Domain Name" is the Unicode one and stays domain_name -- it is also the
    # only line the other 152 captures have, where the name is plain ASCII.
    ("idn_name_ace", ["ACE Domain Name............"]),
]
