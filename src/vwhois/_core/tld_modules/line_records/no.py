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

    # Registrar
    ("registrar_id", ["Registrar Handle..........."]),

    # Registrant
    ("registrant_id", ["NORID Handle..............."]),

    # Tech
    ("tech_id", ["Tech-c Handle.............."]),
]
