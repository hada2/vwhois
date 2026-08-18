field_matchers = [
    # Domain
    ("domain_name", ["Domain Name"]),
    ("domain_status", ["Domain Status"]),
    ("domain_creation_date", ["Registered On"]),

    # Domain Metadata
    ("whois_referral_url", ["Referral URL"]),

    # Name Server
    ("name_server", ["Nameserver"]),

    # DNSSEC
    ("dnssec", ["DNSSEC"]),
    ("dnssec_ds_data", [
            "DS Keytag #1",
            "DS Keytag #2",
            "DS Keytag #3",
            "DS Keytag #4",
            "DS Algorithm #1",
            "DS Algorithm #2",
            "DS Algorithm #3",
            "DS Algorithm #4",
            "DS Digest Type #1",
            "DS Digest Type #2",
            "DS Digest Type #3",
            "DS Digest Type #4",
            "DS Digest #1",
            "DS Digest #2",
            "DS Digest #3",
            "DS Digest #4",
        ]),

    # Registry
    ("registry_expiry_date", ["Expires On"]),

    # Registrar
    ("registrar_name", ["Registrar"]),
]
