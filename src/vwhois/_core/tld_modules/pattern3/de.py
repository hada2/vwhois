field_matchers = [
    # Domain
    ("domain_name", ["Domain"]),
    ("domain_status", ["Status"]),
    ("domain_updated_date", ["Changed"]),

    # Name Server
    ("name_server", ["Nserver"]),
    # DENIC's older form, for a domain connected by a record in DENIC's zone
    # rather than by a delegation: the capture that carries it has no Nserver
    # line at all. The value is a whole zone-file line ("hansfrey.de IN A
    # 188.40.92.90"), kept as one -- splitting it into host and address would
    # be normalisation, which belongs downstream, not in a declarative module.
    ("extra_nsentry", ["Nsentry"]),

    # DNSSEC
    ("dnssec_key", ["Dnskey"]),
]
