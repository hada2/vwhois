field_matchers = [
    # Domain
    # "eut.aw is free" is the whole response for a name nobody holds, and the
    # registry states both the name and its availability in it -- the same
    # sentence .nl answers with, read the same way.
    ("domain_name", [
            '(?im)^\\s*Domain\\ name\\s*:\\s*([^\\r\\n]+)',
            r"(?m)^([A-Za-z0-9.-]+\.aw)\s+is free\s*$",
        ]),
    ("domain_status", [
            '(?im)^\\s*Status\\s*:\\s*([^\\r\\n]+)',
            r"(?m)^[A-Za-z0-9.-]+\.aw\s+is\s+(free)\s*$",
        ]),
    ("domain_updated_date", ['(?im)^\\s*Updated\\ Date\\s*:\\s*([^\\r\\n]+)']),
    ("domain_creation_date", ['(?im)^\\s*Creation\\ Date\\s*:\\s*([^\\r\\n]+)']),

    # Domain Metadata
    ("whois_source", ['(?im)^\\s*Record\\ maintained\\ by\\s*:\\s*([^\\r\\n]+)']),

    # Name Server
    ("name_server", ['(?im)^\\s*([a-z0-9-]+(?:\\.[a-z0-9-]+)+)(?:\\s+\\d{1,3}(?:\\.\\d{1,3}){3})?\\s*$']),
    ("name_server_ip", ['(?im)^\\s*[a-z0-9-]+(?:\\.[a-z0-9-]+)+\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})\\s*$']),

    # DNSSEC
    ("dnssec", ['(?im)^\\s*DNSSEC\\s*:\\s*([^\\r\\n]+)']),

    # Registrar
    ("registrar_name", [
            '(?im)^\\s*Registrar\\s*:\\s*([^\\r\\n]+)',
            '(?im)^\\s*Registrar\\s*:\\s*$\\n\\s*([^\\r\\n]+)',
        ]),
    ("registrar_street_address", [
            '(?ims)^\\s*Registrar\\s*:\\s*[^\\r\\n]+\\r?\\n((?:\\s*[^\\r\\n]+\\r?\\n)+?)(?=\\r?\\n\\s*[A-Za-z][A-Za-z ]*\\s*:|$)',
            '(?ims)^\\s*Registrar\\s*:\\s*\\r?\\n\\s*[^\\r\\n]+\\r?\\n((?:\\s*[^\\r\\n]+\\r?\\n)+?)(?=\\r?\\n\\s*[A-Za-z][A-Za-z ]*\\s*:|$)',
        ]),
]
