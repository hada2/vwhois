field_matchers = [
    # Domain
    ("domain_name",      [r"(?ims)^Domain:\s*(?:(?!\n\s*\n).)*?\bname:[ \t]*([^\s]+)"]),
    # Every status line, not the first: a domain on its way out carries
    # "expired" over "serverHold". "status:" appears in no other block.
    ("domain_status",    [r"(?im)^status:[ \t]*([^\n]+)"]),
    ("extra_domain_delete_date", [r"(?im)^delete:[ \t]*([^\n]+)"]),
    ("domain_creation_date",    [r"(?ims)^Domain:\s*(?:(?!\n\s*\n).)*?\bregistered:[ \t]*([0-9]{4}-[0-9]{2}-[0-9]{2}\s[0-9:]{8}(?:\s[+\-][0-9]{2}:[0-9]{2})?)"]),
    ("domain_updated_date",     [r"(?ims)^Domain:\s*(?:(?!\n\s*\n).)*?\bchanged:[ \t]*([0-9]{4}-[0-9]{2}-[0-9]{2}\s[0-9:]{8}(?:\s[+\-][0-9]{2}:[0-9]{2})?)"]),

    # Name Server
    ("name_server",   [r"(?im)^nserver:\s*([^\s]+)"]),
    # Every key. A zone signed with two prints two, and "dnskey:" appears
    # only under DNSSEC.
    ("dnssec_key", [r"(?im)^dnskey:[ \t]*([^\n]+)"]),

    # Registry
    ("registry_expiry_date", [r"(?ims)^Domain:\s*(?:(?!\n\s*\n).)*?\bexpire:[ \t]*([0-9]{4}-[0-9]{2}-[0-9]{2})"]),
    ("extra_registry_object_changed_date", [r"(?ims)^(?:Name servers|DNSSEC):\s*(?:(?!\n\s*\n).)*?\bchanged:\s*([^\n]+)"]),

    # Registrar
    ("registrar_name",     [r"(?ims)^Registrar:\s*(?:(?!\n\s*\n).)*?\bname:[ \t]*([^\n]+)"]),
    ("registrar_url", [r"(?ims)^Registrar:\s*(?:(?!\n\s*\n).)*?\burl:[ \t]*(https?://[^\s]+)"]),
    ("registrar_phone",[r"(?ims)^Registrar:\s*(?:(?!\n\s*\n).)*?\bphone:[ \t]*([^\n]*)"]),
    ("registrar_changed_date", [r"(?ims)^Registrar:\s*(?:(?!\n\s*\n).)*?\bchanged:[ \t]*([^\n]+)"]),

    # Registrant
    ("registrant_name",         [r"(?ims)^Registrant:\s*(?:(?!\n\s*\n).)*?\bname:[ \t]*([^\n]+)"]),
    ("registrant_id",           [r"(?ims)^Registrant:\s*(?:(?!\n\s*\n).)*?\borg id:[ \t]*([^\n]+)"]),
    ("registrant_country",      [r"(?ims)^Registrant:\s*(?:(?!\n\s*\n).)*?\bcountry:[ \t]*([A-Z]{2})"]),
    ("registrant_email",        [r"(?ims)^Registrant:\s*(?:(?!\n\s*\n).)*?\bemail:[ \t]*([^\n]+)"]),
    ("registrant_phone",        [r"(?ims)^Registrant:\s*(?:(?!\n\s*\n).)*?\bphone:[ \t]*([^\n]+)"]),
    ("registrant_changed_date", [r"(?ims)^Registrant:\s*(?:(?!\n\s*\n).)*?\bchanged:[ \t]*([^\n]+)"]),

    # Admin
    ("admin_name",             [r"(?ims)^Administrative contact:\s*(?:(?!\n\s*\n).)*?\bname:[ \t]*([^\n]+)"]),
    ("admin_email",            [r"(?ims)^Administrative contact:\s*(?:(?!\n\s*\n).)*?\bemail:[ \t]*([^\n]+)"]),
    ("admin_changed_date",     [r"(?ims)^Administrative contact:\s*(?:(?!\n\s*\n).)*?\bchanged:[ \t]*([^\n]+)"]),

    # Tech
    ("tech_name",              [r"(?ims)^Technical contact:\s*(?:(?!\n\s*\n).)*?\bname:[ \t]*([^\n]+)"]),
    ("tech_email",             [r"(?ims)^Technical contact:\s*(?:(?!\n\s*\n).)*?\bemail:[ \t]*([^\n]+)"]),
    ("tech_changed_date",      [r"(?ims)^Technical contact:\s*(?:(?!\n\s*\n).)*?\bchanged:[ \t]*([^\n]+)"]),
]
