field_matchers = [
    # Domain
    ("domain_name", [r"DOMAIN NAME:\s*([^\s]+)"]),
    ("domain_creation_date", [r"(?im)^\s*created:\s*([0-9]{4}\.[0-9]{2}\.[0-9]{2}\s*[0-9:]+)"]),
    ("domain_updated_date", [r"(?im)^\s*last modified:\s*([0-9]{4}\.[0-9]{2}\.[0-9]{2}\s*[0-9:]+)"]),

    # DNSSEC
    ("dnssec", [r"dnssec:\s*([^\n]+)"]),
    ("dnssec_ds_data", [r"(?m)^DS:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?im)^\s*(?:nameservers:\s*)?([A-Za-z0-9.-]+\.)\s*(?:\[[^\]]+\])*\s*$"]),
    ("name_server_ip", [r"(?im)\[([0-9A-Fa-f:.]+)\]"]),

    # Registrar
    ("registrar_name", [r"REGISTRAR:\s*([^\n]+)"]),
    # "renewal date" while the registration is running, "expiration date" once
    # the billing period has finished. NASK writes one or the other and never
    # both, so they are the same line under two names.
    ("registrar_expiry_date", [
        r"(?im)^\s*renewal date:\s*([0-9]{4}\.[0-9]{2}\.[0-9]{2}\s*[0-9:]+)",
        r"(?im)^\s*expiration date:\s*([0-9]{4}\.[0-9]{2}\.[0-9]{2}\s*[0-9:]+)",
    ]),
    ("registrar_street_address", [r"REGISTRAR:\s*(?:\n\s*[^\n]+){1}\n\s*([^\n]+)"]),
    ("registrar_postal_code", [
        r"(?ms)^REGISTRAR:\s*\n[^\n]+\n[^\n]+\n\s*([0-9]{2}-[0-9]{3}|[A-Z0-9]{2,}(?:[ -][A-Z0-9]{2,})*)\s+[^\n]+",
    ]),
    ("registrar_city", [
        r"(?ms)^REGISTRAR:\s*\n[^\n]+\n[^\n]+\n\s*(?:[0-9]{2}-[0-9]{3}|[A-Z0-9]{2,}(?:[ -][A-Z0-9]{2,})*)\s+([^\n]+)",
    ]),
    ("registrar_state_province", [
        r"(?ms)^REGISTRAR:\s*\n[^\n]+\n[^\n]+\n[^\n]+\n\s*(?![A-Za-zÀ-ÿ .-]+/[A-Za-zÀ-ÿ .-]+|Tel:|Fax:|https?://|[A-Za-z0-9._%+-]+@)([^\n]+)",
    ]),
    ("registrar_country", [
        r"(?ms)^REGISTRAR:\s*(?:\n[^\n]+)*?\n\s*([A-Za-zÀ-ÿ .-]+/[A-Za-zÀ-ÿ .-]+)\s*(?=\n(?:Tel:|Fax:|https?://|[A-Za-z0-9._%+-]+@|WHOIS database responses:))",
        r"(?ms)^REGISTRAR:\s*(?:\n[^\n]+)*?\n\s*([A-Za-zÀ-ÿ .-]+)\s*(?=\n(?:Tel:|Fax:|https?://|[A-Za-z0-9._%+-]+@|WHOIS database responses:))",
    ]),
    ("registrar_phone", [r"Tel:\s*([+0-9.\- ]+)"]),
    ("registrar_fax", [r"Fax:\s*([+0-9.\- ]+)"]),
    ("registrar_url", [r"(?ms)REGISTRAR:\s*(?:\n\s*[^\n]+)*?\n\s*(https?://[^\s]+)(?=\s*(?:\n\s*\S|\n\s*$))"]),
    # A bare address line under the REGISTRAR block, anchored so an address
    # inside prose is not one. Gandi prints two on the line, separated by a
    # slash, and the line is kept whole rather than split into a value each.
    (
        "registrar_email",
        [r"(?m)^([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:\s*/\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})*)$"],
    ),

    # Registrant
    ("registrant_contact_status", [r"registrant type:\s*([^\n]+)"]),

    # Others
    ("extra_option_status", [r"(?im)^\s*option:\s*([^\n]+)"]),
    ("extra_option_created_date", [r"(?im)^\s*option created:\s*([0-9]{4}\.[0-9]{2}\.[0-9]{2}\s*[0-9:]+)"]),
    ("extra_option_expiration_date", [r"(?im)^\s*option expiration date:\s*([0-9]{4}\.[0-9]{2}\.[0-9]{2}\s*[0-9:]+)"]),
]
