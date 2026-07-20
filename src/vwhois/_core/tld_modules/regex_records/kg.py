field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^Domain\s+([A-Z0-9.-]+)(?:\s+\([A-Z]+\))?\s*$"]),
    ("domain_status", [r"(?im)^Domain\s+[A-Z0-9.-]+\s*\(([^)]+)\)"]),
    ("domain_creation_date", [r"(?im)^Record created:\s*([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+[0-9:]{8}\s+\d{4})"]),
    ("domain_updated_date", [r"(?im)^Record last updated on:\s*([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+[0-9:]{8}\s+\d{4})"]),

    # Name Server
    ("name_server", [r"(?ims)^Name servers in the listed order:\s*((?:\n\s*[A-Z0-9.-]+\.[A-Z0-9.-]+)+)"]),

    # DNSSEC
    ("dnssec_ds_data", [r"(?im)^DS-RDATA:[ \t]*([0-9]+\s+[0-9]+\s+[0-9]+\s+[A-Fa-f0-9]+)"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^Record expires on:\s*([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+[0-9:]{8}\s+\d{4})"]),

    # Admin
    ("admin_id", [r"(?ims)^Administrative Contact:\s*\n(?:(?!^(?:Technical Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*PID:\s*([^\n]+)"]),
    ("admin_name", [r"(?ims)^Administrative Contact:\s*\n(?:(?!^(?:Technical Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Name:[ \t]*([^\n]*)"]),
    ("admin_street_address", [r"(?ims)^Administrative Contact:\s*\n(?:(?!^(?:Technical Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Address:[ \t]*([^\n]+)"]),
    ("admin_email", [r"(?ims)^Administrative Contact:\s*\n(?:(?!^(?:Technical Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Email:[ \t]*([^\n]+)"]),
    ("admin_phone", [r"(?ims)^Administrative Contact:\s*\n(?:(?!^(?:Technical Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*phone:[ \t]*([^\n]+)"]),
    ("admin_fax", [r"(?ims)^Administrative Contact:\s*\n(?:(?!^(?:Technical Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*fax:[ \t]*([^\n]+)"]),

    # Billing
    ("billing_id", [r"(?ims)^Billing Contact:\s*\n(?:(?!^(?:Administrative Contact:|Technical Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*PID:\s*([^\n]+)"]),
    ("billing_name", [r"(?ims)^Billing Contact:\s*\n(?:(?!^(?:Administrative Contact:|Technical Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Name:[ \t]*([^\n]*)"]),
    ("billing_street_address", [r"(?ims)^Billing Contact:\s*\n(?:(?!^(?:Administrative Contact:|Technical Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Address:[ \t]*([^\n]+)"]),
    ("billing_email", [r"(?ims)^Billing Contact:\s*\n(?:(?!^(?:Administrative Contact:|Technical Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Email:[ \t]*([^\n]+)"]),
    ("billing_phone", [r"(?ims)^Billing Contact:\s*\n(?:(?!^(?:Administrative Contact:|Technical Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*phone:[ \t]*([^\n]+)"]),
    ("billing_fax", [r"(?ims)^Billing Contact:\s*\n(?:(?!^(?:Administrative Contact:|Technical Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*fax:[ \t]*([^\n]+)"]),

    # Tech
    ("tech_id", [r"(?ims)^Technical Contact:\s*\n(?:(?!^(?:Administrative Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*PID:\s*([^\n]+)"]),
    ("tech_name", [r"(?ims)^Technical Contact:\s*\n(?:(?!^(?:Administrative Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Name:[ \t]*([^\n]*)"]),
    ("tech_street_address", [r"(?ims)^Technical Contact:\s*\n(?:(?!^(?:Administrative Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Address:[ \t]*([^\n]+)"]),
    ("tech_email", [r"(?ims)^Technical Contact:\s*\n(?:(?!^(?:Administrative Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*Email:[ \t]*([^\n]+)"]),
    ("tech_phone", [r"(?ims)^Technical Contact:\s*\n(?:(?!^(?:Administrative Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*phone:[ \t]*([^\n]+)"]),
    ("tech_fax", [r"(?ims)^Technical Contact:\s*\n(?:(?!^(?:Administrative Contact:|Billing Contact:|Record created:|Name servers in the listed order:))[^\n]*\n)*?\s*fax:[ \t]*([^\n]+)"]),
]
