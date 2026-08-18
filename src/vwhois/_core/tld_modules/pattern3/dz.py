"""dz: a short record with a bare ``Registrant`` key.

Every response carries the same nine keys. ``Registrant`` holds the holder's
name or organisation with no qualifier, which the shared vocabulary has no
entry for, and ``Expiry Date`` is frequently the literal ``N/A`` -- stored as
given, per the raw-preservation rule.
"""

field_matchers = [
    # Domain
    ("domain_name", ["Domain Name"]),
    ("domain_creation_date", ["Creation Date"]),
    # Registry
    ("registry_expiry_date", ["Expiry Date"]),
    # Registrar
    ("registrar_name", ["Registrar"]),
    # Registrant
    ("registrant_name", ["Registrant"]),
    # Admin
    ("admin_name", ["Admin Name"]),
    ("admin_email", ["Admin Email"]),
    # Tech
    ("tech_name", ["Tech Name"]),
    ("tech_email", ["Tech Email"]),
]
