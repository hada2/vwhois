"""us: the gTLD-variant format plus usTLD's Nexus policy fields.

Every .us registration carries a Nexus category and a stated purpose, and the
registry names a Domain Manager alongside the usual contacts -- twenty keys no
other registry can emit, because they exist to enforce a US-presence
requirement that only usTLD has. They were in the shared variant vocabulary,
where "shared" was not true of them.
"""

from vwhois._core.tld_modules._shared.gtld_keys_extended import field_matchers as _shared
from vwhois._core.tld_modules._shared.gtld_keys_extended import multiline_keys  # noqa: F401

field_matchers = _shared + [
    # Nexus: the US-presence claim, per contact role
    ("extra_registrant_nexus_category", ["Registrant Nexus Category"]),
    ("extra_registrant_application_purpose", ["Registrant Application Purpose"]),
    ("extra_admin_nexus_category", ["Admin Nexus Category"]),
    ("extra_admin_application_purpose", ["Admin Application Purpose"]),
    ("extra_tech_nexus_category", ["Tech Nexus Category"]),
    ("extra_tech_application_purpose", ["Tech Application Purpose"]),
    # Domain Manager: a fourth contact role, usTLD only
    ("extra_domain_manager_id", ["Registry Domain Manager ID"]),
    ("extra_domain_manager_name", ["Domain Manager Name"]),
    ("extra_domain_manager_organization", ["Domain Manager Organization"]),
    ("extra_domain_manager_street_address", ["Domain Manager Street"]),
    ("extra_domain_manager_city", ["Domain Manager City"]),
    ("extra_domain_manager_state_province", ["Domain Manager State/Province"]),
    ("extra_domain_manager_postal_code", ["Domain Manager Postal Code"]),
    ("extra_domain_manager_country", ["Domain Manager Country"]),
    ("extra_domain_manager_phone", ["Domain Manager Phone"]),
    ("extra_domain_manager_phone_ext", ["Domain Manager Phone Ext", "Domain Manager Phone Ext."]),
    ("extra_domain_manager_fax", ["Domain Manager Fax"]),
    ("extra_domain_manager_fax_ext", ["Domain Manager Fax Ext", "Domain Manager Fax Ext."]),
    ("extra_domain_manager_email", ["Domain Manager Email"]),
    ("extra_domain_manager_nexus_category", ["Domain Manager Nexus Category"]),
    ("extra_domain_manager_application_purpose", ["Domain Manager Application Purpose"]),
]
