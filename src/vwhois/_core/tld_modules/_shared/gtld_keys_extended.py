"""gTLD vocabulary plus variant keys and multiline keys (line_records, extended)."""

from vwhois._core.tld_modules._shared.gtld_keys import field_matchers as gtld_field_matchers

field_matchers = gtld_field_matchers + [
    # Domain
    ("extra_domain_purge_date", ["Purge Date"]), # .so
    
    # Admin
    ("extra_admin_application_purpose", ["Admin Application Purpose"]), # .us
    ("extra_admin_nexus_category", ["Admin Nexus Category"]), # .us

    # Registrant
    ("extra_registrant_application_purpose", ["Registrant Application Purpose"]), # .us
    ("extra_registrant_nexus_category", ["Registrant Nexus Category"]), # .us

    # Tech
    ("extra_tech_application_purpose", ["Tech Application Purpose"]), # .us
    ("extra_tech_nexus_category", ["Tech Nexus Category"]), # .us

    # Domain Manager
    ("extra_domain_manager_id", ["Registry Domain Manager ID"]), # .us
    ("extra_domain_manager_name", ["Domain Manager Name"]), # .us
    ("extra_domain_manager_organization", ["Domain Manager Organization"]), # .us
    ("extra_domain_manager_street_address", ["Domain Manager Street"]), # .us
    ("extra_domain_manager_city", ["Domain Manager City"]), # .us
    ("extra_domain_manager_state_province", ["Domain Manager State/Province"]), # .us
    ("extra_domain_manager_postal_code", ["Domain Manager Postal Code"]), # .us
    ("extra_domain_manager_country", ["Domain Manager Country"]), # .us
    ("extra_domain_manager_phone", ["Domain Manager Phone"]), # .us
    ("extra_domain_manager_phone_ext", ["Domain Manager Phone Ext", "Domain Manager Phone Ext."]), # .us
    ("extra_domain_manager_fax", ["Domain Manager Fax"]), # .us
    ("extra_domain_manager_fax_ext", ["Domain Manager Fax Ext", "Domain Manager Fax Ext."]), # .us
    ("extra_domain_manager_email", ["Domain Manager Email"]), # .us
    ("extra_domain_manager_application_purpose", ["Domain Manager Application Purpose"]), # .us
    ("extra_domain_manager_nexus_category", ["Domain Manager Nexus Category"]), # .us
]

multiline_keys = {"Registrar Street Address"}
