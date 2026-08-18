from dataclasses import dataclass, field


@dataclass
class WhoisData:
    # Domain
    domain_creation_date: list[str] = field(default_factory=list)
    domain_hold_status: list[str] = field(default_factory=list)
    domain_id: list[str] = field(default_factory=list)  # including ROID
    domain_name: list[str] = field(default_factory=list)
    domain_public: list[str] = field(default_factory=list)
    domain_registration_status: list[str] = field(default_factory=list)
    domain_status: list[str] = field(default_factory=list)
    domain_updated_date: list[str] = field(default_factory=list)

    # Domain Metadata
    whois_ip_address: list[str] = field(default_factory=list)
    whois_referral_url: list[str] = field(default_factory=list)
    whois_remark: list[str] = field(default_factory=list)
    whois_server_name: list[str] = field(default_factory=list)
    whois_source: list[str] = field(default_factory=list)

    # Name Server
    name_server: list[str] = field(default_factory=list)
    name_server_id: list[str] = field(default_factory=list)
    name_server_ip: list[str] = field(default_factory=list)

    # IDN
    idn_canonical_name: list[str] = field(default_factory=list)
    idn_name_ace: list[str] = field(default_factory=list)
    idn_name: list[str] = field(default_factory=list)
    idn_script: list[str] = field(default_factory=list)
    idn_tag: list[str] = field(default_factory=list)
    idn_unicode_hex: list[str] = field(default_factory=list)
    idn_unicode_html: list[str] = field(default_factory=list)
    idn_variant_name_ace: list[str] = field(default_factory=list)
    idn_variant_name: list[str] = field(default_factory=list)

    # DNSSEC
    dnssec: list[str] = field(default_factory=list)
    dnssec_key: list[str] = field(default_factory=list)
    dnssec_ds_data: list[str] = field(default_factory=list)

    # Registry
    registry_admin_id: list[str] = field(default_factory=list)
    registry_billing_id: list[str] = field(default_factory=list)
    registry_expiry_date: list[str] = field(default_factory=list)
    registry_registrant_id: list[str] = field(default_factory=list)
    registry_tech_id: list[str] = field(default_factory=list)
    registry_zone_id: list[str] = field(default_factory=list)
    registry_whois_server: list[str] = field(default_factory=list)

    # Registrar
    # The name the registrar gives for its abuse contact. Unlike the abuse URL
    # below, the corpus has no response where it differs from registrar_name:
    # NICProxy is the only registry emitting it and names itself. It is kept
    # apart anyway because the two answer different questions, and a registrar
    # that hands abuse handling to someone else would fill them differently.
    registrar_abuse_name: list[str] = field(default_factory=list)
    # The abuse report URL is its own field, not registrar_url: 1,334 captures
    # in the dev corpus carry both, and none carries only this one.
    registrar_abuse_url: list[str] = field(default_factory=list)
    registrar_admin_contact: list[str] = field(default_factory=list)
    registrar_admin_email: list[str] = field(default_factory=list)
    registrar_changed_date: list[str] = field(default_factory=list)
    registrar_city: list[str] = field(default_factory=list)
    registrar_contact: list[str] = field(default_factory=list)
    registrar_contact_status: list[str] = field(default_factory=list)
    registrar_country: list[str] = field(default_factory=list)
    registrar_created_date: list[str] = field(default_factory=list)
    registrar_customer_contact: list[str] = field(default_factory=list)
    registrar_customer_email: list[str] = field(default_factory=list)
    registrar_email: list[str] = field(default_factory=list)
    registrar_expiry_date: list[str] = field(default_factory=list)
    registrar_ext: list[str] = field(default_factory=list)
    registrar_fax: list[str] = field(default_factory=list)
    registrar_fax_ext: list[str] = field(default_factory=list)
    registrar_iana_id: list[str] = field(default_factory=list)
    registrar_id: list[str] = field(default_factory=list)
    registrar_name: list[str] = field(default_factory=list)
    registrar_organization: list[str] = field(default_factory=list)
    registrar_phone: list[str] = field(default_factory=list)
    registrar_phone_ext: list[str] = field(default_factory=list)
    registrar_postal_code: list[str] = field(default_factory=list)
    registrar_public_id: list[str] = field(default_factory=list)
    # The RDAP counterpart of registrar_whois_server, and not a restatement of
    # it: that field holds a bare host and this one the per-domain lookup URL.
    # http.net writes both in the same response -- "rdap.routing.net" and
    # "https://rdap.routing.net/domain/<name>" -- which is the test the abuse
    # URL was split from registrar_url on.
    registrar_rdap_url: list[str] = field(default_factory=list)
    registrar_state_province: list[str] = field(default_factory=list)
    registrar_street_address: list[str] = field(default_factory=list)
    registrar_updated_date: list[str] = field(default_factory=list)
    registrar_url: list[str] = field(default_factory=list)
    registrar_validation_state: list[str] = field(default_factory=list)
    registrar_whois_server: list[str] = field(default_factory=list)

    # Registrant
    registrant_anonymous: list[str] = field(default_factory=list)  # AFNIC
    registrant_city: list[str] = field(default_factory=list)
    registrant_contact: list[str] = field(default_factory=list)
    registrant_contact_status: list[str] = field(default_factory=list)
    registrant_country: list[str] = field(default_factory=list)
    registrant_changed_date: list[str] = field(default_factory=list)
    registrant_created_date: list[str] = field(default_factory=list)
    registrant_eligibility_date: list[str] = field(default_factory=list)  # AFNIC
    registrant_eligibility_source: list[str] = field(default_factory=list)  # AFNIC
    registrant_eligibility_status: list[str] = field(default_factory=list)  # AFNIC
    registrant_email: list[str] = field(default_factory=list)
    registrant_ext: list[str] = field(default_factory=list)
    registrant_fax: list[str] = field(default_factory=list)
    registrant_fax_ext: list[str] = field(default_factory=list)
    registrant_id: list[str] = field(default_factory=list)
    registrant_name: list[str] = field(default_factory=list)
    registrant_obsoleted: list[str] = field(default_factory=list)  # AFNIC
    registrant_organization: list[str] = field(default_factory=list)
    registrant_phone: list[str] = field(default_factory=list)
    registrant_phone_ext: list[str] = field(default_factory=list)
    registrant_postal_code: list[str] = field(default_factory=list)
    registrant_registrar: list[str] = field(default_factory=list)  # FRED (.cz .mw .xn--d1alf)
    registrant_public_id: list[str] = field(default_factory=list)
    registrant_reachability_date: list[str] = field(default_factory=list)  # AFNIC
    registrant_reachability_media: list[str] = field(default_factory=list)  # AFNIC
    registrant_reachability_source: list[str] = field(default_factory=list)  # AFNIC
    registrant_reachability_status: list[str] = field(default_factory=list)  # AFNIC
    registrant_state_province: list[str] = field(default_factory=list)
    registrant_street_address: list[str] = field(default_factory=list)
    registrant_updated_date: list[str] = field(default_factory=list)
    registrant_validation_state: list[str] = field(default_factory=list)

    # Contact
    contact_created_date: list[str] = field(default_factory=list)
    contact_changed_date: list[str] = field(default_factory=list)

    # Eligibility
    eligibility_id: list[str] = field(default_factory=list)
    eligibility_type: list[str] = field(default_factory=list)
    eligibility_name: list[str] = field(default_factory=list)

    # Admin
    admin_anonymous: list[str] = field(default_factory=list)  # AFNIC
    admin_changed_date: list[str] = field(default_factory=list)
    admin_city: list[str] = field(default_factory=list)
    admin_contact: list[str] = field(default_factory=list)
    admin_contact_status: list[str] = field(default_factory=list)
    admin_country: list[str] = field(default_factory=list)
    admin_created_date: list[str] = field(default_factory=list)
    admin_eligibility_date: list[str] = field(default_factory=list)  # AFNIC
    admin_eligibility_source: list[str] = field(default_factory=list)  # AFNIC
    admin_eligibility_status: list[str] = field(default_factory=list)  # AFNIC
    admin_email: list[str] = field(default_factory=list)
    admin_ext: list[str] = field(default_factory=list)
    admin_fax: list[str] = field(default_factory=list)
    admin_fax_ext: list[str] = field(default_factory=list)
    admin_id: list[str] = field(default_factory=list)
    admin_name: list[str] = field(default_factory=list)
    admin_obsoleted: list[str] = field(default_factory=list)  # AFNIC
    admin_organization: list[str] = field(default_factory=list)
    admin_phone: list[str] = field(default_factory=list)
    admin_phone_ext: list[str] = field(default_factory=list)
    admin_postal_code: list[str] = field(default_factory=list)
    admin_registrar: list[str] = field(default_factory=list)  # FRED (.cz .mw .xn--d1alf)
    admin_public_id: list[str] = field(default_factory=list)
    admin_reachability_date: list[str] = field(default_factory=list)  # AFNIC
    admin_reachability_media: list[str] = field(default_factory=list)  # AFNIC
    admin_reachability_source: list[str] = field(default_factory=list)  # AFNIC
    admin_reachability_status: list[str] = field(default_factory=list)  # AFNIC
    admin_state_province: list[str] = field(default_factory=list)
    admin_street_address: list[str] = field(default_factory=list)
    admin_updated_date: list[str] = field(default_factory=list)
    admin_validation_state: list[str] = field(default_factory=list)

    # Billing
    billing_city: list[str] = field(default_factory=list)
    billing_contact_status: list[str] = field(default_factory=list)
    billing_country: list[str] = field(default_factory=list)
    billing_created_date: list[str] = field(default_factory=list)
    billing_email: list[str] = field(default_factory=list)
    billing_ext: list[str] = field(default_factory=list)
    billing_fax: list[str] = field(default_factory=list)
    billing_fax_ext: list[str] = field(default_factory=list)
    billing_id: list[str] = field(default_factory=list)
    billing_name: list[str] = field(default_factory=list)
    billing_organization: list[str] = field(default_factory=list)
    billing_phone: list[str] = field(default_factory=list)
    billing_phone_ext: list[str] = field(default_factory=list)
    billing_postal_code: list[str] = field(default_factory=list)
    billing_state_province: list[str] = field(default_factory=list)
    billing_street_address: list[str] = field(default_factory=list)
    billing_updated_date: list[str] = field(default_factory=list)

    # Tech
    tech_anonymous: list[str] = field(default_factory=list)  # AFNIC
    tech_city: list[str] = field(default_factory=list)
    tech_changed_date: list[str] = field(default_factory=list)
    tech_contact: list[str] = field(default_factory=list)
    tech_contact_status: list[str] = field(default_factory=list)
    tech_country: list[str] = field(default_factory=list)
    tech_created_date: list[str] = field(default_factory=list)
    tech_eligibility_date: list[str] = field(default_factory=list)  # AFNIC
    tech_eligibility_source: list[str] = field(default_factory=list)  # AFNIC
    tech_eligibility_status: list[str] = field(default_factory=list)  # AFNIC
    tech_email: list[str] = field(default_factory=list)
    tech_ext: list[str] = field(default_factory=list)
    tech_fax: list[str] = field(default_factory=list)
    tech_fax_ext: list[str] = field(default_factory=list)
    tech_id: list[str] = field(default_factory=list)
    tech_name: list[str] = field(default_factory=list)
    tech_obsoleted: list[str] = field(default_factory=list)  # AFNIC
    tech_organization: list[str] = field(default_factory=list)
    tech_phone: list[str] = field(default_factory=list)
    tech_phone_ext: list[str] = field(default_factory=list)
    tech_postal_code: list[str] = field(default_factory=list)
    tech_registrar: list[str] = field(default_factory=list)  # FRED (.cz .mw .xn--d1alf)
    tech_public_id: list[str] = field(default_factory=list)
    tech_reachability_date: list[str] = field(default_factory=list)  # AFNIC
    tech_reachability_media: list[str] = field(default_factory=list)  # AFNIC
    tech_reachability_source: list[str] = field(default_factory=list)  # AFNIC
    tech_reachability_status: list[str] = field(default_factory=list)  # AFNIC
    tech_state_province: list[str] = field(default_factory=list)
    tech_street_address: list[str] = field(default_factory=list)
    tech_updated_date: list[str] = field(default_factory=list)
    tech_validation_state: list[str] = field(default_factory=list)

    # Zone
    zone_changed_date: list[str] = field(default_factory=list)
    zone_city: list[str] = field(default_factory=list)
    zone_contact: list[str] = field(default_factory=list)
    zone_contact_status: list[str] = field(default_factory=list)
    zone_country: list[str] = field(default_factory=list)
    zone_created_date: list[str] = field(default_factory=list)
    zone_email: list[str] = field(default_factory=list)
    zone_ext: list[str] = field(default_factory=list)
    zone_fax: list[str] = field(default_factory=list)
    zone_fax_ext: list[str] = field(default_factory=list)
    zone_id: list[str] = field(default_factory=list)
    zone_name: list[str] = field(default_factory=list)
    zone_organization: list[str] = field(default_factory=list)
    zone_phone: list[str] = field(default_factory=list)
    zone_phone_ext: list[str] = field(default_factory=list)
    zone_postal_code: list[str] = field(default_factory=list)
    zone_public_id: list[str] = field(default_factory=list)
    zone_state_province: list[str] = field(default_factory=list)
    zone_street_address: list[str] = field(default_factory=list)
    zone_updated_date: list[str] = field(default_factory=list)
    zone_validation_state: list[str] = field(default_factory=list)

    # Reseller
    reseller_city: list[str] = field(default_factory=list)  # .nl
    reseller_country: list[str] = field(default_factory=list)  # .nl
    reseller_email: list[str] = field(default_factory=list)
    reseller_name: list[str] = field(default_factory=list)
    reseller_phone: list[str] = field(default_factory=list)
    reseller_postal_code: list[str] = field(default_factory=list)  # .nl
    reseller_street_address: list[str] = field(default_factory=list)  # .nl
    reseller_url: list[str] = field(default_factory=list)

    # Security
    security_city: list[str] = field(default_factory=list)
    security_country: list[str] = field(default_factory=list)
    security_email: list[str] = field(default_factory=list)
    security_id: list[str] = field(default_factory=list)
    security_name: list[str] = field(default_factory=list)
    security_organization: list[str] = field(default_factory=list)
    security_phone: list[str] = field(default_factory=list)
    security_postal_code: list[str] = field(default_factory=list)
    security_state_province: list[str] = field(default_factory=list)
    security_street_address: list[str] = field(default_factory=list)

    def dump(self):
        return {k: v for k, v in self.__dict__.items() if v}

    def size(self):
        return len(self.dump())


@dataclass
class WhoisDataExt(WhoisData):
    # Domain
    extra_domain_availability: list[str] = field(default_factory=list)  # .ax .fi .pk
    extra_domain_confirmed_date: list[str] = field(default_factory=list)  # .rs
    extra_domain_connected_date: list[str] = field(default_factory=list)  # .jp
    extra_domain_contract_version: list[str] = field(default_factory=list)  # .hk .xn--j6w193g
    extra_domain_deactivation_date: list[str] = field(default_factory=list)  # .nu .se
    extra_domain_delete_date: list[str] = field(default_factory=list)  # .dk .fi .nu .se
    extra_domain_free_date: list[str] = field(default_factory=list)  # .nl .su .ru .xn--p1ai .nu .se
    extra_domain_creation_date_format: list[str] = field(
        default_factory=list
    )  # date format hint when raw date is preserved
    extra_domain_frozen_status: list[str] = field(default_factory=list)  # .tr
    extra_domain_inactive: list[str] = field(default_factory=list)  # .pk
    extra_domain_lock_status: list[str] = field(default_factory=list)  # .jp
    extra_domain_network_service_name: list[str] = field(default_factory=list)  # .jp
    extra_domain_original_creation_date: list[str] = field(default_factory=list)  # .nz
    # The operation the registry has queued against the name, under its own
    # heading. AFNIC prints "pending: DELETE" beside an eppstatus that already
    # says pendingDelete, so the two agree here -- but the heading is the
    # registry's own and the EPP list is not where it puts this.
    extra_domain_pending_status: list[str] = field(default_factory=list)  # .fr and the AFNIC family
    extra_domain_purge_date: list[str] = field(default_factory=list)  # .so
    extra_domain_prohibit_status: list[str] = field(default_factory=list)  # .hk .xn--j6w193g
    # Distinct from the purge date, and not a substitute for it: CoCCA prints
    # both in one response -- when the holder's right to redeem ends, and when
    # the name is removed after it.
    extra_domain_redemption_expiry_date: list[str] = field(default_factory=list)  # .bi .cx .do .nf .so
    extra_domain_registration_period: list[str] = field(default_factory=list)  # .dk
    extra_domain_renewal_date: list[str] = field(default_factory=list)  # .ug
    extra_domain_reregistration_status: list[str] = field(default_factory=list)  # .hk .xn--j6w193g
    extra_domain_state: list[str] = field(default_factory=list)  # .nu .se .fr
    extra_domain_status_reason: list[str] = field(default_factory=list)  # .au
    extra_domain_updated_date_format: list[str] = field(
        default_factory=list
    )  # date format hint when raw date is preserved
    extra_domain_transferred_date: list[str] = field(default_factory=list)  # .nu .se .fi
    extra_domain_transfer_status: list[str] = field(default_factory=list)  # .tr
    extra_domain_type: list[str] = field(default_factory=list)  # .lu

    # IDN
    extra_idn_active_variants: list[str] = field(default_factory=list)  # .hk .xn--j6w193g
    extra_idn_inactive_variants: list[str] = field(default_factory=list)  # .hk .xn--j6w193g
    extra_idn_reserved_variants: list[str] = field(default_factory=list)  # .xn--kpry57d

    # Registry
    extra_registry_fee_due: list[str] = field(default_factory=list)  # .gg
    extra_registry_lock: list[str] = field(default_factory=list)
    extra_registry_object_changed_by: list[str] = field(default_factory=list)  # .ua
    extra_registry_object_changed_date: list[str] = field(default_factory=list)
    extra_registry_object_created_by: list[str] = field(default_factory=list)  # .ua
    extra_registry_object_created_date: list[str] = field(default_factory=list)
    extra_registry_expiry_date_format: list[str] = field(
        default_factory=list
    )  # date format hint when raw date is preserved

    # Registrar
    extra_registrar_creator_name: list[str] = field(default_factory=list)  # .kz
    extra_registrar_dnssec: list[str] = field(default_factory=list)  # .it
    extra_registrar_language: list[str] = field(default_factory=list)  # .be
    extra_registrar_organization: list[str] = field(default_factory=list)  # .be .it .ua .kr
    extra_registrar_service_provider: list[str] = field(default_factory=list)  # .st .ug
    extra_registrar_tag: list[str] = field(default_factory=list)  # .uk
    extra_registrar_type: list[str] = field(default_factory=list)  # .lv

    # Reseller
    extra_reseller_language: list[str] = field(default_factory=list)  # .eu

    # Registrant
    extra_registrant_contact_id: list[str] = field(default_factory=list)  # .au
    extra_registrant_name_local: list[str] = field(default_factory=list)  # .kr
    extra_registrant_organization_local: list[str] = field(default_factory=list)  # .hk .kr .ua .xn--j6w193g
    # JPRS prints the organization's name a third time, as the kana that says how
    # to pronounce it -- neither the local spelling nor a translation of it.
    extra_registrant_organization_kana: list[str] = field(default_factory=list)  # .jp
    extra_registrant_organization_type: list[str] = field(default_factory=list)  # .jp
    extra_registrant_organization_type_local: list[str] = field(default_factory=list)  # .jp
    extra_registrant_street_address_local: list[str] = field(default_factory=list)  # .kr .ua
    extra_registrant_tax_id: list[str] = field(default_factory=list)  # .ru .rs .xn--p1ai
    extra_registrant_url: list[str] = field(default_factory=list)  # .jp
    extra_registrant_application_purpose: list[str] = field(default_factory=list)  # .us
    extra_registrant_nexus_category: list[str] = field(default_factory=list)  # .us

    # Admin
    # A JPRS contact record names the person's place in the organization as well
    # as the organization: which department they sit in and what they are called
    # there. Both are printed twice, in English and in the local script.
    extra_admin_division: list[str] = field(default_factory=list)  # .jp
    extra_admin_division_local: list[str] = field(default_factory=list)  # .jp
    extra_admin_name_local: list[str] = field(default_factory=list)  # .jp .kr .ua
    extra_admin_organization_local: list[str] = field(default_factory=list)  # .jp .ua
    # Where the registry says to write instead of the contact address, when it
    # publishes both. Not a second spelling of the email: JPRS prints it under
    # its own heading and it can name a different mailbox.
    extra_admin_reply_email: list[str] = field(default_factory=list)  # .jp
    extra_admin_street_address_local: list[str] = field(default_factory=list)  # .jp .ua
    extra_admin_tax_id: list[str] = field(default_factory=list)  # .rs
    extra_admin_title: list[str] = field(default_factory=list)  # .jp
    extra_admin_title_local: list[str] = field(default_factory=list)  # .jp
    extra_admin_url: list[str] = field(default_factory=list)  # .jp
    extra_admin_application_purpose: list[str] = field(default_factory=list)  # .us
    extra_admin_nexus_category: list[str] = field(default_factory=list)  # .us

    # Tech
    extra_tech_division: list[str] = field(default_factory=list)  # .jp
    extra_tech_division_local: list[str] = field(default_factory=list)  # .jp
    extra_tech_language: list[str] = field(default_factory=list)  # .eu .xn--qxa6a .xn--e1a4c
    extra_tech_name_local: list[str] = field(default_factory=list)  # .jp .ua
    extra_tech_organization_local: list[str] = field(default_factory=list)  # .jp .ua
    extra_tech_reply_email: list[str] = field(default_factory=list)  # .jp
    extra_tech_street_address_local: list[str] = field(default_factory=list)  # .jp .ua
    extra_tech_tax_id: list[str] = field(default_factory=list)  # .rs
    extra_tech_title: list[str] = field(default_factory=list)  # .jp
    extra_tech_title_local: list[str] = field(default_factory=list)  # .jp
    extra_tech_application_purpose: list[str] = field(default_factory=list)  # .us
    extra_tech_nexus_category: list[str] = field(default_factory=list)  # .us

    # Domain Manager
    extra_domain_manager_city: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_country: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_email: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_fax: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_fax_ext: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_id: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_name: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_organization: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_phone: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_phone_ext: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_postal_code: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_state_province: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_street_address: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_application_purpose: list[str] = field(default_factory=list)  # .us
    extra_domain_manager_nexus_category: list[str] = field(default_factory=list)  # .us

    # Others
    extra_art_object_type: list[str] = field(default_factory=list)  # .art
    extra_data_validation: list[str] = field(default_factory=list)  # .uk
    extra_dns_a_record: list[str] = field(default_factory=list)  # .pk
    extra_dns_cname: list[str] = field(default_factory=list)  # .pk
    extra_dslastok: list[str] = field(default_factory=list)  # .br
    extra_dsstatus: list[str] = field(default_factory=list)  # .br
    extra_keyset: list[str] = field(default_factory=list)  # .cr
    extra_keyset_created_date: list[str] = field(default_factory=list)  # .cr
    extra_keyset_changed_date: list[str] = field(default_factory=list)  # .cr
    extra_keyset_registrar: list[str] = field(default_factory=list)  # .cz .cr .ls
    extra_maintainer: list[str] = field(default_factory=list)  # .ua
    extra_nsentry: list[str] = field(default_factory=list)  # .de
    extra_nslastaa: list[str] = field(default_factory=list)  # .br
    extra_nsset: list[str] = field(default_factory=list)  # .cr
    extra_nsset_created_date: list[str] = field(default_factory=list)  # .ls .mk .cr
    extra_nsset_changed_date: list[str] = field(default_factory=list)  # .ls .mk .cr
    extra_nsset_registrar: list[str] = field(default_factory=list)  # .cz .xn--d1alf
    extra_nsstat: list[str] = field(default_factory=list)  # .br
    extra_on_site: list[str] = field(default_factory=list)  # .eu
    extra_option_status: list[str] = field(default_factory=list)  # .pl
    extra_option_created_date: list[str] = field(default_factory=list)  # .pl
    extra_option_expiration_date: list[str] = field(default_factory=list)  # .pl
    extra_owner_type: list[str] = field(default_factory=list)  # .lu .uk
    extra_publishes: list[str] = field(default_factory=list)  # .kr
    extra_saci: list[str] = field(default_factory=list)  # .br
    extra_verifiedid_status: list[str] = field(default_factory=list)  # .sg
    extra_vid: list[str] = field(default_factory=list)  # .dk
    # A small integer -- 1, 5, 7 or 8 in the corpus -- that five unrelated
    # registrar WHOIS servers print after DNSSEC and before the ICANN trailer.
    # What the codes mean is undocumented, so the value is stored as printed
    # and named after the key rather than after a meaning it might not have.
    extra_whois_privacy: list[str] = field(default_factory=list)  # registrar-side, 25 TLDs
