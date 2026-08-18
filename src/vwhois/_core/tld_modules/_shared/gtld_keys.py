field_matchers = [
    # Domain
    ("domain_id", ["Domain ID", "Registry Domain ID", "域名ID(Domain ID)"]),
    ("domain_name", ["Domain Name", "Domain name", "域名(Domain Name)"]),
    # A reserved .go.id name is written in an older spelling than the rest of
    # .id's responses -- a bare "Status", and "Created On" below for the
    # creation date. Both are shared forms rather than one registry's: .mx
    # writes "Created On" too, in a layout pattern 4 reads by regex, and bare
    # "Status" is what 31 registries call the domain status. No other TLD on
    # this vocabulary emits either, so neither displaces a key already read.
    ("domain_status", ["Domain Status", "Status", "域状态(Domain Status)"]),
    ("domain_updated_date", ["Updated Date", "Update Date", "更新时间(Updated Date)"]), # .kids drops the "d"; pattern 3 already reads it that way for .by and .xn--90ais
    ("domain_creation_date", ["Creation Date", "Created Date", "Created On", "注册时间(Creation Date)"]), # "Created On" is .id, and .mx by regex
    # .art classifies what the registered name stands for. Only .art emits the
    # key, and it sits here for the reason ".swiss" and ".mtr" keys do: one
    # extra line does not make a registry's format its own, and .art writes the
    # gTLD format everywhere else. A module of its own would say the shared
    # vocabulary does not fit .art, which is untrue of all but this line.
    ("extra_art_object_type", ["Art Record - Type of Object"]), # .art

    # Domain Metadata
    ("whois_server_name", ["Server Name"]), # quite rare
    ("whois_ip_address", ["IP Address"]), # quite rare
    ("whois_referral_url", ["Referral URL", "引用URL(Referral URL)"]), # .mtr
    # A registrar-side flag with an undocumented numeric value, printed between
    # DNSSEC and the ICANN trailer. Five unrelated registrar servers emit it
    # across 25 TLDs, so it belongs to no one registry -- and it varies per
    # domain, which is what separates it from the boilerplate around it.
    ("extra_whois_privacy", ["Whoisprivacy"]),

    # IDN
    # The Russian-script registries close the response with the name in both
    # forms. Unlike "Variant Name" below, key and value agree here: the ACE one
    # says so, and "Original" is the Unicode the registrant registered.
    ("idn_name", ["Internationalized Domain Name", "Original Domain Name"]), # quite rare
    ("idn_name_ace", ["域名(PUNYCODE)", "Punycode / ACE"]), # quite rare
    ("idn_tag", ["IDN Tag"]), # quite rare
    ("idn_script", ["IDN Script"]), # quite rare
    ("idn_canonical_name", ["Canonical Name"]), # quite rare
    ("idn_variant_name", ["Variant 1 Name"]), # quite rare
    # "Variant Name" carries no "ACE", but its value is one: .taipei and
    # .xn--ngbc5azd write the whole response in punycode, down to Domain Name,
    # and never print a Unicode form at all. The field pair is defined by the
    # form of the value (Unicode vs ACE), not by the spelling of the key, so
    # filing it as the Unicode variant would make that field hold "xn--...".
    ("idn_variant_name_ace", ["Variant 1 Name ACE", "Variant Name"]), # quite rare
    ("idn_unicode_hex", ["Unicode Hex"]), # quite rare
    ("idn_unicode_html", ["Unicode HTML"]), # quite rare

    # DNSSEC
    ("dnssec", ["DNSSEC", "Dnssec", "域名系统安全扩展协议(DNSSEC)"]),
    ("dnssec_ds_data", ["DNSSEC DS Data", "DS Created", "DS Key Tag", "Algorithm", "Digest Type", "Digest"]),
    
    # Registry
    # One registrar writes the pair the other way round -- "Admin Registry ID"
    # for "Registry Admin ID". The value is the same registry-assigned contact
    # handle, so this is a spelling of the field rather than a second one.
    ("registry_admin_id", ["Registry Admin ID", "Admin Registry ID"]), # .eco
    ("registry_billing_id", ["Registry Billing ID"]),
    ("registry_registrant_id", ["Registry Registrant ID", "Registrant Registry ID"]), # .eco, .org
    ("registry_tech_id", ["Registry Tech ID", "Tech Registry ID"]), # .eco
    ("registry_zone_id", ["Registry Zone ID"]),
    ("registry_expiry_date", ["Registry Expiry Date", "到期时间(Registry Expiry Date)"]),
    ("registry_whois_server", ["Registry WHOIS Server"]),

    # Registrar
    ("registrar_name", ["Registrar", "Registrar Name", "Registrar name", "Sponsoring Registrar", "注册服务商(Sponsoring Registrar)"]),
    # LWS prints its abuse pair inside the registrar block, under the Sponsoring
    # Registrar / WHOIS Server / Referral URL run, and drops the "Registrar"
    # from the label: .bzh, .com, .paris.
    ("registrar_email", ["Registrar Abuse Contact Email", "Registrar Abuse Email", "Registrar Email", "Abuse email"]), # "Abuse Email" is .ist / .istanbul
    # Both spellings hold the abuse report URL; "Registrar Abuse Contact" is
    # MarkMonitor's. Distinct from "Registrar URL", which every one of these
    # responses also carries.
    ("registrar_abuse_url", ["Registrar Abuse Contact URL", "Registrar Abuse Contact"]),
    # NICProxy names its abuse contact twice, once with the "Name" and once
    # without, and both lines carry the registrar's own name. The bare key is
    # safe beside the Email/Phone ones above because this registry spells those
    # out in full, so nothing else can arrive under it.
    ("registrar_abuse_name", ["Registrar Abuse Name", "Registrar Abuse"]), # .ist / .istanbul
    ("registrar_phone", ["Registrar Abuse Contact Phone", "Registrar Abuse Phone", "Registrar Phone", "Abuse phone", "Tel", "Sponsoring Registrar Phone"]), # "Abuse Phone" is .ist / .istanbul, "Abuse phone" LWS
    ("registrar_phone_ext", ["Registrar Abuse Contact Phone Ext", "Registrar Abuse Contact Phone Ext.", "Registrar Phone Ext", "Registrar Phone Ext."]),
    ("registrar_country", ["Registrar Country", "Sponsoring Registrar Country"]),
    ("registrar_iana_id", ["Registrar IANA ID", "Sponsoring Registrar IANA ID", "注册商互联网号码分配当局(IANA)ID(Sponsoring Registrar IANA ID)"]),
    ("registrar_expiry_date", ["Registrar Registration Expiration Date", "Expiration Date", "Registrar Expiration Date"]),
    ("registrar_street_address", ["Registrar Street Address", "Registrar Street", "Registrar Address", "Sponsoring Registrar Address", "Second Add"]), # bare "Street" is .ist / .istanbul
    ("registrar_url", ["Registrar URL", "Sponsoring Registrar URL"]),
    ("registrar_whois_server", ["Registrar WHOIS Server", "Whois Server", "ReferralServer", "WHOIS Server", "WHOIS服务器(WHOIS Server)"]),
    # http.net closes its record with the domain's RDAP URL. Its host is the
    # one already on the line above, so this is the same service addressed the
    # RDAP way rather than a second one -- but the value is a per-domain URL
    # and that one a bare host, which is why they are two fields.
    ("registrar_rdap_url", ["RDAP URL"]), # .hamburg / .nrw / .ruhr
    ("registrar_fax", ["Registrar Fax", "Sponsoring Registrar Fax"]), # .do
    ("registrar_fax_ext", ["Registrar Fax Ext", "Registrar Fax Ext."]),
    ("registrar_city", ["Registrar City"]), # .sd
    ("registrar_customer_contact", ["Registrar Customer Service Contact", "Sponsoring Registrar Customer Service Contact"]), # .do
    ("registrar_customer_email", ["Registrar Customer Service Email", "Sponsoring Registrar Customer Service Email"]), # .do
    ("registrar_admin_contact", ["Registrar Admin Contact", "Sponsoring Registrar Admin Contact"]), # .sy
    ("registrar_admin_email", ["Registrar Admin Email", "Sponsoring Registrar Admin Email"]), # the bare form is .bf, the Sponsoring one .sy
    ("registrar_postal_code", ["Registrar Postal Code"]), # .bw
    ("registrar_state_province", ["Registrar State", "Registrar State / Province"]), # .bw; the spaced form is .ist / .istanbul

    # Admin
    ("admin_city", ["Admin City", "管理联系人所在城市(Admin City)"]),
    ("admin_contact_status", ["Admin Contact Status"]),
    ("admin_country", ["Admin Country", "管理联系人所在国家和地区(Admin Country)"]),
    ("admin_email", ["Admin Email", "Admin E-mail", "管理联系人电子邮件(Admin Email)"]),
    ("admin_fax", ["Admin FAX", "Admin Fax", "管理联系人传真(Admin Fax)"]),
    ("admin_fax_ext", ["Admin Fax Ext", "Admin Fax Ext.", "管理联系人传真分机(Admin Fax Ext)"]),
    ("admin_id", ["Admin ID", "Admin IANA ID", "管理联系人ID(Admin ID)"]), # NICS labels its contact handle "IANA ID": .ist / .istanbul
    ("admin_name", ["Admin Name", "管理联系人姓名(Admin Name)"]),
    ("admin_organization", ["Admin Organisation", "Admin Organization", "管理联系人组织(Admin Organization)"]),
    ("admin_phone", ["Admin Phone", "管理联系人电话(Admin Phone)"]),
    ("admin_phone_ext", ["Admin Phone Ext", "Admin Phone Ext.", "管理联系人电话分机(Admin Phone Ext)"]),
    ("admin_postal_code", ["Admin Postal Code", "Admin PostalCode", "管理联系人邮政编码(Admin Postal Code)"]),
    # The backslashed separator is Namebay's port 43, reached by referral from
    # the registry -- a registrar's spelling, so any gTLD it sells can produce
    # it; .aero is where the corpus has it. Its response is the one the parser
    # reads (the last in the chain), so without these the field is simply lost.
    ("admin_state_province", ["Admin State/Province", "Admin State / Province", r"Admin State\Province", "Admin State", "管理联系人所在州/省(Admin State/Province)"]),
    ("admin_street_address", ["Admin Street", "Admin Street1", "Admin Street2", "Admin Address1", "管理联系人所在街道(Admin Street)"]), # "Address1" is .alsace
    ("admin_ext", ["Admin Ext. City", "Admin Ext. Country", "Admin Ext. Name", "Admin Ext. Organization", "Admin Ext. Postal Code", "Admin Ext. State/Province", "Admin Ext. Street"]), # .ad
    ("admin_validation_state", ["Admin Validation State"]), # .swiss
    ("admin_public_id", ["Admin Public ID"]), # .swiss
    
    # Billing
    # One registrar abbreviates the whole block to "Bill" and ends its two Ext
    # keys with a full stop ("Bill FAX Ext.:"). Those eleven lines are the only
    # billing contact .makeup and .tech carry, and their values are the
    # registry's redaction placeholder, which design.md §5 keeps rather than
    # drops -- unread they made the block absent instead of withheld. Both Ext
    # keys are listed with and without the stop, the way every other role's are:
    # the corpus has "Billing Fax Ext" without one and "Bill FAX Ext." with, so
    # the stop is a thing this registrar toggles rather than part of the key.
    ("billing_city", ["Billing City", "Bill City"]),
    ("billing_contact_status", ["Billing Contact Status"]),
    ("billing_country", ["Billing Country", "Bill Country"]),
    ("billing_email", ["Billing Email", "Billing E-mail"]),
    ("billing_fax", ["Billing FAX", "Billing Fax", "Bill FAX"]),
    ("billing_fax_ext", ["Billing Fax Ext", "Billing Fax Ext.", "Bill FAX Ext", "Bill FAX Ext."]),
    ("billing_id", ["Billing ID"]),
    ("billing_name", ["Billing Name", "Bill Name"]),
    ("billing_organization", ["Billing Organisation", "Billing Organization", "Bill Organization"]),
    ("billing_phone", ["Billing Phone", "Bill Phone"]),
    ("billing_phone_ext", ["Billing Phone Ext", "Billing Phone Ext.", "Bill Phone Ext", "Bill Phone Ext."]),
    ("billing_postal_code", ["Billing Postal Code", "Billing PostalCode", "Bill Postal Code"]),
    ("billing_state_province", ["Billing State/Province", "Billing State", "Bill State/Province"]),
    ("billing_street_address", ["Billing Street", "Billing Street1", "Billing Street2", "Billing Address1", "Bill Street"]), # "Address1" is .alsace
    ("billing_ext", ["Billing Ext. City", "Billing Ext. Country", "Billing Ext. Name", "Billing Ext. Organization", "Billing Ext. Postal Code", "Billing Ext. State/Province", "Billing Ext. Street"]), # .ad
    
    # Registrant
    ("registrant_city", ["Registrant City", "注册联系人所在城市(Registrant City)"]),
    ("registrant_contact_status", ["Registrant Contact Status"]),
    ("registrant_country", ["Registrant Country", "注册联系人所在国家和地区(Registrant Country)"]),
    ("registrant_email", ["Registrant Email", "Registrant E-mail", "注册联系人电子邮件(Registrant Email)"]),
    ("registrant_fax", ["Registrant FAX", "Registrant Fax", "注册联系人传真(Registrant Fax)"]),
    ("registrant_fax_ext", ["Registrant Fax Ext", "Registrant Fax Ext.", "注册联系人传真分机(Registrant Fax Ext)"]),
    ("registrant_id", ["Registrant ID", "Registrant IANA ID", "注册联系人ID(Registrant ID)"]), # NICS labels its contact handle "IANA ID": .ist / .istanbul
    ("registrant_name", ["Registrant Name", "注册联系人姓名(Registrant Name)"]),
    ("registrant_organization", ["Registrant Organisation", "Registrant Organization", "注册联系人组织(Registrant Organization)"]),
    ("registrant_phone", ["Registrant Phone", "注册联系人电话(Registrant Phone)"]),
    ("registrant_phone_ext", ["Registrant Phone Ext", "Registrant Phone Ext.", "注册联系人电话分机(Registrant Phone Ext)"]),
    ("registrant_postal_code", ["Registrant Postal Code", "Registrant PostalCode", "注册联系人邮政编码(Registrant Postal Code)"]),
    ("registrant_state_province", ["Registrant State/Province", "Registrant State / Province", r"Registrant State\Province", "Registrant State", "注册联系人所在州/省(Registrant State/Province)"]),
    ("registrant_street_address", ["Registrant Street", "Registrant Street1", "Registrant Street2", "Registrant Address1", "注册联系人所在街道(Registrant Street)"]), # "Address1" is .alsace
    ("registrant_ext", ["Registrant Ext. City", "Registrant Ext. Country", "Registrant Ext. Name", "Registrant Ext. Organization", "Registrant Ext. Postal Code", "Registrant Ext. State/Province", "Registrant Ext. Street"]), # .ad
    ("registrant_validation_state", ["Registrant Validation State"]), # .swiss
    ("registrant_public_id", ["Registrant Public ID"]), # .swiss
    
    # Tech
    ("tech_city", ["Tech City", "技术联系人所在城市(Tech City)"]),
    ("tech_contact_status", ["Tech Contact Status"]),
    ("tech_country", ["Tech Country", "技术联系人所在国家和地区(Tech Country)"]),
    ("tech_email", ["Tech Email", "Tech E-mail", "技术联系人电子邮件(Tech Email)"]),
    ("tech_fax", ["Tech FAX", "Tech Fax", "技术联系人传真(Tech Fax)"]),
    ("tech_fax_ext", ["Tech Fax Ext", "Tech Fax Ext.", "技术联系人传真分机(Tech Fax Ext)"]),
    ("tech_id", ["Tech ID", "Tech IANA ID", "技术联系人ID(Tech ID)"]), # NICS labels its contact handle "IANA ID": .ist / .istanbul
    ("tech_name", ["Tech Name", "技术联系人姓名(Tech Name)"]),
    ("tech_organization", ["Tech Organisation", "Tech Organization", "技术联系人组织(Tech Organization)"]),
    ("tech_phone", ["Tech Phone", "技术联系人电话(Tech Phone)"]),
    ("tech_phone_ext", ["Tech Phone Ext", "Tech Phone Ext.", "技术联系人电话分机(Tech Phone Ext)"]),
    ("tech_postal_code", ["Tech Postal Code", "Tech PostalCode", "技术联系人邮政编码(Tech Postal Code)"]),
    ("tech_state_province", ["Tech State/Province", "Tech State / Province", r"Tech State\Province", "Tech State", "技术联系人所在州/省(Tech State/Province)"]),
    ("tech_street_address", ["Tech Street", "Tech Street1", "Tech Street2", "Tech Address1", "技术联系人所在街道(Tech Street)"]), # "Address1" is .alsace
    ("tech_ext", ["Tech Ext. City", "Tech Ext. Country", "Tech Ext. Name", "Tech Ext. Organization", "Tech Ext. Postal Code", "Tech Ext. State/Province", "Tech Ext. Street"]), # .ad
    ("tech_validation_state", ["Tech Validation State"]), # .swiss
    ("tech_public_id", ["Tech Public ID"]), # .swiss

    # Name Server
    ("name_server", ["Name Server", "Nameserver", "域名服务器(Name Server)"]),

    # Zone
    ("zone_city", ["Zone City"]), # quite rare
    ("zone_contact_status", ["Zone Contact Status"]), # quite rare
    ("zone_country", ["Zone Country"]), # quite rare
    ("zone_email", ["Zone Email", "Zone E-mail"]), # quite rare
    ("zone_fax", ["Zone FAX", "Zone Fax"]), # quite rare
    ("zone_fax_ext", ["Zone Fax Ext", "Zone Fax Ext."]), # quite rare
    ("zone_id", ["Zone ID"]), # quite rare
    ("zone_name", ["Zone Name"]), # quite rare
    ("zone_organization", ["Zone Organisation", "Zone Organization"]), # quite rare
    ("zone_phone", ["Zone Phone"]), # quite rare
    ("zone_phone_ext", ["Zone Phone Ext", "Zone Phone Ext."]), # quite rare
    ("zone_postal_code", ["Zone Postal Code", "Zone PostalCode"]), # quite rare
    ("zone_state_province", ["Zone State/Province"]), # quite rare
    ("zone_street_address", ["Zone Street"]), # quite rare
    
    # Reseller
    # One registrar lower-cases the whole block ("Reseller url", not "Reseller
    # URL"); it reaches 20 TLDs and .ruhr is the one response that fills it in.
    ("reseller_name", ["Reseller", "Reseller Name"]), # "Reseller Name" is .aero; pattern3/au.py reads it for .au
    ("reseller_email", ["Reseller Email", "Reseller E-mail", "Reseller email"]), # quite rare
    ("reseller_phone", ["Reseller phone"]), # .ruhr
    ("reseller_url", ["Reseller URL", "Reseller url"]), # quite rare
    
    # Security
    ("security_id", ["Registry Security ID"]), # .gov
    ("security_name", ["Security Name"]), # .gov
    ("security_organization", ["Security Organization"]), # .gov
    ("security_street_address", ["Security Street"]), # .gov
    ("security_city", ["Security City"]), # .gov
    ("security_state_province", ["Security State/Province"]), # .gov
    ("security_postal_code", ["Security Postal Code"]), # .gov
    ("security_country", ["Security Country"]), # .gov
    ("security_phone", ["Security Phone"]), # .gov
    ("security_email", ["Security Email"]), # .gov
]
