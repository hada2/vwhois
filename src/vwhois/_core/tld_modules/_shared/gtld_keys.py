field_matchers = [
    # Domain
    ("domain_id", ["Domain ID", "Registry Domain ID", "域名ID(Domain ID)"]),
    ("domain_name", ["Domain Name", "Domain name", "域名(Domain Name)"]),
    ("domain_status", ["Domain Status", "域状态(Domain Status)"]),
    ("domain_updated_date", ["Updated Date", "更新时间(Updated Date)"]),
    ("domain_creation_date", ["Creation Date", "Created Date", "注册时间(Creation Date)"]),
    # Domain Metadata
    ("whois_server_name", ["Server Name"]), # quite rare
    ("whois_ip_address", ["IP Address"]), # quite rare
    ("whois_referral_url", ["Referral URL", "引用URL(Referral URL)"]), # .mtr

    # IDN
    ("idn_name", ["Internationalized Domain Name"]), # quite rare
    ("idn_name_ace", ["域名(PUNYCODE)"]), # quite rare
    ("idn_tag", ["IDN Tag"]), # quite rare
    ("idn_script", ["IDN Script"]), # quite rare
    ("idn_canonical_name", ["Canonical Name"]), # quite rare
    ("idn_variant_name", ["Variant 1 Name"]), # quite rare
    ("idn_variant_name_ace", ["Variant 1 Name ACE"]), # quite rare
    ("idn_unicode_hex", ["Unicode Hex"]), # quite rare
    ("idn_unicode_html", ["Unicode HTML"]), # quite rare

    # DNSSEC
    ("dnssec", ["DNSSEC", "Dnssec", "域名系统安全扩展协议(DNSSEC)"]),
    ("dnssec_ds_data", ["DNSSEC DS Data", "DS Created", "DS Key Tag", "Algorithm", "Digest Type", "Digest"]),
    
    # Registry
    ("registry_admin_id", ["Registry Admin ID"]),
    ("registry_billing_id", ["Registry Billing ID"]),
    ("registry_registrant_id", ["Registry Registrant ID"]),
    ("registry_tech_id", ["Registry Tech ID"]),
    ("registry_zone_id", ["Registry Zone ID"]),
    ("registry_expiry_date", ["Registry Expiry Date", "到期时间(Registry Expiry Date)"]),
    ("registry_whois_server", ["Registry WHOIS Server"]),

    # Registrar
    ("registrar_name", ["Registrar", "Registrar name", "Sponsoring Registrar", "注册服务商(Sponsoring Registrar)"]),
    ("registrar_email", ["Registrar Abuse Contact Email", "Registrar Email"]),
    ("registrar_phone", ["Registrar Abuse Contact Phone", "Registrar Phone", "Tel", "Sponsoring Registrar Phone"]),
    ("registrar_phone_ext", ["Registrar Abuse Contact Phone Ext", "Registrar Abuse Contact Phone Ext.", "Registrar Phone Ext", "Registrar Phone Ext."]),
    ("registrar_country", ["Registrar Country", "Sponsoring Registrar Country"]),
    ("registrar_iana_id", ["Registrar IANA ID", "Sponsoring Registrar IANA ID", "注册商互联网号码分配当局(IANA)ID(Sponsoring Registrar IANA ID)"]),
    ("registrar_expiry_date", ["Registrar Registration Expiration Date", "Expiration Date"]),
    ("registrar_street_address", ["Registrar Street Address", "Registrar Address", "Sponsoring Registrar Address", "Second Add"]),
    ("registrar_url", ["Registrar URL", "Sponsoring Registrar URL"]),
    ("registrar_whois_server", ["Registrar WHOIS Server", "Whois Server", "ReferralServer", "WHOIS Server", "WHOIS服务器(WHOIS Server)"]),
    ("registrar_fax", ["Registrar Fax", "Sponsoring Registrar Fax"]), # .do
    ("registrar_fax_ext", ["Registrar Fax Ext", "Registrar Fax Ext."]),
    ("registrar_city", ["Registrar City"]), # .sd
    ("registrar_customer_contact", ["Registrar Customer Service Contact", "Sponsoring Registrar Customer Service Contact"]), # .do
    ("registrar_customer_email", ["Registrar Customer Service Email", "Sponsoring Registrar Customer Service Email"]), # .do
    ("registrar_admin_contact", ["Registrar Admin Contact", "Sponsoring Registrar Admin Contact"]), # .sy
    ("registrar_admin_email", ["Sponsoring Registrar Admin Email"]), # .sy
    ("registrar_postal_code", ["Registrar Postal Code"]), # .bw
    ("registrar_state_province", ["Registrar State"]), # .bw

    # Admin
    ("admin_city", ["Admin City", "管理联系人所在城市(Admin City)"]),
    ("admin_contact_status", ["Admin Contact Status"]),
    ("admin_country", ["Admin Country", "管理联系人所在国家和地区(Admin Country)"]),
    ("admin_email", ["Admin Email", "Admin E-mail", "管理联系人电子邮件(Admin Email)"]),
    ("admin_fax", ["Admin FAX", "Admin Fax", "管理联系人传真(Admin Fax)"]),
    ("admin_fax_ext", ["Admin Fax Ext", "Admin Fax Ext.", "管理联系人传真分机(Admin Fax Ext)"]),
    ("admin_id", ["Admin ID", "管理联系人ID(Admin ID)"]),
    ("admin_name", ["Admin Name", "管理联系人姓名(Admin Name)"]),
    ("admin_organization", ["Admin Organisation", "Admin Organization", "管理联系人组织(Admin Organization)"]),
    ("admin_phone", ["Admin Phone", "管理联系人电话(Admin Phone)"]),
    ("admin_phone_ext", ["Admin Phone Ext", "Admin Phone Ext.", "管理联系人电话分机(Admin Phone Ext)"]),
    ("admin_postal_code", ["Admin Postal Code", "Admin PostalCode", "管理联系人邮政编码(Admin Postal Code)"]),
    ("admin_state_province", ["Admin State/Province", "管理联系人所在州/省(Admin State/Province)"]),
    ("admin_street_address", ["Admin Street", "管理联系人所在街道(Admin Street)"]),
    ("admin_ext", ["Admin Ext. City", "Admin Ext. Country", "Admin Ext. Name", "Admin Ext. Organization", "Admin Ext. Postal Code", "Admin Ext. State/Province", "Admin Ext. Street"]), # .ad
    ("admin_validation_state", ["Admin Validation State"]), # .swiss
    ("admin_public_id", ["Admin Public ID"]), # .swiss
    
    # Billing
    ("billing_city", ["Billing City"]),
    ("billing_contact_status", ["Billing Contact Status"]),
    ("billing_country", ["Billing Country"]),
    ("billing_email", ["Billing Email", "Billing E-mail"]),
    ("billing_fax", ["Billing FAX", "Billing Fax"]),
    ("billing_fax_ext", ["Billing Fax Ext", "Billing Fax Ext."]),
    ("billing_id", ["Billing ID"]),
    ("billing_name", ["Billing Name"]),
    ("billing_organization", ["Billing Organisation", "Billing Organization"]),
    ("billing_phone", ["Billing Phone"]),
    ("billing_phone_ext", ["Billing Phone Ext", "Billing Phone Ext."]),
    ("billing_postal_code", ["Billing Postal Code", "Billing PostalCode"]),
    ("billing_state_province", ["Billing State/Province"]),
    ("billing_street_address", ["Billing Street"]),
    ("billing_ext", ["Billing Ext. City", "Billing Ext. Country", "Billing Ext. Name", "Billing Ext. Organization", "Billing Ext. Postal Code", "Billing Ext. State/Province", "Billing Ext. Street"]), # .ad
    
    # Registrant
    ("registrant_city", ["Registrant City", "注册联系人所在城市(Registrant City)"]),
    ("registrant_contact_status", ["Registrant Contact Status"]),
    ("registrant_country", ["Registrant Country", "注册联系人所在国家和地区(Registrant Country)"]),
    ("registrant_email", ["Registrant Email", "Registrant E-mail", "注册联系人电子邮件(Registrant Email)"]),
    ("registrant_fax", ["Registrant FAX", "Registrant Fax", "注册联系人传真(Registrant Fax)"]),
    ("registrant_fax_ext", ["Registrant Fax Ext", "Registrant Fax Ext.", "注册联系人传真分机(Registrant Fax Ext)"]),
    ("registrant_id", ["Registrant ID", "注册联系人ID(Registrant ID)"]),
    ("registrant_name", ["Registrant Name", "注册联系人姓名(Registrant Name)"]),
    ("registrant_organization", ["Registrant Organisation", "Registrant Organization", "注册联系人组织(Registrant Organization)"]),
    ("registrant_phone", ["Registrant Phone", "注册联系人电话(Registrant Phone)"]),
    ("registrant_phone_ext", ["Registrant Phone Ext", "Registrant Phone Ext.", "注册联系人电话分机(Registrant Phone Ext)"]),
    ("registrant_postal_code", ["Registrant Postal Code", "Registrant PostalCode", "注册联系人邮政编码(Registrant Postal Code)"]),
    ("registrant_state_province", ["Registrant State/Province", "注册联系人所在州/省(Registrant State/Province)"]),
    ("registrant_street_address", ["Registrant Street", "注册联系人所在街道(Registrant Street)"]),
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
    ("tech_id", ["Tech ID", "技术联系人ID(Tech ID)"]),
    ("tech_name", ["Tech Name", "技术联系人姓名(Tech Name)"]),
    ("tech_organization", ["Tech Organisation", "Tech Organization", "技术联系人组织(Tech Organization)"]),
    ("tech_phone", ["Tech Phone", "技术联系人电话(Tech Phone)"]),
    ("tech_phone_ext", ["Tech Phone Ext", "Tech Phone Ext.", "技术联系人电话分机(Tech Phone Ext)"]),
    ("tech_postal_code", ["Tech Postal Code", "Tech PostalCode", "技术联系人邮政编码(Tech Postal Code)"]),
    ("tech_state_province", ["Tech State/Province", "技术联系人所在州/省(Tech State/Province)"]),
    ("tech_street_address", ["Tech Street", "技术联系人所在街道(Tech Street)"]),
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
    ("reseller_name", ["Reseller"]), # quite rare
    ("reseller_email", ["Reseller Email", "Reseller E-mail"]), # quite rare
    ("reseller_url", ["Reseller URL"]), # quite rare
    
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
