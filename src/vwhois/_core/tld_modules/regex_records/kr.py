field_matchers = [
    # Domain
    ("domain_name", [r"(?m)^(?:Domain Name|도메인이름)\s*:\s*([^\n]+)"]),
    ("domain_status", [r"(?m)^Domain Status\s*:\s*([^\n]+)"]),
    ("domain_creation_date", [r"Registered(?:\s*Date)?\s*:\s*([0-9]{4}\.\s*[0-9]{2}\.\s*[0-9]{2}\.)"]),
    ("domain_updated_date", [r"Last Updated Date\s*:\s*([0-9]{4}\.\s*[0-9]{2}\.\s*[0-9]{2}\.)"]),

    # Name Server
    ("name_server", [r"(?m)^   Host Name\s*:\s*([^\s]+)"]),
    ("name_server_ip", [
        r"(?m)^   IP Address\s*:\s*([0-9A-Fa-f:.]+)",
        r"(?m)^   IP 주소\s*:\s*([0-9A-Fa-f:.]+)",
    ]),

    # DNSSEC
    ("dnssec", [r"(?m)^DNSSEC\s*:\s*(unsigned|signed|미서명|서명)\s*$"]),

    # Registry
    ("registry_expiry_date", [r"Expiration Date\s*:\s*([0-9]{4}\.\s*[0-9]{2}\.\s*[0-9]{2}\.)"]),

    # Registrar
    ("registrar_name", [r"Authorized Agency\s*:\s*([^(\n]+)"]),
    ("registrar_url", [r"Authorized Agency\s*:\s*[^(\n]*\(\s*(https?://[^\s)]+)\s*\)"]),
    ("extra_registrar_organization", [r"(?im)^등록대행자\s*:\s*(.+?)(?:\(\s*https?://[^\s)]+\s*\))?\s*$"]),

    # Registrant
    ("registrant_name", [
        r"(?im)^Registrant\s*:\s*(?!.*\b(?:Inc\.?|LLC|Ltd\.?|Corp\.?|Corporation|Company|University|Association|Institute|Agency|Center|Co\.,?\s*Ltd\.?|Limited)\b)([^\n]+)"
    ]),
    ("registrant_organization", [
        r"(?im)^Registrant\s*:\s*([^\n]*(?:\b(?:Inc\.?|LLC|Ltd\.?|Corp\.?|Corporation|Company|University|Association|Institute|Agency|Center|Co\.,?\s*Ltd\.?|Limited)\b)[^\n]*)"
    ]),
    ("registrant_street_address", [r"Registrant Address\s*:\s*([^\n]+)"]),
    ("registrant_postal_code", [r"Registrant Zip Code\s*:\s*([0-9A-Za-z\-]+)"]),
    ("extra_registrant_organization_local", [
        r"(?im)^등록인\s*:\s*([^\n]*(?:주식회사|유한회사|\(주\)|㈜|학교|대학교|협회|재단|법인|공사|공단|센터|연구소|병원|은행)[^\n]*)"
    ]),
    ("extra_registrant_name_local", [
        r"(?im)^등록인\s*:\s*((?!(?:[^\n]*(?:주식회사|유한회사|\(주\)|㈜|학교|대학교|협회|재단|법인|공사|공단|센터|연구소|병원|은행)))[^\n]+)"
    ]),
    ("extra_registrant_street_address_local", [r"(?im)^등록인 주소\s*:\s*([^\n]+)"]),

    # Admin
    ("admin_name", [r"Administrative Contact\(AC\)\s*:\s*([^\n]+)"]),
    ("extra_admin_name_local", [r"(?im)^책임자\s*:\s*([^\n]+)"]),
    ("admin_email", [r"AC E-?Mail\s*:\s*([^\s]+)"]),
    ("admin_phone", [r"AC Phone Number\s*:\s*([0-9.+\-]+)"]),

    # Others
    ("extra_publishes", [r"Publishes\s*:\s*([YN])"]),
]
