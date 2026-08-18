import re

from vwhois._core.whois_data import WhoisDataExt


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "24-11-2009", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


def _join_name(given: str, family: str) -> str:
    parts = []
    for part in (given, family):
        if not part:
            continue
        token = part.strip()
        if not token or token in {".", "-"}:
            continue
        parts.append(token)
    return " ".join(parts)


def parse(whois_result: str) -> WhoisDataExt:
    text = whois_result.replace("\r", "")
    info = WhoisDataExt()

    def add(field: str, value: str) -> None:
        value = value.strip()
        if value and value not in getattr(info, field):
            getattr(info, field).append(value)

    def first(pattern: str) -> str:
        match = re.search(pattern, text)
        return match.group(1).strip() if match else ""

    admin_given = first(r"Administrative Contact Information:\s*[\s\S]*?Given [Nn]ame:[ \t]*([^\r\n]+)")
    admin_family = first(r"Administrative Contact Information:\s*[\s\S]*?Family name:[ \t]*([^\r\n]+)")
    tech_given = first(r"Technical Contact Information:\s*[\s\S]*?Given [Nn]ame:[ \t]*([^\r\n]+)")
    tech_family = first(r"Technical Contact Information:\s*[\s\S]*?Family name:[ \t]*([^\r\n]+)")

    single_patterns = [
        ("domain_name", r"(?mi)^\s*Domain Name:[ \t]*([^\r\n]+)"),
        ("idn_name", r"(?mi)^\s*Bundled Domain Name:[ \t]*([^\r\n]+)"),
        ("domain_status", r"(?mi)^\s*Domain Status:[ \t]*([^\r\n]+)"),
        # HKIRC writes the DNSSEC state on the key's own line or on the one
        # below it, and the second form is the common one: 95 of the 112
        # captures that report DNSSEC at all put the value underneath, so the
        # field was empty for every one of them. The continuation is only read
        # when it carries no colon of its own, so an empty DNSSEC key cannot
        # swallow the record that follows it.
        ("dnssec", r"(?mi)^\s*DNSSEC:[ \t]*(?:\n[ \t]*(?![^\n]*:))?([^\r\n]+)"),
        ("extra_domain_contract_version", r"(?mi)^\s*Contract Version:[ \t]*([^\r\n]+)"),
        ("registrar_name", r"(?mi)^\s*Registrar Name:[ \t]*([^\r\n]+)"),
        ("registrant_organization", r"Registrant Contact Information:\s*[\s\S]*?Company English Name.*?:[ \t]*([^\r\n]*)"),
        ("extra_registrant_organization_local", r"Registrant Contact Information:\s*[\s\S]*?Company Chinese name:[ \t]*([^\r\n]*)"),
        ("registrant_name", r"Registrant Contact Information:\s*[\s\S]*?Holder English Name.*?:[ \t]*([^\r\n]*)"),
        ("extra_registrant_name_local", r"Registrant Contact Information:\s*[\s\S]*?Holder Chinese Name:[ \t]*([^\r\n]*)"),
        ("registrant_street_address", r"Registrant Contact Information:\s*[\s\S]*?Address:[ \t]*([^\r\n]+(?:\n(?!\s*(?:Country:|Email:|Domain Name Commencement Date:|Expiry Date:|Re-registration Status:))[^\r\n]+)*)"),
        ("registrant_country", r"Registrant Contact Information:\s*[\s\S]*?Country:[ \t]*([^\r\n]+)"),
        ("registrant_email", r"Registrant Contact Information:\s*[\s\S]*?Email:[ \t]*([^\r\n]+)"),
        # HKIRC uses two layouts. One has no "Domain Name Information:" header
        # and puts these three after the registrant block; the other puts them
        # in that header, above it. Anchoring on the registrant block matched
        # only the first, and 70 of 138 captures are the second -- they lost
        # both registration dates. Each key appears at most once in a response,
        # so matching it unanchored is unambiguous, and these are facts about
        # the domain rather than about the registrant contact anyway.
        ("domain_creation_date", r"(?mi)^\s*Domain Name Commencement Date:[ \t]*([0-9\-]+)"),
        ("registry_expiry_date", r"(?mi)^\s*Expiry Date:[ \t]*([^\r\n]+)"),
        ("extra_domain_reregistration_status", r"(?mi)^\s*Re-registration Status:[ \t]*([^\r\n]+)"),
        ("admin_organization", r"Administrative Contact Information:\s*[\s\S]*?Company [Nn]ame:[ \t]*([^\r\n]+)"),
        ("admin_street_address", r"Administrative Contact Information:\s*[\s\S]*?Address:[ \t]*([^\r\n]+(?:\n(?!\s*(?:Country:|Phone:|Fax:|Email:|Account Name:))[^\r\n]+)*)"),
        ("admin_country", r"Administrative Contact Information:\s*[\s\S]*?Country:[ \t]*([^\r\n]+)"),
        ("admin_phone", r"Administrative Contact Information:\s*[\s\S]*?Phone:[ \t]*([^\r\n]+)"),
        ("admin_fax", r"Administrative Contact Information:\s*[\s\S]*?Fax:[ \t]*([^\r\n]*)"),
        ("admin_email", r"Administrative Contact Information:\s*[\s\S]*?Email:[ \t]*([^\r\n]+)"),
        ("admin_id", r"Administrative Contact Information:\s*[\s\S]*?Account Name:[ \t]*([^\r\n]+)"),
        ("tech_organization", r"Technical Contact Information:\s*[\s\S]*?Company [Nn]ame:[ \t]*([^\r\n]+)"),
        ("tech_street_address", r"Technical Contact Information:\s*[\s\S]*?Address:[ \t]*([^\r\n]+(?:\n(?!\s*(?:Country:|Phone:|Fax:|Email:))[^\r\n]+)*)"),
        ("tech_country", r"Technical Contact Information:\s*[\s\S]*?Country:[ \t]*([^\r\n]+)"),
        ("tech_phone", r"Technical Contact Information:\s*[\s\S]*?Phone:[ \t]*([^\r\n]+)"),
        ("tech_fax", r"Technical Contact Information:\s*[\s\S]*?Fax:[ \t]*([^\r\n]*)"),
        ("tech_email", r"Technical Contact Information:\s*[\s\S]*?Email:[ \t]*([^\r\n]+)"),
        ("extra_domain_prohibit_status", r"Status Information:\s*[\s\S]*?Domain Prohibit Status:[ \t]*([^\r\n]+)"),
    ]

    for field, pattern in single_patterns:
        value = first(pattern)
        if value:
            add(field, value)

    admin_name = _join_name(admin_given, admin_family)
    if admin_name:
        add("admin_name", admin_name)

    tech_name = _join_name(tech_given, tech_family)
    if tech_name:
        add("tech_name", tech_name)

    for pattern in [
        r"Registrar Contact Information:[^\n]*?Email:[ \t]*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
        r"Registrar Contact Information:[^\n]*?Email address:[ \t]*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
        r"Registrar Contact Information:[ \t]*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
    ]:
        value = first(pattern)
        if value:
            add("registrar_email", value)
            break

    for pattern in [
        r"Registrar Contact Information:[^\n]*Hotline:[ \t]*([+0-9][0-9 +()\ -]*[0-9])",
        r"Registrar Contact Information:[^\n]*Phone:[ \t]*([+0-9][0-9 +()\ -]*[0-9])",
        r"Registrar Contact Information:[^\n]*Tel\. No:[ \t]*([+0-9][0-9 +()\ -]*[0-9])",
    ]:
        value = first(pattern)
        if value:
            add("registrar_phone", value)
            break

    reseller_match = re.search(r"(?mi)^\s*Reseller:[ \t]*([^\r\n\S]*\S[^\r\n]*)", text)
    if reseller_match:
        add("reseller_name", reseller_match.group(1))

    name_servers_match = re.search(
        r"(?s)Name Servers Information:\s*\n(.*?)(?=\n\s*Status Information:|\Z)",
        text,
    )
    if name_servers_match:
        for line in name_servers_match.group(1).splitlines():
            host = line.strip()
            if host:
                add("name_server", host)

    active_match = re.search(r"(?ms)^Active variants\s*\n(.*?)(?=^\s*Inactive variants|\n\s*Registrar Name:|\Z)", text)
    if active_match:
        for variant in re.findall(r"(?mi)^\s*Variant:\s*([^\r\n]+?)\s+Punycode:", active_match.group(1)):
            add("extra_idn_active_variants", variant)

    inactive_match = re.search(r"(?ms)^Inactive variants\s*\n(.*?)(?=^\s*Registrar Name:|\Z)", text)
    if inactive_match:
        for variant in re.findall(r"(?mi)^\s*Variant:\s*([^\r\n]+?)\s+Punycode:", inactive_match.group(1)):
            add("extra_idn_inactive_variants", variant)

    return info
