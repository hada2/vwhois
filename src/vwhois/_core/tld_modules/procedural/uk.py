import re
from typing import List

from vwhois._core.tld_modules._shared.procedural import add_field, dedupe_inplace, first, normalize
from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    text = normalize(whois_result)
    info = WhoisDataExt()

    def lines_after_header(header: str) -> List[str]:
        next_headers = r"Domain name:|Data validation:|Registrar:|Relevant dates:|Registration status:|Name servers:|WHOIS lookup made at|--"
        match = re.search(
            rf"(?ms)^\s*{re.escape(header)}:\s*\n(?P<body>.*?)(?=^\s*(?:{next_headers})|\Z)",
            text,
        )
        if not match:
            return []
        return [line.strip() for line in match.group("body").splitlines() if line.strip()]

    add_field(info, "domain_name", first(r"(?m)^\s*Domain name:\s*\n\s*([^\n]+)$", text, re.M))
    add_field(info, "domain_name", first(r'(?m)^\s*No match for "([^"]+)"\.$', text, re.M))
    add_field(info, "domain_creation_date", first(r"(?m)^\s*Registered on:\s*([^\n]+)$", text, re.M))
    add_field(info, "registry_expiry_date", first(r"(?m)^\s*Expiry date:\s*([^\n]+)$", text, re.M))
    add_field(info, "domain_updated_date", first(r"(?m)^\s*Last updated:\s*([^\n]+)$", text, re.M))
    add_field(info, "dnssec", first(r"(?m)^\s*DNSSEC:\s*([^\n]+)$", text, re.M))
    add_field(info, "domain_status", first(r"(?m)^\s*(This domain name has not been registered\.)$", text, re.M))

    for line in lines_after_header("Data validation"):
        add_field(info, "extra_data_validation", line)

    for line in lines_after_header("Registration status"):
        add_field(info, "domain_registration_status", line)

    registrar_lines = lines_after_header("Registrar")
    if registrar_lines:
        registrar_head = registrar_lines[0]
        tag_match = re.search(r"\[Tag = ([^\]]+)\]", registrar_head)
        if tag_match:
            add_field(info, "extra_registrar_tag", tag_match.group(1))
            registrar_head = re.sub(r"\s*\[Tag = [^\]]+\]\s*$", "", registrar_head).strip()
        add_field(info, "registrar_name", registrar_head)

        for line in registrar_lines[1:]:
            if line.startswith("URL:"):
                url = line.split(":", 1)[1].strip()
                if url not in {"http://", "https://"}:
                    add_field(info, "registrar_url", url)

    for line in lines_after_header("Name servers"):
        match = re.match(r"^([A-Za-z0-9.-]+)(?:\s+(.+))?$", line)
        if not match:
            continue
        add_field(info, "name_server", match.group(1))
        trailing = (match.group(2) or "").strip()
        if trailing:
            for ip in re.split(r"\s+", trailing):
                if ip:
                    add_field(info, "name_server_ip", ip)

    dedupe_inplace(info)

    return info
