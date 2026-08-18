"""uk: Nominet answers for .uk, and JANET answers for the .ac.uk under it.

Two registries, two formats. Nominet indents a value under a heading that ends
in a colon; JANET puts the heading at the margin and tabs the value in. The
second is not a variant of the first -- it names different things, "Registered
By" where Nominet says "Registrar" -- so it is read separately.
"""

import re
from typing import Dict, List

from vwhois._core.tld_modules._shared.procedural import add_field, dedupe_inplace, first, normalize
from vwhois._core.whois_data import WhoisDataExt

# A postcode as the Royal Mail writes it, which is how both registries close an
# address: the line after it is the country and the line before it the town.
_UK_POSTCODE = re.compile(r"^[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}$")


def _janet_sections(text: str) -> Dict[str, List[str]]:
    """Heading -> the lines tabbed in under it, for JANET's format."""
    sections: Dict[str, List[str]] = {}
    headings = list(re.finditer(r"(?m)^(?P<head>[A-Z][A-Za-z ]*):[ \t]*$", text))
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        body = [line.strip() for line in text[heading.end() : end].splitlines() if line.strip()]
        if body:
            sections[heading.group("head")] = body
    return sections


def _add_address(info: WhoisDataExt, prefix: str, lines: List[str]) -> None:
    """An address block as both .uk registries close it.

    The postcode is the anchor: what follows it is the country, what precedes
    it the town, and the rest is the street. Phone, fax and e-mail share the
    block on JANET's side, each marked by the registry -- the parenthesis is
    the key rather than part of the number, so it is not stored with it.
    """
    body: List[str] = []
    for line in lines:
        marker = re.search(r"\((Phone|FAX|Fax)\)$", line)
        if marker:
            field = "phone" if marker.group(1).lower() == "phone" else "fax"
            add_field(info, f"{prefix}_{field}", line[: marker.start()].strip())
        elif "@" in line and " " not in line:
            add_field(info, f"{prefix}_email", line)
        else:
            body.append(line)

    postcode_at = next((index for index, line in enumerate(body) if _UK_POSTCODE.match(line)), None)
    if postcode_at is None:
        for line in body:
            add_field(info, f"{prefix}_street_address", line)
        return

    add_field(info, f"{prefix}_postal_code", body[postcode_at])
    for line in body[postcode_at + 1 :]:
        add_field(info, f"{prefix}_country", line)
    town = body[:postcode_at]
    if town:
        add_field(info, f"{prefix}_city", town[-1])
    for line in town[:-1]:
        add_field(info, f"{prefix}_street_address", line)


def _parse_janet(text: str) -> WhoisDataExt:
    """The format JANET serves for .ac.uk, heading at the margin, value tabbed."""
    info = WhoisDataExt()
    sections = _janet_sections(text)

    for heading, field in (
        ("Domain", "domain_name"),
        # Two headings for the body behind the name: who it was registered for
        # and who owns it. They are usually the same organisation under two
        # descriptions -- "University of Teesside" and "Teesside University" --
        # and both are what the registry answered.
        ("Registered For", "registrant_organization"),
        ("Domain Owner", "registrant_organization"),
        ("Registered By", "registrar_name"),
        ("Registrant Contact", "registrant_name"),
        ("Renewal date", "registry_expiry_date"),
        ("Entry updated", "domain_updated_date"),
        ("Entry created", "domain_creation_date"),
    ):
        for line in sections.get(heading, []):
            add_field(info, field, line)

    for line in sections.get("Servers", []):
        parts = line.split()
        if not parts:
            continue
        add_field(info, "name_server", parts[0])
        for address in parts[1:]:
            add_field(info, "name_server_ip", address)

    _add_address(info, "registrant", sections.get("Registrant Address", []))

    dedupe_inplace(info)
    return info


def parse(whois_result: str) -> WhoisDataExt:
    text = normalize(whois_result)
    # Nominet indents its headings; JANET starts them at the margin. Nothing
    # else in the corpus opens a line with "Domain:" and no value after it.
    if re.search(r"(?m)^Domain:[ \t]*$", text):
        return _parse_janet(text)
    info = WhoisDataExt()

    def lines_after_header(header: str) -> List[str]:
        next_headers = (
            r"Domain name:|Data validation:|Registrar:|Relevant dates:|Registration status:|Name servers:"
            r"|Registrant:|Registrant type:|Registrant's address:|WHOIS lookup made at|--"
        )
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

    # Nominet withholds the registrant on most domains and prints it on the
    # ones it does not -- a government body here, under three headings none of
    # which was read. "Registrant type" is what kind of body holds the name,
    # which is what extra_owner_type holds for .lu.
    for line in lines_after_header("Registrant"):
        add_field(info, "registrant_name", line)
    for line in lines_after_header("Registrant type"):
        add_field(info, "extra_owner_type", line)
    _add_address(info, "registrant", lines_after_header("Registrant's address"))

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
