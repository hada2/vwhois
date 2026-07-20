from vwhois._core.tld_modules._shared.registries.whoisd import parse as _parse
from vwhois._core.whois_data import WhoisDataExt


def parse(whois_result: str) -> WhoisDataExt:
    return _parse(
        whois_result,
        domain_creation_date_format="dd.mm.yyyy HH:MM:SS",
        domain_updated_date_format="dd.mm.yyyy HH:MM:SS",
        registry_expiry_date_format="dd.mm.yyyy",
        support_keyset=True,
        prefer_latest_changed_for_domain=True,
    )
