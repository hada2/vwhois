from vwhois._core.tld_modules._shared.registries.whoisd import parse as _parse
from vwhois._core.whois_data import WhoisDataExt


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "31.10.2016 18:00:00", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


def parse(whois_result: str) -> WhoisDataExt:
    return _parse(
        whois_result,
        domain_creation_date_format="dd.mm.yyyy HH:MM:SS",
        domain_updated_date_format="dd.mm.yyyy HH:MM:SS",
        registry_expiry_date_format="dd.mm.yyyy",
        support_keyset=True,
    )
