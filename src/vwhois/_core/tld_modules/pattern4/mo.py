"""mo: Monic's format — two sentences and a name-server block, not records.

Only the domain name is a ``Key: Value`` line. The dates are prose ("Record
created on 2018-09-13 16:42:21.926989") and the name servers are a block under
a dashed rule, so nothing here is reachable line by line.

``.澳門`` is served the same way and re-exports this list, adding nothing: the
IDN response uses the same ``Domain Name(Punycode)`` key that is already here.
"""

field_matchers = [
    # Domain
    # "Domain Name:" cannot match "Domain Name(Punycode):" -- the colon has to
    # follow "Name" directly.
    ("domain_name", [r"(?m)^Domain Name:\s*(.+?)\s*$"]),
    ("domain_creation_date", [r"(?m)^Record created on\s+(.+?)\s*$"]),
    # IDN
    ("idn_name_ace", [r"(?m)^Domain Name\(Punycode\):\s*(.+?)\s*$"]),
    # Registry
    ("registry_expiry_date", [r"(?m)^Record expires on\s+(.+?)\s*$"]),
    # Name Server
    ("name_server", [r"(?ms)^Domain name servers:\s*\n\s*-+\s*\n((?:[^\n\s][^\n]*\n)+)"]),
]
