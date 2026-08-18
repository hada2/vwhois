"""TWNIC's IDN response format, shared by ``.台灣`` and ``.台湾``.

TWNIC serves both Taiwanese IDN TLDs from ``whois.twnic.net.tw`` in one format,
which is not the one ``.tw`` itself uses: the keys are Chinese
(``註冊原型域名``), and a record leads with the variant block the registry
reserves alongside the registered name. Both TLDs re-export from here rather
than one importing the other, because ``xn--kpry57d`` is not a Python
identifier.
"""

field_matchers = [
    # Domain
    (
        "domain_name",
        [
            r"(?mi)^\s*Domain Name:\s*([^(\r\n]+?)(?:\s*\([^)]+\))?\s*$",
            r"(?mi)^\s*註冊原型域名:\s*([^(\r\n]+?)(?:\s*\([^)]+\))?\s*$",
        ],
    ),
    ("domain_status", [r"(?mi)^\s*Domain Status:\s*([^\r\n]+)"]),
    ("domain_creation_date", [r"(?mi)^\s*Record created on\s+([0-9][^\r\n]*)"]),
    # IDN
    (
        "idn_name_ace",
        [
            r"(?mi)^\s*Domain Name:\s*[^()\r\n]+\(([^)\r\n]+)\)\s*$",
            r"(?mi)^\s*註冊原型域名:\s*[^()\r\n]+\(([^)\r\n]+)\)\s*$",
        ],
    ),
    (
        "idn_variant_name",
        [r"(?mi)^(?:\s*繁體對照字域名:|\s*簡体對照字域名:|\s*自動解析域名:|[ \t]{6,})([^()\r\n]+?)[ \t]*\([^)]+\)\s*$"],
    ),
    (
        "idn_variant_name_ace",
        [r"(?mi)^(?:\s*繁體對照字域名:|\s*簡体對照字域名:|\s*自動解析域名:|[ \t]{6,})[^()\r\n]+[ \t]*\(([^)\r\n]+)\)\s*$"],
    ),
    (
        "extra_idn_reserved_variants",
        [r"(?ms)^\s*保留字域名\(由下列相關字組合之域名\):\s*\n(.*?)(?=^\s*Domain Status:)"],
    ),
    # Name Server
    (
        "name_server",
        [r"(?ms)^\s*Domain servers in listed order:\s*\n((?:\s*[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.?\s*\n)+)"],
    ),
    # Registry
    ("registry_expiry_date", [r"(?mi)^\s*Record expires on\s+([0-9][^\r\n]*)"]),
    # Registrar
    ("registrar_name", [r"(?mi)^\s*Registration Service Provider:\s*([^\r\n]+)"]),
    ("registrar_url", [r"(?mi)^\s*Registration Service URL:\s*(https?://[^\s]+)"]),
    (
        "registrar_email",
        [r"(?mi)^\s*Registrar Abuse Contact Email:\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"],
    ),
    # Registrant
    # The lookahead names the lines that follow the organisation -- the email,
    # the country code, the redaction marker -- so the capture stops before
    # them. The country entry is anchored: unanchored it read as "a line
    # starting with two capitals", which is most of an all-capitals company
    # name, and dropped DECATHLON SA, LENWIN PLASTIC INDUSTRY CO., LTD and
    # ROLEX SA. It matches the country matcher's class below, both cases,
    # because .台湾 has a registrant whose country line is lower case.
    (
        "registrant_organization",
        [
            r"(?msi)^\s*Registrant:\s*\n(?:[ \t]*\n)*((?:(?![ \t]*(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\(Redacted for privacy\)|[A-Za-z]{2}[ \t]*$|Administrative Contact:|Technical Contact:|Record expires on))[ \t]*[^\r\n]*\S[^\r\n]*\n){1,2})"
        ],
    ),
    (
        "registrant_email",
        [
            r"(?ms)^\s*Registrant:\s*\n(?:(?!^\s*(?:Administrative Contact:|Technical Contact:|Record expires on|Record created on|Domain servers in listed order:|Registration Service Provider:|Registration Service URL:|Registrar Abuse Contact Email:)).*\n)*?\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*$"
        ],
    ),
    # Both cases: one .台湾 registrant's country line reads "tw".
    (
        "registrant_country",
        [
            r"(?ms)^\s*Registrant:\s*\n(?:(?!^\s*(?:Administrative Contact:|Technical Contact:|Record expires on|Record created on|Domain servers in listed order:|Registration Service Provider:|Registration Service URL:|Registrar Abuse Contact Email:)).*\n)*?\s*([A-Za-z]{2})\s*$"
        ],
    ),
    # Admin
    ("admin_name", [r"(?ms)^\s*Administrative Contact:\s*\n\s*([^\r\n]+)"]),
    # Tech
    ("tech_name", [r"(?ms)^\s*Technical Contact:\s*\n\s*([^\r\n]+)"]),
]
