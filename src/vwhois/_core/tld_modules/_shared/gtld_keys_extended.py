"""gTLD vocabulary plus variant keys and multiline keys (line_records, extended).

"Shared" means more than one registry emits it. A key only one TLD can produce
belongs to that TLD's module, not here: usTLD's Nexus and Domain Manager
fields, twenty of them, used to sit in this list and were one registry's
national policy wearing the name of a shared vocabulary. They now live in
``pattern3/us.py``.
"""

from vwhois._core.tld_modules._shared.gtld_keys import field_matchers as gtld_field_matchers

field_matchers = gtld_field_matchers + [
    # Domain
    ("extra_domain_purge_date", ["Purge Date"]),  # .so and 10 others
    # The end of the redemption grace period, which the same response prints
    # above the purge that follows it: .cx, .nf and .so carry both keys at
    # once, so this is not the purge date under another name.
    ("extra_domain_redemption_expiry_date", ["Redemption Expiry Date"]),  # .bi .cx .do .nf .so
    # Why a name cannot be registered, printed under the status that says it
    # cannot: "Prohibited String - Domain Cannot Be Registered" on .do, "No
    # Object Found" on .bi, and .fo carries the key with nothing after it.
    # That is .au's "Status Reason" under another name.
    ("extra_domain_status_reason", ["Notes"]),
]

multiline_keys = {"Registrar Street Address"}
