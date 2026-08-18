"""Pattern 1 — the shared gTLD vocabulary parses these losslessly.

Every module here re-exports ``_shared/gtld_keys`` unchanged, because that is
all these TLDs need: real WHOIS samples were captured in the dev dataset and
every key/value line in them was already covered by the shared vocabulary, so
there is nothing TLD-specific to add.

**A module here is a verification record, not routing.** A TLD absent from
every pattern directory already falls back to the same vocabulary (see
``WhoisParser._parse_line_strategy``), so these files change no behaviour.
What their presence records is *that the default was checked and found
sufficient* — which distinguishes them from the TLDs that merely default by
omission because nobody has looked yet. That distinction is not derivable
from the TLD metadata: ``alipay``, ``ferrari`` and ``playstation`` are
generic gTLDs with a WHOIS server, structurally indistinguishable from the
TLDs here, and have never been examined.

Membership is re-derivable from the dataset: ``dev gen line-default`` emits a
module only when a TLD's captured samples contain no key outside
``gtld_keys``. ``test_pattern_directory_contract`` locks the invariants.
"""
