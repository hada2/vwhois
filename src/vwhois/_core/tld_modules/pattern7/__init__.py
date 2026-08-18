"""Pattern 7 — the server answered, and the answer is worthless.

The distinction from pattern 8 is at the transport layer, not in the text: a
pattern 7 query *completed*. Something came back over the connection and it
carries no registration data — a redirect to a web form, an access-denied
notice, bare terms of use — or the peer completed the TCP handshake and then
dropped without sending anything.

Modules here have no body; the dispatcher returns an empty ``WhoisDataExt``
without loading them. A TLD whose queries never complete at all belongs in
``pattern8``; one whose answers do carry records belongs in 1-6.

Membership also requires that the TLD still carry a WHOIS server in the
bundled metadata. Routing is metadata-driven: once IANA drops the server,
``resolver.py`` sends the TLD to RDAP and nothing can reach a module here, so
the module would assert a dispatch that never happens. The empty
``whois_server`` already records that the TLD does not serve WHOIS, and it is
refreshed from IANA where a module is refreshed by hand.
``test_pattern_directory_contract`` pins this.

Most of this directory is one event: through 2026 registries retired port 43
and moved registration data to RDAP, leaving the old server up to answer with
a stub. GMO Registry alone accounts for 46 of these modules. It kept its IANA
WHOIS servers, so those queries do still reach WHOIS and an empty result is
the correct one. The stub names ``rdap.gmoregistry.net`` and dates the
retirement to 2026-05-01. The membership is not guesswork: the TLDs whose
captures carry that notice, the ones that answer with it today, and the ones
IANA lists under the ``gmoregistry.net`` RDAP base are the same 46 either way.

Identity Digital retired the same way but lost its IANA WHOIS servers with it,
which is what the rule above is for: port 43 still answers ``TLD is not
supported.`` for those 63 TLDs, and no query has been routed there since, so
they are moduleless rather than filed here.
"""
