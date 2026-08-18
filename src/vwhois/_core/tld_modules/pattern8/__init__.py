"""Pattern 8 — the query never completed: timeout or reset.

The connection does not deliver a response at all. A read that times out, a
connection refused or reset, a name that does not resolve: nothing arrives, so
there is nothing to parse and nothing to store.

Handled exactly as pattern 7 -- no module body, an empty ``WhoisDataExt`` from
the dispatcher -- but the two say different things, and the difference is
checkable: a pattern 8 TLD should have no captures, because a capture means a
response arrived. One that does have captures belongs in ``pattern7``, or in a
parsing pattern if the response carries records.

And, as in ``pattern7``, a module belongs here only while the TLD still has a
WHOIS server in the bundled metadata. Without one the TLD routes to RDAP and
the module is unreachable, so the timeout it claims to record is a timeout
nothing would ever hit. ``.apple`` was the one such case: ``whois.nic.apple``
does not resolve *and* IANA lists no server for it, so the metadata carries
the finding and the module is gone.
"""
