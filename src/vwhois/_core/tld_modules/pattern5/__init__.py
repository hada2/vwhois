"""Pattern 5 — needs a dedicated parser.

Contacts, nssets, keysets, registrar blocks and object references whose
extraction depends on where in the response the parser is, so each module
exports ``parse(...)`` rather than declarative matchers.
"""
