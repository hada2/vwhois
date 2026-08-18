"""Pattern 6 — procedural parsing plus a follow-up contact query.

As pattern 5, but the response carries contact handles instead of contact
data. A module's ``parse(...)`` declares a ``contact_lookup`` parameter and the
client passes a callback that resolves the handles (e.g. ``.jp``).
"""
