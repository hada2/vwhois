"""Pattern 3 — line records needing a TLD-specific vocabulary.

Same one-record-per-line extraction as patterns 1 and 2, but neither shared
vocabulary covers the registry's key names, so each module defines its own
``field_matchers`` (and ``multiline_keys`` where a value continues across
lines). This is the first pattern whose modules carry real content.
"""
