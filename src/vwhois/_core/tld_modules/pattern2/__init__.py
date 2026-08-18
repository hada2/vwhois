"""Pattern 2 — gTLD-like, but needing the variant vocabulary.

The same extraction path as pattern 1, kept as a separate namespace for TLDs
that still behave like gTLDs but whose responses use variant key names. Every
module re-exports ``_shared/gtld_keys_extended`` — the pattern 1 vocabulary
plus those variant keys and the ``multiline_keys`` their formats need. Like
pattern 1, a module declares nothing TLD-specific; it records which shared
vocabulary was verified against real captures.
"""
