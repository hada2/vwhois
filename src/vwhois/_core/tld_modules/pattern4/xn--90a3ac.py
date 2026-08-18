"""xn--90a3ac: .срб is the Cyrillic .rs, same registry and format."""

from vwhois._core.tld_modules.pattern4.rs import field_matchers  # noqa: F401


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "23.10.2013 00:35:36", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


