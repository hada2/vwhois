from vwhois._core.tld_modules.pattern5.tn import parse


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "27-11-2012 15:54:29 GMT+1", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


