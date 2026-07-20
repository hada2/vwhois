def get_tld(domain):
    return domain.strip(".").split(".")[-1]
