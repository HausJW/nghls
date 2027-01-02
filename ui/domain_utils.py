# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""Registrierbare Domain (eTLD+1) ohne externe Bibliothek.

Warum nicht `tldextract`? Es laedt eine Public-Suffix-Liste nach - im Container ohne
Netzzugang beim Start unzuverlaessig, und die Liste veraltet. Diese Variante deckt die
Faelle ab, die im Heimnetz vorkommen, und ist nachvollziehbar.

Der Algorithmus:
  - Domain in Labels zerlegen
  - Wenn die letzten zwei Labels eine bekannte Zwei-Teil-Endung sind (co.uk, com.au, ...),
    dann sind es die letzten DREI
  - Sonst die letzten ZWEI
  - Einzel-Label (localhost, .local) bleibt wie es ist
"""
# Endungen, bei denen die registrierbare Domain drei Labels hat (Beispiel: bbc.co.uk)
# A-119: Endungen, die keine echte registrierbare Domain ergeben.
# .local  = mDNS (RFC 6762), nie im DNS aufloesbar
# .invalid, .test = reserviert (RFC 2606), existieren nie
# .arpa  = Infrastruktur (in-addr.arpa, ip6.arpa), keine Organisation
# .localhost = Loopback (RFC 6761)
NON_DOMAIN_SUFFIXES = {
    "local", "invalid", "test", "arpa", "localhost",
    "onion", "example", "internal", "lan", "home", "corp",
}

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br",
    "co.za", "org.za",
    "com.tr", "com.cn", "com.hk", "com.sg", "com.mx", "com.ar", "com.pl",
    "co.in", "net.in", "org.in",
    "co.kr", "or.kr",
    "com.tw", "com.ua", "com.ru",
    "co.il", "org.il",
}


def registrable_domain(domain):
    """Gibt die registrierbare Domain zurueck.

    'cdn3.signal.org'                        -> 'signal.org'
    '1d.tlu.dl.delivery.mp.microsoft.com'    -> 'microsoft.com'
    'www.bbc.co.uk'                          -> 'bbc.co.uk'
    'localhost'                              -> 'localhost'
    '192.0.2.5'                             -> '192.0.2.5'   (IPs bleiben)
    """
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return ""

    # IP-Adressen unveraendert lassen
    if _is_ip(d):
        return d

    parts = d.split(".")

    # A-119: Sonderendungen ergeben keine Familie.
    # Muss VOR dem len-Check stehen - 'nxdomain-test.invalid' hat nur zwei Labels.
    if parts[-1] in NON_DOMAIN_SUFFIXES:
        return ""

    if len(parts) <= 2:
        return d

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])

    return last_two


def _is_ip(d):
    """Einfache Pruefung: nur Ziffern und Punkte, vier Teile."""
    parts = d.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def is_meaningful_family(domain, family):
    """Ist die Familie eine echte Gruppierung, oder nur die Domain selbst?

    'signal.org'  -> Familie 'signal.org'   = Domain       -> NICHT sinnvoll
    'cdn3.signal.org' -> Familie 'signal.org' != Domain    -> sinnvoll
    """
    d = (domain or "").strip().lower()
    if not family:
        return False          # A-119: keine Familie ermittelbar
    if len(family.split(".")) < 2:
        return False          # einzelnes Label, z.B. 'rechner-01'
    return family != d
