"""Exits 0 if a trust anchor file holds the key that signs the root today, 3 if not.

Computes the key tags instead of trusting the comments in the file.
Usage: root_anchor.py FILE
"""

import sys

import dns.dnssec
import dns.rdatatype
import dns.zonefile

CURRENT_ROOT_KEY = 38696


def key_tags(text: str) -> set[int]:
    """The tags of the root DNSKEY and DS records in zone file text."""
    tags = set()
    for rrset in dns.zonefile.read_rrsets(text, default_ttl=0, rdclass=None):
        if len(rrset.name) != 1:
            continue
        for rdata in rrset:
            if rrset.rdtype == dns.rdatatype.DNSKEY:
                tags.add(dns.dnssec.key_id(rdata))
            elif rrset.rdtype == dns.rdatatype.DS:
                tags.add(rdata.key_tag)
    return tags


if __name__ == "__main__":
    with open(sys.argv[1], encoding="ascii") as file:
        found = key_tags(file.read())
    print(f"root key tags in {sys.argv[1]}: {sorted(found)}")
    sys.exit(0 if CURRENT_ROOT_KEY in found else 3)
