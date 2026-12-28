#!/usr/bin/env python3
"""Signs zones/*.zone with BIND and writes signed/*.wire for the hermetic tests.

    apt-get install bind9-utils python3-dnspython
    tests/hermetic/fixtures/regenerate.py

Hickory validates in the server and also signs the zones built at test time, so
an error it makes on both sides would go unseen. These zones have no Hickory code
behind their signatures or their NSEC and NSEC3 chains.

Every run makes new keys, and with them a new root trust anchor. The private keys
are deleted. Signatures run from 2020 to 2080, so the files do not expire.

Each output line is `owner TTL type-number RDATA-in-hex ; the record as text`.
Tests read the hex; the rest is for people.
"""
import pathlib
import subprocess
import tempfile

import dns.zone

HERE = pathlib.Path(__file__).resolve().parent
INCEPTION, EXPIRY = "20200101000000", "20800101000000"

# Zone, signing algorithm, options that choose the denial. Children come before
# their parents, which need their DS records.
ZONES = [
    ("nsec.test.", "ECDSAP256SHA256", []),
    ("nsec3.test.", "RSASHA256", ["-3", "aabbccdd", "-H", "5"]),
    ("remote.lab.", "ECDSAP384SHA384", []),
    ("plain.test.", None, []),
    ("plain.lab.", None, []),
    ("test.", "ECDSAP256SHA256", []),
    ("lab.", "ED25519", ["-3", "-", "-H", "0"]),
    (".", "RSASHA256", []),
]


def stem(zone):
    return zone.rstrip(".") or "root"


def main():
    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)

        def run(*command):
            done = subprocess.run(command, cwd=work, check=True, stdout=subprocess.PIPE, text=True)
            return done.stdout.strip()

        ds = {}
        for zone, algorithm, denial in ZONES:
            text = (HERE / "zones" / f"{stem(zone)}.zone").read_text()
            signed = work / f"{stem(zone)}.signed"
            if algorithm is None:
                signed.write_text(f"$ORIGIN {zone}\n{text}")
            else:
                size = ["-b", "2048"] if algorithm.startswith("RSA") else []
                keygen = ["dnssec-keygen", "-q", "-a", algorithm, *size]
                ksk = run(*keygen, "-f", "KSK", zone)
                zsk = run(*keygen, zone)
                for key in (ksk, zsk):
                    text += (work / f"{key}.key").read_text()
                for child, record in ds.items():
                    if child.split(".", 1)[1] == zone.lstrip("."):
                        text += record
                (work / "unsigned").write_text(f"$ORIGIN {zone}\n{text}")
                run("dnssec-signzone", "-q", "-o", zone,
                    "-s", INCEPTION, "-e", EXPIRY, *denial,
                    "-k", ksk, "-f", str(signed), "unsigned", zsk)
                # BIND's own check of every signature and of the denial chain.
                run("dnssec-verify", "-q", "-o", zone, str(signed))
                ds[zone] = run("dnssec-dsfromkey", "-2", f"{ksk}.key") + "\n"
            write(zone, signed)


def write(zone, signed):
    data = dns.zone.from_file(str(signed), origin=zone, relativize=False)
    lines = [f"; {zone} Written by regenerate.py. Do not edit."]
    for owner, ttl, rdata in data.iterate_rdatas():
        wire = rdata.to_wire(origin=data.origin).hex()
        kind = dns.rdatatype.to_text(rdata.rdtype)
        text = str(rdata)
        if len(text) > 100:
            text = text[:100] + "..."
        lines.append(f"{owner} {ttl} {int(rdata.rdtype)} {wire} ; {kind} {text}")
    path = HERE / "signed" / f"{stem(zone)}.wire"
    path.write_text("\n".join([lines[0], *sorted(lines[1:])]) + "\n")
    print(f"{path.relative_to(HERE)}: {len(lines) - 1} records")


if __name__ == "__main__":
    main()
