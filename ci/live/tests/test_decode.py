"""Tests decode.py on captures built here."""

import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import decode  # noqa: E402
import dns.flags  # noqa: E402
import dns.message  # noqa: E402
import dns.rrset  # noqa: E402

CLIENT, SERVER = ("172.17.0.2", 40000), ("192.0.2.53", 53)


def ipv4(protocol, source, target, body, fragment=0):
    addresses = [bytes(map(int, end[0].split("."))) for end in (source, target)]
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 1, fragment, 64, protocol, 0)
    return header + b"".join(addresses) + body


def udp(source, target, wire, **kwargs):
    header = struct.pack("!HHHH", source[1], target[1], 8 + len(wire), 0)
    return ipv4(17, source, target, header + wire, **kwargs)


def tcp(source, target, sequence, payload=b"", flags=0x10):
    header = struct.pack("!HHIIBBHHH", source[1], target[1], sequence, 0, 0x50, flags, 0, 0, 0)
    return ipv4(6, source, target, header + payload)


def capture(*packets):
    """Ethernet frames, 10 ms apart. The padding is what short frames really have."""
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for number, packet in enumerate(packets):
        frame = b"\0" * 12 + b"\x08\x00" + packet + b"\0" * 4
        data += struct.pack("<IIII", 1000, number * 10_000, len(frame), len(frame)) + frame
    return data


def question(name="a.example.", rrtype="TXT", rd=False):
    query = dns.message.make_query(name, rrtype, want_dnssec=True)
    if not rd:
        query.flags &= ~dns.flags.RD
    return query


def reply(query, *answer, flags=dns.flags.AA):
    response = dns.message.make_response(query)
    response.flags |= flags
    response.answer += [dns.rrset.from_text(*record) for record in answer]
    return response


class Decode(unittest.TestCase):
    def show(self, *packets, options=()):
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(StringIO()) as out:
            path = Path(folder, "x.pcap")
            path.write_bytes(capture(*packets))
            decode.main([str(path), *options])
        return out.getvalue()

    def test_a_question_with_its_reply(self):
        query = question()
        answer = reply(query, ("a.example.", 60, "IN", "TXT", '"hello"'), flags=dns.flags.AA | dns.flags.TC)
        text = self.show(udp(CLIENT, SERVER, query.to_wire()), udp(SERVER, CLIENT, answer.to_wire()))
        self.assertIn("1 questions, 0 without a reply", text)
        self.assertIn("udp to 192.0.2.53: a.example. TXT edns=1232 do", text)
        self.assertRegex(text, r"NOERROR after 10 ms, \d+ bytes, aa tc ")
        self.assertIn('answer     a.example. 60 TXT "hello"', text)

    def test_missing_and_wrong_replies_stand_out(self):
        query, other = question(), question("b.example.")
        other.id = query.id
        text = self.show(
            udp(CLIENT, SERVER, query.to_wire()),
            udp(SERVER, CLIENT, reply(other).to_wire()),
            udp(("172.17.0.2", 40001), SERVER, query.to_wire()),
        )
        self.assertIn("QUESTION DIFFERS: b.example. TXT", text)
        self.assertIn("NO REPLY", text)
        self.assertIn("2 questions, 1 without a reply", text)

    def test_tcp_is_put_together_whatever_the_order(self):
        query = question()
        asked = query.to_wire()
        answer = reply(query, ("a.example.", 60, "IN", "TXT", '"over tcp"')).to_wire()
        asked, answer = (len(w).to_bytes(2, "big") + w for w in (asked, answer))
        last = 2**32 - 1  # the sequence number wraps
        text = self.show(
            tcp(CLIENT, SERVER, 7, flags=2),
            tcp(SERVER, CLIENT, last, flags=0x12),
            tcp(CLIENT, SERVER, 8, asked),
            tcp(SERVER, CLIENT, 20, answer[20:]),
            tcp(SERVER, CLIENT, 0, answer[:20]),
            tcp(SERVER, CLIENT, 0, answer[:20]),
        )
        self.assertIn("tcp to 192.0.2.53", text)
        self.assertIn('"over tcp"', text)

    def test_nothing_from_outside_can_start_a_line_or_break_it(self):
        query = question()
        text = self.show(
            udp(CLIENT, SERVER, query.to_wire()),
            udp(SERVER, CLIENT, query.to_wire()[:2] + b"\n::error::"),
            udp(SERVER, CLIENT, reply(query, ("a.example.", 1, "IN", "TXT", '"::error::"')).to_wire()),
        )
        self.assertIn("cannot read", text)
        self.assertTrue(all(line.startswith("  | ") for line in text.splitlines()))

    def test_the_middle_is_left_out_not_the_end(self):
        asked = [udp(CLIENT, SERVER, question(f"n{i}.example.").to_wire()) for i in range(30)]
        text = self.show(*asked, options=["--limit", "10"])
        self.assertIn("... 20 questions left out ...", text)
        for name, shown in (("n1.", True), ("n2.", False), ("n21.", False), ("n22.", True), ("n29.", True)):
            self.assertEqual(f" {name}example." in text, shown, name)

    def test_rd_and_fragments(self):
        asked = udp(CLIENT, SERVER, question(rd=True).to_wire())
        self.assertIn("no DNS messages", self.show(asked, options=["--skip-rd"]))
        self.assertIn("1 questions", self.show(asked))
        self.assertIn("1 IP fragments", self.show(udp(CLIENT, SERVER, b"x" * 20, fragment=0x2000)))

    def test_a_bad_file_is_reported(self):
        with redirect_stdout(StringIO()) as out:
            decode.main([__file__])
        self.assertIn("not a pcap file", out.getvalue())


if __name__ == "__main__":
    unittest.main()
