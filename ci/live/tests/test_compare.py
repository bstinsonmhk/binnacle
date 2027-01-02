"""Tests the comparison without a network, on canned messages.

Run from the repository root:  python3 -m unittest discover -s ci/live/tests

A comparator that cannot say WRONG is worse than none, so every verdict and every
rule that can turn a job red has a test that makes it do so.
"""

import errno
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

LIVE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LIVE))

import compare  # noqa: E402
import history  # noqa: E402
import dns.edns  # noqa: E402
import dns.flags  # noqa: E402
import dns.message  # noqa: E402
import dns.rcode  # noqa: E402
import dns.rrset  # noqa: E402
import root_anchor  # noqa: E402
from compare import (  # noqa: E402
    GREEN,
    INCONCLUSIVE,
    RED,
    Attempt,
    Observation,
    Result,
    Row,
    decide,
    examine,
    judge,
)

SIG = "RRSIG {} 13 2 300 20300101000000 20200101000000 1 example. AAAA"
SOA = "example. 300 IN SOA ns.example. admin.example. {} 1 1 1 1"


def row(**changes):
    defaults = {
        "id": "T1",
        "name": "a.example.",
        "type": "A",
        "mode": "exact",
        "gate": True,
        "source": "S",
        "rcode": "NOERROR",
        "answer": "data",
    }
    return Row(**{**defaults, **changes})


def bogus_row(**changes):
    return row(rcode="SERVFAIL", answer=None, **changes)


def nxdomain_row(**changes):
    return row(rcode="NXDOMAIN", answer=None, **changes)


def reply(
    question,
    *answer,
    rcode="NOERROR",
    ad=False,
    authority=(),
    ede=None,
    set_flags=0,
    clear_flags=0,
    ms=20,
    transport="udp",
    size=100,
    cd=False,
    asked_as=None,
):
    """What observe() makes of a response with these records in the answer."""
    query = compare.build_query(question, cd)
    response = dns.message.make_response(query, recursion_available=True)
    if asked_as:
        response.question = [dns.rrset.from_text(asked_as, 0, "IN", question.type)]
    for section, lines in ((response.answer, answer), (response.authority, authority)):
        for line in lines:
            name, ttl, _, kind, rest = line.split(" ", 4)
            section.append(dns.rrset.from_text(name, int(ttl), "IN", kind, rest))
    response.set_rcode(dns.rcode.from_text(rcode))
    response.flags |= set_flags | (dns.flags.AD if ad else 0)
    response.flags &= ~clear_flags
    if ede is not None:
        response.use_edns(0, options=[dns.edns.EDEOption(ede, "why")])
    # Through the wire format, as in real use.
    parsed = dns.message.from_wire(response.to_wire(), one_rr_per_rrset=True)
    return compare.observe(query, parsed, ms=ms, transport=transport, size=size)


def a(address="192.0.2.1", name="a.example.", ttl=300):
    return f"{name} {ttl} IN A {address}"


def servfail(question, **kwargs):
    return reply(question, rcode="SERVFAIL", **kwargs)


def nxdomain(question, serial=1, **kwargs):
    return reply(question, rcode="NXDOMAIN", authority=[SOA.format(serial)], **kwargs)


TIMEOUT = Observation("timeout", ms=10_000)


class Script:
    """Plays back prepared (subject, reference) pairs and records what was asked."""

    def __init__(self, *pairs):
        self.pairs = list(pairs)
        self.asked = []
        self.slept = []

    def __call__(self, _row, cd):
        self.asked.append(cd)
        return self.pairs.pop(0)

    def examine(self, question, known=None):
        result = examine(question, self, known, sleep=self.slept.append)
        assert not self.pairs, f"{len(self.pairs)} prepared answers were not used"
        return result


class Verdicts(unittest.TestCase):
    """The table in section 1.5 of the test plan."""

    def verdict(self, question, s, u, known=None):
        return judge(question, s, u, known=known).verdict

    def test_pass(self):
        question = row()
        self.assertEqual(self.verdict(question, reply(question, a()), reply(question, a())), "PASS")

    def test_wrong_when_only_we_differ(self):
        question = row()
        good = reply(question, a())
        self.assertEqual(self.verdict(question, reply(question, a("192.0.2.9")), good), "WRONG")
        self.assertEqual(self.verdict(question, servfail(question), good), "WRONG")
        self.assertEqual(self.verdict(question, nxdomain(question), good), "WRONG")
        self.assertEqual(self.verdict(question, TIMEOUT, good), "WRONG")
        malformed = Observation("malformed", detail="ShortHeader")
        self.assertEqual(self.verdict(question, malformed, good), "WRONG")

    def test_drift_when_both_differ_from_the_table_in_the_same_way(self):
        question = row(data=("192.0.2.1",))
        moved = reply(question, a("192.0.2.77"))
        self.assertEqual(self.verdict(question, moved, moved), "DRIFT")
        fixed = bogus_row()
        served = reply(fixed, a())
        self.assertEqual(self.verdict(fixed, served, served), "DRIFT")

    def test_reference_odd(self):
        question = row(data=("192.0.2.1",))
        s, u = reply(question, a()), reply(question, a("192.0.2.5"))
        self.assertEqual(self.verdict(question, s, u), "REFERENCE-ODD")

    def test_disagree_when_all_three_differ(self):
        question = row(data=("192.0.2.1",))
        s, u = reply(question, a("192.0.2.5")), reply(question, a("192.0.2.6"))
        self.assertEqual(self.verdict(question, s, u), "DISAGREE")

    def test_network_when_the_reference_got_nothing(self):
        question = row()
        good = reply(question, a())
        self.assertEqual(self.verdict(question, good, TIMEOUT), "NETWORK")
        self.assertEqual(self.verdict(question, good, servfail(question)), "NETWORK")
        self.assertEqual(self.verdict(question, servfail(question), servfail(question)), "NETWORK")
        self.assertEqual(self.verdict(question, TIMEOUT, TIMEOUT), "NETWORK")

    def test_a_reference_that_says_bogus_is_not_a_network_problem(self):
        question = row()
        rejected = servfail(question, ede=7)
        self.assertEqual(self.verdict(question, reply(question, a()), rejected), "REFERENCE-ODD")
        self.assertEqual(self.verdict(question, servfail(question), rejected), "DRIFT")

    def test_known_and_stale_known(self):
        question = row(ad=True)
        known = {
            "id": "T1",
            "reason": "decided",
            "owner": "x",
            "unbound": {"rcode": "NOERROR", "ad": True},
            "binnacle": {"rcode": "NOERROR", "ad": False},
        }
        good, unsigned = reply(question, a(), ad=True), reply(question, a())
        self.assertEqual(self.verdict(question, unsigned, good, known), "KNOWN")
        self.assertEqual(self.verdict(question, good, good, known), "STALE-KNOWN")
        # A different difference is still our bug.
        self.assertEqual(self.verdict(question, servfail(question), good, known), "WRONG")

    def test_rows_without_a_fixed_answer_only_have_to_agree(self):
        question = row(rcode="agree", answer=None)
        good, rejected = reply(question, a()), servfail(question, ede=6)
        self.assertEqual(self.verdict(question, good, good), "PASS")
        self.assertEqual(self.verdict(question, servfail(question), rejected), "PASS")
        self.assertEqual(self.verdict(question, servfail(question), good), "WRONG")
        found = judge(question, good, rejected)
        self.assertEqual((found.verdict, found.served_bogus), ("WRONG", True))
        self.assertEqual(self.verdict(question, good, servfail(question)), "NETWORK")


class BogusData(unittest.TestCase):
    def test_serving_it_is_wrong_at_once(self):
        question = bogus_row()
        script = Script((reply(question, a()), servfail(question, ede=6)))
        result = script.examine(question)
        self.assertEqual(result.verdict, "WRONG")
        self.assertTrue(result.served_bogus)
        self.assertEqual(script.slept, [], "it must not get a second chance")

    def test_serving_it_is_wrong_even_if_the_reference_timed_out(self):
        question = bogus_row()
        found = judge(question, reply(question, a()), TIMEOUT)
        self.assertEqual((found.verdict, found.served_bogus), ("WRONG", True))

    def test_an_empty_answer_needs_the_reference_to_confirm(self):
        question = bogus_row()
        empty = reply(question, authority=[SOA.format(1)])
        self.assertEqual(judge(question, empty, TIMEOUT).verdict, "NETWORK")
        self.assertEqual(judge(question, empty, servfail(question, ede=6)).verdict, "WRONG")

    def test_an_nxdomain_for_a_bogus_name_is_wrong_too(self):
        question = bogus_row()
        self.assertEqual(judge(question, nxdomain(question), servfail(question)).verdict, "WRONG")

    def test_our_timeout_is_not_a_pass(self):
        question = bogus_row()
        self.assertEqual(judge(question, TIMEOUT, servfail(question, ede=6)).verdict, "WRONG")


class CheckingDisabled(unittest.TestCase):
    def setUp(self):
        self.row = bogus_row(cd="strict")
        self.refused = (servfail(self.row, ede=6), servfail(self.row, ede=6))
        self.data = reply(self.row, a(), cd=True)

    def test_strict_pass_asks_three_times(self):
        script = Script(self.refused, (self.data, self.data), self.refused)
        result = script.examine(self.row)
        self.assertEqual(result.verdict, "PASS")
        self.assertTrue(result.confirmed_bogus)
        self.assertEqual(script.asked, [False, True, False])

    def test_a_resolver_that_always_fails_is_caught(self):
        dead = (servfail(self.row), self.data)
        result = Script(self.refused, dead, dead, dead).examine(self.row)
        self.assertEqual(result.verdict, "WRONG")
        self.assertFalse(result.confirmed_bogus)

    def test_a_cache_leak_is_caught(self):
        leak = (reply(self.row, a()), servfail(self.row, ede=6))
        result = Script(self.refused, (self.data, self.data), leak).examine(self.row)
        self.assertEqual(result.verdict, "WRONG")
        self.assertTrue(result.served_bogus)

    def test_ad_on_bogus_data_is_caught_in_both_modes(self):
        lie = (reply(self.row, a(), cd=True, ad=True), self.data)
        for cd in ("strict", "loose"):
            question = bogus_row(cd=cd)
            result = Script(self.refused, lie, lie, lie).examine(question)
            self.assertEqual(result.verdict, "WRONG", cd)

    def test_loose_only_notes_a_difference(self):
        question = bogus_row(cd="loose")
        result = Script(self.refused, (servfail(question), self.data)).examine(question)
        self.assertEqual(result.verdict, "PASS")
        self.assertTrue(result.warnings)

    def test_no_data_from_the_reference_is_not_our_fault(self):
        nothing = (servfail(self.row), servfail(self.row))
        result = Script(self.refused, nothing).examine(self.row)
        self.assertEqual(result.verdict, "PASS")
        self.assertTrue(result.warnings)

    def test_a_retry_with_cd_counts_against_us(self):
        script = Script(self.refused, (TIMEOUT, self.data), (self.data, self.data), self.refused)
        self.assertEqual(script.examine(self.row).verdict, "PASS-ON-RETRY")


class Retries(unittest.TestCase):
    def test_a_late_success_is_recorded_against_us(self):
        question = row()
        good = reply(question, a())
        script = Script((servfail(question), good), (good, good))
        result = script.examine(question)
        self.assertEqual(result.verdict, "PASS-ON-RETRY")
        self.assertEqual([x.verdict for x in result.attempts], ["WRONG", "PASS"])
        self.assertEqual(script.slept, [5.0])

    def test_retries_can_be_turned_off(self):
        question = row()
        script = Script((servfail(question), reply(question, a())))
        self.assertEqual(examine(question, script, retry=False).verdict, "WRONG")

    def test_two_failures_wait_longer(self):
        question = row()
        good, bad = reply(question, a()), servfail(question)
        script = Script((bad, good), (bad, good), (bad, good))
        self.assertEqual(script.examine(question).verdict, "WRONG")
        self.assertEqual(script.slept, [5.0, 30.0])

    def test_a_failure_of_the_reference_is_not_held_against_us(self):
        question = row()
        good = reply(question, a())
        result = Script((good, TIMEOUT), (good, good)).examine(question)
        self.assertEqual(result.verdict, "PASS")
        self.assertEqual(len(result.attempts), 2)

    def test_dead_advisory_names_get_one_retry_only(self):
        dead = (TIMEOUT, TIMEOUT)
        self.assertEqual(Script(dead, dead).examine(row(gate=False)).verdict, "NETWORK")
        self.assertEqual(Script(dead, dead, dead).examine(row()).verdict, "NETWORK")

    def test_our_failure_between_network_failures_still_counts(self):
        question = row()
        good = reply(question, a())
        script = Script((TIMEOUT, TIMEOUT), (servfail(question), good), (good, good))
        self.assertEqual(script.examine(question).verdict, "PASS-ON-RETRY")

    def test_slow_when_the_reference_was_fast(self):
        question = row()
        good, slow = reply(question, a()), reply(question, a(), ms=5001)
        self.assertEqual(Script((slow, good)).examine(question).verdict, "SLOW")
        slow_reference = reply(question, a(), ms=4000)
        self.assertEqual(Script((slow, slow_reference)).examine(question).verdict, "PASS")

    def test_rotating_addresses_are_pooled_over_attempts(self):
        question = row(mode="overlap")
        one, two = reply(question, a("192.0.2.1")), reply(question, a("192.0.2.2"))
        # The second attempt shares nothing directly, but each side has now shown
        # the other's address. Rotation is not our failure.
        result = Script((one, two), (two, one)).examine(question)
        self.assertEqual(result.verdict, "PASS")
        never = [(one, two)] * 3
        self.assertEqual(Script(*never).examine(question).verdict, "WRONG")


class SameAnswer(unittest.TestCase):
    """The rules in section 1.3 of the test plan."""

    def differences(self, question, s, u):
        return compare.differences(question, s, u)

    def assert_differs(self, question, s, u, fragment):
        found = self.differences(question, s, u)
        self.assertTrue(any(fragment in text for text in found), f"{fragment!r} not in {found}")

    def test_order_and_name_case_do_not_matter(self):
        question = row(type="MX")
        s = reply(question, "a.example. 300 IN MX 10 A.Example.", "a.example. 300 IN MX 20 b.example.")
        u = reply(question, "a.example. 300 IN MX 20 b.example.", "a.example. 300 IN MX 10 a.example.")
        self.assertEqual(self.differences(question, s, u), [])

    def test_case_inside_text_does_matter(self):
        question = row(type="TXT")
        s, u = (reply(question, f'a.example. 300 IN TXT "{text}"') for text in ("Key", "key"))
        self.assert_differs(question, s, u, "different records")

    def test_ad_must_be_equal(self):
        question = row()
        s, u = reply(question, a(), ad=True), reply(question, a())
        self.assert_differs(question, s, u, "AD is 1")
        self.assert_differs(question, u, s, "AD is 0")

    def test_a_missing_signature_is_noticed_only_with_do(self):
        signature = "a.example. 300 IN " + SIG.format("A")
        for do, expected in ((True, 1), (False, 0)):
            question = row(do=do)
            s, u = reply(question, a()), reply(question, a(), signature)
            u.faults.clear()
            self.assertEqual(len(self.differences(question, s, u)), expected)

    def test_exact_overlap_chain_and_shape(self):
        cname = "a.example. 300 IN CNAME {}."
        s_records = [cname.format("b.example"), a("192.0.2.1", "b.example.")]
        u_records = [cname.format("c.example"), a("192.0.2.2", "c.example.")]
        shape, chain = row(mode="shape"), row(mode="chain")
        self.assertEqual(self.differences(shape, reply(shape, *s_records), reply(shape, *u_records)), [])
        self.assert_differs(chain, reply(chain, *s_records), reply(chain, *u_records), "CNAME chain")
        both = [a("192.0.2.1"), a("192.0.2.2")]
        exact, overlap = row(), row(mode="overlap")
        self.assert_differs(exact, reply(exact, both[0]), reply(exact, *both), "missing")
        self.assertEqual(self.differences(overlap, reply(overlap, both[0]), reply(overlap, *both)), [])

    def test_shape_still_needs_records_and_a_cname_on_both_sides(self):
        question = row(mode="shape")
        with_cname = reply(question, "a.example. 300 IN CNAME b.example.", a(name="b.example."))
        self.assert_differs(question, reply(question, a()), with_cname, "one side only")
        empty = reply(question, authority=[SOA.format(1)])
        self.assert_differs(question, empty, with_cname, "0 records")

    def test_shape_does_not_hide_an_unmet_expectation(self):
        question = row(mode="shape", chain=("b.example.",))
        s, u = (
            reply(question, f"a.example. 300 IN CNAME {target}", a(name=target))
            for target in ("c.example.", "b.example.")
        )
        self.assertEqual(judge(question, s, u).verdict, "WRONG")
        self.assertEqual(judge(question, u, u).verdict, "PASS")

    def test_negative_answers_compare_the_soa_owner_but_not_the_serial(self):
        question = nxdomain_row()
        self.assertEqual(self.differences(question, nxdomain(question, 1), nxdomain(question, 2)), [])
        other = reply(question, rcode="NXDOMAIN", authority=[SOA.format(1).replace("example. 300", ". 300", 1)])
        self.assert_differs(question, other, nxdomain(question), "SOA of .")

    def test_a_longer_ttl_is_a_note_not_a_failure(self):
        question = row()
        found = judge(question, reply(question, a(ttl=306)), reply(question, a(ttl=300)))
        self.assertEqual(found.verdict, "PASS")
        self.assertTrue(found.warnings)


class ProtocolRules(unittest.TestCase):
    def assert_fault(self, code, question, observation, reference):
        self.assertIn(code, observation.faults)
        self.assertEqual(judge(question, observation, reference).verdict, "WRONG")
        # A rule the reference breaks too must not count against us.
        self.assertFalse(
            [x for x in compare.differences(question, observation, observation) if x]
        )

    def test_a_clean_answer_has_no_faults(self):
        question = row()
        signature = "a.example. 300 IN " + SIG.format("A")
        self.assertEqual(reply(question, a(), signature, ad=True).faults, {})
        self.assertEqual(nxdomain(question).faults, {})
        self.assertEqual(servfail(question).faults, {})

    def test_flags_size_and_question(self):
        question = row()
        good = reply(question, a())
        for code, changes in {
            "ra-clear": {"clear_flags": dns.flags.RA},
            "aa-set": {"set_flags": dns.flags.AA},
            "tc-over-tcp": {"set_flags": dns.flags.TC, "transport": "tcp"},
            "udp-too-large": {"size": 1233},
            "question-altered": {"asked_as": "A.example."},
        }.items():
            with self.subTest(code):
                self.assert_fault(code, question, reply(question, a(), **changes), good)

    def test_the_answer_section(self):
        question = row()
        good = reply(question, a())
        cname = "{} 300 IN CNAME {}"
        for code, records in {
            "stray-record": [a(), a(name="other.example.")],
            "wrong-type": [a(), 'a.example. 300 IN TXT "x"'],
            "duplicate-record": [a(), a()],
            "ttl-too-long": [a(ttl=86_401)],
            "chain-loop": [cname.format("a.example.", "b.example."), cname.format("b.example.", "a.example.")],
            "chain-broken": [cname.format("x.example.", "a.example."), a()],
        }.items():
            with self.subTest(code):
                self.assert_fault(code, question, reply(question, *records), good)

    def test_negative_and_failed_answers(self):
        question = nxdomain_row()
        self.assert_fault("soa-count", question, reply(question, rcode="NXDOMAIN"), nxdomain(question))
        failed = bogus_row()
        leaking = reply(failed, a(), rcode="SERVFAIL")
        self.assert_fault("servfail-with-data", failed, leaking, servfail(failed))

    def test_dnssec_records_and_ad_only_on_request(self):
        plain = row(do=False)
        signature = "a.example. 300 IN " + SIG.format("A")
        good = reply(plain, a())
        self.assert_fault("unwanted-dnssec", plain, reply(plain, a(), signature), good)
        self.assertIn("ad-not-wanted", reply(plain, a(), ad=True).faults)
        asked = row(do=False, ask_ad=True)
        self.assertEqual(reply(asked, a(), ad=True).faults, {})


class Expectations(unittest.TestCase):
    def test_each_kind_can_fail(self):
        for changes in (
            {"ad": True},
            {"data": ("192.0.2.2",)},
            {"data_regex": "^10"},
            {"count": 2},
            {"chain": ("b.example.",)},
            {"answer": "none"},
            {"rcode": "NXDOMAIN"},
        ):
            question = row(**changes)
            with self.subTest(changes):
                self.assertTrue(compare.unmet(question, reply(question, a())))

    def test_noerror_needs_records_unless_told_otherwise(self):
        empty = reply(row(), authority=[SOA.format(1)])
        self.assertTrue(compare.unmet(row(), empty))
        self.assertFalse(compare.unmet(row(answer="none"), empty))


class Decisions(unittest.TestCase):
    def results(self, verdicts, **changes):
        return [
            Result(row(id=f"T{i}", name=f"n{i}.example.", **changes), verdict, [], [])
            for i, verdict in enumerate(verdicts)
        ]

    def status(self, verdicts, group=None, **changes):
        return decide(self.results(verdicts, **changes), group or {})[0]

    def test_green(self):
        self.assertEqual(self.status(["PASS"] * 9 + ["KNOWN"]), GREEN)

    def test_every_red_verdict_turns_the_job_red(self):
        for verdict in ("WRONG", "SLOW", "REFERENCE-ODD", "DISAGREE", "STALE-KNOWN"):
            with self.subTest(verdict):
                self.assertEqual(self.status(["PASS"] * 20 + [verdict]), RED)

    def test_advisory_rows_do_not_gate(self):
        results = self.results(["PASS"]) + self.results(["WRONG"] * 5, gate=False)
        self.assertEqual(decide(results, {})[0], GREEN)

    def test_one_retry_is_tolerated_two_are_not(self):
        self.assertEqual(self.status(["PASS"] * 9 + ["PASS-ON-RETRY"]), GREEN)
        self.assertEqual(self.status(["PASS"] * 9 + ["PASS-ON-RETRY"] * 2), RED)

    def test_floors_make_it_inconclusive_never_green(self):
        self.assertEqual(self.status(["PASS"] * 9 + ["NETWORK"]), GREEN)
        self.assertEqual(self.status(["PASS"] * 8 + ["NETWORK"] * 2), INCONCLUSIVE)
        self.assertEqual(self.status(["PASS"] * 9 + ["DRIFT"]), GREEN)
        self.assertEqual(self.status(["PASS"] * 8 + ["DRIFT"] * 2), INCONCLUSIVE)
        self.assertEqual(self.status([]), INCONCLUSIVE)
        self.assertEqual(self.status(["PASS"], gate=False), INCONCLUSIVE)

    def test_red_outranks_inconclusive(self):
        status, why = decide(self.results(["WRONG"] + ["NETWORK"] * 5), {})
        self.assertEqual(status, RED)
        self.assertTrue(any("inconclusive" in text for text in why))

    def test_a_failed_control_makes_the_group_inconclusive(self):
        results = self.results(["PASS"] * 20) + self.results(["NETWORK"], control=True)
        self.assertEqual(decide(results, {})[0], INCONCLUSIVE)

    def test_enough_names_must_be_confirmed_bogus(self):
        results = self.results(["PASS"] * 10)
        group = {"min_confirmed_bogus": 8}
        self.assertEqual(decide(results, group)[0], INCONCLUSIVE)
        for result in results[:8]:
            result.confirmed_bogus = True
        self.assertEqual(decide(results, group)[0], GREEN)


class SelfCheck(unittest.TestCase):
    """Two Unbounds are compared, so nothing here can be Binnacle's fault."""

    LATE = Observation("timeout")
    LOST = Observation("answer", rcode="SERVFAIL")
    BOGUS = Observation("answer", rcode="SERVFAIL", ede=[6])
    OTHER = Observation("answer", rcode="NOERROR")

    def decide(self, verdict, subject, count=1, self_check=True):
        failed = Attempt(subject, self.OTHER, "WRONG", [])
        attempts = [failed]
        if verdict == "PASS-ON-RETRY":
            attempts.append(Attempt(self.OTHER, self.OTHER, "PASS", []))
        odd = [
            Result(row(id=f"T{i}", name=f"n{i}.zone.example."), verdict, [], attempts)
            for i in range(count)
        ]
        good = [Result(row(id=f"G{i}", name=f"g{i}.fine.test."), "PASS", [], []) for i in range(20)]
        return decide(good + odd, {}, self_check)

    def test_missing_answers_are_inconclusive_and_name_the_domain(self):
        for verdict, count in (("WRONG", 1), ("DISAGREE", 1), ("SLOW", 1), ("PASS-ON-RETRY", 2)):
            for subject in (self.LATE, self.LOST):
                with self.subTest(verdict=verdict, subject=subject.brief()):
                    status, why = self.decide(verdict, subject, count)
                    self.assertEqual(status, INCONCLUSIVE)
                    self.assertIn(f"zone.example ({count})", why[-1])
                    self.assertNotIn("fine.test", why[-1])

    def test_different_answers_are_still_red(self):
        for subject in (self.OTHER, self.BOGUS):
            self.assertEqual(self.decide("WRONG", subject)[0], RED)
            self.assertEqual(self.decide("PASS-ON-RETRY", subject, 2)[0], RED)

    def test_binnacle_gets_no_such_excuse(self):
        self.assertEqual(self.decide("WRONG", self.LATE, self_check=False)[0], RED)
        self.assertEqual(self.decide("PASS-ON-RETRY", self.LATE, 2, self_check=False)[0], RED)


class Verdict(unittest.TestCase):
    """verdict.sh, which has the last word."""

    def run_script(self, **changes):
        env = {
            "PATH": os.environ["PATH"], "READY": "true", "COMPARATOR": "success", "BUILD": "success",
            "COMPARE": "success", "SELF_CHECK": "0", "CODES": "0 0 0", **changes,
        }  # fmt: skip
        done = subprocess.run([LIVE / "verdict.sh"], env=env, capture_output=True, text=True)
        return done.returncode, done.stderr.split(": ")[1]

    def test_only_a_clean_run_is_green(self):
        self.assertEqual(self.run_script(), (0, "GREEN"))
        failed = {"COMPARE": "failure"}
        for changes, title in (
            ({"READY": "false"}, "NOT JUDGED"),
            ({"BUILD": "failure", "COMPARE": "skipped", "CODES": "none none none"}, "NOT JUDGED"),
            ({**failed, "CODES": "0 75 1"}, "RED"),
            ({**failed, "CODES": "1 0 0", "COMPARATOR": "failure", "SELF_CHECK": "75"}, "RED"),
            ({**failed, "CODES": "0 75 0"}, "INCONCLUSIVE"),
            ({**failed, "CODES": "0 0 0"}, "INCONCLUSIVE"),
            ({**failed, "CODES": "0 none 0"}, "NOT JUDGED"),
            ({**failed, "CODES": "0 2 0"}, "NOT JUDGED"),
            ({"COMPARATOR": "failure", "SELF_CHECK": "75"}, "INCONCLUSIVE"),
            ({"COMPARATOR": "failure", "SELF_CHECK": "1"}, "NOT ACCEPTED"),
            ({"COMPARATOR": "failure", "SELF_CHECK": ""}, "NOT ACCEPTED"),
            ({"COMPARATOR": "cancelled", "SELF_CHECK": "0"}, "NOT ACCEPTED"),
        ):
            with self.subTest(changes):
                self.assertEqual(self.run_script(**changes), (1, title))


class ReleaseGate(unittest.TestCase):
    """release-gate.sh, which differs from verdict.sh in one case only."""

    def run_script(self, script="release-gate.sh", **changes):
        env = {
            "PATH": os.environ["PATH"], "READY": "true", "COMPARATOR": "success", "BUILD": "success",
            "COMPARE": "success", "SELF_CHECK": "0", "CODES": "0 0 0", "CAN_GO_RED": "success", **changes,
        }  # fmt: skip
        return subprocess.run([LIVE / script], env=env, capture_output=True, text=True)

    def test_green_passes_without_a_warning(self):
        done = self.run_script()
        self.assertEqual((done.returncode, done.stderr), (0, ""))

    def test_an_inconclusive_self_check_passes_here_but_is_not_green(self):
        changes = {"COMPARATOR": "failure", "SELF_CHECK": "75"}
        done = self.run_script(**changes)
        self.assertEqual(done.returncode, 0)
        self.assertIn("warning: Good enough for a release, but not green", done.stderr)
        self.assertEqual(self.run_script("verdict.sh", **changes).returncode, 1)

    def test_everything_else_is_refused(self):
        slow = {"COMPARATOR": "failure", "SELF_CHECK": "75"}
        for changes in (
            {"READY": "false"}, {"READY": ""},
            {"BUILD": "failure"}, {"BUILD": "cancelled"},
            {"COMPARE": "failure"}, {"COMPARE": "cancelled"}, {"COMPARE": "skipped"}, {"COMPARE": ""},
            {"CODES": "0 1 0"}, {"CODES": "0 75 0"}, {"CODES": "0 none 0"}, {"CODES": ""},
            {"CAN_GO_RED": "failure"}, {"CAN_GO_RED": "skipped"}, {"CAN_GO_RED": "cancelled"}, {"CAN_GO_RED": ""},
        ):  # fmt: skip
            for self_check in ({}, slow):
                with self.subTest({**self_check, **changes}):
                    self.assertEqual(self.run_script(**{**self_check, **changes}).returncode, 1)
        for comparator, code in (
            ("failure", "0"), ("failure", "1"), ("failure", "2"), ("failure", ""),
            ("cancelled", "75"), ("cancelled", "0"), ("skipped", ""), ("success", "75"), ("success", ""),
        ):  # fmt: skip
            with self.subTest(comparator=comparator, code=code):
                self.assertEqual(self.run_script(COMPARATOR=comparator, SELF_CHECK=code).returncode, 1)

    def test_the_release_looks_for_the_job_by_their_names(self):
        workflows = LIVE.parent.parent / ".github/workflows"
        jobs = compare.yaml.safe_load((workflows / "live.yml").read_text("utf-8"))["jobs"]
        self.assertIn(f'--judge "{jobs["release-gate"]["name"]}" "{jobs["no-red"]["name"]}"', (workflows / "release.yml").read_text("utf-8"))


class NoRed(unittest.TestCase):
    def test_only_a_wrong_answer_fails_the_job(self):
        workflow = (LIVE.parent.parent / ".github/workflows/live.yml").read_text("utf-8")
        script = compare.yaml.safe_load(workflow)["jobs"]["no-red"]["steps"][0]["run"]
        for codes, code in (
            ("0 0 0", 0), ("0 75 0", 0), ("none none none", 0), ("0 2 0", 0),
            ("1 0 0", 1), ("0 75 1", 1), ("none 1 none", 1),
        ):  # fmt: skip
            with self.subTest(codes):
                env = {"PATH": os.environ["PATH"], "CODES": codes}
                self.assertEqual(subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True).returncode, code)


class History(unittest.TestCase):
    def test_a_day_is_good_only_if_every_run_passed_at_once(self):
        line = "{}T03:04:23.56Z {:14} advisory {:24} a.example. A  {}/2 ms  | Unbound: NXDOMAIN ad=1"
        rows = [("2026-12-28", "PASS", "P1", 5), ("2026-12-28", "PASS-ON-RETRY", "P1", 10_001),
                ("2026-12-29", "PASS", "P1", 5), ("2026-12-29", "PASS", "P1", 6)]  # fmt: skip
        results = history.read("\n".join(["noise", *(line.format(*row) for row in rows)]))
        self.assertEqual(
            history.tally(results)["P1"],
            {"good": ["2026-12-29"], "bad": {"2026-12-28": ["PASS-ON-RETRY"]}, "runs": 4, "slow": 1},
        )


class Tables(unittest.TestCase):
    """The committed tables can be read and keep the plan's rules."""

    def setUp(self):
        self.text = (LIVE / "names.yaml").read_text("utf-8")
        self.groups = compare.yaml.safe_load(self.text)["groups"]

    def test_groups_match_the_workflow(self):
        workflow = (LIVE.parent.parent / ".github/workflows/live.yml").read_text("utf-8")
        matrix = compare.yaml.safe_load(workflow)["jobs"]["compare"]["strategy"]["matrix"]
        self.assertEqual(sorted(matrix["group"]), sorted(self.groups))

    def test_rows_load_and_unproven_ones_do_not_gate(self):
        for name in self.groups:
            rows, _ = compare.load_rows(self.text, name)
            self.assertTrue(any(r.gate for r in rows), name)

    def test_the_bogus_group_can_meet_its_own_floors(self):
        rows, group = compare.load_rows(self.text, "bogus")
        self.assertTrue(any(r.control for r in rows))
        gating = [r for r in rows if r.gate and r.bogus]
        self.assertGreaterEqual(len(gating), 2 * group["min_confirmed_bogus"])

    def test_known_differences_load(self):
        self.assertTrue(compare.load_known((LIVE / "known-differences.yaml").read_text("utf-8")))

    def test_mistakes_are_refused(self):
        good = "groups: {g: {rows: [{id: X, name: a., mode: exact, source: S, gate: true, expect: {rcode: NOERROR}}]}}"
        self.assertEqual(len(compare.load_rows(good, "g")[0]), 1)
        for old, new in (
            ("exact", "exactly"),
            ("source: S", "source: Q"),
            ("gate: true", "gate: maybe"),
            ("NOERROR", "OK"),
            ("rcode: NOERROR", "rcode: NOERROR, add: true"),
            ("id: X", "id: X, moed: exact"),
        ):
            with self.subTest(new), self.assertRaises(compare.BadInput):
                compare.load_rows(good.replace(old, new), "g")
        with self.assertRaises(compare.BadInput):
            compare.load_known("differences: [{id: X, owner: x, unbound: {rcode: A}, binnacle: {rcode: B}}]")


class RootAnchor(unittest.TestCase):
    def test_the_fallback_file_has_the_current_key(self):
        text = (LIVE / "root-anchors.ds").read_text("ascii")
        self.assertIn(root_anchor.CURRENT_ROOT_KEY, root_anchor.key_tags(text))

    def test_an_old_file_does_not(self):
        lines = (LIVE / "root-anchors.ds").read_text("ascii").splitlines()
        old = "\n".join(line for line in lines if "38696 8 2" not in line)
        self.assertEqual(root_anchor.key_tags(old), {20326})


class FakeResolver:
    """Answers every A query on loopback over UDP. Truncates `big.example.`,
    which it answers over TCP only."""

    def __init__(self, bad=False):
        self.bad = bad
        while True:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            try:
                self.tcp = socket.create_server(("127.0.0.1", self.port))
                break
            except OSError as error:
                self.udp.close()
                # A port that is free for UDP may be taken for TCP.
                if error.errno != errno.EADDRINUSE:
                    raise
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    def respond(self, wire, truncate):
        query = dns.message.from_wire(wire)
        response = dns.message.make_response(query, recursion_available=True)
        name = query.question[0].name
        if truncate and name.to_text() == "big.example.":
            response.flags |= dns.flags.TC
        else:
            address = "192.0.2.66" if self.bad else "192.0.2.1"
            response.answer.append(dns.rrset.from_text(name, 60, "IN", "A", address))
        return response.to_wire()

    def serve_udp(self):
        while True:
            try:
                wire, client = self.udp.recvfrom(4096)
            except OSError:
                return
            if not wire:  # shutdown
                return
            self.udp.sendto(self.respond(wire, True), client)

    def serve_tcp(self):
        while True:
            try:
                connection, _ = self.tcp.accept()
            except OSError:
                return
            with connection:
                length = int.from_bytes(connection.recv(2), "big")
                wire = self.respond(connection.recv(length), False)
                connection.sendall(len(wire).to_bytes(2, "big") + wire)

    def close(self):
        # shutdown wakes the threads; close alone would leave them blocked.
        for sock in (self.udp, self.tcp):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


class WholeProgram(unittest.TestCase):
    """main() over real sockets, with the retry delays removed."""

    NAMES = """
groups:
  g:
    rows:
      - {id: A, names: [a.example., big.example.], mode: exact, source: S, gate: true, expect: {rcode: NOERROR}}
"""

    def run_main(self, subject, reference):
        delays, pacing = compare.RETRY_DELAYS, compare.PACING
        compare.RETRY_DELAYS, compare.PACING = (0.01, 0.01), 0
        self.addCleanup(setattr, compare, "RETRY_DELAYS", delays)
        self.addCleanup(setattr, compare, "PACING", pacing)
        with tempfile.TemporaryDirectory() as folder:
            names, out, summary = (Path(folder, x) for x in ("n.yaml", "r.json", "s.md"))
            names.write_text(self.NAMES)
            status = compare.main([
                f"--subject=127.0.0.1:{subject}", f"--reference=127.0.0.1:{reference}",
                "--group=g", f"--names={names}", f"--json={out}", f"--summary={summary}",
            ])  # fmt: skip
            return status, json.loads(out.read_text()), summary.read_text()

    def test_green_red_and_inconclusive(self):
        good, twin, bad = FakeResolver(), FakeResolver(), FakeResolver(bad=True)
        for server in (good, twin, bad):
            self.addCleanup(server.close)

        status, report, summary = self.run_main(twin.port, good.port)
        self.assertEqual((status, report["status"]), (GREEN, "GREEN"))
        self.assertIn("## GREEN", summary)
        transports = [r["attempts"][0]["subject"]["transport"] for r in report["rows"]]
        self.assertEqual(transports, ["udp", "tcp"])

        status, report, summary = self.run_main(bad.port, good.port)
        self.assertEqual((status, report["status"]), (RED, "RED"))
        self.assertIn("**WRONG**", summary)

        unused = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(unused.close)
        unused.bind(("127.0.0.1", 0))
        closed = unused.getsockname()[1]
        unused.close()
        self.assertEqual(self.run_main(good.port, closed)[0], INCONCLUSIVE)

        # With DNS gone, the rest is not asked but still reported.
        self.addCleanup(setattr, compare, "GIVE_UP_AFTER", compare.GIVE_UP_AFTER)
        compare.GIVE_UP_AFTER = 1
        status, report, _ = self.run_main(good.port, closed)
        self.assertEqual((status, len(report["rows"])), (INCONCLUSIVE, 2))
        self.assertIn("not asked", report["rows"][1]["reasons"][0])


class Brief(unittest.TestCase):
    def test_a_long_extended_error_is_whole_and_stays_on_one_line(self):
        text = "x" * 300 + " covering NSEC3\n::error::"
        seen = compare.Observation("answer", rcode="SERVFAIL", ede=[6], ede_text=[text])
        self.assertIn("covering NSEC3?::error::", seen.brief())
        self.assertNotIn("\n", seen.brief())


if __name__ == "__main__":
    unittest.main()
