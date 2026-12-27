import time

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.auth import AuthAnalyzer, parse_auth_results
from phishanalyzer.parsing import parse_message

auth = AuthAnalyzer()


def with_auth(value: str, **kwargs):
    return make_email(authenticated=False, headers=[("Authentication-Results", value)], **kwargs)


def test_all_pass_scores_nothing():
    findings = run(auth, make_email())
    assert signals(findings) == set()
    assert {f.signal for f in findings} == {
        "auth.spf_pass",
        "auth.dkim_pass",
        "auth.dmarc_pass",
        "auth.checks",
    }


def test_failures():
    email = with_auth(
        "mx.google.com; dkim=fail header.i=@example.com; spf=fail smtp.mailfrom=x@example.com; "
        "dmarc=fail (p=REJECT) header.from=example.com"
    )
    assert signals(run(auth, email)) == {"auth.spf_fail", "auth.dkim_fail", "auth.dmarc_fail"}


def test_missing_dmarc_and_softfail():
    email = with_auth("mx.google.com; spf=softfail smtp.mailfrom=x@example.com")
    assert signals(run(auth, email)) == {"auth.spf_softfail", "auth.dkim_none", "auth.dmarc_none"}


def test_dkim_pass_for_unrelated_domain_is_unaligned():
    email = with_auth(
        "mx; dkim=pass header.i=@esp-mailer.net; spf=pass; dmarc=none",
        from_="Shop <news@shop.example>",
    )
    assert "auth.dkim_unaligned" in signals(run(auth, email))


def test_dkim_pass_on_subdomain_is_aligned():
    email = with_auth(
        "mx; dkim=pass header.i=@mail.example.com; spf=pass; dmarc=pass",
        from_="news@example.com",
    )
    assert signals(run(auth, email)) == set()


def test_only_topmost_header_is_trusted():
    email = make_email(
        authenticated=False,
        headers=[
            ("Authentication-Results", "mx.google.com; spf=fail; dkim=fail; dmarc=fail"),
            # Injected by the sender further down: must be ignored.
            ("Authentication-Results", "evil; spf=pass; dkim=pass; dmarc=pass"),
        ],
    )
    assert "auth.dmarc_fail" in signals(run(auth, email))


def test_received_spf_fallback():
    email = make_email(
        authenticated=False, headers=[("Received-SPF", "fail (domain does not designate)")]
    )
    assert "auth.spf_fail" in signals(run(auth, email))


def test_no_auth_headers_is_informational():
    findings = run(auth, make_email(authenticated=False))
    assert [f.signal for f in findings] == ["auth.no_results", "auth.checks"]
    assert findings[0].points == 0


def test_parse_auth_results_multiple_dkim():
    results = parse_auth_results(
        "mx.google.com; dkim=pass header.i=@a.com; dkim=pass header.i=@b.com; spf=pass; "
        "dmarc=pass (p=NONE) header.from=a.com"
    )
    assert [r for r, _ in results["dkim"]] == ["pass", "pass"]
    assert results["dmarc"][0][0] == "pass"


@pytest.mark.parametrize(
    "header",
    [
        # the sender picks the address after smtp.mailfrom, so it can say anything
        "mx.google.com; spf=pass (google.com: domain of dmarc=pass@evil.example designates "
        "192.0.2.1 as permitted sender) smtp.mailfrom=dmarc=pass@evil.example; "
        "dmarc=fail (p=NONE) header.from=bank.example",
        'mx.google.com; spf=pass smtp.mailfrom="a; dmarc=pass"@evil.example; '
        "dmarc=fail header.from=bank.example",
        # Microsoft writes no server name in front
        "spf=pass (sender IP is 192.0.2.1) smtp.mailfrom=dmarc=pass@evil.example; dkim=none "
        "(message not signed) header.d=none;dmarc=fail action=none header.from=bank.example;"
        "compauth=fail reason=001",
    ],
)
def test_sender_cannot_write_its_own_dmarc_result(header):
    raw = f"Authentication-Results: {header}\r\nFrom: a@bank.example\r\n\r\nhi".encode()
    hits = {f.signal for f in run(AuthAnalyzer(), parse_message(raw))}
    assert "auth.dmarc_fail" in hits and "auth.dmarc_pass" not in hits


def results(header, received):
    # Gmail puts its results below its Received line, Microsoft above it
    lines = [f"Received: {received}"] if received else []
    lines.insert(0 if received == MICROSOFT else 1, f"Authentication-Results: {header}")
    raw = "\r\n".join([*lines, "From: a@bank.example", "", "hi"])
    return {f.signal for f in run(auth, parse_message(raw.encode()))}


GMAIL = "from x.example (x.example. [8.8.8.8]) by mx.google.com with ESMTPS"
MICROSOFT = "from x.example (8.8.8.8) by a.mail.protection.outlook.com with Microsoft SMTP Server"


@pytest.mark.parametrize(
    ("header", "received", "trusted"),
    [
        ("mx.google.com; dmarc=pass", GMAIL, True),
        ("spf=pass (sender IP is 8.8.8.8) smtp.mailfrom=x; dmarc=pass", MICROSOFT, True),
        # written by some other server, so probably by the sender
        ("mx.evil.example; dmarc=pass", GMAIL, False),
        ("spf=pass; dmarc=pass", GMAIL, False),
        # nothing shows which server received this one
        ("mx.google.com; dmarc=pass", "", False),
    ],
)
def test_only_the_receiving_server_can_say_pass(header, received, trusted):
    hits = results(header, received)
    assert ("auth.dmarc_pass" in hits) is trusted
    assert ("auth.untrusted_results" in hits) is not trusted


def test_forged_results_below_the_outside_server_are_not_trusted():
    # this server writes no results, so the sender's own header is the first one
    assert "auth.dmarc_pass" not in results(
        "mail.shop.example; dmarc=pass", "from evil ([8.8.8.8]) by mail.shop.example with SMTP"
    )
    # an inside server on top, and a made-up Gmail line below it
    fake = f"from gate (gate [10.0.0.1]) by mail.shop.example\r\nReceived: {GMAIL}"
    assert "auth.dmarc_pass" not in results("mx.google.com; dmarc=pass", fake)


@pytest.mark.parametrize(
    ("inside", "trusted"),
    [
        ("a.prod.outlook.com (2603:10a6::1)", True),
        ("a.prod.outlook.com (10.1.2.3)", True),
        ("other.prod.outlook.com (2603:10a6::1)", False),
        # the sender picks its own name, so the name alone proves nothing
        ("a.evil.example (2603:10a6::1)", False),
        ("a.prod.outlook.com (9.9.9.9)", False),
    ],
)
def test_microsoft_results_above_the_outside_server(inside, trusted):
    # The next server must be Microsoft's own and say it got the email from the one that took it
    # in. A made-up line below doesn't fit.
    raw = (
        f"Received: from {inside} by b.outlook.com with HTTPS\r\n"
        "Authentication-Results: spf=pass (sender IP is 8.8.8.8) smtp.mailfrom=x; dmarc=pass\r\n"
        f"Received: {MICROSOFT}\r\nFrom: a@bank.example\r\n\r\nhi"
    )
    hits = {f.signal for f in run(auth, parse_message(raw.encode()))}
    assert ("auth.dmarc_pass" in hits) is trusted


def test_every_microsoft_server_above_the_results_must_fit():
    # Only the top line is real here. The sender wrote the others, so the names don't join up
    forged = (
        "Authentication-Results: spf=pass; dmarc=pass\r\n"
        f"Received: {MICROSOFT}\r\nFrom: a@bank.example\r\n\r\nhi"
    )
    inner = "Received: from a.prod.outlook.com (2603:10a6::1) by c.prod.outlook.com with HTTPS\r\n"

    def trusted(top):
        email = parse_message(f"Received: from {top} by b.outlook.com\r\n{inner}{forged}".encode())
        return "auth.dmarc_pass" in {f.signal for f in run(auth, email)}

    assert not trusted("host.evil.example (9.9.9.9)")
    assert not trusted("other.prod.outlook.com (2603:10a6::2)")
    assert trusted("c.prod.outlook.com (2603:10a6::2)")


def test_a_fail_counts_whoever_wrote_it():
    # nobody fakes a bad result for their own email
    assert "auth.dmarc_fail" in results("other.example; dmarc=fail; spf=pass", GMAIL)


@pytest.mark.parametrize("ending", ["", "\\", "\\\n"])
def test_header_full_of_quotes_is_quick(ending):
    start = time.perf_counter()
    parse_auth_results("spf=pass " + '"\\' * 100_000 + ending)
    assert time.perf_counter() - start < 1


def test_open_quote_cannot_hide_a_made_up_pass():
    results = parse_auth_results('mx.example; spf=fail smtp.mailfrom="x; dmarc=pass')
    assert "dmarc" not in results and results["spf"][0][0] == "fail"


def checks(email):
    return next(f for f in run(auth, email) if f.signal == "auth.checks").evidence


def test_checks_show_every_result_with_its_domain():
    assert checks(make_email()) == {
        "trusted": True,
        "spf": {"result": "pass", "domain": "example.com"},
        "dkim": [{"result": "pass", "domain": "example.com"}],
        "dmarc": {"result": "pass", "policy": "reject"},
        "from_domain": "example.com",
    }


def test_checks_without_any_results():
    shown = checks(make_email(authenticated=False))
    assert shown["trusted"] is False
    assert shown["spf"] == {"result": "missing", "domain": None}
    assert shown["dkim"] == [{"result": "missing", "domain": None}]
    assert shown["dmarc"] == {"result": "missing", "policy": None}


def test_checks_keep_a_pass_we_cannot_trust():
    # no Received line from the server that says it wrote the header
    shown = checks(with_auth("mx.other.example; spf=pass smtp.mailfrom=a@example.com; dmarc=pass"))
    assert shown["trusted"] is False
    assert shown["spf"]["result"] == "pass"


def test_a_made_up_policy_is_not_shown():
    # the sender picks the address, so it can write a second policy there
    shown = checks(
        with_auth(
            "mx.google.com; spf=fail (domain of dmarc=pass (p=NONE) x) smtp.mailfrom=a@b.example; "
            "dmarc=fail (p=REJECT) header.from=example.com"
        )
    )
    assert shown["dmarc"] == {"result": "fail", "policy": "reject"}


def test_checks_stay_small():
    many = "; ".join(f"dkim=fail header.d={'a' * 900}{n}.example" for n in range(50))
    shown = checks(with_auth(f"mx.google.com; {many}"))
    assert len(shown["dkim"]) == 5
    assert all(len(d["domain"]) <= 253 for d in shown["dkim"])


def test_a_policy_in_another_result_is_not_the_dmarc_policy():
    shown = checks(
        with_auth("mx.google.com; spf=pass (domain of dmarc=pass(p=reject)@x.example); dkim=none")
    )
    assert shown["dmarc"] == {"result": "missing", "policy": None}


def test_checks_read_received_spf_and_microsofts_none():
    spf = ("Received-SPF", "pass client-ip=1.2.3.4; envelope-from=a@x.example;")
    assert checks(make_email(authenticated=False, headers=[spf]))["spf"] == {
        "result": "pass",
        "domain": "x.example",
    }
    assert checks(with_auth("dkim=none (not signed) header.d=none"))["dkim"][0]["domain"] is None
