import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from conftest import FIXTURES, build_eml
from fake_gmail import FakeGmail
from fake_graph import FakeGraph, FakeSession
from fastapi.testclient import TestClient
from sqlmodel import Session

from phishanalyzer.analyzers import offline_analyzers
from phishanalyzer.config import SandboxUpload
from phishanalyzer.models import Finding, Level, Severity, Verdict
from phishanalyzer.providers import ProviderError
from phishanalyzer.providers.gmail import GmailProvider
from phishanalyzer.providers.outlook import OutlookProvider
from phishanalyzer.reporting.reporter import Reporter
from phishanalyzer.scanner import Scanner
from phishanalyzer.storage import JobStatus, Report, ScannedEmail, Store
from phishanalyzer.web.app import Services, create_app
from phishanalyzer.web.security import host_of, is_loopback

PHISH = build_eml(
    from_="PayPal Security <alert@paypal-secure-login.com>",
    subject="Urgent: your account has been suspended",
    html='<a href="http://185.12.4.9/login">https://www.paypal.com/signin</a>'
    '<form action="https://x.example/p"></form>',
    headers=[("Reply-To", "x@mail-help.example")],
)

# The name the results of our fake mailbox are saved under
MAILBOX = "gmail:me@gmail.com"


@pytest.fixture
def env(settings, tmp_path):
    settings.paths.reports = tmp_path / "reports"
    settings.reports.pdf = False
    gmail, store = FakeGmail(), Store(":memory:")
    reporter = Reporter(settings, store, None)
    scanner = Scanner(settings, GmailProvider(gmail), store, None, reporter)
    services = Services(settings, store, offline_analyzers(), reporter, scanner)
    client = TestClient(create_app(services), base_url="http://127.0.0.1:8000")
    return type(
        "Env",
        (),
        {
            "gmail": gmail,
            "store": store,
            "services": services,
            "client": client,
            "scanner": scanner,
            "settings": settings,
        },
    )


def csrf_of(env) -> str:
    return env.services.csrf_token


def deliver_and_scan(env, message_id="m1", raw=PHISH):
    env.gmail.deliver(message_id, raw)
    asyncio.run(env.scanner.poll_once())
    return env.store.get_row(MAILBOX, message_id)


def test_other_mailboxes_stay_hidden(env):
    """Somebody else signed in here before. Their mail is not for the current user."""
    old = "outlook:boss@example.com"
    mine = deliver_and_scan(env)
    theirs = env.store.save_result(old, _email("m1", "Salary talks"), _verdict(Level.CRITICAL))
    job = env.store.enqueue_job(old, "m1", "sha", "salaries.pdf", 10, JobStatus.AWAITING_APPROVAL)
    file = env.store.save_result("upload", _email("m2", "My own file"), _verdict(Level.CLEAN))
    env.settings.paths.reports.mkdir(exist_ok=True)
    (env.settings.paths.reports / "r.html").write_text("report")
    report = env.store.save_report(
        Report(
            provider=old,
            provider_id="m1",
            html_path=str(env.settings.paths.reports / "r.html"),
            level=Level.CRITICAL,
            score=90,
            fingerprint="x",
        )
    )
    env.settings.sandbox_upload = SandboxUpload.ASK

    def check():
        for page in (
            "/",
            "/emails",
            "/emails?q=salary",
            "/emails?show=danger",
            "/sandbox?show=all",
        ):
            answer = env.client.get(page)
            assert answer.status_code == 200
            assert "Salary" not in answer.text and "salaries" not in answer.text
        assert "My own file" in env.client.get("/emails").text
        for row in (mine, file):
            assert env.client.get(f"/emails/{row.id}").status_code == 200
        for page in (f"/emails/{theirs.id}", f"/reports/{report.id}"):
            assert env.client.get(page).status_code == 404
        # "Decide all" must not send somebody else's file either
        for data in ({}, {"job_id": job.id}):
            env.client.post(
                "/sandbox/decide", data={"action": "approve", "csrf": csrf_of(env), **data}
            )
        assert env.store.get_job(job.id).status is JobStatus.AWAITING_APPROVAL

    check()
    env.services.scanner = None  # the sign-in ended, and it still isn't theirs to see
    check()


# --- pages ------------------------------------------------------------------------


def test_empty_dashboard_pages_render(env):
    for path in ("/", "/emails", "/sandbox", "/sandbox?show=all", "/upload"):
        response = env.client.get(path)
        assert response.status_code == 200, path
    assert "Nothing checked yet" in env.client.get("/emails").text


def test_home_lists_only_emails_that_need_a_look(env):
    # One dangerous email and one harmless one
    deliver_and_scan(env, "bad", PHISH)
    deliver_and_scan(env, "ok", build_eml(subject="Team newsletter"))
    html = env.client.get("/").text
    # Only the bad one is listed, in plain words
    assert "1 email needs a look" in html and "Dangerous" in html and "Urgent" in html
    assert "Team newsletter" not in html
    # No scores, levels or signal names on the home page
    assert "Critical" not in html and "brand_impersonation" not in html


def test_home_says_when_nothing_needs_a_look(env):
    deliver_and_scan(env, "ok", build_eml(subject="Team newsletter"))
    html = env.client.get("/").text
    assert "up to date" in html and "Nothing needs a look" in html


def test_home_shows_emails_that_could_not_be_checked(env):
    # A failed check must never be hidden or counted as fine
    env.store.save_error(MAILBOX, "broken", "ValueError: bad")
    html = env.client.get("/").text
    assert "1 email needs a look" in html and "Not checked" in html


def test_home_points_to_files_waiting_for_an_answer(env):
    env.store.enqueue_job(MAILBOX, "m1", "sha", "f.pdf", 10, JobStatus.AWAITING_APPROVAL)
    # Scanning is off by default, so there is nothing to ask
    assert 'href="/sandbox"' not in env.client.get("/").text
    env.settings.sandbox_upload = "ask"
    env.services.settings = env.settings.model_validate(env.settings.model_dump())
    assert 'href="/sandbox"' in env.client.get("/").text


def test_home_with_only_old_email_does_not_say_nothing_was_checked(env):
    env.store.save_result(MAILBOX, _email("old", "Hello"), _verdict(Level.CLEAN))
    # Move the email to a month ago
    with Session(env.store.engine) as s:
        row = s.get(ScannedEmail, 1)
        row.scanned_at = datetime.now(UTC) - timedelta(days=30)
        s.add(row)
        s.commit()
    html = env.client.get("/").text
    assert "up to date" in html and "No email checked yet" not in html


def test_silly_page_numbers_and_searches_do_not_crash(env):
    env.store.save_result(MAILBOX, _email("m1", "Hello"), _verdict(Level.CLEAN))
    assert env.client.get("/emails?p=999999999999999999999").status_code == 200
    assert env.client.get("/emails?q=" + "a" * 60000).status_code == 200
    assert "This page is empty" in env.client.get("/emails?p=999").text


def test_stylesheet_braces_are_balanced(env):
    # A lost brace silently turns off every style after it, like all the phone styles
    css = env.client.get("/static/dashboard.css").text
    assert css.count("{") == css.count("}")
    assert "\n@media (max-width: 640px) {" in css


def test_email_list_filters_search_and_detail(env):
    bad = deliver_and_scan(env, "bad", PHISH)
    deliver_and_scan(env, "ok", build_eml(subject="Team newsletter"))
    assert "Team newsletter" in env.client.get("/emails").text
    dangerous = env.client.get("/emails?show=danger").text
    assert "Urgent" in dangerous and "Team newsletter" not in dangerous
    fine = env.client.get("/emails?show=fine").text
    assert "Team newsletter" in fine and "Urgent" not in fine
    assert "Team newsletter" in env.client.get("/emails?q=newsletter").text
    assert "Urgent" not in env.client.get("/emails?q=newsletter").text
    assert env.client.get("/emails?show=bogus").status_code == 200  # ignored, not an error

    detail = env.client.get(f"/emails/{bad.id}").text
    assert "headers.brand_impersonation" in detail and "Open report" in detail
    assert env.client.get("/emails/9999").status_code == 404


def test_pagination(env):
    for n in range(55):
        env.store.save_result(MAILBOX, _email(f"id{n}", f"Subject {n}"), _verdict(Level.CLEAN))
    first = env.client.get("/emails").text
    assert "Page 1 of 2" in first and "Older" in first
    second = env.client.get("/emails?p=2").text
    assert "Page 2 of 2" in second and "Newer" in second


def test_attacker_content_is_escaped(env):
    row = deliver_and_scan(
        env, "xss", build_eml(subject="<script>alert(1)</script>", from_='"<img src=x>" <a@b.com>')
    )
    for page in ("/emails", f"/emails/{row.id}"):
        html = env.client.get(page).text
        assert "<script>alert(1)" not in html and "<img src=x>" not in html
        assert "&lt;script&gt;" in html


def test_email_page_leads_with_what_to_do(env):
    row = deliver_and_scan(env, "bad", PHISH)
    page = env.client.get(f"/emails/{row.id}").text
    # The advice comes first, the score and signal names are only in the details
    assert "Dangerous" in page and "Don&#39;t click the links" in page
    main, details = page.split('<details class="tech">')
    assert "headers.brand_impersonation" not in main and "of 100" not in main
    assert "headers.brand_impersonation" in details


def test_email_page_asks_before_sending_a_file_to_the_scanner(env):
    row = deliver_and_scan(env, "bad", PHISH)
    env.store.enqueue_job(
        row.provider, "bad", "sha", "invoice\u202efdp.exe", 10, JobStatus.AWAITING_APPROVAL
    )
    # Scanning is off by default, so there is nothing to approve
    page = env.client.get(f"/emails/{row.id}").text
    assert "turned off" in page and "Send to scanner" not in page
    assert "\u202e" not in page  # this character would make the .exe look like a .pdf
    env.settings.sandbox_upload = "ask"
    env.services.settings = env.settings.model_validate(env.settings.model_dump())
    page = env.client.get(f"/emails/{row.id}").text
    assert "Send to scanner" in page and "may see the file" in page


def test_failed_email_does_not_look_safe(env):
    row = env.store.save_error(MAILBOX, "broken", "ValueError: bad")
    page = env.client.get(f"/emails/{row.id}").text
    assert "We couldn&#39;t check this email" in page and "Looks fine" not in page


# --- actions ------------------------------------------------------------------------


def test_rescan_and_report_actions(env):
    row = deliver_and_scan(env, "m1", build_eml(subject="Newsletter"))
    response = env.client.post(
        f"/emails/{row.id}/rescan", data={"csrf": csrf_of(env)}, follow_redirects=False
    )
    assert response.status_code == 303 and response.headers["location"].endswith("notice=rescanned")
    response = env.client.post(
        f"/emails/{row.id}/report", data={"csrf": csrf_of(env)}, follow_redirects=False
    )
    assert response.headers["location"].endswith("notice=reported")
    assert (
        env.store.get_report("gmail:me@gmail.com", "m1") is not None
    )  # report even for a clean email


def test_actions_need_csrf_token(env):
    row = deliver_and_scan(env)
    for path in (f"/emails/{row.id}/rescan", f"/emails/{row.id}/report"):
        response = env.client.post(path, data={"csrf": "wrong"}, follow_redirects=False)
        assert response.headers["location"].endswith("notice=bad-csrf")


def test_rescan_of_deleted_message(env):
    row = deliver_and_scan(env)
    del env.gmail.messages_by_id["m1"]
    response = env.client.post(
        f"/emails/{row.id}/rescan", data={"csrf": csrf_of(env)}, follow_redirects=False
    )
    assert response.headers["location"].endswith("notice=gone")


def test_nothing_can_be_approved_while_uploads_are_off(env):
    env.store.enqueue_job(MAILBOX, "m1", "sha1", "f1.pdf", 10, JobStatus.AWAITING_APPROVAL)
    html = env.client.get("/sandbox").text
    assert "Upload all awaiting" not in html and ">Upload</button>" not in html
    post = env.client.post(
        "/sandbox/decide",
        data={"csrf": csrf_of(env), "action": "approve"},
        follow_redirects=False,
    )
    assert post.headers["location"] == "/sandbox?notice=uploads-off"
    assert env.store.get_job(1).status is JobStatus.AWAITING_APPROVAL


def test_installed_app_never_offers_to_send_a_file(env, monkeypatch):
    # it has no scanner, even if someone turns uploads on in config.yaml
    monkeypatch.setattr("sys.frozen", True, raising=False)
    env.settings.sandbox_upload = SandboxUpload.ASK
    env.store.enqueue_job(MAILBOX, "m1", "sha1", "f1.pdf", 10, JobStatus.AWAITING_APPROVAL)
    assert 'href="/sandbox"' not in env.client.get("/").text
    assert "Upload all awaiting" not in env.client.get("/sandbox").text
    post = env.client.post(
        "/sandbox/decide",
        data={"csrf": csrf_of(env), "action": "approve"},
        follow_redirects=False,
    )
    assert post.headers["location"] == "/sandbox?notice=uploads-off"


def test_sandbox_decisions(env):
    env.settings.sandbox_upload = SandboxUpload.ASK
    for n in (1, 2):
        env.store.enqueue_job(
            MAILBOX, f"m{n}", f"sha{n}", f"f{n}.pdf", 10, JobStatus.AWAITING_APPROVAL
        )
    page = env.client.get("/sandbox").text
    assert "f1.pdf" in page and "Upload all awaiting" in page
    post = env.client.post(
        "/sandbox/decide",
        data={"csrf": csrf_of(env), "action": "approve", "job_id": "1"},
        follow_redirects=False,
    )
    assert post.headers["location"] == "/sandbox?notice=approved"
    assert env.store.get_job(1).status is JobStatus.PENDING
    post = env.client.post(
        "/sandbox/decide", data={"csrf": csrf_of(env), "action": "reject"}, follow_redirects=False
    )
    assert post.headers["location"] == "/sandbox?notice=rejected"
    assert env.store.get_job(2).status is JobStatus.REJECTED
    again = env.client.post(
        "/sandbox/decide", data={"csrf": csrf_of(env), "action": "reject"}, follow_redirects=False
    )
    assert again.headers["location"] == "/sandbox?notice=none"


def test_sandbox_redirect_is_local_only(env):
    post = env.client.post(
        "/sandbox/decide",
        data={"csrf": csrf_of(env), "action": "reject", "next": "//evil.com/x"},
        follow_redirects=False,
    )
    assert post.headers["location"].startswith("/?")


def test_notices_are_never_reflected(env):
    html = env.client.get("/?notice=<b>pwned</b>").text
    assert "pwned" not in html


# --- upload ---------------------------------------------------------------------------


def test_upload_eml(env):
    raw = (FIXTURES / "test1.eml").read_bytes()
    response = env.client.post(
        "/upload",
        data={"csrf": csrf_of(env), "report": "true"},
        files={"file": ("test1.eml", raw, "message/rfc822")},
        follow_redirects=False,
    )
    assert response.status_code == 303
    row_id = int(response.headers["location"].rsplit("/", 1)[1])
    row = env.store.get_row_by_id(row_id)
    assert row.provider == "upload" and row.level is Level.CRITICAL
    assert env.store.get_report("upload", row.provider_id) is not None
    detail = env.client.get(f"/emails/{row_id}").text
    assert "uploaded" in detail.lower() and "Analyse again" not in detail


@pytest.mark.parametrize(
    ("content", "status", "message"),
    [(b"", 400, "empty"), (b"%PDF-1.7 not an email", 400, "look like an email")],
)
def test_upload_rejects_bad_files(env, content, status, message):
    response = env.client.post(
        "/upload", data={"csrf": csrf_of(env)}, files={"file": ("x.eml", content, "message/rfc822")}
    )
    assert response.status_code == status and message in response.text


def test_upload_with_broken_characters(env):
    half = "=?utf-7?q?+2AA-?="
    raw = f"From: a@b.example\r\nSubject: s {half}\r\n\r\nhi".encode()
    response = env.client.post(
        "/upload",
        data={"csrf": csrf_of(env), "report": "true"},
        files={"file": ("x.eml", raw, "message/rfc822")},
        follow_redirects=False,
    )
    assert response.status_code == 303 and "notice" not in response.headers["location"]
    row = env.store.get_row_by_id(int(response.headers["location"].rsplit("/", 1)[1]))
    assert row.level is not None and row.error is None


def test_upload_says_when_the_report_cannot_be_written(env, monkeypatch):
    async def broken(*_, **__):
        raise OSError

    monkeypatch.setattr("phishanalyzer.reporting.reporter.Reporter.report", broken)
    response = env.client.post(
        "/upload",
        data={"csrf": csrf_of(env), "report": "true"},
        files={"file": ("x.eml", b"From: a@b.example\r\n\r\nhi", "message/rfc822")},
    )
    assert response.status_code == 200 and "the report couldn&#39;t be written" in response.text


def test_upload_that_cannot_be_read_is_saved_as_not_checked(env):
    parts = "".join(
        f'Content-Type: multipart/mixed; boundary="b{n}"\r\n\r\n--b{n}\r\n' for n in range(3000)
    )
    response = env.client.post(
        "/upload",
        data={"csrf": csrf_of(env)},
        files={"file": ("x.eml", f"Subject: hi\r\n{parts}".encode(), "message/rfc822")},
        follow_redirects=False,
    )
    assert response.status_code == 303
    row = env.store.get_row_by_id(int(response.headers["location"].rsplit("/", 1)[1]))
    assert row.level is None and row.error.startswith("RecursionError")
    page = env.client.get(f"/emails/{row.id}")
    assert page.status_code == 200 and "Not checked" in page.text


@pytest.mark.parametrize("offline", [True, False])
def test_uploading_again_with_fewer_checks_does_not_clear_a_warning(env, offline):
    class Lookup:
        """Finds a bad link the first time. After that the service is down."""

        name = "lookup"
        down = False

        async def analyze(self, email):
            return [
                Finding(
                    signal="urls.known_bad",
                    points=0,
                    severity=Severity.CRITICAL,
                    message="link check",
                    force_critical=not self.down,
                    unavailable=self.down,
                )
            ]

    lookup = Lookup()
    env.services.upload_analyzers = [*offline_analyzers(), lookup]

    def upload(offline):
        env.client.post(
            "/upload",
            data={"csrf": csrf_of(env), "report": "true", "offline": str(offline).lower()},
            files={"file": ("x.eml", build_eml(), "message/rfc822")},
            follow_redirects=False,
        )
        [row] = env.store.recent()
        return row, env.store.get_report("upload", row.provider_id)

    row, report = upload(False)
    assert row.level is Level.CRITICAL and report.level is Level.CRITICAL
    lookup.down = True
    row, report = upload(offline)
    assert row.level is Level.CRITICAL and report.level is Level.CRITICAL
    assert row.partial is not offline  # leaving checks out on purpose isn't a failure


def test_rescan_by_hand_starts_the_automatic_rechecks_again(env):
    row = deliver_and_scan(env)
    env.store.stop_rechecks(row.id)
    env.client.post(f"/emails/{row.id}/rescan", data={"csrf": csrf_of(env)})
    assert env.store.get_row_by_id(row.id).rechecks == 0


def test_upload_needs_csrf(env):
    response = env.client.post(
        "/upload", data={"csrf": "nope"}, files={"file": ("x.eml", PHISH, "message/rfc822")}
    )
    assert response.status_code == 403
    assert env.store.recent() == []


# --- security ---------------------------------------------------------------------------


def test_foreign_host_header_is_refused(env):
    response = env.client.get("/", headers={"host": "evil.com"})
    assert response.status_code == 400


@pytest.mark.parametrize("origin", ["https://evil.com", "null", "http://evil.localhost.com"])
def test_cross_origin_posts_are_refused(env, origin):
    response = env.client.post(
        "/sandbox/decide",
        headers={"origin": origin},
        data={"csrf": csrf_of(env), "action": "reject"},
    )
    assert response.status_code == 403


def test_same_origin_post_allowed(env):
    response = env.client.post(
        "/sandbox/decide",
        headers={"origin": "http://127.0.0.1:8000"},
        data={"csrf": csrf_of(env), "action": "reject"},
        follow_redirects=False,
    )
    assert response.status_code == 303


def test_security_headers(env):
    headers = env.client.get("/").headers
    assert "script-src 'self'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "same-origin"
    assert headers["x-frame-options"] == "DENY"


def test_brand_fonts_are_served_locally_and_theme_follows_the_system(env):
    font = env.client.get("/static/fonts/geist-latin.woff2")
    assert font.status_code == 200
    assert font.headers["content-type"] == "font/woff2"
    page = env.client.get("/").text
    assert 'href="#main-content"' in page  # skip link
    assert "theme-toggle" not in page  # no manual switch: the brand follows the OS setting


def test_reports_are_served_with_script_free_csp(env):
    deliver_and_scan(env, "bad", PHISH)
    report = env.store.get_report("gmail:me@gmail.com", "bad")
    response = env.client.get(f"/reports/{report.id}")
    assert response.status_code == 200 and "CRITICAL" in response.text
    assert response.headers["content-security-policy"].startswith("default-src 'none'")
    assert env.client.get(f"/reports/{report.id}/pdf").status_code == 404  # pdf disabled here
    assert env.client.get("/reports/999").status_code == 404


def test_report_paths_outside_reports_dir_are_refused(env, tmp_path):
    deliver_and_scan(env, "bad", PHISH)
    report = env.store.get_report("gmail:me@gmail.com", "bad")
    secret = tmp_path / "secret.txt"
    secret.write_text("token")
    with Session(env.store.engine) as s:
        tampered = s.get(type(report), report.id)
        tampered.html_path = str(secret)
        s.add(tampered)
        s.commit()
    assert env.client.get(f"/reports/{report.id}").status_code == 404


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("127.0.0.1:8000", True),
        ("localhost", True),
        ("[::1]:8000", True),
        ("127.5.5.5", True),
        ("0.0.0.0", False),
        ("192.168.1.10:8000", False),
        ("evil.com", False),
        ("localhost.evil.com", False),
        ("", False),
    ],
)
def test_loopback_detection(value, expected):
    assert is_loopback(host_of(value)) is expected


def test_dashboard_without_mailbox_disables_actions(settings):
    store = Store(":memory:")
    store.save_result("gmail", _email("m1", "Hello"), _verdict(Level.CLEAN))
    client = TestClient(
        create_app(Services(settings, store, offline_analyzers())), base_url="http://127.0.0.1"
    )
    detail = client.get("/emails/1").text
    assert "Analyse again" not in detail and "Not watching a mailbox" in detail
    post = client.post("/emails/1/rescan", data={"csrf": "x"}, follow_redirects=False)
    assert "bad-csrf" in post.headers["location"]


# --- helpers ------------------------------------------------------------------------


def _email(provider_id, subject):
    from conftest import make_email

    email = make_email(subject=subject)
    email.provider_id = provider_id
    return email


def _verdict(level):

    return Verdict(
        score={Level.CLEAN: 0, Level.CRITICAL: 90}.get(level, 50), level=level, findings=[]
    )


def test_demo_seed_covers_every_level(settings, tmp_path):
    from phishanalyzer.web.demo import seed

    settings.paths.reports = tmp_path / "reports"
    settings.reports.pdf = False
    store = Store(":memory:")
    asyncio.run(seed(settings, store, count=60))
    levels = {Level(r.level) for r in store.recent(limit=100)}
    assert levels == set(Level)
    assert store.count_jobs(JobStatus.AWAITING_APPROVAL) >= 1
    assert store.reports()


def test_a_moved_email_can_be_put_back_and_stays_there(env):
    env.settings.quarantine_critical = True
    row = deliver_and_scan(env, "bad", PHISH)
    assert row.level == Level.CRITICAL
    assert "INBOX" not in env.gmail.messages_by_id["bad"]["labelIds"]
    assert "Move it back to my inbox" in env.client.get(f"/emails/{row.id}").text
    env.client.post(f"/emails/{row.id}/restore", data={"csrf": csrf_of(env)})
    assert "INBOX" in env.gmail.messages_by_id["bad"]["labelIds"]
    # checking it again must not move it out a second time
    asyncio.run(env.scanner.scan_message("bad"))
    assert "INBOX" in env.gmail.messages_by_id["bad"]["labelIds"]
    assert "Move it back" not in env.client.get(f"/emails/{row.id}").text


def test_restore_needs_the_form_token(env):
    env.settings.quarantine_critical = True
    row = deliver_and_scan(env, "bad", PHISH)
    env.client.post(f"/emails/{row.id}/restore", data={"csrf": "wrong"})
    assert "INBOX" not in env.gmail.messages_by_id["bad"]["labelIds"]


def test_button_stays_after_the_level_drops_or_quarantine_is_turned_off(env):
    env.settings.quarantine_critical = True
    row = deliver_and_scan(env, "bad", PHISH)
    env.settings.quarantine_critical = False
    with Session(env.store.engine) as session:
        saved = session.get(ScannedEmail, row.id)
        saved.level = Level.CLEAN
        session.add(saved)
        session.commit()
    # it is still out of the inbox, so the way back has to stay
    assert "Move it back to my inbox" in env.client.get(f"/emails/{row.id}").text
    token = {"csrf": csrf_of(env)}
    env.client.post(f"/emails/{row.id}/restore", data=token)
    again = env.client.post(f"/emails/{row.id}/restore", data=token)
    assert "back in your inbox" in again.text


def test_a_move_that_fails_keeps_the_button(env, monkeypatch):
    env.settings.quarantine_critical = True
    row = deliver_and_scan(env, "bad", PHISH)

    def offline(message_id):
        raise ProviderError("offline")

    monkeypatch.setattr(env.scanner.provider, "restore", offline)
    env.client.post(f"/emails/{row.id}/restore", data={"csrf": csrf_of(env)})
    assert env.store.get_row_by_id(row.id).restored is False


def test_outlook_email_can_be_moved_back():
    graph = FakeGraph()
    provider = OutlookProvider(FakeSession(), graph.client())
    graph.deliver("a")
    provider.apply_level("a", Level.CRITICAL, quarantine=True)
    assert graph.folder_of("a") != "Inbox"
    provider.restore("a")
    assert graph.folder_of("a") == "Inbox"
