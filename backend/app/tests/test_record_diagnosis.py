"""Tests for evidence-based aggregate row diagnosis."""

from app.api.api_v1.endpoints.reports import _record_review_guidance
from app.services.record_diagnosis import diagnose_record

OWNED = {
    "id": "owned-infrastructure",
    "name": "Owned infrastructure",
    "category": "owned_infrastructure",
    "status": "known",
}
PROVIDER = {"id": "postmark", "name": "Postmark", "category": "esp", "status": "known"}
UNKNOWN = {"id": "unknown-sender", "name": "Unknown sender", "status": "unknown"}
REJECT = {"p": "reject", "sp": "reject", "pct": "100"}


def _row(**overrides):
    row = {
        "source_ip": "2001:db8::1",
        "count": 1,
        "disposition": "none",
        "dkim_result": "fail",
        "spf_result": "fail",
        "header_from": "example.com",
    }
    row.update(overrides)
    return row


def test_fully_passing_row_has_no_diagnosis():
    row = _row(dkim_result="pass", spf_result="pass")

    assert diagnose_record(row, report_domain="example.com") is None


def test_row_without_raw_auth_results_has_no_diagnosis():
    assert diagnose_record(_row(disposition="reject"), report_domain="example.com") is None


def test_dkim_pass_with_foreign_envelope_is_informational():
    row = _row(
        dkim_result="pass",
        spf=[{"domain": "bounce.forwarder.example", "scope": "mfrom", "result": "fail"}],
        dkim=[{"domain": "example.com", "selector": "s1", "result": "pass"}],
    )

    diagnosis = diagnose_record(row, report_domain="example.com", sender=OWNED)

    assert diagnosis["code"] == "spf_other_envelope_dkim_ok"
    assert diagnosis["severity"] == "info"
    assert "never consulted" in diagnosis["summary"]
    assert diagnosis["steps"][0].startswith("No DNS change needed")


def test_dkim_pass_with_aligned_envelope_reports_unauthorized_ip():
    row = _row(
        dkim_result="pass",
        spf=[{"domain": "mail.example.com", "scope": "mfrom", "result": "softfail"}],
        dkim=[{"domain": "example.com", "selector": "s1", "result": "pass"}],
    )

    diagnosis = diagnose_record(row, report_domain="example.com", hostname="mx1.example.com")

    assert diagnosis["code"] == "spf_not_authorized_dkim_ok"
    assert diagnosis["severity"] == "advisory"
    assert "2001:db8::1 is not in SPF for mail.example.com" in diagnosis["title"]
    assert "softfail" in diagnosis["summary"]


def test_spf_pass_without_signature_is_unsigned_advisory():
    row = _row(
        spf_result="pass",
        header_from="mx1.example.com",
        spf=[{"domain": "mx1.example.com", "scope": "mfrom", "result": "pass"}],
    )

    diagnosis = diagnose_record(
        row, report_domain="example.com", sender=OWNED, hostname="mx1.example.com"
    )

    assert diagnosis["code"] == "unsigned_spf_only"
    assert diagnosis["severity"] == "advisory"
    assert "No DKIM signature was reported for this row." in diagnosis["evidence"]


def test_spf_pass_with_broken_aligned_signature_names_selector():
    row = _row(
        spf_result="pass",
        spf=[{"domain": "example.com", "scope": "mfrom", "result": "pass"}],
        dkim=[{"domain": "example.com", "selector": "2026a", "result": "fail"}],
    )

    diagnosis = diagnose_record(row, report_domain="example.com", sender=PROVIDER)

    assert diagnosis["code"] == "dkim_signature_broken_spf_ok"
    assert "example.com (selector 2026a)" in diagnosis["title"]
    assert "Postmark" in diagnosis["steps"][0]


def test_spf_pass_with_only_third_party_signature():
    row = _row(
        spf_result="pass",
        spf=[{"domain": "example.com", "scope": "mfrom", "result": "pass"}],
        dkim=[{"domain": "esp-mail.example.net", "selector": "k1", "result": "pass"}],
    )

    diagnosis = diagnose_record(row, report_domain="example.com", sender=PROVIDER)

    assert diagnosis["code"] == "dkim_third_party_only_spf_ok"
    assert "Enable custom DKIM for example.com in Postmark" in diagnosis["steps"][0]


def test_owned_host_relaying_unsigned_mail_with_foreign_envelope():
    """The forwarding case: SPF of the monitored domain was never evaluated."""
    row = _row(
        disposition="quarantine",
        spf=[{"domain": "spoofer.example.net", "scope": "mfrom", "result": "fail"}],
    )

    diagnosis = diagnose_record(
        row,
        report_domain="example.com",
        policy=REJECT,
        sender=OWNED,
        hostname="mx1.example.com",
    )

    assert diagnosis["code"] == "relayed_without_domain_authentication"
    assert diagnosis["severity"] == "action"
    assert "Your own host mx1.example.com relayed" in diagnosis["summary"]
    assert "it was never evaluated" in diagnosis["summary"]
    assert "applied 'quarantine'" in diagnosis["summary"]
    assert any("reject DMARC failures at SMTP time" in step for step in diagnosis["steps"])
    assert any("Do not rewrite forwarded envelopes" in step for step in diagnosis["steps"])
    assert not any("tightening" in step or "enforcement" in step for step in diagnosis["steps"])


def test_unknown_source_with_foreign_envelope_is_treated_as_spoofing():
    row = _row(
        disposition="reject",
        spf=[{"domain": "spoofer.example.net", "scope": "mfrom", "result": "pass"}],
        dkim=[{"domain": "spoofer.example.net", "selector": "x", "result": "pass"}],
    )

    diagnosis = diagnose_record(row, report_domain="example.com", policy=REJECT, sender=UNKNOWN)

    assert diagnosis["code"] == "relayed_without_domain_authentication"
    assert "treat this as spoofing" in diagnosis["steps"][0]
    assert "instead of adding its IP to SPF" in diagnosis["steps"][1]


def test_named_provider_with_foreign_envelope_points_to_provider_setup():
    row = _row(
        disposition="reject",
        spf=[{"domain": "pm.mtasv.net", "scope": "mfrom", "result": "pass"}],
        dkim=[{"domain": "pm.mtasv.net", "selector": "pm", "result": "pass"}],
    )

    diagnosis = diagnose_record(row, report_domain="example.com", sender=PROVIDER)

    assert diagnosis["code"] == "relayed_without_domain_authentication"
    assert "Postmark sent mail" in diagnosis["summary"]
    assert any("custom Return-Path" in step for step in diagnosis["steps"])


def test_broken_aligned_signature_on_failed_row_suggests_transit_modification():
    row = _row(
        disposition="quarantine",
        spf=[{"domain": "pm-bounces.example.org", "scope": "mfrom", "result": "fail"}],
        dkim=[{"domain": "example.com", "selector": "pm", "result": "fail"}],
        policy_override_reasons=[{"type": "forwarded", "comment": ""}],
    )

    diagnosis = diagnose_record(
        row, report_domain="example.com", sender=OWNED, hostname="mx1.example.com"
    )

    assert diagnosis["code"] == "aligned_signature_broken"
    assert "example.com (selector pm)" in diagnosis["title"]
    assert any("ARC sealing" in step for step in diagnosis["steps"])
    assert any("forwarded or mailing-list" in item for item in diagnosis["evidence"])


def test_aligned_envelope_that_fails_spf_without_signature():
    row = _row(
        disposition="reject",
        spf=[{"domain": "example.com", "scope": "mfrom", "result": "fail"}],
    )

    owned = diagnose_record(
        row, report_domain="example.com", sender=OWNED, hostname="app1.example.com"
    )
    unknown = diagnose_record(row, report_domain="example.com", sender=UNKNOWN)

    assert owned["code"] == unknown["code"] == "envelope_domain_not_authorized"
    assert "Authorize app1.example.com in the SPF record of example.com" in owned["steps"][0]
    assert "treat this as spoofing" in unknown["steps"][0]


def test_envelope_from_identifier_is_used_when_spf_details_are_missing():
    row = _row(disposition="reject", envelope_from="other.example.net")

    diagnosis = diagnose_record(row, report_domain="example.com", sender=UNKNOWN)

    assert diagnosis["code"] == "relayed_without_domain_authentication"


def test_unrelated_suffix_is_not_treated_as_aligned():
    row = _row(
        disposition="reject",
        spf=[{"domain": "notexample.com", "scope": "mfrom", "result": "pass"}],
    )

    diagnosis = diagnose_record(row, report_domain="example.com", sender=UNKNOWN)

    assert diagnosis["code"] == "relayed_without_domain_authentication"


def test_guidance_marks_forwarded_dkim_pass_row_as_pass():
    row = _row(
        dkim_result="pass",
        spf=[{"domain": "bounce.forwarder.example", "scope": "mfrom", "result": "fail"}],
        dkim=[{"domain": "example.com", "selector": "s1", "result": "pass"}],
    )

    guidance = _record_review_guidance(row, report_domain="example.com")

    assert guidance["review_status"] == "pass"
    assert guidance["failure_reasons"] == []
    assert guidance["next_steps"][0].startswith("No DNS change needed")
    assert guidance["diagnosis"]["code"] == "spf_other_envelope_dkim_ok"
    assert "steps" not in guidance["diagnosis"]


def test_guidance_marks_single_mechanism_pass_as_advisory():
    row = _row(
        spf_result="pass",
        spf=[{"domain": "example.com", "scope": "mfrom", "result": "pass"}],
    )

    guidance = _record_review_guidance(row, report_domain="example.com")

    assert guidance["review_status"] == "advisory"
    assert guidance["failure_reasons"] == ["DKIM did not pass for this source."]
    assert guidance["diagnosis"]["code"] == "unsigned_spf_only"


def test_guidance_without_auth_details_keeps_generic_steps():
    guidance = _record_review_guidance(_row(disposition="reject"), report_domain="example.com")

    assert guidance["review_status"] == "needs_review"
    assert guidance["diagnosis"] is None
    assert any("Confirm whether this IP is authorized" in step for step in guidance["next_steps"])
    assert any("Only change DNS after confirming" in step for step in guidance["next_steps"])


def test_guidance_replaces_generic_steps_when_evidence_explains_failure():
    row = _row(
        disposition="quarantine",
        spf=[{"domain": "spoofer.example.net", "scope": "mfrom", "result": "fail"}],
    )

    guidance = _record_review_guidance(
        row,
        report_domain="example.com",
        policy=REJECT,
        sender=OWNED,
        hostname="mx1.example.com",
    )

    assert guidance["review_status"] == "needs_review"
    assert not any("Confirm whether this IP is authorized" in s for s in guidance["next_steps"])
    assert "mail log of mx1.example.com" in guidance["next_steps"][0]
    assert guidance["next_steps"][-1].startswith("Open the domain sending-source view")
