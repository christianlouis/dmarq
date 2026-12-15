"""Evidence-based diagnosis for one DMARC aggregate report row.

Aggregate rows carry two layers of evidence:

* ``policy_evaluated`` - the *aligned* DKIM/SPF verdicts the receiver used for
  DMARC (stored as ``dkim_result`` / ``spf_result``).
* ``auth_results`` - the raw checks, including which domain SPF was evaluated
  for and which domains/selectors signed the message.

Comparing both layers answers questions an operator would otherwise research
by hand, without any DNS lookup: Was SPF even evaluated for the monitored
domain? Was there a signature for the domain at all, or did an existing one
break? That separates forwarded or relayed mail and spoofing from a real
sender misconfiguration, which need very different next steps.

The functions here are pure and deterministic so report reads stay projection
reads.
"""

from typing import Any, Dict, List, Optional

SEVERITY_ACTION = "action"
SEVERITY_ADVISORY = "advisory"
SEVERITY_INFO = "info"

_ENFORCING_POLICIES = {"quarantine", "reject"}
_FORWARDING_REASON_TYPES = {"forwarded", "trusted_forwarder", "mailing_list"}
_SIGNATURE_ABSENT_RESULTS = {"", "none"}


def _norm(value: Any) -> str:
    return str(value or "").strip().strip(".").lower()


def _related(left: str, right: str) -> bool:
    """Return True when two domains are the same or in a parent/child relation.

    This approximates relaxed alignment without a public suffix list. The
    receiver's ``policy_evaluated`` verdict stays authoritative for pass/fail;
    this helper only decides which explanation fits a verdict.
    """
    if not left or not right:
        return False
    if left == right:
        return True
    shorter, longer = (left, right) if len(left) <= len(right) else (right, left)
    return "." in shorter and longer.endswith(f".{shorter}")


def _entries(record: Dict[str, Any], key: str) -> List[Dict[str, Any]]:
    value = record.get(key)
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _is_owned(sender: Optional[Dict[str, Any]]) -> bool:
    if not sender:
        return False
    return (
        sender.get("id") == "owned-infrastructure"
        or sender.get("category") == "owned_infrastructure"
    )


def _is_named_provider(sender: Optional[Dict[str, Any]]) -> bool:
    if not sender or _is_owned(sender):
        return False
    return str(sender.get("status") or "") == "known" and bool(sender.get("name"))


def _result(
    code: str,
    severity: str,
    title: str,
    summary: str,
    steps: List[str],
    *,
    evidence: List[str],
) -> Dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "title": title,
        "summary": summary,
        "steps": steps,
        "evidence": evidence,
    }


class _RowFacts:  # pylint: disable=too-many-instance-attributes
    """Normalized evidence extracted from one aggregate report row."""

    def __init__(
        self,
        record: Dict[str, Any],
        *,
        report_domain: Optional[str],
        policy: Optional[Dict[str, Any]],
        sender: Optional[Dict[str, Any]],
        hostname: Optional[str],
    ) -> None:
        self.domain = _norm(record.get("header_from")) or _norm(report_domain)
        self.source_ip = str(record.get("source_ip") or "this source")
        self.host = _norm(hostname) or self.source_ip
        self.dkim_pass = _norm(record.get("dkim_result")) == "pass"
        self.spf_pass = _norm(record.get("spf_result")) == "pass"
        self.disposition = _norm(record.get("disposition")) or "none"
        self.enforcing = _norm((policy or {}).get("p")) in _ENFORCING_POLICIES
        self.owned = _is_owned(sender)
        self.provider = str(sender.get("name")) if _is_named_provider(sender) else ""

        spf_entries = _entries(record, "spf")
        mfrom = [item for item in spf_entries if _norm(item.get("scope")) in {"", "mfrom"}]
        spf_entry = (mfrom or spf_entries or [{}])[0]
        self.spf_domain = _norm(spf_entry.get("domain")) or _norm(record.get("envelope_from"))
        self.spf_raw = _norm(spf_entry.get("result"))
        self.spf_related = _related(self.spf_domain, self.domain)

        dkim_entries = [item for item in _entries(record, "dkim") if _norm(item.get("domain"))]
        self.has_dkim_detail = isinstance(record.get("dkim"), list) and bool(record.get("dkim"))
        signed = [
            item
            for item in dkim_entries
            if _norm(item.get("result")) not in _SIGNATURE_ABSENT_RESULTS
        ]
        self.related_signatures = [
            item for item in signed if _related(_norm(item.get("domain")), self.domain)
        ]
        self.foreign_signatures = [
            item for item in signed if not _related(_norm(item.get("domain")), self.domain)
        ]
        self.receiver_flagged_forwarding = any(
            _norm(reason.get("type")) in _FORWARDING_REASON_TYPES
            for reason in _entries(record, "policy_override_reasons")
        )

    @property
    def has_detail(self) -> bool:
        """Whether raw auth results are available to explain the verdict."""
        return bool(self.spf_domain) or self.has_dkim_detail

    def signature_label(self, entry: Dict[str, Any]) -> str:
        """Return a compact ``d=``/selector label for one DKIM entry."""
        selector = str(entry.get("selector") or "").strip()
        domain = _norm(entry.get("domain"))
        return f"{domain} (selector {selector})" if selector else domain

    def evidence(self) -> List[str]:
        """Return the raw facts the diagnosis is built on."""
        items: List[str] = []
        if self.spf_domain:
            items.append(
                f"SPF was evaluated for {self.spf_domain}: {self.spf_raw or 'no result reported'}."
            )
        for entry in self.related_signatures + self.foreign_signatures:
            items.append(
                f"DKIM signature {self.signature_label(entry)}: {_norm(entry.get('result'))}."
            )
        if self.has_detail and not self.related_signatures and not self.foreign_signatures:
            items.append("No DKIM signature was reported for this row.")
        if self.receiver_flagged_forwarding:
            items.append("The receiver marked this row as forwarded or mailing-list traffic.")
        return items


def _enforcement_note(facts: _RowFacts) -> str:
    if facts.disposition in _ENFORCING_POLICIES:
        return f" The receiver applied '{facts.disposition}' to these messages."
    if facts.enforcing:
        return " The published policy is enforcing, so receivers may quarantine or reject them."
    return ""


def _diagnose_dkim_only_pass(facts: _RowFacts) -> Optional[Dict[str, Any]]:
    """DMARC passed on aligned DKIM while aligned SPF did not pass."""
    if not facts.spf_domain:
        return None
    if not facts.spf_related:
        return _result(
            "spf_other_envelope_dkim_ok",
            SEVERITY_INFO,
            "Passed on DKIM; SPF was checked for another domain",
            (
                f"SPF was evaluated for {facts.spf_domain}, not for {facts.domain}, so the "
                f"SPF record of {facts.domain} was never consulted. This is normal for "
                "forwarded mail and for services that use their own bounce domain."
            ),
            [
                "No DNS change needed: DMARC passed on aligned DKIM.",
                (
                    f"Optional: if {facts.provider or 'this service'} sends on your behalf, "
                    f"configure a custom Return-Path under {facts.domain} so SPF aligns too."
                ),
            ],
            evidence=facts.evidence(),
        )
    return _result(
        "spf_not_authorized_dkim_ok",
        SEVERITY_ADVISORY,
        f"Passed on DKIM; {facts.source_ip} is not in SPF for {facts.spf_domain}",
        (
            f"The receiver evaluated SPF for {facts.spf_domain} and got "
            f"'{facts.spf_raw or 'no pass'}' for {facts.source_ip}. DMARC still passed on "
            "aligned DKIM."
        ),
        [
            (
                f"If {facts.host} is meant to send with the envelope domain {facts.spf_domain}, "
                "authorize it in that domain's SPF record; otherwise no change is required."
            ),
            "Keep DKIM signing in place: it is the only mechanism carrying DMARC for this source.",
        ],
        evidence=facts.evidence(),
    )


def _diagnose_spf_only_pass(facts: _RowFacts) -> Optional[Dict[str, Any]]:
    """DMARC passed on aligned SPF while aligned DKIM did not pass."""
    if not facts.has_detail:
        return None
    if facts.related_signatures:
        label = facts.signature_label(facts.related_signatures[0])
        return _result(
            "dkim_signature_broken_spf_ok",
            SEVERITY_ADVISORY,
            f"Passed on SPF; the DKIM signature for {label} did not verify",
            (
                "A signature for your domain was present but failed verification. DMARC passed "
                "on aligned SPF, which will stop working as soon as this mail is forwarded."
            ),
            [
                (
                    f"Compare the public key published for {label} with the key "
                    f"{facts.provider or facts.host} signs with."
                ),
                "If the key matches, look for content changes after signing (footers, rewriting).",
            ],
            evidence=facts.evidence(),
        )
    if facts.foreign_signatures:
        label = facts.signature_label(facts.foreign_signatures[0])
        return _result(
            "dkim_third_party_only_spf_ok",
            SEVERITY_ADVISORY,
            f"Passed on SPF; signed as {label}, not as {facts.domain}",
            (
                "The message was signed with the sending service's own domain. That signature "
                "does not align, so DMARC depends on SPF alone and breaks when mail is forwarded."
            ),
            [
                (
                    f"Enable custom DKIM for {facts.domain} in "
                    f"{facts.provider or 'the sending service'} and publish its selector."
                ),
            ],
            evidence=facts.evidence(),
        )
    return _result(
        "unsigned_spf_only",
        SEVERITY_ADVISORY,
        "Passed on SPF alone; the mail is not DKIM-signed",
        (
            f"{facts.host} sent mail as {facts.domain} without a DKIM signature. DMARC passed on "
            "aligned SPF, which will stop working as soon as this mail is forwarded."
        ),
        [
            (
                f"Sign mail from {facts.provider or facts.host} with DKIM for {facts.domain}. "
                "System mail such as cron output and bounces is a common unsigned source."
            ),
        ],
        evidence=facts.evidence(),
    )


def _relayed_unsigned_steps(facts: _RowFacts) -> List[str]:
    if facts.owned:
        return [
            (
                f"Find these messages in the mail log of {facts.host} by envelope sender domain "
                f"{facts.spf_domain}."
            ),
            (
                "If they are inbound messages forwarded onward, reject DMARC failures at SMTP "
                "time before forwarding so spoofed mail is not relayed from your own IP."
            ),
            (
                "If a local application sent them, route it through the DKIM-signing submission "
                f"path and use an envelope sender under {facts.domain}."
            ),
            (
                f"Do not rewrite forwarded envelopes to an address under {facts.domain}: SPF "
                "would then align for spoofed mail too."
            ),
        ]
    if facts.provider:
        return [
            f"Confirm that you use {facts.provider} to send as {facts.domain}.",
            (
                f"If you do, enable custom DKIM for {facts.domain} in {facts.provider} and set a "
                "custom Return-Path so SPF aligns."
            ),
            "If you do not, no DNS change is needed: the policy is handling this traffic.",
        ]
    return [
        (
            f"If you do not recognize {facts.host}, treat this as spoofing: no DNS change is "
            "needed and the policy is handling it."
        ),
        (
            f"If it is a legitimate sender, give it aligned DKIM for {facts.domain} instead of "
            "adding its IP to SPF."
        ),
    ]


def _diagnose_dmarc_fail(facts: _RowFacts) -> Optional[Dict[str, Any]]:
    """Neither aligned DKIM nor aligned SPF passed."""
    if not facts.has_detail:
        return None
    note = _enforcement_note(facts)

    if facts.related_signatures:
        label = facts.signature_label(facts.related_signatures[0])
        envelope = (
            f" and SPF was evaluated for {facts.spf_domain} instead of {facts.domain}"
            if facts.spf_domain and not facts.spf_related
            else ""
        )
        steps = [
            (
                f"Compare the public key published for {label} with the key the original "
                "sender signs with."
            ),
        ]
        if facts.owned:
            steps.append(
                f"If the key matches, check what {facts.host} changes before relaying: subject "
                "tags, footers, disclaimers and re-encoding all break the signature."
            )
            steps.append("Add ARC sealing on this host so receivers can honor the original result.")
        else:
            steps.append(
                "If the key matches, the message was altered in transit by a forwarder or "
                "mailing list; that is outside your DNS and needs no record change."
            )
        return _result(
            "aligned_signature_broken",
            SEVERITY_ACTION,
            f"The DKIM signature for {label} did not survive",
            (
                f"Mail signed for your domain failed verification{envelope}. Either the message "
                "was modified after signing, typically by a forwarder or mailing list, or the "
                f"published key does not match the signing key.{note}"
            ),
            steps,
            evidence=facts.evidence(),
        )

    if facts.spf_domain and not facts.spf_related:
        origin = (
            f"Your own host {facts.host} relayed"
            if facts.owned
            else f"{facts.provider or facts.host} sent"
        )
        cause = (
            " SPF for your domain is not the problem: it was never evaluated. Typical causes "
            "are forwarding of an inbound message that spoofs your domain, or a local "
            "application that sends unsigned with a foreign envelope sender."
            if facts.owned
            else " SPF for your domain is not the problem: it was never evaluated."
        )
        return _result(
            "relayed_without_domain_authentication",
            SEVERITY_ACTION,
            f"Mail as {facts.domain} with neither its signature nor its envelope",
            (
                f"{origin} mail with Header From {facts.domain}, but the envelope sender was "
                f"{facts.spf_domain} and no DKIM signature for {facts.domain} was present."
                f"{cause}{note}"
            ),
            _relayed_unsigned_steps(facts),
            evidence=facts.evidence(),
        )

    if facts.spf_domain and facts.spf_related:
        if facts.owned:
            steps = [
                (
                    f"Authorize {facts.host} in the SPF record of {facts.spf_domain} if it is "
                    "meant to send with that envelope domain."
                ),
                f"Sign mail from {facts.host} with DKIM for {facts.domain}.",
            ]
        else:
            steps = [
                (
                    f"If you do not recognize {facts.host}, treat this as spoofing: no DNS "
                    "change is needed and the policy is handling it."
                ),
                (
                    f"If {facts.provider or 'it'} is a legitimate sender, give it aligned DKIM "
                    f"for {facts.domain} and authorize it in SPF only if it uses your envelope "
                    "domain by design."
                ),
            ]
        return _result(
            "envelope_domain_not_authorized",
            SEVERITY_ACTION,
            f"{facts.source_ip} is not authorized for {facts.spf_domain} and did not sign",
            (
                f"The receiver evaluated SPF for {facts.spf_domain} and got "
                f"'{facts.spf_raw or 'no pass'}' for {facts.source_ip}; no DKIM signature for "
                f"{facts.domain} was present.{note}"
            ),
            steps,
            evidence=facts.evidence(),
        )
    return None


def diagnose_record(
    record: Dict[str, Any],
    *,
    report_domain: Optional[str] = None,
    policy: Optional[Dict[str, Any]] = None,
    sender: Optional[Dict[str, Any]] = None,
    hostname: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Explain one aggregate row from its own evidence.

    Returns ``None`` when the row passed both mechanisms or when the report did
    not include enough raw authentication detail to say more than the verdict.
    """
    facts = _RowFacts(
        record,
        report_domain=report_domain,
        policy=policy,
        sender=sender,
        hostname=hostname,
    )
    if facts.dkim_pass and facts.spf_pass:
        return None
    if facts.dkim_pass:
        return _diagnose_dkim_only_pass(facts)
    if facts.spf_pass:
        return _diagnose_spf_only_pass(facts)
    return _diagnose_dmarc_fail(facts)
