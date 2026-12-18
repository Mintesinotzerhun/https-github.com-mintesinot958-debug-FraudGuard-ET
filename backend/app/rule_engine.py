"""Configurable rule checks shared by payment, receipt, and SMS submissions."""
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import os
import re
import ipaddress
from urllib.parse import urlparse


@dataclass(frozen=True)
class Finding:
    rule_id: str
    name: str
    severity: str
    explanation: str
    points_override: int | None = None

    @property
    def points(self) -> int:
        if self.points_override is not None:
            return self.points_override
        return {"low": 5, "medium": 15, "high": 30}[self.severity]

    def as_dict(self) -> dict[str, str | int]:
        return {"rule_id": self.rule_id, "name": self.name, "severity": self.severity,
                "points": self.points, "explanation": self.explanation}


def classify(findings: list[Finding], base_score: int = 0) -> tuple[int, str, str]:
    score = min(100, max(base_score, sum(item.points for item in findings)))
    level = "low" if score < 20 else "medium" if score < 50 else "high"
    action = "allow" if score < 20 else "step_up" if score < 50 else "hold"
    return score, level, action


def _finding(rule_id: str, name: str, severity: str, explanation: str) -> Finding:
    return Finding(rule_id, name, severity, explanation)


@dataclass(frozen=True)
class IntelligenceIndicator:
    indicator_type: str
    value: str
    provider: str | None
    risk_level: str
    status: str
    source_verified: bool
    expires_at: datetime | None = None


@dataclass(frozen=True)
class IntelligenceAssessment:
    findings: list[Finding]
    matched_indicator_count: int
    confirmed_indicator_count: int


def _normalize_phone(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if digits.startswith("00251"):
        digits = digits[2:]
    if digits.startswith("0") and len(digits) == 10:
        digits = "251" + digits[1:]
    elif len(digits) == 9 and digits[0] in "79":
        digits = "251" + digits
    return digits if re.fullmatch(r"251[79]\d{8}", digits) else ""


def _normalize_account(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _normalize_provider(value: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").casefold())


def _normalize_url(value: str) -> str | None:
    candidate = value.strip().rstrip(_TRAILING_URL_PUNCTUATION)
    if not candidate:
        return None
    try:
        parsed = urlparse(candidate if "://" in candidate else "https://" + candidate)
        host = (parsed.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
    except (UnicodeError, ValueError):
        return None
    return host[4:] if host.startswith("www.") else host or None


def _normalize_reference(value: str) -> str:
    return value.strip().casefold()


def _normalize_identity(value: str) -> str:
    return re.sub(r"[^\w]", "", value.casefold(), flags=re.UNICODE)


def extract_fraud_indicators_from_text(text: str) -> dict[str, list[str]]:
    return {
        "phone": [
            match.group(0)
            for match in re.finditer(
                r"(?<!\d)(?:\+?251|00251|0)?[79]\d{8}(?!\d)", text
            )
        ],
        "url": [
            match.rstrip(_TRAILING_URL_PUNCTUATION)
            for match in _URL_CANDIDATE.findall(text)
        ],
        "account": re.findall(
            r"(?:account(?:\s*(?:number|no\.?))?|a/c)\s*[:#-]?\s*"
            r"([A-Z0-9-]{6,32})\b",
            text,
            re.I,
        ),
        "reference": re.findall(r"\b[A-Z0-9][A-Z0-9_-]{7,23}\b", text, re.I),
    }


def fraud_intelligence_rules(
    *,
    indicators: Sequence[IntelligenceIndicator],
    providers: Sequence[str] = (),
    phones: Sequence[str] = (),
    accounts: Sequence[str] = (),
    urls: Sequence[str] = (),
    references: Sequence[str] = (),
    identities: Sequence[str] = (),
    now: datetime | None = None,
) -> IntelligenceAssessment:
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    provider_keys = {_normalize_provider(provider) for provider in providers}
    provider_keys.discard("")
    phone_keys = {_normalize_phone(phone) for phone in phones}
    account_keys = {_normalize_account(account) for account in accounts}
    url_keys = {_normalize_url(url) for url in urls}
    url_keys.discard(None)
    reference_keys = {_normalize_reference(reference) for reference in references}
    identity_keys = {_normalize_identity(identity) for identity in identities}

    normalized_indicators: dict[tuple[str, str, str], IntelligenceIndicator] = {}
    for indicator in indicators:
        if indicator.status != "active":
            continue
        expires_at = indicator.expires_at
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= current_time:
                continue

        indicator_type = indicator.indicator_type
        if indicator_type == "phone":
            value_key = _normalize_phone(indicator.value)
            provider_key = ""
        elif indicator_type == "account":
            value_key = _normalize_account(indicator.value)
            provider_key = _normalize_provider(indicator.provider)
        elif indicator_type == "url":
            value_key = _normalize_url(indicator.value) or ""
            provider_key = ""
        elif indicator_type == "reference":
            value_key = _normalize_reference(indicator.value)
            provider_key = ""
        elif indicator_type in {"identity", "merchant"}:
            indicator_type = "identity"
            value_key = _normalize_identity(indicator.value)
            provider_key = ""
        else:
            continue
        if not value_key or (indicator_type == "account" and not provider_key):
            continue

        key = (indicator_type, value_key, provider_key)
        prior = normalized_indicators.get(key)
        if prior is None or (
            indicator.source_verified and not prior.source_verified
        ) or (
            indicator.risk_level == "high" and prior.risk_level != "high"
        ):
            normalized_indicators[key] = IntelligenceIndicator(
                indicator_type=indicator_type,
                value=value_key,
                provider=provider_key or None,
                risk_level=indicator.risk_level,
                status=indicator.status,
                source_verified=indicator.source_verified,
                expires_at=indicator.expires_at,
            )

    grouped: dict[str, dict[str, set[tuple[str, str, str]]]] = {
        "phone": {"confirmed": set(), "suspected": set()},
        "account": {"confirmed": set(), "suspected": set()},
        "url": {"confirmed": set()},
        "reference": {"confirmed": set()},
        "identity": {"reported": set()},
    }
    matched_keys: set[tuple[str, str, str]] = set()
    confirmed_keys: set[tuple[str, str, str]] = set()

    for key, indicator in normalized_indicators.items():
        kind, value, provider_key = key
        if kind == "phone" and value in phone_keys:
            bucket = (
                "confirmed"
                if indicator.risk_level == "high" and indicator.source_verified
                else "suspected"
            )
        elif (
            kind == "account"
            and value in account_keys
            and provider_key in provider_keys
        ):
            bucket = (
                "confirmed"
                if indicator.risk_level == "high" and indicator.source_verified
                else "suspected"
            )
        elif kind == "url" and value in url_keys:
            bucket = (
                "confirmed"
                if indicator.risk_level == "high" and indicator.source_verified
                else None
            )
        elif kind == "reference" and value in reference_keys:
            bucket = (
                "confirmed"
                if indicator.risk_level == "high" and indicator.source_verified
                else None
            )
        elif kind == "identity" and value in identity_keys:
            bucket = "reported"
        else:
            continue
        if bucket is None:
            continue
        grouped[kind][bucket].add(key)
        matched_keys.add(key)
        if indicator.risk_level == "high" and indicator.source_verified:
            confirmed_keys.add(key)

    findings: list[Finding] = []
    rule_config = (
        ("phone", "confirmed", "FI-R18", "Confirmed Fraudulent Phone", 40),
        ("account", "confirmed", "FI-R19", "Confirmed Fraudulent Account", 50),
        ("url", "confirmed", "FI-R20", "Known Malicious URL", 40),
        ("reference", "confirmed", "FI-R21", "Known Fraudulent Transaction", 50),
        ("identity", "reported", "FI-R22", "Reported Suspicious Identity", 20),
        ("phone", "suspected", "FI-R23", "Suspected Fraud Phone", 15),
        ("account", "suspected", "FI-R24", "Suspected Fraud Account", 20),
    )
    for kind, bucket, rule_id, name, points_each in rule_config:
        matches = grouped[kind][bucket]
        if matches:
            findings.append(Finding(
                rule_id=rule_id,
                name=name,
                severity="high" if bucket == "confirmed" else "medium",
                explanation=(
                    f"{len(matches)} {bucket} fraud-intelligence "
                    f"{kind} indicator(s) matched."
                ),
                points_override=points_each * len(matches),
            ))

    if len(matched_keys) > 1:
        findings.append(Finding(
            rule_id="FI-R25",
            name="Multiple Fraud-Intelligence Indicators",
            severity="medium",
            explanation=(
                f"{len(matched_keys)} distinct fraud-intelligence indicators "
                "matched this transaction."
            ),
            points_override=10,
        ))

    return IntelligenceAssessment(
        findings=findings,
        matched_indicator_count=len(matched_keys),
        confirmed_indicator_count=len(confirmed_keys),
    )


def payment_rules(*, provider: str | None, reference: str | None, amount: float,
                  existing_duplicate: bool, velocity: int, failed_attempts: int,
                  min_amount: float | None = None, max_amount: float | None = None) -> list[Finding]:
    found: list[Finding] = []
    min_amount = float(os.getenv("FRAUD_MIN_PAYMENT_AMOUNT", "0.01")) if min_amount is None else min_amount
    max_amount = float(os.getenv("FRAUD_MAX_PAYMENT_AMOUNT", "100000000")) if max_amount is None else max_amount
    if not (provider and provider.strip() and reference and reference.strip()):
        found.append(_finding("R01", "Missing Payment Information", "medium",
                              "A provider and transaction reference are required."))
    if amount < min_amount or amount > max_amount:
        found.append(_finding("R02", "Invalid Payment Amount", "high",
                              f"Amount must be between {min_amount:g} and {max_amount:g}."))
    if existing_duplicate:
        found.append(_finding("R04", "Duplicate Transaction", "high",
                              "This transaction reference already exists in the transaction history."))
    if velocity >= int(os.getenv("FRAUD_VELOCITY_LIMIT", "10")):
        found.append(_finding("R07", "Suspicious Transaction Frequency", "medium",
                              f"{velocity} transactions were submitted within the configured time window."))
    if failed_attempts >= int(os.getenv("FRAUD_FAILED_LIMIT", "3")):
        found.append(_finding("R20", "Multiple Failed Payments", "high",
                              f"{failed_attempts} failed payment attempts were recorded within the configured time window."))
    return found


_SUSPICIOUS_TERMS = tuple(x.strip().lower() for x in os.getenv(
    "FRAUD_SUSPICIOUS_KEYWORDS",
    "you won,prize,lottery,account blocked,verify your account,urgent,send back,wrong transfer",
).split(",") if x.strip())
_MULTILINGUAL_SUSPICIOUS_TERMS = (
    "አሸንፈዋል",
    "ሽልማት",
    "ሎተሪ",
    "አካውንትዎ ታግዷል",
    "በአስቸኳይ",
    "ገንዘብ መልሱ",
    "በስህተት",
    "injifatteetta",
    "badhaasa",
    "cufameera",
    "ariifachiisaa",
    "maallaqa deebisi",
    "ሕሳብካ ተዓጽዩ",
    "ቀልጢፍካ",
)
_TRUSTED_SENDERS = frozenset(x.strip().lower() for x in os.getenv("FRAUD_TRUSTED_SENDERS", "").split(",") if x.strip())
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly"}
_TRUSTED_DOMAINS = frozenset(
    x.strip().lower().rstrip(".")
    for x in os.getenv("FRAUD_TRUSTED_DOMAINS", "").split(",")
    if x.strip()
)
_SUSPICIOUS_DOMAINS = frozenset(x.strip().lower().lstrip(".") for x in os.getenv(
    "FRAUD_SUSPICIOUS_DOMAINS", "fraudguard-login.example,verify-wallet.example,secure-payment.example"
).split(",") if x.strip())
_SENSITIVE = re.compile(r"\b(pin|password|passcode|otp|one[- ]time\s+(?:password|code)|verification code|security code)\b", re.I)
_MULTILINGUAL_SENSITIVE = re.compile(
    r"(ፒን|ኦቲፒ|የይለፍ\s*ቃል|ሚስጥራዊ\s*ቁጽሪ|icciitii)",
    re.I,
)
_MULTILINGUAL_REQUEST = re.compile(
    r"(ላክ|ስጥ|አስገባ|አረጋግጥ|ላኩ|ስጡ|kenni|galchi)",
    re.I,
)
_URL_CANDIDATE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
_TRAILING_URL_PUNCTUATION = ".,;:!?)]}>'\""


def url_rules(text: str) -> list[Finding]:
    found: list[Finding] = []
    seen: set[str] = set()
    risky: list[tuple[str, str, str]] = []
    for candidate in _URL_CANDIDATE.findall(text):
        raw = candidate.rstrip(_TRAILING_URL_PUNCTUATION)
        try:
            parsed = urlparse(raw if "://" in raw else "http://" + raw)
            host = (parsed.hostname or "").lower().rstrip(".")
        except ValueError:
            risky.append((raw[:200], "URL has an invalid or deceptive structure.", "high"))
            continue
        if not host or host in seen:
            continue
        seen.add(host)

        if parsed.username is not None or parsed.password is not None:
            risky.append((host, "URL credentials hide the actual destination.", "high"))
        if host in _SHORTENERS:
            risky.append((host, "URL uses a link-shortening service.", "high"))
        if any(host == domain or host.endswith("." + domain) for domain in _SUSPICIOUS_DOMAINS):
            risky.append((host, "URL matches a configured suspicious domain.", "high"))
        try:
            ipaddress.ip_address(host)
            risky.append((host, "URL points directly to an IP address.", "high"))
        except ValueError:
            try:
                ascii_host = host.encode("idna").decode("ascii")
            except UnicodeError:
                ascii_host = host
            if "xn--" in ascii_host:
                risky.append((host, "URL contains an internationalized domain that may imitate another site.", "high"))
        if host.endswith((".zip", ".mov", ".click", ".top", ".xyz")):
            risky.append((host, "URL uses a high-risk top-level domain.", "medium"))
        if parsed.scheme == "http":
            risky.append((host, "URL does not use HTTPS.", "medium"))

        for trusted in _TRUSTED_DOMAINS:
            trusted_host = urlparse(
                trusted if "://" in trusted else "https://" + trusted
            ).hostname
            if not trusted_host:
                continue
            trusted_host = trusted_host.lower().rstrip(".")
            if (
                trusted_host in host
                and host != trusted_host
                and not host.endswith("." + trusted_host)
            ):
                risky.append((
                    host,
                    f"URL imitates configured trusted domain {trusted_host}.",
                    "high",
                ))
                break

    if risky:
        severity = "high" if any(item[2] == "high" for item in risky) else "medium"
        evidence = "; ".join(
            f"{host}: {reason}" for host, reason, _ in risky[:5]
        )
        found.append(_finding(
            "R10",
            "Suspicious or Phishing URL",
            severity,
            evidence,
        ))
    return found


def sms_rules(*, text: str, sender: str | None) -> list[Finding]:
    found: list[Finding] = []
    lower = text.lower()
    hits = [term for term in (*_SUSPICIOUS_TERMS, *_MULTILINGUAL_SUSPICIOUS_TERMS) if term in lower]
    if hits:
        found.append(_finding("R09", "Suspicious SMS Keywords", "medium",
                              "Contains configured suspicious keyword(s): " + ", ".join(hits[:5]) + "."))
    found.extend(url_rules(text))
    # Unknown senders are intentionally not treated as fraudulent. This rule flags a spoofed
    # trusted name carried in a different sender value when trusted values are configured.
    if sender and _TRUSTED_SENDERS and sender.strip().lower() not in _TRUSTED_SENDERS:
        normalized = re.sub(r"[^a-z0-9]", "", sender.lower())
        if any(re.sub(r"[^a-z0-9]", "", trusted) in normalized or normalized in re.sub(r"[^a-z0-9]", "", trusted)
               for trusted in _TRUSTED_SENDERS if len(normalized) >= 4):
            found.append(_finding("R11", "Unverified Sender", "medium",
                                  "Sender resembles a configured trusted sender but does not match it exactly."))
    sensitive_request = (
        _SENSITIVE.search(text)
        and re.search(r"\b(send|share|reply|provide|enter|tell|give|confirm|submit)\b", lower)
    ) or (
        _MULTILINGUAL_SENSITIVE.search(text)
        and _MULTILINGUAL_REQUEST.search(text)
    )
    if sensitive_request:
        found.append(_finding("R12", "PIN/OTP Requests", "high",
                              "Message asks the recipient to provide a PIN, password, OTP, or security code."))
    return found


def qr_destination_rules(*, qr_data: str | None, expected_destination: str | None = None) -> list[Finding]:
    if not qr_data:
        return []

    value = qr_data.strip()
    lower = value.lower()
    found: list[Finding] = []
    url = urlparse(value if "://" in value else "http://" + value)
    host = (url.hostname or "").lower().rstrip(".")

    if re.match(r"^https?://", lower):
        if not lower.startswith("https://"):
            found.append(_finding(
                "R18", "Insecure QR Destination",
                "high",
                "The QR code uses HTTP instead of HTTPS.",
            ))
    elif re.match(r"^(tel:|sms:|upi:|ethereum:|bitcoin:|bank:)", lower):
        if not re.match(r"^upi://pay", lower):
            found.append(_finding(
                "R18", "Non-Web QR Destination",
                "medium",
                "The QR code uses a custom destination scheme that should be checked in the official app.",
            ))
    else:
        found.append(_finding(
            "R18", "Unrecognized QR Destination",
            "medium",
            "The QR code does not contain a recognized web or payment destination.",
        ))

    if host:
        if re.match(r"\d+\.\d+\.\d+\.\d+", host) or "xn--" in host:
            found.append(_finding(
                "R19", "Suspicious QR Host",
                "high",
                "The QR destination uses an IP address or internationalized domain.",
            ))
        if host in _SHORTENERS:
            found.append(_finding(
                "R19", "Shortened QR Destination",
                "high",
                "The QR code redirects through a URL-shortening service.",
            ))

    if expected_destination:
        expected = urlparse(
            expected_destination if "://" in expected_destination
            else "https://" + expected_destination
        )
        expected_host = (expected.hostname or "").lower().rstrip(".")
        if not host or not expected_host or (
            host != expected_host and not host.endswith("." + expected_host)
        ):
            found.append(_finding(
                "R21", "QR Destination Mismatch",
                "high",
                "The QR destination does not match the expected payment destination.",
            ))
    return found


def receipt_rules(*, image_hash: str | None, duplicate_hash: bool,
                  entered_amount: float | None, actual_amount: float,
                  required_missing: list[str], scanned_amount: float | None = None,
                  provider_amount_available: bool = False) -> list[Finding]:
    found: list[Finding] = []
    if image_hash and duplicate_hash:
        found.append(_finding("R15", "Duplicate Receipt", "high",
                              "The uploaded receipt image has the same SHA-256 hash as a previously submitted receipt."))
    if entered_amount is not None and abs(entered_amount - actual_amount) > 0.01:
        found.append(_finding("R16", "Receipt Amount Mismatch", "high",
                              f"Receipt amount {entered_amount:.2f} differs from transaction amount {actual_amount:.2f}."))
    if (
        not provider_amount_available
        and scanned_amount is not None
        and entered_amount is not None
        and abs(scanned_amount - entered_amount) > 0.01
    ):
        found.append(_finding(
            "R23",
            "Scanned Amount Difference",
            "medium",
            f"OCR read ETB {scanned_amount:.2f}, but ETB {entered_amount:.2f} was confirmed. "
            "OCR can be inaccurate; review the receipt manually. This difference alone does not prove manipulation.",
        ))
    if required_missing:
        found.append(_finding("R17", "Invalid Receipt Information", "medium",
                              "Receipt is missing required valid field(s): " + ", ".join(required_missing) + "."))
    return found


def recipient_rules(*, expected: str | None, actual: str | None) -> tuple[str, list[Finding]]:
    if not expected or not expected.strip():
        return "not_requested", []
    if not actual or not actual.strip():
        return "unable_to_verify", [
            _finding(
                "R22",
                "Recipient Could Not Be Verified",
                "medium",
                "The provider did not return recipient details to compare with the intended recipient.",
            )
        ]
    normalize = lambda value: re.sub(r"[\W_]+", "", value.casefold())
    if normalize(expected) != normalize(actual):
        return "mismatch", [
            _finding(
                "R22",
                "Recipient Mismatch",
                "high",
                "The provider recipient does not match the intended recipient.",
            )
        ]
    return "matched", []
