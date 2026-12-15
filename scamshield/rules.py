"""Fast, offline scam signals. No API calls.

These rules run before the LLM. Their findings are passed to the model as
evidence, and a few "critical" ones act as a safety net: if the model says a
message is safe but a critical rule fired, the verdict is raised to suspicious.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

SEVERITY_POINTS = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Signal:
    id: str
    severity: str  # low | medium | high | critical
    detail: str


@dataclass
class RuleReport:
    signals: list[Signal] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    upi_ids: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(SEVERITY_POINTS[s.severity] for s in self.signals)

    @property
    def has_critical(self) -> bool:
        return any(s.severity == "critical" for s in self.signals)

    def rule_verdict(self) -> str:
        """Rules-only verdict, used as the offline baseline in the eval."""
        if self.has_critical or self.score >= 6:
            return "scam"
        if self.score >= 3:
            return "suspicious"
        return "safe"

    def summary(self) -> str:
        if not self.signals:
            return "No rule-based red flags found."
        return "\n".join(f"- [{s.severity}] {s.id}: {s.detail}" for s in self.signals)


# ---------------------------------------------------------------- extraction

URL_RE = re.compile(
    r"\b((?:https?://|www\.)[^\s<>\"']+|[a-z0-9][a-z0-9-]{1,62}(?:\.[a-z0-9-]{2,63})*\.(?:com|in|net|org|xyz|top|click|icu|shop|info|link|live|online|site|co|me|app|ly|gl|cc|tk|ml|ga|cf|gq)(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)
# UPI handle: name@bank, where the part after @ has no dot (that would be an email).
UPI_RE = re.compile(r"\b([a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64})\b(?!\.)")
PHONE_RE = re.compile(r"(?<!\d)(\+?\d[\d\s-]{8,14}\d)(?!\d)")

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.ly", "cutt.ly", "rb.gy", "is.gd", "shorturl.at",
    "tiny.cc", "goo.gl", "ow.ly", "rebrand.ly", "s.id", "v.gd", "bitly.ws",
}
RISKY_TLDS = {
    "xyz", "top", "click", "icu", "shop", "info", "link", "live", "online",
    "site", "tk", "ml", "ga", "cf", "gq", "cc", "buzz", "rest", "cyou", "vip",
}
# brand keyword -> domains that are actually theirs
BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "onlinesbi.com", "sbicard.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfcbank.bank.in"},
    "icici": {"icicibank.com", "icici.bank.in"},
    "axis": {"axisbank.com", "axis.bank.in"},
    "kotak": {"kotak.com", "kotak.bank.in"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"pay.google.com"},
    "amazon": {"amazon.in", "amazon.com", "amzn.in", "amzn.to"},
    "flipkart": {"flipkart.com", "fkrt.it"},
    "indiapost": {"indiapost.gov.in"},
    "incometax": {"incometax.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "aadhaar": {"uidai.gov.in", "myaadhaar.uidai.gov.in"},
    "uidai": {"uidai.gov.in"},
    "irctc": {"irctc.co.in"},
    "fedex": {"fedex.com"},
    "bescom": {"bescom.co.in"},
    "mahadiscom": {"mahadiscom.in"},
    "tneb": {"tnebltd.gov.in", "tangedco.gov.in"},
    "electricity": set(),
    "kyc": set(),
}


def _normalise_host(url: str) -> str:
    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def _is_owned_by(host: str, domains: set[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _check_url(url: str) -> list[Signal]:
    out: list[Signal] = []
    host = _normalise_host(url)
    if not host:
        return out
    tld = host.rsplit(".", 1)[-1]

    if host in SHORTENERS:
        out.append(Signal("short_link", "medium", f"Shortened link hides the real site ({host})."))
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        out.append(Signal("ip_link", "high", f"Link goes to a raw IP address ({host}), not a named site."))
    if host.startswith("xn--") or ".xn--" in host:
        out.append(Signal("punycode", "high", f"Link uses lookalike characters ({host})."))
    if tld in RISKY_TLDS:
        out.append(Signal("risky_tld", "medium", f"Link uses a cheap domain ending often used in scams (.{tld})."))
    if url.lower().split("?")[0].endswith(".apk"):
        out.append(Signal("apk_download", "critical", "Link downloads an Android app (.apk) outside the Play Store."))
    if host.endswith(".gov.in") is False and re.search(r"(gov|govt|police|cyber|court)", host):
        out.append(Signal("fake_gov", "critical", f"Looks like a government site but isn't on .gov.in ({host})."))

    for brand, owned in BRANDS.items():
        if brand in host.replace("-", "") and owned and not _is_owned_by(host, owned):
            out.append(Signal("lookalike_domain", "critical", f"Uses the name '{brand}' but is not its official site ({host})."))
            break
    return out


# ---------------------------------------------------------------- phrase rules

# (id, severity, explanation, regex). Covers English, Hindi (Devanagari) and Hinglish.
PHRASE_RULES: list[tuple[str, str, str, str]] = [
    ("otp_request", "critical", "Asks for an OTP/PIN/CVV. No genuine company ever asks for these.",
     # Directed at the reader ("share the OTP with us"), not the usual "do not share" or
     # "share it with the delivery partner" wording of genuine OTP messages.
     r"\b(share|send|tell|give)\s+(us |me |the |your )*(\d[- ]?digit )?(otp|pin|cvv|password|code)\b(?!.{0,30}delivery)|reply with the .{0,15}(code|otp)|\b(otp|pin|cvv|code)\b.{0,30}\b(bata do|batao|bata dijiye|bhej do|bhejo|share karo|share kar do)\b|ओटीपी.{0,20}(बताएं|भेजें|बताइए)"),
    ("pin_to_receive", "critical", "Says to enter a UPI PIN to receive money. A PIN is only ever needed to SEND money.",
     r"(enter|daal|dalo|dalein).{0,25}(upi )?pin.{0,40}(receive|get|credit|refund|milega|paane)|(receive|credit|refund).{0,40}(enter|daal).{0,15}pin|\bpin\b.{0,15}(daal|dal|enter).{0,40}(refund|milega|receive|credit|paise aa)"),
    ("digital_arrest", "critical", "Threatens 'digital arrest' or police/CBI action over a call. Police never arrest people by video call.",
     r"digital arrest|डिजिटल अरेस्ट|(cbi|ncb|ed |enforcement directorate|narcotics|customs|crime branch|cyber cell|mumbai police|delhi police|trai).{0,80}(arrest|warrant|case|fir|parcel|drugs|money laundering|video call|skype)"),
    ("parcel_drugs", "high", "Claims a parcel in your name has drugs/illegal items. A classic courier scam opener.",
     r"(parcel|package|courier|fedex|dhl).{0,80}(drugs|mdma|illegal|seized|passport|customs)"),
    ("power_cut", "high", "Threatens to cut your electricity tonight unless you call or pay. Electricity boards don't do this by SMS.",
     r"(electricity|power|bijli|बिजली).{0,80}(disconnect|cut|kat|कट|काट).{0,60}(tonight|today|aaj|आज|9[:.]?30|10[:.]?30)|(disconnect|cut).{0,40}(electricity|power)|(बिजली|bijli).{0,30}(काट|कट|kat|cut)"),
    ("kyc_block", "high", "Says your bank/wallet/SIM will be blocked unless you update KYC through a link or call.",
     r"(kyc|pan|aadhaar|aadhar).{0,60}(block|suspend|expire|band|बंद|deactivat)|(account|card|sim|wallet).{0,40}(will be|has been|ho jayega|hoga).{0,20}(block|suspend|band|बंद)"),
    ("urgency", "medium", "Creates panic with a short deadline.",
     r"\b(within|in) (\d+ ?(hours?|hrs?|minutes?|mins?))\b|\b(immediately|urgent(ly)?|last (chance|warning|reminder)|turant|abhi ke abhi|tonight)\b|तुरंत|आज रात"),
    ("lottery_prize", "high", "Says you won a lottery/prize/KBC you never entered.",
     r"(won|winner|jeeta|jeete|जीत).{0,60}(lottery|prize|lucky draw|kbc|crore|lakh|लाख|करोड़)|kaun banega crorepati|lucky draw|कौन बनेगा करोड़पति|लकी ड्रॉ"),
    ("fee_to_receive", "high", "Asks you to pay a fee first to receive a prize, loan, gift or scheme money. Genuine ones never do.",
     r"(prize|gift|loan|scholarship|yojana|lottery|parcel|claim|release|approved|won).{0,160}(registration|processing|clearance|file|gst|customs) (fee|charge)|(registration|processing|clearance|file) (fee|charge).{0,80}(prize|gift|loan|scholarship|release|approved)"),
    ("sim_swap", "high", "Says your SIM is being upgraded to eSIM/5G and asks for a code. This hands over your number.",
     r"\b(e-?sim|sim)\b.{0,40}(upgrade|swap|replace|5g).{0,100}(code|otp|reply|sms)"),
    ("task_job", "high", "Offers easy money for liking videos/reviews or a 'task' job, often on Telegram.",
     r"(like|subscribe|review|rate).{0,40}(videos?|hotels?|products?).{0,60}(earn|₹|rs\.?|income|kamaye|kamao)|(part[- ]?time|work from home|ghar baithe).{0,60}(₹|rs\.?|earn|kamaye|daily|per day)|prepaid task"),
    ("refund_lure", "medium", "Offers an unexpected refund/cashback that needs you to act.",
     r"(refund|cashback|reward points?|electricity refund|tax refund|income tax refund).{0,60}(click|link|claim|collect|approve|redeem)"),
    ("collect_request", "high", "Mentions a UPI collect/payment request to 'receive' money. Approving it SENDS your money.",
     r"(collect request|payment request|request bheja|approve (the )?request|accept (the )?request).{0,60}(receive|get|refund|money|paisa|पैसे)?"),
    ("investment_guarantee", "high", "Promises guaranteed or very high returns (stocks, crypto, IPO tips groups).",
     r"(guaranteed|assured|fixed|pakka).{0,40}(returns?|profit|munafa)|\b(\d{2,3})\s?% (daily|weekly|monthly|returns?|profit)|double your money|paisa double"),
    ("army_olx", "medium", "Buyer/seller claims to be army/CRPF personnel and asks for an advance or QR scan. A common marketplace scam.",
     r"(army|crpf|bsf|cisf|military).{0,60}(officer|man|transfer|posting).{0,80}(advance|qr|scan|payment|deliver)"),
    ("remote_app", "critical", "Asks you to install a screen-sharing app (AnyDesk, TeamViewer, QuickSupport).",
     r"\b(anydesk|teamviewer|quick ?support|rustdesk|airdroid)\b"),
    ("secrecy", "high", "Tells you not to tell family, bank or police. Scammers isolate victims.",
     r"(don'?t|do not|mat|na) (tell|inform|share with|batana|bataye).{0,30}(anyone|family|bank|police|kisi ko|ghar)|keep (this|it) (secret|confidential)|किसी को (मत|न) बताएं"),
    ("sextortion", "high", "Threatens to leak a private or morphed video unless you pay.",
     r"(video|photos?).{0,60}(viral|leak|upload|send to (your )?(contacts|family)).{0,60}(pay|paise|₹|rs)"),
    ("relative_emergency", "medium", "Claims a relative is in trouble/hospital and money is needed now via UPI.",
     r"(your|aapka|aapke|tumhara) (son|daughter|beta|beti|husband|bhai).{0,60}(accident|hospital|arrest|police|custody)"),
]

_COMPILED = [(i, sev, why, re.compile(rx, re.IGNORECASE | re.DOTALL)) for i, sev, why, rx in PHRASE_RULES]


def analyze_text(text: str) -> RuleReport:
    report = RuleReport()
    if not text:
        return report
    t = text.strip()

    for rid, sev, why, rx in _COMPILED:
        if rx.search(t):
            report.signals.append(Signal(rid, sev, why))

    seen_hosts: set[str] = set()
    for m in URL_RE.finditer(t):
        url = m.group(1).rstrip(".,);]")
        if "@" in url:  # part of an email or UPI handle
            continue
        host = _normalise_host(url)
        if host in seen_hosts:
            continue
        seen_hosts.add(host)
        report.urls.append(url)
        report.signals.extend(_check_url(url))

    for m in UPI_RE.finditer(t):
        handle = m.group(1)
        if handle not in report.upi_ids:
            report.upi_ids.append(handle)

    for m in PHONE_RE.finditer(t):
        digits = re.sub(r"\D", "", m.group(1))
        if 10 <= len(digits) <= 13 and digits not in report.phones:
            report.phones.append(digits)
            if m.group(1).startswith("+") and not digits.startswith("91"):
                report.signals.append(Signal("foreign_number", "medium", f"Uses a foreign phone number (+{digits[:3]}...)."))

    if report.upi_ids and any(s.id in {"refund_lure", "lottery_prize", "task_job", "urgency"} for s in report.signals):
        report.signals.append(Signal("upi_with_lure", "high", "Asks you to pay a UPI ID alongside a prize/refund/urgent message."))

    # de-duplicate by id, keep the first
    uniq: dict[str, Signal] = {}
    for s in report.signals:
        uniq.setdefault(s.id, s)
    report.signals = list(uniq.values())
    return report
