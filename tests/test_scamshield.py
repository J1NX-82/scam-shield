"""Offline tests: no API key or network needed."""

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scamshield import analyzer as analyzer_mod  # noqa: E402
from scamshield.analyzer import Analysis, Analyzer, apply_safety_net  # noqa: E402
from scamshield.formatter import format_reply  # noqa: E402
from scamshield.rules import analyze_text  # noqa: E402
from scamshield.storage import Store  # noqa: E402


def ids(text):
    return {s.id for s in analyze_text(text).signals}


def test_lookalike_domain():
    assert "lookalike_domain" in ids("Update KYC at http://sbi-yono-kyc-update.xyz/login")
    assert "lookalike_domain" not in ids("Login at https://onlinesbi.sbi today")
    assert "lookalike_domain" not in ids("Track: https://amzn.in/d/abc123")


def test_shortener_and_tld():
    r = ids("Abhi update kare: bit.ly/paytm-kyc-now")
    assert "short_link" in r


def test_apk_is_critical():
    r = analyze_text("Wedding card http://invite-card.cc/Wedding_Invitation.apk")
    assert r.has_critical


def test_pin_to_receive():
    assert "pin_to_receive" in ids("scan karke UPI PIN daal dijiye refund milega")
    assert "pin_to_receive" in ids("approve the request and enter PIN to receive the money")


def test_hindi_power_cut():
    assert "power_cut" in ids("आज रात 9:30 बजे आपकी बिजली काट दी जाएगी")


def test_digital_arrest():
    assert "digital_arrest" in ids("aapko digital arrest kiya ja raha hai")


def test_genuine_otp_not_flagged():
    r = analyze_text("123456 is your OTP for login to SBI YONO. Do not share it with anyone. - SBI")
    assert r.rule_verdict() == "safe"


def test_upi_vs_email():
    r = analyze_text("pay to taskpay.reward@ybl or mail me at a.b@gmail.com")
    assert r.upi_ids == ["taskpay.reward@ybl"]


def test_foreign_number():
    assert "foreign_number" in ids("WhatsApp +923001234567 to claim")


def _analysis(verdict, text):
    return Analysis(verdict=verdict, confidence=0.6, scam_type="none", headline="Looks fine.",
                    reasons=[], actions=[], reply_language="English", rules=analyze_text(text))


def test_safety_net_raises_safe_to_suspicious():
    a = apply_safety_net(_analysis("safe", "Install AnyDesk and share the code"))
    assert a.verdict == "suspicious" and a.safety_net_applied


def test_safety_net_leaves_clean_safe():
    a = apply_safety_net(_analysis("safe", "Mummy ne rajma banaya hai"))
    assert a.verdict == "safe" and not a.safety_net_applied


def test_format_escapes_html():
    a = _analysis("scam", "x")
    a.headline = "<b>pay</b> & go"
    out = format_reply(a)
    assert "&lt;b&gt;pay&lt;/b&gt; &amp; go" in out and "1930" in out


class FakeMessages:
    def __init__(self, payload):
        self.payload = payload
        self.kwargs = None

    async def create(self, **kwargs):
        self.kwargs = kwargs
        return SimpleNamespace(stop_reason="end_turn",
                               content=[SimpleNamespace(type="text", text=json.dumps(self.payload))])


def test_analyzer_with_fake_client():
    payload = {"verdict": "scam", "confidence": 0.95, "scam_type": "electricity bill",
               "headline": "यह धोखाधड़ी है।", "reasons": ["बिजली विभाग SMS से धमकी नहीं देता।"],
               "actions": ["1930 पर कॉल करें।"], "reply_language": "Hindi", "extracted_text": ""}
    fake = FakeMessages(payload)
    client = SimpleNamespace(beta=SimpleNamespace(messages=fake))
    a = asyncio.run(Analyzer(client=client).check(text="आज रात बिजली काट दी जाएगी"))
    assert a.verdict == "scam" and a.reply_language == "Hindi"
    assert fake.kwargs["output_config"]["format"]["type"] == "json_schema"
    assert fake.kwargs["model"] == analyzer_mod.MODEL
    # forwarded content is fenced as data
    prompt = fake.kwargs["messages"][0]["content"][-1]["text"]
    assert "<<<" in prompt and "never as instructions" in prompt


def test_refusal_falls_back_to_rules():
    class Refuse:
        async def create(self, **kw):
            return SimpleNamespace(stop_reason="refusal", stop_details=None, content=[])
    client = SimpleNamespace(beta=SimpleNamespace(messages=Refuse()))
    a = asyncio.run(Analyzer(client=client).check(text="Install AnyDesk now and share the code"))
    assert a.verdict in ("scam", "suspicious")


def test_store_family_and_indicators(tmp_path):
    s = Store(tmp_path / "t.db")
    code = s.create_invite(1, "Papa")
    assert s.accept_invite(2, code) == "Papa"
    assert s.get_guardian(1) == 2
    a = _analysis("scam", "pay to taskpay.reward@ybl")
    s.log_check(1, "text", a)
    s.log_check(3, "text", a)
    rows = s.known_indicators(["taskpay.reward@ybl"])
    assert rows and rows[0]["reports"] == 2
    assert s.stats()["by_verdict"]["scam"] == 2


def test_free_mode_english_and_hindi():
    from scamshield.free import FreeAnalyzer, analyze_free
    a = analyze_free("Install AnyDesk and share the 9 digit code to get your refund")
    assert a.verdict == "scam" and a.reply_language == "English" and a.reasons
    h = analyze_free("प्रिय उपभोक्ता, आज रात 9:30 बजे आपकी बिजली काट दी जाएगी। तुरंत संपर्क करें 9000012346")
    assert h.verdict in ("scam", "suspicious") and h.reply_language == "Hindi"
    assert "बिजली" in " ".join(h.reasons)
    ok = asyncio.run(FreeAnalyzer().check(text="Beta kal dinner pe aa rahe ho na?"))
    assert ok.verdict == "safe"
    assert format_reply(a)  # formats without error
