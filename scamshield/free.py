"""Free mode: answers from the rule engine alone. No API key, no cost, works offline.

Limits compared with AI mode: it can't read screenshots, it only understands
English, Hindi and Hinglish wording, and it can miss scams that use new wording.
Replies are in English, or in Hindi when the message or /language setting is Hindi.
"""

from __future__ import annotations

import re

from .analyzer import Analysis
from .rules import analyze_text

HINDI_REASONS = {
    "otp_request": "यह OTP/PIN/CVV मांग रहा है। कोई असली बैंक या कंपनी कभी ये नहीं मांगती।",
    "pin_to_receive": "पैसे पाने के लिए UPI PIN डालने को कह रहा है। PIN सिर्फ पैसे भेजने में लगता है, पाने में नहीं।",
    "digital_arrest": "पुलिस/CBI के नाम पर 'डिजिटल अरेस्ट' की धमकी है। पुलिस कभी वीडियो कॉल पर गिरफ्तार नहीं करती।",
    "parcel_drugs": "आपके नाम के पार्सल में ड्रग्स होने का दावा है। यह कूरियर धोखाधड़ी का आम तरीका है।",
    "power_cut": "आज रात बिजली काटने की धमकी है। बिजली विभाग ऐसे SMS नहीं भेजता।",
    "kyc_block": "KYC के नाम पर खाता/सिम बंद करने की धमकी है।",
    "urgency": "जल्दबाज़ी और डर पैदा किया जा रहा है।",
    "lottery_prize": "ऐसी लॉटरी/इनाम जीतने की बात है जिसमें आपने कभी हिस्सा नहीं लिया।",
    "fee_to_receive": "इनाम, लोन या गिफ्ट पाने से पहले फीस भरने को कहा गया है। असली योजनाएं ऐसा नहीं करतीं।",
    "sim_swap": "सिम/eSIM अपग्रेड के नाम पर कोड मांगा जा रहा है। इससे आपका नंबर उनके हाथ चला जाएगा।",
    "task_job": "वीडियो लाइक करने या 'टास्क' से आसान कमाई का लालच है।",
    "refund_lure": "अचानक रिफंड/कैशबैक का लालच दिया जा रहा है।",
    "collect_request": "पैसे 'पाने' के लिए UPI रिक्वेस्ट मंज़ूर करने को कहा है। मंज़ूर करने से आपके पैसे कटते हैं।",
    "investment_guarantee": "पक्के या बहुत ज़्यादा मुनाफ़े का वादा है।",
    "army_olx": "खुद को फौजी बताकर एडवांस या QR स्कैन करने को कहा जा रहा है।",
    "remote_app": "AnyDesk/TeamViewer जैसा स्क्रीन-शेयर ऐप डालने को कहा है। इससे वे आपका फ़ोन चला सकते हैं।",
    "secrecy": "किसी को न बताने को कहा जा रहा है। ठग ऐसे ही अकेला करते हैं।",
    "sextortion": "वीडियो/फोटो वायरल करने की धमकी देकर पैसे मांगे जा रहे हैं।",
    "relative_emergency": "रिश्तेदार के मुसीबत में होने की बात कहकर तुरंत पैसे मांगे जा रहे हैं।",
    "short_link": "छोटा (short) लिंक असली वेबसाइट छिपा रहा है।",
    "ip_link": "लिंक किसी नाम वाली वेबसाइट पर नहीं, सीधे IP पते पर जाता है।",
    "punycode": "लिंक में मिलते-जुलते नकली अक्षर हैं।",
    "risky_tld": "लिंक का डोमेन सस्ता है और ठगी में अक्सर इस्तेमाल होता है।",
    "apk_download": "लिंक से Play Store के बाहर का ऐप (.apk) डाउनलोड होता है।",
    "fake_gov": "सरकारी वेबसाइट जैसा दिखता है पर .gov.in पर नहीं है।",
    "lookalike_domain": "बैंक/कंपनी का नाम इस्तेमाल किया है, पर यह उसकी असली वेबसाइट नहीं है।",
    "foreign_number": "विदेशी फ़ोन नंबर दिया गया है।",
    "upi_with_lure": "इनाम/रिफंड/जल्दबाज़ी के साथ किसी UPI ID पर पैसे भेजने को कहा है।",
}

TEXT = {
    "English": {
        "scam": "This looks like a scam. Do not pay or share any code.",
        "suspicious": "This has warning signs. Be careful.",
        "safe": "I didn't find common scam signs in this message.",
        "act_scam": ["Don't pay, don't click the link, and don't share any OTP or PIN.",
                     "Block the sender.", "Report it on 1930 or cybercrime.gov.in."],
        "act_susp": ["Don't share OTP, PIN or card details.",
                     "Check directly with the company on the number from its official website."],
        "act_safe": ["If it later asks for money, an OTP or an app install, stop and check again."],
    },
    "Hindi": {
        "scam": "यह धोखाधड़ी लगती है। पैसे न भेजें और कोई कोड न बताएं।",
        "suspicious": "इसमें खतरे के संकेत हैं। सावधान रहें।",
        "safe": "इस मैसेज में धोखाधड़ी के आम संकेत नहीं मिले।",
        "act_scam": ["पैसे न भेजें, लिंक न खोलें, OTP या PIN किसी को न बताएं।",
                     "भेजने वाले को ब्लॉक करें।", "1930 पर या cybercrime.gov.in पर शिकायत करें।"],
        "act_susp": ["OTP, PIN या कार्ड की जानकारी न दें।",
                     "कंपनी की असली वेबसाइट पर दिए नंबर पर खुद फ़ोन करके पूछें।"],
        "act_safe": ["अगर बाद में पैसे, OTP या कोई ऐप डालने को कहा जाए, तो रुककर दोबारा जांचें।"],
    },
}

_DEVANAGARI = re.compile(r"[ऀ-ॿ]")


def _pick_language(text: str, language: str) -> str:
    if language.lower() in ("hindi", "hinglish"):
        return "Hindi"
    if language.lower() == "auto" and len(_DEVANAGARI.findall(text)) > 5:
        return "Hindi"
    return "English"


class FreeAnalyzer:
    """Same interface as Analyzer.check, but rules only."""

    supports_images = False

    async def check(self, text: str = "", image_bytes: bytes | None = None, image_media_type: str = "image/jpeg",
                    language: str = "auto", source: str = "text message") -> Analysis:
        return analyze_free(text, language)


def analyze_free(text: str, language: str = "auto") -> Analysis:
    rules = analyze_text(text)
    verdict = rules.rule_verdict()
    lang = _pick_language(text, language)
    t = TEXT[lang]

    ordered = sorted(rules.signals, key=lambda s: -{"critical": 4, "high": 3, "medium": 2, "low": 1}[s.severity])
    if lang == "Hindi":
        reasons = [HINDI_REASONS.get(s.id, s.detail) for s in ordered[:3]]
    else:
        reasons = [s.detail for s in ordered[:3]]

    confidence = {"scam": 0.9 if rules.has_critical else 0.8, "suspicious": 0.65, "safe": 0.6}[verdict]
    actions = {"scam": t["act_scam"], "suspicious": t["act_susp"], "safe": t["act_safe"]}[verdict]
    return Analysis(
        verdict=verdict,
        confidence=confidence,
        scam_type=ordered[0].id.replace("_", " ") if ordered else "none",
        headline=t[verdict],
        reasons=reasons,
        actions=list(actions),
        reply_language=lang,
        rules=rules,
    )
