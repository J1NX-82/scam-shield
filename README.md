# 🛡️ Scam Shield

**An AI scam checker for India, built for people who aren't comfortable with English.**
Forward a suspicious SMS, WhatsApp message, screenshot, link, UPI request or voice note to a Telegram bot. In a few seconds it says, in the sender's own language, whether it's a scam, why, and exactly what to do next.

Example reply (illustrative):

```
🚨 SCAM · 96%

यह धोखाधड़ी है। कोई पैसा न भेजें।

• बिजली विभाग कभी SMS से "आज रात बिजली काट देंगे" जैसी धमकी नहीं देता।
• दिया गया नंबर किसी निजी व्यक्ति का है, बिजली विभाग का नहीं।

👉 इस नंबर पर कॉल न करें और इसे ब्लॉक करें।
👉 1930 पर या cybercrime.gov.in पर शिकायत करें।

📞 Cyber fraud helpline: 1930 · cybercrime.gov.in
```

## Why

Digital fraud in India ("digital arrest" calls, fake KYC and electricity SMS, UPI collect tricks, task-job scams) keeps changing, and the people hit hardest are often older relatives. Number blocklists don't catch a new script from a new number. Scam Shield judges **what the message asks you to do**, explains it in plain words in the user's language, and can quietly alert a family member.

## Features

- **Text, screenshots, links, UPI IDs and voice notes.** Images are read by Claude's vision. Voice is transcribed locally with Whisper (optional).
- **Replies in the user's language.** Hindi, Hinglish, Bengali, Tamil, Telugu, Marathi and more: same as the message by default, or fixed with `/language`.
- **Two-layer detection**
  1. An offline **rule engine** ([scamshield/rules.py](scamshield/rules.py)) covering lookalike bank domains, shortened links, `.apk` downloads, "enter PIN to receive", OTP requests, digital-arrest phrasing, foreign numbers and about 20 more signals in English, Hindi and Hinglish.
  2. **Claude**, which reads the message with a playbook of 20 Indian scam patterns ([scamshield/patterns.py](scamshield/patterns.py)) and the rule findings as evidence, and returns a structured verdict.
  3. A **safety net**: if a critical rule fires (an APK link or a request for an OTP, for example), the bot never answers "safe".
- **Family alerts.** `/family` gives a code. A son or daughter sends `/guard CODE` and gets a heads-up when their parent receives a likely scam. They never see the parent's messages.
- **Shared scam indicators.** Links, UPI IDs and numbers from confirmed scams are remembered, so the next person is told "flagged in 3 earlier reports".
- **Privacy by default.** Message text is not stored, only the verdict and the scam indicators.
- **Measured.** A labelled test set and an evaluation script ([eval/](eval/)) report precision and recall.

## Free mode vs AI mode

Scam Shield runs **free with no API key**. Leave `ANTHROPIC_API_KEY` empty and the bot uses the rule engine alone.

| | Free mode | AI mode (Claude) |
|---|---|---|
| Cost | ₹0, runs fully on your machine | Pay per use (a fraction of a rupee per check) |
| Text messages, links, UPI IDs | ✅ | ✅ |
| Voice notes (with `faster-whisper`) | ✅ | ✅ |
| Screenshots | ❌ asks the user to paste the text | ✅ reads the image |
| Reply language | English or Hindi | Same as the message (10+ Indian languages) |
| New or unusual scam wording | Can miss it | Understands it |

The mode is picked automatically: AI if `ANTHROPIC_API_KEY` is set, free otherwise. Force one with `SCAMSHIELD_MODE=free` or `SCAMSHIELD_MODE=ai`.

## How it works

```
Telegram ─► bot.py ─► rules.py (offline signals: links, UPI, phrases)
                         │
                         ▼
                    analyzer.py ── Claude (vision + structured JSON output)
                         │            verdict · reasons · actions · language
                         ▼
                  safety net ─► formatter.py ─► reply  (+ family alert, indicator DB)
```

## Setup (Windows / macOS / Linux)

You need Python 3.10+.

1. **Install**

   ```powershell
   cd scam-shield
   python -m venv .venv
   .venv\Scripts\activate          # macOS/Linux: source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Create your Telegram bot.** In Telegram, message **@BotFather** and send `/newbot`. Pick a name, and it gives you a token.

3. **(Optional) Claude credentials for AI mode.** Skip this to run in free mode. Easiest: install the Anthropic CLI and run `ant auth login` once, which signs in through the browser with no key to paste. Or create an API key at https://platform.claude.com.

4. **Configure.** Copy `.env.example` to `.env` and fill in `TELEGRAM_BOT_TOKEN`. Add `ANTHROPIC_API_KEY` only for AI mode.

5. **Run**

   ```powershell
   python bot.py
   ```

   Open your bot in Telegram, send `/start`, and forward it something suspicious.

**Try it without Telegram:**

```powershell
python check.py "Dear consumer your electricity will be disconnected tonight 9.30 PM call 9000012345"
python check.py --image path\to\screenshot.png
python check.py --rules-only "message"    # offline, free
```

**Voice notes (optional):** `pip install faster-whisper`. The first run downloads the Whisper model (about 500 MB for `small`).

## Tests and evaluation

```powershell
pytest -q                              # offline tests, no API key needed
python eval/run_eval.py --rules-only   # free baseline
python eval/run_eval.py                # full system: 50 Claude calls (costs a few cents)
```

The eval prints precision, recall and F1, lists every mistake, and writes [eval/RESULTS.md](eval/RESULTS.md).

Current offline rule baseline on the 50-example set (30 scams, 20 genuine messages in English, Hindi, Hinglish, Bengali and Tamil): **precision 100%, recall 93%**. It misses the Bengali and Tamil scams, which the Claude layer exists to catch.

> **Honest caveat:** the test messages were written for this project, and the rules were tuned while looking at them, so the rule baseline is optimistic. To make the numbers mean something, add real scam messages you or your family have received (remove personal details) and genuine messages that look scary (bank alerts, OTPs). Aim for 200+ and keep part of it unseen while tuning.

## Run it 24/7 for free (Render)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/J1NX-82/scam-shield)

1. Click the button above and sign in to Render with GitHub.
2. Paste your `TELEGRAM_BOT_TOKEN`. Leave `ANTHROPIC_API_KEY` empty for free mode.
3. Click **Deploy**. When the log says `listening for Telegram webhooks`, message your bot.
4. **Stop any copy running on your PC.** Two copies with the same token conflict.

On a host, the bot uses **webhooks** instead of polling: Telegram delivers each message to the bot's HTTPS address. The free plan sleeps after 15 minutes without traffic, and an incoming message wakes it up. So:

- After a quiet spell, the **first reply takes about a minute**. Later replies are instant.
- The free plan **loses local files when it sleeps**, so the SQLite data (family links, `/language` choices, stats, scam indicators) resets. Scam checking itself is unaffected.
- Don't use "keep-alive" pingers to stop it sleeping. Render discourages that on the free plan.

Other hosts: set `WEBHOOK_URL` to the public `https://` address and `PORT` to the port the host gives you. Without `WEBHOOK_URL`, the bot uses polling, which is what you want on your own PC.

## Configuration

| Variable | Default | |
|---|---|---|
| `SCAMSHIELD_MODEL` | `claude-opus-5-5` | Any Claude model ID |
| `SCAMSHIELD_EFFORT` | `low` | `low`, `medium` or `high`: more thinking costs more and is slower |
| `SCAMSHIELD_DB` | `scamshield.db` | SQLite file |
| `WEBHOOK_URL` | (unset) | Public https URL to use webhooks; Render sets `RENDER_EXTERNAL_URL` automatically |
| `WHISPER_MODEL` | `small` | `base` is faster, `medium` is more accurate |

## Roadmap

- WhatsApp Business API channel
- Check reported numbers against Sanchar Saathi / Chakshu
- Domain-age (WHOIS) lookups for unknown links
- A weekly "new scam trends" digest from anonymised verdicts
- Android share-sheet app

## Disclaimer

Scam Shield can make mistakes. It is a second opinion, not a guarantee. If money is involved, contact your bank on its official number. If you've already lost money, call **1930** immediately. Faster reporting means better chances of recovery.
