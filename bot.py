"""Scam Shield Telegram bot.

Run:  python bot.py   (needs TELEGRAM_BOT_TOKEN and Claude credentials, see README)
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import logging
import os

from dotenv import load_dotenv

load_dotenv()

from telegram import Update  # noqa: E402
from telegram.constants import ChatAction, ParseMode  # noqa: E402
from telegram.ext import (  # noqa: E402
    Application, CommandHandler, ContextTypes, MessageHandler, filters,
)

from scamshield import voice  # noqa: E402
from scamshield.analyzer import Analyzer  # noqa: E402
from scamshield.free import FreeAnalyzer  # noqa: E402
from scamshield.formatter import format_guardian_alert, format_reply  # noqa: E402
from scamshield.storage import Store  # noqa: E402

logging.basicConfig(format="%(asctime)s %(levelname)s %(name)s: %(message)s", level=logging.INFO)
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("scamshield.bot")

LANGUAGES = {
    "auto": "auto", "english": "English", "hindi": "Hindi", "hinglish": "Hinglish",
    "bengali": "Bengali", "tamil": "Tamil", "telugu": "Telugu", "marathi": "Marathi",
    "gujarati": "Gujarati", "kannada": "Kannada", "malayalam": "Malayalam",
    "punjabi": "Punjabi", "odia": "Odia", "urdu": "Urdu", "assamese": "Assamese",
}
MAX_IMAGE_BYTES = 8 * 1024 * 1024

store = Store(os.getenv("SCAMSHIELD_DB", "scamshield.db"))

def _pick_mode() -> str:
    mode = os.getenv("SCAMSHIELD_MODE", "").strip().lower()
    if mode in ("free", "ai"):
        return mode
    return "ai" if os.getenv("ANTHROPIC_API_KEY") else "free"


MODE = _pick_mode()
analyzer = Analyzer() if MODE == "ai" else FreeAnalyzer()

WELCOME = (
    "🛡️ <b>Scam Shield</b>\n\n"
    "Forward me anything that feels fishy: an SMS, a WhatsApp message, a screenshot, a link, "
    "a UPI request or a voice note. I'll tell you if it's a scam and what to do.\n\n"
    "Mujhe koi bhi shak wala message ya screenshot bhejiye, main bataunga ki yeh fraud hai ya nahi.\n\n"
    "<b>Commands</b>\n"
    "/language hindi: reply in a fixed language (default: same as the message)\n"
    "/family: get a code so a family member is alerted when you receive a scam\n"
    "/guard CODE: (for the family member) start receiving alerts\n"
    "/unguard: stop family alerts\n"
    "/stats: what scams people checked this week\n\n"
    "⚠️ I can make mistakes. If money is at stake, call your bank on its official number. "
    "Already lost money? Call <b>1930</b> right away."
)


def _user_lang(update: Update) -> str:
    return store.get_language(update.effective_user.id)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(WELCOME, parse_mode=ParseMode.HTML, disable_web_page_preview=True)


async def language(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args or context.args[0].lower() not in LANGUAGES:
        await update.message.reply_text("Usage: /language hindi\nOptions: " + ", ".join(LANGUAGES))
        return
    choice = LANGUAGES[context.args[0].lower()]
    store.set_language(update.effective_user.id, choice)
    await update.message.reply_text(f"OK, I'll reply in {choice}." if choice != "auto" else "OK, I'll reply in the message's language.")


async def family(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    code = store.create_invite(user.id, user.first_name or "")
    await update.message.reply_text(
        f"Ask your family member to open this bot and send:\n\n<code>/guard {code}</code>\n\n"
        "They'll get a short alert whenever something you check looks like a scam. "
        "They won't see your messages.",
        parse_mode=ParseMode.HTML,
    )


async def guard(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text("Usage: /guard CODE (the code your family member got from /family)")
        return
    name = store.accept_invite(update.effective_user.id, context.args[0])
    if name:
        await update.message.reply_text(f"✅ Done. You'll be alerted if {name} receives a likely scam.")
    else:
        await update.message.reply_text("That code didn't work. Ask them to send /family again for a fresh code.")


async def unguard(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    store.remove_guardian(update.effective_user.id)
    await update.message.reply_text("Family alerts are off.")


async def stats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    s = store.stats()
    total = sum(s["by_verdict"].values())
    lines = [f"📊 <b>{total}</b> messages checked so far."]
    if s["top_week"]:
        lines.append("\nMost common scams this week:")
        lines += [f"• {html.escape(t)}: {n}" for t, n in s["top_week"]]
    await update.message.reply_text("\n".join(lines), parse_mode=ParseMode.HTML)


async def _respond(update: Update, context: ContextTypes.DEFAULT_TYPE, kind: str, analysis) -> None:
    user = update.effective_user
    reply = format_reply(analysis)

    r = analysis.rules
    seen = store.known_indicators(r.urls + r.upi_ids + r.phones)
    if seen:
        n = sum(row["reports"] for row in seen)
        reply += f"\n\n🔁 Parts of this (link, UPI ID or number) were flagged in <b>{n}</b> earlier scam report(s)."

    await update.message.reply_text(reply, parse_mode=ParseMode.HTML, disable_web_page_preview=True)
    store.log_check(user.id, kind, analysis)

    guardian = store.get_guardian(user.id)
    if guardian and analysis.verdict == "scam":
        try:
            await context.bot.send_message(guardian, format_guardian_alert(user.first_name or "Your family member", analysis),
                                           parse_mode=ParseMode.HTML)
        except Exception:  # guardian blocked the bot, etc.
            log.exception("Could not alert guardian %s", guardian)


async def _run_check(update: Update, context: ContextTypes.DEFAULT_TYPE, kind: str, **kwargs) -> None:
    await context.bot.send_chat_action(update.effective_chat.id, ChatAction.TYPING)
    try:
        analysis = await analyzer.check(language=_user_lang(update), **kwargs)
    except Exception:
        log.exception("Check failed")
        await update.message.reply_text(
            "Sorry, I couldn't check that right now. Please try again in a minute.\n"
            "Meanwhile: never share an OTP or PIN, and don't pay anyone who threatens you.")
        return
    await _respond(update, context, kind, analysis)


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = update.message.text or ""
    if len(text.strip()) < 3:
        await update.message.reply_text("Send me the full message or a screenshot to check.")
        return
    source = "forwarded message" if update.message.forward_origin else "text message"
    await _run_check(update, context, "text", text=text, source=source)


async def on_photo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if MODE == "free":
        if msg.caption:
            await _run_check(update, context, "text", text=msg.caption, source="screenshot caption")
        else:
            await msg.reply_text("I can't read screenshots in free mode yet. Please copy and paste the "
                                 "message text, or type what it says.\n\nफ्री मोड में मैं फ़ोटो नहीं पढ़ सकता। "
                                 "कृपया मैसेज का टेक्स्ट कॉपी करके भेजें।")
        return
    if msg.photo:
        tg_file = await msg.photo[-1].get_file()  # largest size
        media_type = "image/jpeg"
    else:  # image sent as a file
        doc = msg.document
        if doc.file_size and doc.file_size > MAX_IMAGE_BYTES:
            await msg.reply_text("That image is too large. Please send it as a normal photo.")
            return
        tg_file = await doc.get_file()
        media_type = doc.mime_type if doc.mime_type in ("image/png", "image/jpeg", "image/webp", "image/gif") else "image/jpeg"
    data = bytes(await tg_file.download_as_bytearray())
    await _run_check(update, context, "image", text=msg.caption or "", image_bytes=data,
                     image_media_type=media_type, source="screenshot")


async def on_voice(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not voice.available():
        await update.message.reply_text("Voice notes aren't supported yet. Please type what the caller said, or send a screenshot.")
        return
    media = update.message.voice or update.message.audio
    tg_file = await media.get_file()
    data = bytes(await tg_file.download_as_bytearray())
    await context.bot.send_chat_action(update.effective_chat.id, ChatAction.TYPING)
    transcript = await asyncio.to_thread(voice.transcribe, data)
    if not transcript:
        await update.message.reply_text("I couldn't hear anything in that recording.")
        return
    await _run_check(update, context, "voice", text=transcript, source="voice note / call recording transcript")


def main() -> None:
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    if not token:
        raise SystemExit("Set TELEGRAM_BOT_TOKEN in .env (get one from @BotFather on Telegram).")

    app = Application.builder().token(token).concurrent_updates(True).build()
    app.add_handler(CommandHandler(["start", "help"], start))
    app.add_handler(CommandHandler("language", language))
    app.add_handler(CommandHandler("family", family))
    app.add_handler(CommandHandler("guard", guard))
    app.add_handler(CommandHandler("unguard", unguard))
    app.add_handler(CommandHandler("stats", stats))
    app.add_handler(MessageHandler(filters.PHOTO | filters.Document.IMAGE, on_photo))
    app.add_handler(MessageHandler(filters.VOICE | filters.AUDIO, on_voice))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    mode_name = "FREE (rules only)" if MODE == "free" else "AI (Claude)"

    # Webhook mode for hosting: Telegram pushes each message to our HTTPS URL, which also
    # wakes a sleeping free-tier server. Render sets RENDER_EXTERNAL_URL automatically;
    # on other hosts set WEBHOOK_URL to the public https:// address.
    public_url = (os.getenv("WEBHOOK_URL") or os.getenv("RENDER_EXTERNAL_URL") or "").rstrip("/")
    if public_url:
        digest = hashlib.sha256(token.encode()).hexdigest()
        path, secret = f"tg-{digest[:24]}", digest[24:56]  # unguessable path + Telegram secret header
        port = int(os.getenv("PORT", "10000"))
        log.info("Scam Shield (%s) listening for Telegram webhooks on port %s", mode_name, port)
        app.run_webhook(listen="0.0.0.0", port=port, url_path=path, webhook_url=f"{public_url}/{path}",
                        secret_token=secret, allowed_updates=Update.ALL_TYPES)
    else:
        log.info("Scam Shield is running in %s mode. Press Ctrl+C to stop.", mode_name)
        app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
