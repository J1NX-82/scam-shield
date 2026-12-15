"""Check a message from the command line, no Telegram needed.

  python check.py "Dear customer your electricity will be disconnected tonight..."
  python check.py --image screenshot.png
  python check.py --rules-only "message"      # raw rule hits, no API call

Without ANTHROPIC_API_KEY set, it runs in free mode (rules only).
"""

from __future__ import annotations

import argparse
import asyncio
import mimetypes
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

from scamshield.formatter import format_plain  # noqa: E402
from scamshield.rules import analyze_text  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser(description="Scam Shield checker")
    p.add_argument("text", nargs="?", default="")
    p.add_argument("--image", type=Path)
    p.add_argument("--language", default="auto")
    p.add_argument("--rules-only", action="store_true")
    args = p.parse_args()

    if args.rules_only:
        r = analyze_text(args.text)
        print(f"Rules verdict: {r.rule_verdict()} (score {r.score})\n{r.summary()}")
        return

    if not os.getenv("ANTHROPIC_API_KEY") or os.getenv("SCAMSHIELD_MODE", "").lower() == "free":
        from scamshield.free import analyze_free
        if args.image:
            print("Free mode can't read images. Paste the message text instead.")
            return
        print("[free mode: rules only]")
        print(format_plain(analyze_free(args.text, args.language)))
        return

    from scamshield.analyzer import Analyzer

    image = args.image.read_bytes() if args.image else None
    media = (mimetypes.guess_type(str(args.image))[0] or "image/jpeg") if args.image else "image/jpeg"
    result = asyncio.run(Analyzer().check(text=args.text, image_bytes=image, image_media_type=media,
                                          language=args.language, source="screenshot" if image else "text message"))
    print(format_plain(result))


if __name__ == "__main__":
    main()
