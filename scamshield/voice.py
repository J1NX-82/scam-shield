"""Optional voice-note transcription with faster-whisper (runs locally, free).

Install with:  pip install faster-whisper
If it isn't installed, the bot tells the user voice notes aren't supported yet.
"""

from __future__ import annotations

import os
import tempfile

_model = None


def available() -> bool:
    try:
        import faster_whisper  # noqa: F401
        return True
    except ImportError:
        return False


def transcribe(audio_bytes: bytes, suffix: str = ".ogg") -> str:
    global _model
    from faster_whisper import WhisperModel

    if _model is None:
        size = os.getenv("WHISPER_MODEL", "small")  # "small" handles Hindi decently on CPU
        _model = WhisperModel(size, device="cpu", compute_type="int8")

    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as f:
        f.write(audio_bytes)
        path = f.name
    try:
        segments, _info = _model.transcribe(path, vad_filter=True)
        return " ".join(s.text.strip() for s in segments).strip()
    finally:
        os.unlink(path)
