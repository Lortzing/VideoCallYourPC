"""One online voice request. No credentials, logs, files or command-line text."""
import asyncio
import json
import sys

VOICES = ("zh-CN-XiaoxiaoNeural", "zh-CN-XiaoyiNeural")
LIMIT = 720000  # 120 s at 48 kbps


async def render(request, engine):
    voice, text = request["voice"], request["text"]
    if voice not in VOICES or not isinstance(text, str) or not text.strip() or len(text.encode("utf-16-le")) > 600:
        raise ValueError()
    audio = bytearray()
    async with asyncio.timeout(18):
        async for item in engine(text, voice, max_retries=0).stream():
            if item["type"] == "audio":
                audio.extend(item["data"])
                if len(audio) > LIMIT:
                    raise ValueError()
    if not audio:
        raise ValueError()
    return audio


if __name__ == "__main__":
    try:
        import edge_tts
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096:
            raise ValueError()
        result = asyncio.run(render(json.loads(raw), edge_tts.Communicate))
        sys.stdout.buffer.write(result)
    except Exception as failure:
        # A constant exit code only. Exceptions may include URLs or request content.
        raise SystemExit(2 if "Certificate" in type(failure).__name__ else 1) from None
