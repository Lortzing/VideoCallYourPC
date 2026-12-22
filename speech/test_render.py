"""Offline checks. The provider is always an in-memory test double."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from speech.render import LIMIT, VOICES, render


def provider(*chunks):
    async def stream():
        yield {"type": "metadata"}
        for data in chunks:
            yield {"type": "audio", "data": data}

    return Mock(return_value=SimpleNamespace(stream=stream))


class RenderCheck(unittest.IsolatedAsyncioTestCase):
    async def test_selection(self):
        self.assertEqual(VOICES, ("zh-CN-XiaoxiaoNeural", "zh-CN-XiaoyiNeural"))
        for voice in VOICES:
            engine = provider(b"1", b"2")
            text = "测" * 300
            self.assertEqual(await render(dict(voice=voice, text=text), engine), b"12")
            engine.assert_called_once_with(text, voice, max_retries=0)

    async def test_invalid_input_never_sent(self):
        engine = provider(b"ok")
        for voice, text in [("other", "测"), (VOICES[0], " "),
                            (VOICES[0], "测" * 299 + "🎵"), (VOICES[1], 1)]:
            with self.assertRaises(ValueError):
                await render(dict(voice=voice, text=text), engine)
        engine.assert_not_called()

    async def test_empty_or_overflow(self):
        for engine in (provider(), provider(bytes(LIMIT), b"x")):
            with self.assertRaises(ValueError):
                await render(dict(voice=VOICES[0], text="测"), engine)
            engine.assert_called_once()
