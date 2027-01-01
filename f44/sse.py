"""
Server-Sent Events parsing for the proxy.

`iter_sse_events` splits on LF, CR and CRLF only. (`httpx.Response.aiter_lines` also splits on
characters such as U+2028, which are legal inside a JSON string, and so breaks messages apart.)
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass, field
from typing import AsyncIterator, List


class SseEventTooLarge(RuntimeError):
    pass


@dataclass
class SseEvent:
    data_lines: List[str] = field(default_factory=list)
    other_lines: List[str] = field(default_factory=list)  # event:, id:, retry:

    @property
    def data(self) -> str:
        return "\n".join(self.data_lines)

    @property
    def event(self) -> str:
        for line in self.other_lines:
            if line.startswith("event:"):
                return line[6:].strip()
        return ""

    def encode(self, data: "str | None" = None) -> bytes:
        body = self.data if data is None else data
        lines = list(self.other_lines)
        if self.data_lines or data is not None:
            lines += [f"data: {part}" for part in body.split("\n")]
        return ("\n".join(lines) + "\n\n").encode("utf-8")


def encode_message(json_text: str) -> bytes:
    return f"event: message\ndata: {json_text}\n\n".encode("utf-8")


async def iter_sse_events(chunks: AsyncIterator[bytes], max_event_bytes: int) -> AsyncIterator[SseEvent]:
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    buf = ""
    ev = SseEvent()
    size = 0

    def _take(line: str) -> None:
        if line.startswith(":"):
            return  # comment / upstream keep-alive
        if line.startswith("data:"):
            ev.data_lines.append(line[5:].removeprefix(" "))
        elif line == "data":
            ev.data_lines.append("")
        else:
            ev.other_lines.append(line)

    async for chunk in chunks:
        size += len(chunk)
        if size > max_event_bytes:
            raise SseEventTooLarge(f"SSE event exceeded {max_event_bytes} bytes")
        buf += decoder.decode(chunk)
        hold_cr = buf.endswith("\r")  # might be the first half of CRLF
        text = buf[:-1] if hold_cr else buf
        parts = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        buf = parts.pop() + ("\r" if hold_cr else "")
        for line in parts:
            if line:
                _take(line)
                continue
            if ev.data_lines or ev.other_lines:
                yield ev
            ev = SseEvent()
            size = len(buf)
    tail = (buf + decoder.decode(b"", final=True)).rstrip("\r")
    if tail:
        _take(tail)
    if ev.data_lines or ev.other_lines:
        yield ev
