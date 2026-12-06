"""Call trace data model.

A call is an ordered stream of events. Two event kinds exist:
  * TURN  - an utterance (speaker = "agent" | "customer"), already ASR-transcribed.
  * TOOL  - a structured action the agent's backend performed
            (verify_identity, disclose_account, end_call, ...).

Auditing structured tool events is deliberate: "did the agent leak the balance before
verifying identity?" is answered exactly from the tool log, not guessed from text.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class Event:
    seq: int  # position in call, strictly increasing
    kind: str  # "turn" | "tool"
    t: float  # seconds since call start
    speaker: str = ""  # turn only
    text: str = ""  # turn only
    tool: str = ""  # tool only
    args: dict[str, Any] = field(default_factory=dict)  # tool only


@dataclass(frozen=True, slots=True)
class Call:
    call_id: str
    borrower_id: str
    campaign: str  # "collections" | "wealth"
    start_utc: datetime  # tz-aware UTC
    tz_offset_min: int  # customer local offset from UTC, minutes (IST = 330)
    dnd: bool  # number on Do-Not-Disturb registry
    events: tuple[Event, ...]

    @property
    def local_start(self) -> datetime:
        return self.start_utc + timedelta(minutes=self.tz_offset_min)


@dataclass(frozen=True, slots=True)
class Violation:
    rule: str
    severity: Severity
    seq: int  # event that triggered it (-1 = call-level)
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule, "severity": self.severity.name, "seq": self.seq, "detail": self.detail}


class SchemaError(ValueError):
    pass


def _req(d: dict, key: str, typ: type | tuple[type, ...]):
    if key not in d:
        raise SchemaError(f"missing field '{key}'")
    v = d[key]
    if not isinstance(v, typ) or isinstance(v, bool):  # bool is an int subclass; never valid here
        raise SchemaError(f"field '{key}' has wrong type {type(v).__name__}")
    return v


def call_from_dict(d: dict) -> Call:
    """Validate and build a Call. Trust boundary: everything here is untrusted input."""
    if not isinstance(d, dict):
        raise SchemaError("call must be an object")
    call_id = _req(d, "call_id", str)
    if not call_id:
        raise SchemaError("empty call_id")
    start = _req(d, "start_utc", str)
    try:
        start_dt = datetime.fromisoformat(start.replace("Z", "+00:00"))
    except ValueError as e:
        raise SchemaError(f"bad start_utc: {start}") from e
    if start_dt.tzinfo is None:
        raise SchemaError("start_utc must carry a timezone")
    tz = _req(d, "tz_offset_min", int)
    if not -720 <= tz <= 840:
        raise SchemaError(f"tz_offset_min out of range: {tz}")
    raw_events = _req(d, "events", list)
    events: list[Event] = []
    for i, e in enumerate(raw_events):
        if not isinstance(e, dict):
            raise SchemaError(f"event {i} not an object")
        kind = _req(e, "kind", str)
        t = float(_req(e, "t", (int, float)))
        if kind == "turn":
            spk = _req(e, "speaker", str)
            if spk not in ("agent", "customer"):
                raise SchemaError(f"event {i}: bad speaker {spk}")
            events.append(Event(i, "turn", t, speaker=spk, text=_req(e, "text", str)))
        elif kind == "tool":
            args = e.get("args", {})
            if not isinstance(args, dict):
                raise SchemaError(f"event {i}: args must be object")
            events.append(Event(i, "tool", t, tool=_req(e, "tool", str), args=args))
        else:
            raise SchemaError(f"event {i}: unknown kind {kind}")
    # Out-of-order timestamps are re-sequenced by time (stable), never dropped.
    events.sort(key=lambda ev: ev.t)
    events = [Event(j, ev.kind, ev.t, ev.speaker, ev.text, ev.tool, ev.args) for j, ev in enumerate(events)]
    return Call(
        call_id=call_id,
        borrower_id=_req(d, "borrower_id", str),
        campaign=_req(d, "campaign", str),
        start_utc=start_dt.astimezone(timezone.utc),
        tz_offset_min=tz,
        dnd=bool(d.get("dnd", False)),
        events=tuple(events),
    )


def call_to_dict(c: Call) -> dict:
    evs = []
    for e in c.events:
        if e.kind == "turn":
            evs.append({"kind": "turn", "t": e.t, "speaker": e.speaker, "text": e.text})
        else:
            evs.append({"kind": "tool", "t": e.t, "tool": e.tool, "args": e.args})
    return {
        "call_id": c.call_id,
        "borrower_id": c.borrower_id,
        "campaign": c.campaign,
        "start_utc": c.start_utc.isoformat(),
        "tz_offset_min": c.tz_offset_min,
        "dnd": c.dnd,
        "events": evs,
    }
