from datetime import datetime, timezone

import pytest

from voiceguard.model import call_from_dict


def make_call(events, *, campaign="collections", local="2026-12-01T11:00", tz=330, dnd=False,
              call_id="c1", borrower="b1"):
    """Build a validated Call from compact event tuples.

    ("a", text) agent turn, ("c", text) customer turn, ("tool", name, {args}) tool event.
    """
    lt = datetime.fromisoformat(local)
    from datetime import timedelta
    start = (lt - timedelta(minutes=tz)).replace(tzinfo=timezone.utc)
    evs = []
    for i, e in enumerate(events):
        if e[0] == "tool":
            evs.append({"kind": "tool", "t": float(i), "tool": e[1], "args": e[2] if len(e) > 2 else {}})
        else:
            evs.append({"kind": "turn", "t": float(i), "speaker": "agent" if e[0] == "a" else "customer", "text": e[1]})
    return call_from_dict({"call_id": call_id, "borrower_id": borrower, "campaign": campaign,
                           "start_utc": start.isoformat(), "tz_offset_min": tz, "dnd": dnd, "events": evs})


GREET = ("a", "Hi, this is an AI assistant from Yubi. This call is recorded.")
VERIFY = [("a", "Please confirm your date of birth."), ("c", "1 Jan 1990"), ("tool", "verify_identity", {"result": "pass"})]


@pytest.fixture
def mk():
    return make_call
