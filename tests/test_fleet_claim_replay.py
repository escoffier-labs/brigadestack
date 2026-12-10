"""Bounded replay of holder-scoped claim requests against the local Python hub."""

from collections.abc import Callable
from dataclasses import dataclass
from itertools import product
from typing import Literal

import pytest

from tests.test_fleet_claims import NODE_A, NODE_B, _claim, _get, _post
from tests.test_fleet_claims import clock as clock
from tests.test_fleet_claims import hub as hub

Worker = Literal["A", "B"]
NODES = {"A": NODE_A, "B": NODE_B}
TTL = 100


@dataclass(frozen=True)
class Step:
    at: int  # seconds since the start of the replay
    worker: Worker
    action: Literal["acquire", "release"] = "acquire"
    drop_ack: bool = False


Trace = tuple[Step, ...]
Observation = tuple[bool | None, str | None]  # acknowledged result, active owner node


@dataclass(frozen=True)
class Mismatch:
    index: int
    step: Step
    expected: Observation
    actual: Observation


class ClaimModel:
    """One target, one holder per worker, and an expiry on the logical clock."""

    def __init__(self) -> None:
        self.owner: Worker | None = None
        self.expires_at = 0
        self.retired: set[Worker] = set()

    def release(self, worker: Worker) -> bool:
        if self.owner not in (None, worker):
            return False
        released = self.owner is not None
        self.owner = None
        self.retired.add(worker)
        return released

    def observe(self, step: Step) -> Observation:
        if step.action == "acquire":
            # Acquire prunes expired rows. Release can still remove an expired
            # row for its holder before any acquire has pruned it.
            if self.owner is not None and step.at >= self.expires_at:
                self.release(self.owner)
            accepted = step.worker not in self.retired and self.owner in (None, step.worker)
            if accepted:
                self.owner = step.worker
                self.expires_at = step.at + TTL
        else:
            accepted = self.release(step.worker)
        active_owner = NODES[self.owner] if self.owner is not None and step.at < self.expires_at else None
        return (None if step.drop_ack else accepted, active_owner)


@pytest.fixture
def unfenced_claim():
    class UnfencedClaim(ClaimModel):
        def release(self, worker: Worker) -> bool:
            # Deliberately broken: release whoever holds the target now.
            return super().release(self.owner) if self.owner else False

    return UnfencedClaim


@pytest.fixture
def local_claim(hub, clock):
    url, token, _db = hub
    start = clock["now"]

    def observe(step: Step) -> Observation:
        clock["now"] = start + step.at
        _, reply = _post(
            url, token, _claim(step.action, node=NODES[step.worker], holder=f"holder-{step.worker}", ttl_seconds=TTL)
        )
        # Deliver the request to the hub before discarding its reply. The scheduled
        # retry sends the same request with the same holder on the controlled clock.
        ack = None if step.drop_ack else reply["granted" if step.action == "acquire" else "released"]
        status, listing = _get(url, "/claims", token)
        assert status == 200
        claims = listing["claims"]
        assert len(claims) <= 1
        return ack, claims[0]["owner_node"] if claims else None

    return observe


def _replay(trace: Trace, observe: Callable[[Step], Observation]) -> Mismatch | None:
    model = ClaimModel()
    for index, step in enumerate(trace, start=1):
        expected = model.observe(step)
        actual = observe(step)
        if actual != expected:
            return Mismatch(index, step, expected, actual)
    return None


def _schedules():
    for offset, delay, lose_a, lose_b, lose_release in product(
        (-1, 0, 1), (1, 3), (False, True), (False, True), (False, True)
    ):
        trace = [Step(0, "A", drop_ack=lose_a)]
        expiry = TTL
        if lose_a:
            trace.append(Step(delay, "A"))
            expiry += delay  # A's accepted retry extends its lease.
        takeover = expiry + offset
        if offset < 0:
            trace.append(Step(takeover, "B"))  # B tries while A's lease is live.
            takeover += delay
        trace.append(Step(takeover, "B", drop_ack=lose_b))
        if lose_b:
            takeover += delay
            trace.append(Step(takeover, "B"))
        trace.append(Step(takeover, "A", "release", drop_ack=lose_release))
        if lose_release:
            trace.append(Step(takeover + delay, "A", "release"))
        yield tuple(trace)


# A lost successful release can also yield a stale retry after the next grant.
LOST_SUCCESSFUL_RELEASE = (
    Step(0, "A"),
    Step(1, "A", "release", drop_ack=True),
    Step(2, "B"),
    Step(3, "A", "release"),
)
EXPIRED_HOLDER_RELEASE = (Step(0, "A"), Step(TTL, "A", "release"), Step(TTL, "B"))
EXPIRED_ACQUIRE_RETRY = (Step(0, "A", drop_ack=True), Step(TTL, "A"), Step(TTL, "B"), Step(TTL, "A", "release"))
STALE_ACQUIRE_RETRY = (Step(0, "A", drop_ack=True), Step(TTL, "B"), Step(TTL + 1, "A"), Step(TTL + 1, "A", "release"))
SCHEDULES = tuple(
    dict.fromkeys(
        (*_schedules(), LOST_SUCCESSFUL_RELEASE, EXPIRED_HOLDER_RELEASE, EXPIRED_ACQUIRE_RETRY, STALE_ACQUIRE_RETRY)
    )
)
STALE_RELEASE_REPLAY = (Step(0, "A"), Step(TTL, "B"), Step(TTL, "A", "release"))


def test_stale_release_replay(unfenced_claim, local_claim):
    # Prefer shorter traces, then earlier requests on the controlled clock.
    for trace in sorted(SCHEDULES, key=lambda trace: (len(trace), tuple(step.at for step in trace))):
        if mismatch := _replay(trace, unfenced_claim().observe):
            break
    else:
        pytest.fail("bounded search found no counterexample to unfenced release")

    assert trace == STALE_RELEASE_REPLAY
    assert mismatch == Mismatch(3, trace[-1], (False, NODE_B), (True, None))
    assert (failure := _replay(trace, local_claim)) is None, failure
    print(f"Unfenced fixture counterexample: {trace}\n{mismatch}\nLocal hub replay: B still owns the claim")


@pytest.mark.parametrize("trace", SCHEDULES)
def test_claim_schedule(trace, local_claim):
    assert (failure := _replay(trace, local_claim)) is None, f"{failure}\nReplay: {trace}"
