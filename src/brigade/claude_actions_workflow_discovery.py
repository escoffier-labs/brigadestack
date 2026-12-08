"""Bounded declaration evidence from one caller-supplied GitHub Actions workflow."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from itertools import islice
from typing import Literal

from .claude_actions_evidence import _repository, _sha, _timestamp

SourceStatus = Literal["complete", "partial", "missing", "denied", "malformed", "unsupported"]
ScanStatus = Literal["complete", "partial", "malformed", "unknown"]
DirectState = Literal["declared", "absent-in-complete-scope", "unknown"]
RefKind = Literal["pinned-sha", "symbolic"]
IndirectKind = Literal["local-action", "remote-action", "reusable-workflow"]
AuthMode = Literal["api-key", "oauth-token", "anthropic-federation", "bedrock", "vertex", "foundry", "unknown"]
IdToken = Literal["write", "none", "unknown"]

MAX_JOBS = 64
MAX_STEPS = 512  # Total across all jobs.
MAX_DECLARATIONS = 32
MAX_TRIGGERS = 32
MAX_MAPPING_KEYS = 128
MAX_REFERENCE_LENGTH = 512
MAX_INPUT_LENGTH = 4096

_ACTION = "anthropics/claude-code-action"
_WORKFLOW_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml")
_ACTION_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
_REF = re.compile(r"[A-Za-z0-9_./+@-]{1,255}")
_DOCKER = re.compile(r"docker://[A-Za-z0-9][A-Za-z0-9_./:@-]*")
_EVENTS = frozenset(
    """
    branch_protection_rule check_run check_suite create delete deployment deployment_status
    discussion discussion_comment fork gollum issue_comment issues label merge_group milestone
    page_build project project_card project_column public pull_request pull_request_review
    pull_request_review_comment pull_request_target push registry_package release repository_dispatch
    schedule status watch workflow_call workflow_dispatch workflow_run
    """.split()
)
_CREDENTIAL_INPUTS = (
    "anthropic_api_key",
    "claude_code_oauth_token",
    "anthropic_federation_rule_id",
    "anthropic_organization_id",
)
_PROVIDER_INPUTS: tuple[tuple[str, AuthMode], ...] = (
    ("use_bedrock", "bedrock"),
    ("use_vertex", "vertex"),
    ("use_foundry", "foundry"),
)
_TRIGGER_INPUTS = ("trigger_phrase", "assignee_trigger", "label_trigger")


@dataclass(frozen=True)
class WorkflowDefinition:
    """Caller-attested identity and observation for one workflow document."""

    repository: str
    path: str
    revision: str
    observed_at: str
    source_status: SourceStatus

    def __post_init__(self) -> None:
        repository = _repository(self.repository)
        revision = _sha(self.revision)
        observed_at = _timestamp(self.observed_at)
        if (
            repository is None
            or revision is None
            or observed_at is None
            or not isinstance(self.path, str)
            or len(self.path) > 255
            or _WORKFLOW_PATH.fullmatch(self.path) is None
            or self.source_status not in ("complete", "partial", "missing", "denied", "malformed", "unsupported")
        ):
            raise ValueError("invalid workflow definition provenance")
        object.__setattr__(self, "repository", repository)
        object.__setattr__(self, "revision", revision)
        object.__setattr__(self, "observed_at", observed_at)


@dataclass(frozen=True)
class ActionDeclaration:
    job_index: int  # One-based position in the supplied jobs mapping.
    step_index: int
    ref_kind: RefKind
    auth_mode: AuthMode
    id_token: IdToken
    trigger_inputs: tuple[str, ...]


@dataclass(frozen=True)
class WorkflowDiscovery:
    definition: WorkflowDefinition
    scan_status: ScanStatus
    direct: DirectState
    triggers: tuple[str, ...]
    declarations: tuple[ActionDeclaration, ...]
    unresolved: tuple[IndirectKind, ...]
    truncated: bool


@dataclass
class _Scan:
    malformed: bool = False
    truncated: bool = False
    unresolved: set[IndirectKind] = field(default_factory=set)

    def mapping(self, value: object) -> Mapping[object, object] | None:
        if not isinstance(value, Mapping):
            self.malformed = True
            return None
        if len(value) > MAX_MAPPING_KEYS:
            self.truncated = True
            return None
        return value


def _triggers(value: object, scan: _Scan) -> tuple[str, ...]:
    events: Iterable[tuple[object, object]]
    if isinstance(value, str):
        events = ((value, None),)
    elif isinstance(value, (list, tuple)):
        scan.truncated |= len(value) > MAX_TRIGGERS
        events = ((event, None) for event in islice(value, MAX_TRIGGERS))
    elif isinstance(value, Mapping):
        scan.truncated |= len(value) > MAX_TRIGGERS
        events = islice(value.items(), MAX_TRIGGERS)
    else:
        scan.malformed = True
        return ()
    result: set[str] = set()
    for event, config in events:
        if not isinstance(event, str) or not event:
            scan.malformed = True
            continue
        if event == "schedule" and isinstance(config, (list, tuple)) and config:
            result.add("schedule")
            continue
        if config is not None and not isinstance(config, Mapping):
            scan.malformed = True
            continue
        result.add(event if len(event) <= 32 and event in _EVENTS else "unknown")
    if not result:
        scan.malformed = True
    return tuple(sorted(result))


def _valid_ref(ref: str) -> bool:
    return (
        _REF.fullmatch(ref) is not None
        and ref != "@"
        and not ref.endswith(".")
        and ".." not in ref
        and "@{" not in ref
        and all(part and not part.startswith(".") and not part.endswith(".lock") for part in ref.split("/"))
    )


def _safe_path(path: str) -> bool:
    return _ACTION_PATH.fullmatch(path) is not None and all(part not in {".", ".."} for part in path.split("/"))


def _reference_kind(value: object, scan: _Scan, *, job: bool = False) -> RefKind | None:
    if not isinstance(value, str):
        scan.malformed = True
        return None
    if len(value) > MAX_REFERENCE_LENGTH:
        scan.truncated = True
        return None
    if value.startswith("./"):
        path = value[2:]
        if job and _WORKFLOW_PATH.fullmatch(path):
            scan.unresolved.add("reusable-workflow")
        elif not job and (not path or _safe_path(path)):
            scan.unresolved.add("local-action")
        else:
            scan.malformed = True
        return None
    if not job and _DOCKER.fullmatch(value):
        return None

    if value.count("@") != 1:
        scan.malformed = True
        return None
    target, ref = value.split("@", 1)
    parts = target.split("/", 2)
    repository = _repository("/".join(parts[:2]))
    if repository is None or not _safe_path(target) or not _valid_ref(ref):
        scan.malformed = True
    elif job:
        if len(parts) == 3 and _WORKFLOW_PATH.fullmatch(parts[2]):
            scan.unresolved.add("reusable-workflow")
        else:
            scan.malformed = True
    elif target.lower() == _ACTION:
        return "pinned-sha" if _sha(ref) is not None else "symbolic"
    else:
        scan.unresolved.add("remote-action")
    return None


def _declared_input(value: object, scan: _Scan) -> bool | None:
    if not isinstance(value, str):
        return None
    if len(value) > MAX_INPUT_LENGTH:
        scan.truncated = True
        return None
    return bool(value.strip())


def _auth_mode(inputs: Mapping[object, object] | None, scan: _Scan) -> AuthMode:
    if inputs is None:
        return "unknown"
    declared: set[str] = set()
    for key in _CREDENTIAL_INPUTS:
        present = _declared_input(inputs.get(key, ""), scan)
        if present is None:
            return "unknown"
        if present:
            declared.add(key)

    modes: list[AuthMode] = []
    if "anthropic_api_key" in declared:
        modes.append("api-key")
    if "claude_code_oauth_token" in declared:
        modes.append("oauth-token")
    federation = declared.intersection({"anthropic_federation_rule_id", "anthropic_organization_id"})
    if len(federation) == 1:
        return "unknown"
    if federation:
        modes.append("anthropic-federation")

    for key, mode in _PROVIDER_INPUTS:
        value = inputs.get(key, False)
        if isinstance(value, str) and len(value) > MAX_INPUT_LENGTH:
            scan.truncated = True
            return "unknown"
        if value is True or value == "true":
            modes.append(mode)
        elif value is not False and value != "false":
            return "unknown"
    return modes[0] if len(modes) == 1 else "unknown"


def _id_token(value: object, scan: _Scan) -> IdToken:
    if isinstance(value, Mapping):
        permissions = scan.mapping(value)
        if permissions is None:
            return "unknown"
        explicit = permissions.get("id-token", "none")
        if explicit == "write":
            return "write"
        if explicit == "none":
            return "none"
    elif value == "write-all":
        return "write"
    elif value == "read-all":
        return "none"
    return "unknown"


def _scan_jobs(jobs: Mapping[object, object], permissions: object, scan: _Scan) -> tuple[ActionDeclaration, ...]:
    declarations: list[ActionDeclaration] = []
    steps_left = MAX_STEPS
    scan.malformed |= not jobs
    scan.truncated |= len(jobs) > MAX_JOBS
    for job_index, (key, raw_job) in enumerate(islice(jobs.items(), MAX_JOBS), start=1):
        if not isinstance(key, str) or not key:
            scan.malformed = True
            continue
        job = scan.mapping(raw_job)
        if job is None:
            continue
        if "uses" in job:
            if "steps" in job:
                scan.malformed = True
            else:
                _reference_kind(job["uses"], scan, job=True)
            continue
        steps = job.get("steps")
        if not isinstance(steps, (list, tuple)) or not steps:
            scan.malformed = True
            continue
        count = min(len(steps), steps_left)
        scan.truncated |= count < len(steps)
        steps_left -= count
        for step_index, raw_step in enumerate(islice(steps, count), start=1):
            step = scan.mapping(raw_step)
            if step is None:
                continue
            if ("uses" in step) == ("run" in step):
                scan.malformed = True
                continue
            if "uses" not in step:
                run = step.get("run")
                if not isinstance(run, str) or not run:
                    scan.malformed = True
                continue
            ref_kind = _reference_kind(step["uses"], scan)
            if ref_kind is None:
                continue
            if len(declarations) == MAX_DECLARATIONS:
                scan.truncated = True
                continue
            inputs = scan.mapping(step.get("with", {}))
            mode = _auth_mode(inputs, scan)
            id_token = _id_token(job.get("permissions", permissions), scan)
            trigger_inputs = (
                tuple(key for key in _TRIGGER_INPUTS if _declared_input(inputs.get(key), scan))
                if inputs is not None
                else ()
            )
            declarations.append(ActionDeclaration(job_index, step_index, ref_kind, mode, id_token, trigger_inputs))
    return tuple(declarations)


def classify_workflow(document: object, *, definition: WorkflowDefinition) -> WorkflowDiscovery:
    """Classify parsed structure without resolving references or establishing run applicability."""
    if definition.source_status not in ("complete", "partial"):
        return WorkflowDiscovery(definition, "unknown", "unknown", (), (), (), False)

    scan = _Scan()
    root = scan.mapping(document)
    triggers: tuple[str, ...] = ()
    declarations: tuple[ActionDeclaration, ...] = ()
    if root is not None:
        triggers = _triggers(root.get("on"), scan)
        jobs = root.get("jobs")
        if isinstance(jobs, Mapping):
            declarations = _scan_jobs(jobs, root.get("permissions"), scan)
        else:
            scan.malformed = True

    status: ScanStatus = "complete"
    if scan.malformed:
        status = "malformed"
    elif scan.truncated or scan.unresolved or definition.source_status == "partial":
        status = "partial"

    direct: DirectState = "unknown"
    if declarations:
        direct = "declared"
    elif status == "complete":
        direct = "absent-in-complete-scope"
    return WorkflowDiscovery(
        definition, status, direct, triggers, declarations, tuple(sorted(scan.unresolved)), scan.truncated
    )
