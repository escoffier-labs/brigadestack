"""Synthetic parsed workflow documents for the declaration classifier."""

from __future__ import annotations

from dataclasses import asdict, replace

import pytest

from brigade import claude_actions_workflow_discovery as discovery

ACTION = "anthropics/claude-code-action"
DEFINITION = discovery.WorkflowDefinition(
    repository="example/automation",
    path=".github/workflows/alternate.yaml",
    revision="B" * 40,
    observed_at="2026-01-01T01:00:00+01:00",
    source_status="complete",
)


def workflow(*steps: object, on: object = "issue_comment") -> dict[str, object]:
    return {"on": on, "jobs": {"renamed": {"steps": list(steps)}}}


@pytest.mark.parametrize(
    ("ref", "kind"),
    [("a" * 40, "pinned-sha"), ("v1", "symbolic"), ("refs/heads/next", "symbolic"), ("abc1234", "symbolic")],
)
def test_discovery_retains_caller_definition_and_detects_renamed_step(ref: str, kind: str) -> None:
    report = discovery.classify_workflow(
        workflow({"name": "Renamed step", "uses": f"{ACTION.upper()}@{ref}"}), definition=DEFINITION
    )

    assert report.definition == DEFINITION
    assert report.definition.revision == "b" * 40
    assert report.definition.observed_at == "2026-01-01T00:00:00Z"
    assert report.scan_status == "complete"
    assert report.direct == "declared"
    assert report.triggers == ("issue_comment",)
    assert report.declarations[0].ref_kind == kind
    assert report.declarations[0].auth_mode == "unknown"


def test_text_and_other_nested_keys_do_not_count() -> None:
    reference = f"{ACTION}@v1"
    report = discovery.classify_workflow(
        workflow({"name": reference, "comment": reference, "run": f"mention {reference}", "env": {"uses": reference}}),
        definition=DEFINITION,
    )

    assert report.direct == "absent-in-complete-scope"
    assert report.declarations == ()


@pytest.mark.parametrize(
    ("document", "kind"),
    [
        (workflow({"uses": "./local-action"}), "local-action"),
        (workflow({"uses": "example/wrapper@v1"}), "remote-action"),
        (workflow({"uses": f"{ACTION}/base-action@v1"}), "remote-action"),
        (workflow({"uses": f"{ACTION}-wrapper@v1"}), "remote-action"),
        (
            {"on": "push", "jobs": {"call": {"uses": "example/private/.github/workflows/hidden.yml@main"}}},
            "reusable-workflow",
        ),
        ({"on": "push", "jobs": {"call": {"uses": "./.github/workflows/local.yml"}}}, "reusable-workflow"),
    ],
)
def test_indirect_references_preserve_uncertainty(document: dict[str, object], kind: str) -> None:
    report = discovery.classify_workflow(document, definition=DEFINITION)
    assert report.scan_status == "partial"
    assert report.direct == "unknown"
    assert report.unresolved == (kind,)
    assert report.declarations == ()


@pytest.mark.parametrize(
    "document",
    [
        None,
        {"on": "push", "jobs": []},
        {"on": "push", "jobs": {"wrong": {"steps": {"uses": f"{ACTION}@v1"}}}},
        {"on": "push", "jobs": {"wrong": {"uses": f"{ACTION}@v1"}}},
        workflow({"uses": ACTION}),
        workflow({"uses": ACTION + "@${{ inputs.ref }}"}),
        workflow({"uses": ACTION + "@refs//main"}),
        workflow({"uses": ACTION + "@v1@extra"}),
        {"on": "push", "jobs": {"call": {"uses": "example/other/.github/workflows/child.yml@main@extra"}}},
        workflow({"uses": ACTION + "@v1", "run": "example"}),
        workflow({"with": {"uses": ACTION + "@v1"}}),
    ],
)
def test_malformed_scan_cannot_authorize_absence(document: object) -> None:
    report = discovery.classify_workflow(document, definition=DEFINITION)
    assert report.scan_status == "malformed"
    assert report.direct == "unknown"
    assert report.declarations == ()


@pytest.mark.parametrize("state", ["missing", "denied", "malformed", "unsupported", "partial"])
def test_source_status_is_distinct(state: discovery.SourceStatus) -> None:
    report = discovery.classify_workflow(
        workflow({"run": "example"}), definition=replace(DEFINITION, source_status=state)
    )
    assert report.definition.source_status == state
    assert report.scan_status == ("partial" if state == "partial" else "unknown")
    assert report.direct == "unknown"


def test_partial_scan_can_retain_a_direct_declaration() -> None:
    report = discovery.classify_workflow(
        workflow({"uses": f"{ACTION}@v1"}), definition=replace(DEFINITION, source_status="partial")
    )
    assert report.direct == "declared"
    assert report.scan_status == "partial"


@pytest.mark.parametrize(
    ("inputs", "expected"),
    [
        ({"anthropic_api_key": "${{ secrets.SYNTHETIC_VALUE }}"}, "api-key"),
        ({"claude_code_oauth_token": "synthetic-value"}, "oauth-token"),
        (
            {"anthropic_federation_rule_id": "synthetic-value", "anthropic_organization_id": "synthetic-value"},
            "anthropic-federation",
        ),
        ({"anthropic_federation_rule_id": "synthetic-value"}, "unknown"),
        ({"use_bedrock": True}, "bedrock"),
        ({"use_vertex": "true"}, "vertex"),
        ({"use_foundry": "true"}, "foundry"),
        ({"use_bedrock": "${{ inputs.enabled }}"}, "unknown"),
        ({"use_bedrock": "false", "anthropic_api_key": "synthetic-value"}, "api-key"),
        ({"use_bedrock": True, "use_vertex": True}, "unknown"),
        ({"anthropic_api_key": "synthetic-value", "claude_code_oauth_token": "synthetic-value"}, "unknown"),
        ({"github_token": "synthetic-value", "anthropic_api_key": " "}, "unknown"),
        ({"ANTHROPIC_API_KEY": "synthetic-value"}, "unknown"),
        ({"anthropic_api_key": {"value": "synthetic-value"}}, "unknown"),
    ],
)
def test_auth_modes_are_based_on_supported_inputs_and_redacted(inputs: dict[str, object], expected: str) -> None:
    report = discovery.classify_workflow(
        workflow(
            {
                "name": "synthetic-step-name",
                "uses": f"{ACTION}@synthetic-ref",
                "with": inputs,
                "env": {"CLAUDE_CODE_OAUTH_TOKEN": "synthetic-env-value"},
            },
            on={"issue_comment": {"types": ["synthetic-filter"]}, "synthetic-event": None},
        ),
        definition=DEFINITION,
    )

    assert report.declarations[0].auth_mode == expected
    assert report.triggers == ("issue_comment", "unknown")
    output = repr(asdict(report))
    assert "synthetic" not in output
    assert "secrets." not in output


def test_job_permission_overrides_workflow_oidc_declaration() -> None:
    step = {"uses": f"{ACTION}@v1"}
    report = discovery.classify_workflow(
        {
            "on": ["push", "workflow_dispatch"],
            "permissions": {"id-token": "write", "synthetic-permission": "synthetic-value"},
            "jobs": {
                "implicit": {"steps": [step]},
                "override": {"permissions": {"contents": "read"}, "steps": [step]},
            },
        },
        definition=DEFINITION,
    )
    assert report.triggers == ("push", "workflow_dispatch")
    assert [row.id_token for row in report.declarations] == ["write", "none"]
    assert "synthetic" not in repr(asdict(report))


def test_trigger_projection_keeps_event_and_supported_input_names_only() -> None:
    report = discovery.classify_workflow(
        workflow(
            {"uses": f"{ACTION}@v1", "with": {"trigger_phrase": "synthetic-phrase", "label_trigger": " "}},
            on={"schedule": [{"cron": "17 2 * * *"}], "pull_request_target": {}},
        ),
        definition=DEFINITION,
    )
    assert report.scan_status == "complete"
    assert report.triggers == ("pull_request_target", "schedule")
    assert report.declarations[0].trigger_inputs == ("trigger_phrase",)
    assert "synthetic-phrase" not in repr(asdict(report))
    assert "17 2 * * *" not in repr(asdict(report))


def test_direct_and_unresolved_indirect_evidence_can_coexist() -> None:
    report = discovery.classify_workflow(
        workflow({"uses": "./"}, {"uses": f"{ACTION}@v1"}, {"uses": "example/composite@v2"}),
        definition=DEFINITION,
    )
    assert report.direct == "declared"
    assert report.scan_status == "partial"
    assert report.unresolved == ("local-action", "remote-action")
    assert report.declarations[0].step_index == 2


def test_inspection_caps_cannot_turn_an_unseen_match_into_absence() -> None:
    document = workflow(*([{"run": "example"}] * discovery.MAX_STEPS), {"uses": f"{ACTION}@v1"})
    report = discovery.classify_workflow(document, definition=DEFINITION)
    assert report.truncated
    assert report.scan_status == "partial"
    assert report.direct == "unknown"


def test_job_and_trigger_caps_preserve_incomplete_scope() -> None:
    jobs = {f"job{index}": {"steps": [{"run": "example"}]} for index in range(discovery.MAX_JOBS)}
    jobs["last"] = {"steps": [{"uses": f"{ACTION}@v1"}]}
    report = discovery.classify_workflow({"on": "push", "jobs": jobs}, definition=DEFINITION)
    assert report.truncated and report.direct == "unknown"
    assert report.scan_status == "partial"

    report = discovery.classify_workflow(
        workflow({"run": "example"}, on=["push"] * discovery.MAX_TRIGGERS + ["pull_request"]), definition=DEFINITION
    )
    assert report.truncated and report.direct == "unknown"
    assert report.triggers == ("push",)


def test_declaration_cap_preserves_seen_matches() -> None:
    document = workflow(*([{"uses": f"{ACTION}@v1"}] * (discovery.MAX_DECLARATIONS + 1)))
    report = discovery.classify_workflow(document, definition=DEFINITION)
    assert report.truncated
    assert report.scan_status == "partial"
    assert report.direct == "declared"
    assert len(report.declarations) == discovery.MAX_DECLARATIONS


def test_large_relevant_mapping_marks_scan_partial() -> None:
    step = {f"key{index}": "example" for index in range(discovery.MAX_MAPPING_KEYS)}
    step["uses"] = f"{ACTION}@v1"
    report = discovery.classify_workflow(workflow(step), definition=DEFINITION)
    assert report.truncated
    assert report.scan_status == "partial"
    assert report.direct == "unknown"


@pytest.mark.parametrize(
    "changes",
    [
        {"repository": "not-a-repository"},
        {"path": ".github/workflows/../alternate.yaml"},
        {"revision": "main"},
        {"observed_at": "2026-01-01"},
        {"source_status": "unrecognized"},
    ],
)
def test_invalid_provenance_is_rejected_without_echo(changes: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="^invalid workflow definition provenance$"):
        replace(DEFINITION, **changes)
