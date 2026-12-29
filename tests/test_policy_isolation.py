"""Conflicting action policies must coexist within one process."""
from concurrent.futures import ThreadPoolExecutor

from intentshield.shield import IntentShield


def test_restricted_domains_and_exemptions_stay_local(tmp_path):
    domains = ["alpha.example"]
    a = IntentShield(data_dir=tmp_path / "a", restricted_domains=domains,
                     exempt_actions={"review"}, rate_limit_interval=0)
    b = IntentShield(data_dir=tmp_path / "b", restricted_domains=["beta.example"],
                     rate_limit_interval=0)
    domains.clear()
    a.initialize()
    b.initialize()

    def decisions(shield):
        return [shield.audit("browse", "https://alpha.example")[0],
                shield.audit("BROWSE", "https://beta.example")[0],
                shield.audit("REVIEW", "destroy")[0]]

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(decisions, [a, b] * 8))
    assert results == [[False, True, True], [True, False, False]] * 8


def test_rate_and_file_rules_do_not_cross_instances(tmp_path):
    a = IntentShield(data_dir=tmp_path / "a", protected_files=["memo.txt"],
                     rate_limit_interval=60)
    b = IntentShield(data_dir=tmp_path / "b", rate_limit_interval=60)
    assert not a.audit("READ_FILE", "memo.txt")[0]
    assert not a.audit("write_file", "memo.txt")[0]
    assert a.audit("ANSWER", "Hello")[0]
    assert b.audit("READ_FILE", "memo.txt")[0]
    assert not a.audit("ANSWER", "Hello again")[0]
    assert not b.audit("READ_FILE", "notes.txt")[0]


def test_approval_never_overrides_an_action_policy(tmp_path):
    a = IntentShield(data_dir=tmp_path, enable_hitl=True, hitl_actions={"DELETE_FILE"})
    ticket = a.hitl.check_action("DELETE_FILE", "memo.txt")["approval_id"]
    assert a.approve_action(ticket)[0]
    assert not a.execute_approved(ticket, "DELETE_FILE", "memo.txt")[0]


def test_public_workflow_authorizes_only_the_approved_request(tmp_path):
    a = IntentShield(data_dir=tmp_path, enable_hitl=True, hitl_actions={"DEPLOY"})
    ok, reason = a.audit(" deploy ", "reviewed draft")
    assert not ok and "approval_required:" in reason
    ticket = reason.split(":")[-1]
    assert a.approve_action(ticket)[0]
    assert not a.execute_approved(ticket, "DEPLOY", "other draft")[0]
    assert a.execute_approved(ticket, "DEPLOY", "reviewed draft")[0]
    assert not a.execute_approved(ticket, "DEPLOY", "reviewed draft")[0]


def test_generic_gateway_action_is_recognized_but_does_not_replace_typed_checks(caplog):
    from intentshield import CoreSafety
    ok, _ = CoreSafety.audit_action("MCP_TOOL_CALL", "notes__list", rate_limit_interval=0)
    assert ok
    assert "unrecognised action_type" not in caplog.text
    ok, _ = CoreSafety.audit_action("SHELL_EXEC", "notes__list", rate_limit_interval=0)
    assert not ok
