"""Keys for applications that an orchestrator wires to the service.

OpsTend makes one key per application through two adapter actions: it runs the
action's command with the client's name as the last argument and reads the key from the
first line of the output (`client-key-add`), and switches it off again with the same name
(`client-key-revoke`). These tests run those commands through the real command line and
the real application.
"""

from __future__ import annotations

import hmac
import json
import logging
from pathlib import Path
from typing import Any

import pytest
import yaml

from advisories import keys as keys_module
from advisories.cli import _parser, main
from advisories.keys import KeyStore, digest_of
from conftest import Api

ADAPTER = Path(__file__).parent.parent / "integration" / "opstend" / "adapter.yaml"
REPORT = {"packages": [{"ecosystem": "PyPI", "name": "jinja2", "version": "3.0.0"}]}


def action(identifier: str) -> list[str]:
    """The command of an adapter action, without the program name."""
    actions = {a["id"]: a for a in yaml.safe_load(ADAPTER.read_text("utf-8"))["actions"]}
    command: list[str] = actions[identifier]["command"]
    assert command[0] == "advisories"
    return command[1:]


def run(capsys: pytest.CaptureFixture[str], api: Api, *arguments: str) -> tuple[int, str, str]:
    code = main(["--data-dir", str(api.config.data_dir), *arguments])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def add_client(capsys: pytest.CaptureFixture[str], api: Api, name: str) -> str:
    """What OpsTend does: the action's command, then the name; the key is the first line."""
    code, out, _ = run(capsys, api, *action("client-key-add"), name)
    assert code == 0
    return out.splitlines()[0]


def revoke_client(capsys: pytest.CaptureFixture[str], api: Api, name: str) -> int:
    return run(capsys, api, *action("client-key-revoke"), name)[0]


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# -- add ----------------------------------------------------------------------------------


def test_add_prints_only_the_key_on_the_first_line(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    code, out, err = run(capsys, api, *action("client-key-add"), "app-1")
    assert code == 0
    assert out.count("\n") == 1
    token = out.splitlines()[0]
    assert token.startswith("adv_")
    assert token not in err
    found = api.keys.authenticate(token)
    assert found is not None
    assert (found.name, found.scope, found.is_admin) == ("app-1", "read", False)


def test_a_name_after_the_separator_is_never_an_option(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    before = [key.name for key in api.keys.list()]
    for name in ("--scope=admin", "-h", "--force", "-x"):
        code, out, _ = run(capsys, api, *action("client-key-add"), name)
        assert code == 2
        assert out == ""
    assert [key.name for key in api.keys.list()] == before
    # on revoke it is a name like any other, one that no key has: nothing happens
    assert run(capsys, api, *action("client-key-revoke"), "--force")[0] == 0
    assert api.keys.authenticate(api.admin_key) is not None


def test_a_second_add_for_one_name_gives_no_second_key(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    first = add_client(capsys, api, "app-1")
    code, out, err = run(capsys, api, *action("client-key-add"), "app-1")
    assert code == 2
    assert out == ""
    assert first not in err
    assert api.keys.authenticate(first) is not None


# -- use and scope ------------------------------------------------------------------------


def test_a_client_key_reads_and_cannot_write_or_administer(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    headers = bearer(add_client(capsys, api, "app-1"))
    assert api.client.get("/v1/status", headers=headers).status_code == 200
    assert api.client.post("/v1/report", headers=headers, json=REPORT).status_code == 200
    query = {"package": {"ecosystem": "PyPI", "name": "jinja2"}, "version": "3.0.0"}
    assert api.client.post("/v1/query", headers=headers, json=query).status_code == 200
    # the one endpoint that changes anything needs the admin scope
    for body in (None, {"full": True}):
        refused = api.client.post("/v1/refresh", headers=headers, json=body)
        assert refused.status_code == 403
        assert refused.json()["error"]["code"] == "forbidden"
    assert api.refresher.calls == []
    # and it sees nothing an admin key sees in addition
    shown = api.client.get("/v1/status", headers=headers).json()
    assert "keys" not in shown
    assert "data_hosts" not in shown


def test_no_endpoint_lets_a_read_key_change_keys(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    headers = bearer(add_client(capsys, api, "app-1"))
    before = [(key.name, key.scope, key.revoked) for key in api.keys.list()]
    for method, path in (("POST", "/v1/keys"), ("PUT", "/v1/keys/x"), ("DELETE", "/v1/keys/x")):
        response = api.client.request(method, path, headers=headers, json={"name": "x"})
        assert response.status_code in (404, 405)
    assert [(key.name, key.scope, key.revoked) for key in api.keys.list()] == before


# -- revoke -------------------------------------------------------------------------------


def test_revoking_takes_effect_on_the_next_request_without_a_restart(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    headers = bearer(add_client(capsys, api, "app-1"))
    assert api.client.get("/v1/status", headers=headers).status_code == 200
    # the command line has its own handle on the file, as another process has
    assert revoke_client(capsys, api, "app-1") == 0
    assert api.client.get("/v1/status", headers=headers).status_code == 401
    assert api.client.post("/v1/report", headers=headers, json=REPORT).status_code == 401


def test_a_key_added_while_the_service_runs_works_at_once(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    token = add_client(capsys, api, "late")
    assert api.client.get("/v1/status", headers=bearer(token)).status_code == 200


def test_two_clients_are_independent(capsys: pytest.CaptureFixture[str], api: Api) -> None:
    one, two = add_client(capsys, api, "app-1"), add_client(capsys, api, "app-2")
    assert one != two
    assert revoke_client(capsys, api, "app-1") == 0
    assert api.client.get("/v1/status", headers=bearer(one)).status_code == 401
    assert api.client.get("/v1/status", headers=bearer(two)).status_code == 200
    assert api.client.get("/v1/status", headers=api.read).status_code == 200
    assert api.client.get("/v1/status", headers=api.admin).status_code == 200
    active = {key.name: key.revoked is None for key in api.keys.list()}
    assert (active["app-1"], active["app-2"]) == (False, True)


def test_revoking_again_or_a_key_that_is_not_there_is_not_an_error(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    # OpsTend asks again until the service answers; a repeat must not look like a failure.
    token = add_client(capsys, api, "app-1")
    assert revoke_client(capsys, api, "app-1") == 0
    assert revoke_client(capsys, api, "app-1") == 0
    assert revoke_client(capsys, api, "never-made") == 0
    assert api.keys.authenticate(token) is None


def test_the_plain_revoke_still_reports_both_cases(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    add_client(capsys, api, "app-1")
    assert run(capsys, api, "key", "revoke", "app-1")[0] == 0
    code, _, err = run(capsys, api, "key", "revoke", "app-1")
    assert (code, "revoked already" in err) == (2, True)
    code, _, err = run(capsys, api, "key", "revoke", "nobody")
    assert (code, "no key named" in err) == (2, True)


def test_the_client_action_cannot_switch_off_a_key_of_another_scope(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    # A name that is not a client's (an operator's key, the initial key) is refused, also
    # where it is not the last admin key, and also though "not there" is tolerated.
    spare = api.keys.add("spare-admin", "admin")
    for name in ("operator", "spare-admin"):
        code, _, err = run(capsys, api, *action("client-key-revoke"), name)
        assert code == 2
        assert "admin" in err
    assert api.client.get("/v1/status", headers=bearer(spare)).status_code == 200
    assert api.client.get("/v1/status", headers=api.admin).status_code == 200


# -- list ---------------------------------------------------------------------------------


def test_list_shows_names_and_state_and_no_key(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    one, two = add_client(capsys, api, "app-1"), add_client(capsys, api, "app-2")
    revoke_client(capsys, api, "app-1")
    code, out, err = run(capsys, api, "key", "list")
    assert code == 0
    rows = {line.split()[0]: line.split() for line in out.splitlines()[1:]}
    assert {"app-1", "app-2"} <= set(rows)
    assert "revoked" in rows["app-1"]
    assert (rows["app-2"][1], rows["app-2"][-1]) == ("read", "active")
    for secret in (one, two, digest_of(one), digest_of(two), one[4:], two[4:]):
        assert secret not in out + err


# -- what a refused key learns --------------------------------------------------------------


def test_revoked_unknown_and_malformed_keys_get_the_same_401(
    capsys: pytest.CaptureFixture[str], api: Api
) -> None:
    revoked = add_client(capsys, api, "app-1")
    revoke_client(capsys, api, "app-1")
    live = add_client(capsys, api, "app-2")
    unknown = "adv_" + "A" * 43
    answers = []
    for headers in (
        bearer(revoked),
        bearer(unknown),
        bearer(live[:-1]),
        bearer(live.upper()),
        bearer(""),
        {"Authorization": f"Basic {live}"},
        {"X-Api-Key": live},
        {},
    ):
        response = api.client.get("/v1/status", headers=headers)
        shown = {k: v for k, v in response.headers.items() if k not in ("content-length", "date")}
        answers.append((response.status_code, response.json(), shown))
    assert all(answer == answers[0] for answer in answers)
    assert answers[0][0] == 401
    assert answers[0][2]["www-authenticate"] == "Bearer"
    text = json.dumps(answers)
    for secret in (revoked, live, unknown, "app-1", "app-2", digest_of(revoked)):
        assert secret not in text


def test_every_active_key_is_compared_in_constant_time(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = KeyStore(tmp_path / "keys.db")
    try:
        first = store.add("a")
        for name in ("b", "c", "d"):
            store.add(name)
        store.add("gone")
        store.revoke("gone")
        calls: list[tuple[Any, Any]] = []
        real = hmac.compare_digest

        def spy(a: Any, b: Any) -> bool:
            calls.append((a, b))
            return real(a, b)

        monkeypatch.setattr(hmac, "compare_digest", spy)
        assert store.authenticate(first) is not None
        # whichever row matches, every active key is compared: no early exit
        assert len(calls) == 4
        calls.clear()
        assert store.authenticate("adv_nothing") is None
        assert len(calls) == 4
        # only digests of one length are compared, never the keys themselves
        assert {len(a) for a, _ in calls} == {64}
        assert all("adv_" not in str(a) + str(b) for a, b in calls)
    finally:
        store.close()


# -- logs and error text --------------------------------------------------------------------


def test_no_key_in_logs_or_error_text(
    capsys: pytest.CaptureFixture[str], api: Api, caplog: pytest.LogCaptureFixture
) -> None:
    stray = "adv_" + "B" * 43
    errors: list[str] = []
    with caplog.at_level(logging.DEBUG):
        token = add_client(capsys, api, "app-1")
        errors.append(run(capsys, api, *action("client-key-add"), "app-1")[2])
        for headers in (bearer(token), bearer(stray), bearer(token + "x")):
            api.client.get("/v1/status", headers=headers)
            api.client.post("/v1/report", headers=headers, json=REPORT)
            api.client.post("/v1/refresh", headers=headers)
        api.client.post("/v1/report", headers=bearer(token), content=b"not json")
        revoke_client(capsys, api, "app-1")
        api.client.get("/v1/status", headers=bearer(token))
        errors.append(run(capsys, api, *action("client-key-revoke"), "operator")[2])
    logged = json.dumps([record.__dict__ for record in caplog.records], default=str)
    logged += "\n".join(record.getMessage() for record in caplog.records)
    for secret in (token, stray):
        for text in (logged, *errors):
            assert secret not in text
            assert digest_of(secret) not in text
    # the request log names the key, never the key itself
    assert "app-1" in logged


def test_error_text_of_the_key_store_has_no_key(tmp_path: Path) -> None:
    store = KeyStore(tmp_path / "keys.db")
    try:
        token = store.add("app-1")
        messages = []
        for call in (
            lambda: store.add("app-1"),
            lambda: store.add("app-2", "root"),
            lambda: store.revoke("nobody"),
            lambda: store.revoke("app-1", scope="admin"),
            lambda: store.ensure_initial(token[:10]),
        ):
            with pytest.raises(keys_module.KeyError_) as raised:
                call()
            messages.append(str(raised.value))
        assert all(token not in m and digest_of(token) not in m for m in messages)
    finally:
        store.close()


def test_the_key_is_stored_only_as_a_hash(capsys: pytest.CaptureFixture[str], api: Api) -> None:
    token = add_client(capsys, api, "app-1")
    stored = api.config.keys_path.read_bytes()
    assert token.encode() not in stored
    assert token[4:].encode() not in stored
    assert digest_of(token).encode() in stored


# -- the adapter ----------------------------------------------------------------------------


def test_the_adapter_actions_are_commands_of_the_service() -> None:
    document = yaml.safe_load(ADAPTER.read_text("utf-8"))
    by_id = {a["id"]: a for a in document["actions"]}
    parser = _parser()
    add = parser.parse_args([*action("client-key-add"), "app-1"])
    assert (add.command, add.key_command, add.name, add.scope) == ("key", "add", "app-1", "read")
    revoke = parser.parse_args([*action("client-key-revoke"), "app-1"])
    assert (revoke.key_command, revoke.name, revoke.scope, revoke.if_exists) == (
        "revoke", "app-1", "read", True,
    )  # fmt: skip
    assert revoke.force is False
    for identifier in ("client-key-add", "client-key-revoke"):
        entry = by_id[identifier]
        assert entry["service"] == "server"
        assert entry["command"][-1] == "--"  # the name that OpsTend appends is never an option
        assert len(entry["label"]) <= 80
        assert len(entry["help"]) <= 300
