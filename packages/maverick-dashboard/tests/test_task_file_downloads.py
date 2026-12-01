"""A file a task saved is a working download on the task's page.

Seen live: asked for totals.csv, the agent wrote it and linked
``sandbox:/…/totals.csv``; the page showed "Download totals.csv" as plain
text and nothing could serve the file.
"""
from __future__ import annotations

from hashlib import sha256
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

BODY = "region,total\nNorth,100\nSouth,200\nEast,300\n"


@pytest.fixture
def env(monkeypatch, tmp_path):
    from maverick import world_model
    from maverick.tools.fs import write_file
    from maverick_dashboard import app as dash_app

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MAVERICK_HOME", str(tmp_path))
    monkeypatch.delenv("MAVERICK_DASHBOARD_TOKEN", raising=False)
    monkeypatch.setattr(world_model, "DEFAULT_DB", tmp_path / "world.db")
    dash_app._world_cache.clear()
    world = world_model.WorldModel(world_model.DEFAULT_DB)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    gid = world.create_goal("Make totals.csv", "")
    write_file(SimpleNamespace(workdir=workspace), goal_id=gid, world=world).fn(
        {"path": "totals.csv", "content": BODY})
    world.set_goal_status(gid, "done", result=(
        f"The file is ready: [Download totals.csv](sandbox:{workspace.resolve()}/totals.csv)\n\n"
        "See also [the guide](https://example.com/guide)."))
    client = TestClient(dash_app.app, base_url="http://127.0.0.1", headers={"Origin": "http://127.0.0.1"})
    yield client, world, gid, workspace
    world.close()


def test_the_page_lists_the_file_and_the_answer_links_to_it(env):
    from maverick.task_files import files_for

    client, world, gid, _workspace = env
    url = f"/chat/goal/{gid}/task-files/1?revision={files_for(world, gid)[0].revision}"
    page = client.get(f"/chat/goal/{gid}").text
    assert 'id="task-files"' in page and "Files from this task" in page
    assert f'href="{url}"' in page
    assert f"({url})" in page        # the answer's own link
    assert "(https://example.com/guide)" in page             # other links untouched
    assert "sandbox:" not in page.split('id="saved-answer-source"')[0]
    assert page.index('id="task-files"') < page.index('id="result"')
    assert "Export answer as Word" in page and "Export answer as Markdown" in page
    panel = client.get(f"/chat/goal/{gid}/answer-panel").text
    assert f'href="{url}"' in panel


def test_post_completion_attachment_link_precedes_generated_files(env):
    from maverick.tools.fs import write_file

    client, world, _old_goal, workspace = env
    goal_id = world.create_goal("Reconcile the workbook", "")
    source = workspace / "source.csv"
    source.write_bytes(b"source file\n")
    source_id = world.add_attachment(goal_id, source.name, "text/csv", source.stat().st_size,
                                     sha256(source.read_bytes()).hexdigest(), str(source))
    write_file(SimpleNamespace(workdir=workspace), goal_id=goal_id, world=world).fn(
        {"path": "draft.csv", "content": BODY})
    world.set_goal_status(goal_id, "done", result="Draft complete.")
    corrected = workspace / "corrected.csv"
    corrected.write_bytes(BODY.encode())
    corrected_id = world.add_attachment(goal_id, corrected.name, "text/csv", corrected.stat().st_size,
                                        sha256(corrected.read_bytes()).hexdigest(), str(corrected))
    attachment_prefix = f"/api/v1/goals/{goal_id}/attachments/"
    corrected_href = f"{attachment_prefix}{corrected_id}/download"
    pinned_href = f"{corrected_href}?revision={sha256(BODY.encode()).hexdigest()}"
    text = (
        f"[Draft](sandbox:{workspace.resolve()}/draft.csv)\n\n"
        f"[Source]({attachment_prefix}{source_id}/download)\n\n[Corrected workbook]({corrected_href})"
    )
    goal = world.get_goal(goal_id)
    payload = {"text": text, "expected_updated_at": goal.updated_at, "operation_id": "select-corrected-revision"}
    refused = client.post(f"/api/v1/goals/{goal_id}/deliverable/edit",
                          json={**payload, "final_attachment_id": source_id})
    assert refused.status_code == 409
    applied = client.post(f"/api/v1/goals/{goal_id}/deliverable/edit",
                          json={**payload, "final_attachment_id": corrected_id})
    assert applied.status_code == 200, applied.text
    panel = client.get(f"/chat/goal/{goal_id}/answer-panel").text
    files = panel.split('id="task-files"', 1)[1].split("</section>", 1)[0]
    assert f'href="{pinned_href}"' in files
    assert "Final file" in files
    assert files.index("corrected.csv") < files.index("draft.csv")
    assert "source.csv" not in files
    assert client.get(pinned_href).content == BODY.encode()
    corrected.write_text("Updated bytes from a different revision")
    assert client.get(pinned_href).status_code == 409


def test_link_order_does_not_designate_an_undesignated_file(env):
    from maverick.task_files import record
    from maverick_dashboard.task_files_view import context

    _client, world, _gid, workspace = env
    goal_id = world.create_goal("Give me two files", "")
    for name in ("draft.csv", "new.csv"):
        path = workspace / name
        path.write_text(name)
        assert record(world, goal_id, workspace, path)
    world.set_goal_status(goal_id, "done", result="[New version](sandbox:/workspace/new.csv)")
    files = context(world, world.get_goal(goal_id))
    assert not files["task_files_primary_href"]
    assert [row["name"] for row in files["task_files"]] == ["draft.csv", "new.csv"]


def test_a_post_completion_rerecord_cannot_retarget_a_saved_download(env):
    from maverick.task_files import files_for, record

    client, world, gid, workspace = env
    revision = files_for(world, gid)[0].revision
    url = f"/chat/goal/{gid}/task-files/1?revision={revision}"
    assert client.get(url).content == BODY.encode()
    path = workspace / "totals.csv"
    path.write_text("New version")
    assert record(world, gid, workspace, path, delivered=True)
    for old_href in (url, f"/chat/goal/{gid}/task-files/1"):
        assert client.get(old_href).status_code == 409
    path.write_text(BODY)
    assert client.get(url).content == BODY.encode()


def test_the_download_serves_the_saved_bytes_as_an_attachment(env):
    client, _world, gid, _workspace = env
    response = client.get(f"/chat/goal/{gid}/task-files/1")
    assert response.status_code == 200 and response.content == BODY.encode()
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.headers["content-disposition"].startswith('attachment; filename="totals.csv"')
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert client.get(f"/chat/goal/{gid}/task-files/2").status_code == 409


def test_a_file_changed_since_is_refused_with_the_reason(env):
    client, _world, gid, workspace = env
    (workspace / "totals.csv").write_text("North,999\n")
    response = client.get(f"/chat/goal/{gid}/task-files/1", headers={"Accept": "text/html"})
    assert response.status_code == 409
    assert "changed after the task saved it" in response.text
    assert f'href="/chat/goal/{gid}"' in response.text
    assert "North,999" not in response.text


def test_another_persons_task_files_stay_private(env):
    client, world, _gid, workspace = env
    from maverick.tools.fs import write_file

    private = world.create_goal("Private plan", "", owner="user:someone-else")
    write_file(SimpleNamespace(workdir=workspace), goal_id=private, world=world).fn(
        {"path": "plan.txt", "content": "secret plan\n"})
    response = client.get(f"/chat/goal/{private}/task-files/1")
    assert response.status_code in (403, 404)
    assert b"secret plan" not in response.content


def test_files_wait_for_the_same_sign_off_as_the_answer(env, monkeypatch):
    client, _world, gid, _workspace = env
    from maverick_dashboard import deliverable_policy

    monkeypatch.setattr(deliverable_policy, "goal_gate", lambda _domain: object())
    page = client.get(f"/chat/goal/{gid}").text
    assert "A reviewer must approve this task" in page
    assert f'href="/chat/goal/{gid}/task-files/1"' not in page
    refused = client.get(f"/chat/goal/{gid}/task-files/1")
    assert refused.status_code == 409 and b"region" not in refused.content


def test_copilot_names_a_tasks_files(monkeypatch):
    from maverick_dashboard import api
    from maverick_dashboard import app as dashboard_app
    from maverick_dashboard import copilot_live_state as live

    monkeypatch.setenv("MAVERICK_TENANT", "copilot-api-test")
    monkeypatch.setattr(api, "require_permission", lambda _request, _permission: None)
    monkeypatch.setattr(dashboard_app, "check_goal_rate_limit", lambda *_a, **_k: None)
    goal = SimpleNamespace(id=34, owner="alice", title="Make totals.csv", status="done",
                           result="Done", updated_at=9, domain="")
    private = SimpleNamespace(id=35, owner="bob", title="Private", status="done",
                              result="", updated_at=9, domain="")
    saved = [SimpleNamespace(number=1, name="totals.csv", size=40, revision=3, delivered=True, saved_at=1)]

    class World:
        def get_goal(self, identifier):
            return {34: goal, 35: private}.get(identifier)

    monkeypatch.setattr(dashboard_app, "_world", lambda: World())
    monkeypatch.setattr("maverick.task_files.output_files",
                        lambda _w, gid, **_kwargs: (saved if gid == 34 else [], None))
    monkeypatch.setattr(live.auth, "require_permission", lambda _request, _permission: None)
    monkeypatch.setattr(live.auth, "assert_goal_access", lambda _request, row: None if row.owner == "alice"
                        else (_ for _ in ()).throw(HTTPException(404, "no such goal")))
    monkeypatch.setattr(api, "_copilot_model_route_status", lambda: pytest.fail("went to the model"))
    client = TestClient(dashboard_app.app, base_url="http://127.0.0.1", headers={"Origin": "http://127.0.0.1"})
    answer = client.post("/api/v1/copilot", json={"message": "What files did this task make?",
                                                  "page": "/chat/goal/34"}).json()
    assert answer["mode"] == "live"
    assert "The final file is ‘totals.csv’" in answer["reply"] and "Download it in Files from this task" in answer["reply"]
    assert answer["action_link"]["href"] == "/chat/goal/34#task-files"
    denied = client.post("/api/v1/copilot", json={"message": "Which files did task 35 create?",
                                                  "page": "/chat"}).json()
    assert "can't access that task" in denied["reply"]


def test_a_proposed_schedule_opens_the_automations_form_filled_in(env):
    from urllib.parse import parse_qs, urlparse

    from maverick.tools.propose_schedule import propose_schedule

    client, world, gid, _workspace = env
    propose_schedule(world, gid).fn({"text": "Review overdue invoices & send reminders.", "cron": "0 9 * * 1",
                                     "zone": "America/Chicago", "title": "Monday invoices"})
    page = client.get(f"/chat/goal/{gid}").text
    assert 'id="schedule-proposals"' in page and "every Monday at 09:00 (America/Chicago)" in page
    href = page.split('id="schedule-proposals"')[1].split('href="')[1].split('"')[0].replace("&amp;", "&")
    url = urlparse(href)
    assert url.path == "/automations" and url.fragment == "auto-new-sched"
    assert parse_qs(url.query) == {"what": ["task"], "text": ["Review overdue invoices & send reminders."],
                                   "title": ["Monday invoices"], "cron": ["0 9 * * 1"],
                                   "zone": ["America/Chicago"]}


def test_copilot_says_which_schedule_a_task_proposed(monkeypatch):
    from maverick_dashboard import api
    from maverick_dashboard import app as dashboard_app
    from maverick_dashboard import copilot_live_state as live

    monkeypatch.setenv("MAVERICK_TENANT", "copilot-api-test")
    monkeypatch.setattr(api, "require_permission", lambda _request, _permission: None)
    monkeypatch.setattr(dashboard_app, "check_goal_rate_limit", lambda *_a, **_k: None)
    goal = SimpleNamespace(id=34, owner="alice", title="Every Monday", status="done", result="", updated_at=9, domain="")
    private = SimpleNamespace(id=35, owner="bob", title="Private", status="done", result="", updated_at=9, domain="")
    proposal = {"text": "Review overdue invoices.", "cron": "0 9 * * 1", "title": "Monday invoices", "zone": ""}

    class World:
        def get_goal(self, identifier):
            return {34: goal, 35: private}.get(identifier)

    monkeypatch.setattr(dashboard_app, "_world", lambda: World())
    monkeypatch.setattr("maverick.schedule_proposals.for_goal", lambda _w, gid: [proposal] if gid == 34 else [])
    monkeypatch.setattr(live.auth, "require_permission", lambda _request, _permission: None)
    monkeypatch.setattr(live.auth, "assert_goal_access", lambda _request, row: None if row.owner == "alice"
                        else (_ for _ in ()).throw(HTTPException(404, "no such goal")))
    monkeypatch.setattr(api, "_copilot_model_route_status", lambda: pytest.fail("went to the model"))
    client = TestClient(dashboard_app.app, base_url="http://127.0.0.1", headers={"Origin": "http://127.0.0.1"})
    answer = client.post("/api/v1/copilot", json={"message": "What schedule did this task propose?",
                                                  "page": "/chat/goal/34"}).json()
    assert answer["mode"] == "live"
    assert "Monday invoices" in answer["reply"] and "every Monday at 09:00 (UTC)" in answer["reply"]
    assert "Nothing runs until you create it" in answer["reply"]
    assert answer["action_link"]["href"] == "/chat/goal/34#schedule-proposals"
    denied = client.post("/api/v1/copilot", json={"message": "Which schedules did task 35 propose?",
                                                  "page": "/chat"}).json()
    assert "can't access that task" in denied["reply"]
