"""Synthetic local files only; this helper is never loaded by the product."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import Request


def install(app, world, tenant, principal):
    from maverick import task_file_recovery as recovery
    from maverick.goal_mutations import edit_result
    from maverick.paths import tenant_scope
    from maverick.sandbox.local import LocalBackend
    from maverick.task_files import record
    from maverick.tools.fs import write_text_contained

    storage = TemporaryDirectory(prefix="lightwork-browser-task-files-")
    app.state.synthetic_task_file_directory = storage
    root = Path(storage.name)
    target = root / "customer-draft.txt"
    target.write_text("Synthetic original customer draft\n")
    with tenant_scope(tenant=tenant):
        goal = world.create_goal("Synthetic captured file task", owner=principal)
    sandbox = LocalBackend(root)

    @app.get("/__task_file_fixture", include_in_schema=False)
    async def status():
        return {"goal_id": goal, "content": target.read_text(), "synthetic": True}

    @app.post("/__task_file_fixture/run", include_in_schema=False)
    async def run():
        with tenant_scope(tenant=tenant):
            with recovery.run_scope(world, goal, sandbox):
                recovery.begin_capture(world, goal)
                write_text_contained(sandbox, target, "Synthetic task revision\n")
            world.set_goal_status(goal, "done", result="Synthetic local write complete")
        return {"synthetic": True}

    @app.post("/__task_file_fixture/edit", include_in_schema=False)
    async def edit():
        target.write_text("Synthetic manual correction after review\n")
        return {"synthetic": True}

    @app.post("/__task_file_fixture/finished-download", include_in_schema=False)
    async def finished_download(request: Request):
        with tenant_scope(tenant=tenant):
            completed = world.create_goal(
                "Prepare the presentation workbook", "Prepare the invoice summary.", owner=principal,
            )
            workdir = root / str(completed)
            workdir.mkdir()

            def attach(name: str, body: bytes) -> tuple[int, str]:
                path = workdir / name
                path.write_bytes(body)
                attachment = world.add_attachment(completed, name, "text/csv", len(body),
                                                  sha256(body).hexdigest(), str(path))
                return attachment, f"/api/v1/goals/{completed}/attachments/{attachment}/download"

            _, source = attach("invoice-source.csv", b"source,amount\ninitial,99\n")
            draft = workdir / "workbook-draft.csv"
            draft.write_bytes(b"line,amount\ndraft,99\n")
            assert record(world, completed, workdir, draft, delivered=True)
            world.set_goal_status(completed, "done", result="Draft complete.")
            corrected_bytes = b"line,amount\nverified,100\n"
            corrected_id, corrected = attach("workbook-verified.csv", corrected_bytes)
            _, copy = attach("unrelated-copy.csv", b"line,amount\nother,1\n")
            origin = str(request.base_url).rstrip("/")
            text = f"""[Draft for comparison](sandbox:{draft.as_posix()})

[Other copy](https://external.example.test{copy})

[Invoice source]({origin}{source})

[Verified workbook]({origin}{corrected})
"""
            edit_result(world, completed, text=text, expected_updated_at=world.get_goal(completed).updated_at,
                        operation_id="browser-fixture-final-file", actor=principal, final_attachment_id=corrected_id)
        return {"goal_id": completed, "corrected_href": f"{corrected}?revision={sha256(corrected_bytes).hexdigest()}"}
