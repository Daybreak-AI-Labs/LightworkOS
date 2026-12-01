"""Synthetic local chat lifecycle data; no inference or customer work."""
from uuid import uuid4

from fastapi import Form
from maverick import connections
from maverick.paths import tenant_scope

_WORKLIST_CONNECTIONS = ("worklist-renewable-drive", "worklist-secondary-drive")


def _install_worklist(app, world, tenant, principal):
    @app.post("/__browser_fixture/worklist-task", include_in_schema=False)
    async def fixture_worklist_task():
        marker = uuid4().hex[:8]
        title = f"Worklist browser task {marker}"
        result_query = f"Reviewed evidence {marker}"
        with tenant_scope(tenant=tenant):
            goal_id = world.create_goal(title, "Synthetic worklist review", owner=principal)
            world.set_goal_status(goal_id, "done", result=f"{result_query}.")
        return {"goal_id": goal_id, "title": title, "result_query": result_query}

    @app.post("/__browser_fixture/worklist-connections", include_in_schema=False)
    async def fixture_worklist_connections():
        with tenant_scope(tenant=tenant):
            for name in _WORKLIST_CONNECTIONS:
                record = connections.set_connection(name, connector="gdrive", owner=principal,
                                                    expected_owner=principal)
                connections.record_test_result(
                    name, reachable=True, authenticated=False, status=401, outcome="sign_in_refused",
                    expected_owner=principal, expected_revision=record["revision"],
                )
        return {"names": _WORKLIST_CONNECTIONS}

    @app.delete("/__browser_fixture/worklist-connections", include_in_schema=False)
    async def fixture_clear_worklist_connections():
        with tenant_scope(tenant=tenant):
            for name in _WORKLIST_CONNECTIONS:
                connections.delete_connection(name, principal)
        return {"cleared": True}


def install(app, world, tenant, principal):
    _install_worklist(app, world, tenant, principal)

    @app.post("/__browser_fixture/print", include_in_schema=False)
    async def fixture_print():
        cells = ["LongUnbrokenCell" * 12] * 8
        result = "\n".join((
            "| " + " | ".join(f"Column {index}" for index in range(8)) + " |",
            "| " + " | ".join(["---"] * 8) + " |",
            "| " + " | ".join(cells) + " |",
            "",
            "```text",
            "LongUnbrokenCode" * 120,
            "```",
            "",
            *(f"Printed paragraph {index}: all content must remain available across pages.\n"
              for index in range(1, 81)),
        ))
        with tenant_scope(tenant=tenant):
            print_goal = world.create_goal("Wide print result", "Synthetic print review", owner=principal)
            world.set_goal_status(print_goal, "done", result=result)
        return {"synthetic": True, "goal_id": print_goal}

    @app.post("/__browser_fixture/chat", include_in_schema=False)
    async def fixture_chat():
        # Dedicated records per journey. The stored transcript deliberately
        # differs from the edited result so older actions must retain its bytes.
        with tenant_scope(tenant=tenant):
            root_id = world.create_goal("Earlier request", "", owner=principal)
            world.set_goal_status(root_id, "done", result="Earlier answer after an edit.")
            conversation = world.get_or_create_conversation("web", f"{principal}/{root_id}")
            world.append_turn(conversation.id, "user", "Earlier request", goal_id=root_id)
            world.append_turn(conversation.id, "assistant", "Earlier answer as originally delivered.", goal_id=root_id)
            current_id = world.create_goal("Continue the conversation", "", owner=principal, parent_id=root_id)
            world.append_turn(conversation.id, "user", "Continue the conversation", goal_id=current_id)
            world.set_goal_status(current_id, "running")
            question_id = world.ask("Which delivery date should I use?", goal_id=current_id)
            world.answer(question_id, "Use Friday.")
        return {"synthetic": True, "root_id": root_id, "goal_id": current_id}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/finish", include_in_schema=False)
    async def fixture_chat_finish(chat_goal_id: int):
        with tenant_scope(tenant=tenant):
            world.set_goal_status(chat_goal_id, "done", result="## Finished answer\n\nDelivery is planned for Friday.")
        return {"synthetic": True, "provider_calls": 0}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/queue", include_in_schema=False)
    async def fixture_chat_queue(chat_goal_id: int):
        with tenant_scope(tenant=tenant):
            world.set_goal_status(chat_goal_id, "pending", result="")
        return {"synthetic": True, "provider_calls": 0}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/restart", include_in_schema=False)
    async def fixture_chat_restart(chat_goal_id: int):
        with tenant_scope(tenant=tenant):
            world.set_goal_status(chat_goal_id, "running", result="")
            world.append_event(chat_goal_id, "orchestrator", "plan", "Synthetic work has started.")
        return {"synthetic": True, "provider_calls": 0}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/provider-fail", include_in_schema=False)
    async def fixture_chat_provider_fail(chat_goal_id: int):
        with tenant_scope(tenant=tenant):
            world.set_goal_status(chat_goal_id, "blocked", result="provider connection refused")
        return {"synthetic": True, "provider_calls": 0}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/question-pair", include_in_schema=False)
    async def fixture_question_pair(chat_goal_id: int):
        with tenant_scope(tenant=tenant):
            first = world.ask("Which report period?", goal_id=chat_goal_id)
            second = world.ask("Which source file?", goal_id=chat_goal_id)
            world.set_goal_status(chat_goal_id, "blocked")
        return {"first": first, "second": second}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/decision", include_in_schema=False)
    async def fixture_chat_decision(chat_goal_id: int):
        from maverick import decision_requests

        with tenant_scope(tenant=tenant):
            decision = decision_requests.request(
                world, chat_goal_id, question="Deliver the finance workbook today?",
                options=[{"label": "Today", "effect": "Deliver the workbook today."},
                         {"label": "Tomorrow", "effect": "Hold the workbook until tomorrow."}],
                recommended=1, reason="Today matches the task deadline.", area="test",
                actor=principal,
            )
            world.set_goal_status(chat_goal_id, "blocked",
                                  result=f"Waiting for a person to decide: {decision.question}")
        return {"decision_id": decision.id}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/activity", include_in_schema=False)
    async def fixture_chat_activity(chat_goal_id: int):
        with tenant_scope(tenant=tenant):
            world.append_event(chat_goal_id, "orchestrator", "plan",
                               "role=orchestrator depth=0 brief=INTERNAL PROMPT ## Prior failures")
            world.append_event(chat_goal_id, "orchestrator", "observation", "private model scratch text")
            world.append_event(chat_goal_id, "orchestrator", "observation",
                               "tool=ask_user -> <tool_output tool='ask_user'>QUEUED question #2</tool_output>")
            world.append_event(chat_goal_id, "reviewer", "finding", "The invoice matches the purchase order.")
            world.set_goal_status(chat_goal_id, "done", result="The invoice matches the purchase order.")
        return {"synthetic": True, "provider_calls": 0}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/pilot-prepared", include_in_schema=False)
    async def fixture_chat_pilot_prepared(chat_goal_id: int):
        with tenant_scope(tenant=tenant):
            world.set_goal_status(chat_goal_id, "blocked", result=(
                "Prepared for a workflow pilot. Start this task after the pilot plan is frozen."))
        return {"synthetic": True, "provider_calls": 0}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/specialist-setup-fail", include_in_schema=False)
    async def fixture_chat_specialist_setup_fail(chat_goal_id: int):
        with tenant_scope(tenant=tenant):
            # Web search alone no longer blocks a specialist, so this one
            # misses a connector action (reading the incident record).
            world.set_goal_domain(chat_goal_id, "legal_data_breach_legal")
            world.set_goal_status(chat_goal_id, "blocked", result=(
                "domain 'legal_data_breach_legal' agent build failed: Domain 'legal_data_breach_legal' "
                "cannot deploy: required workflow tools unavailable: incident_record_read. "
                "No model work has started."))
        return {"synthetic": True, "provider_calls": 0}

    @app.post("/__browser_fixture/long-chat", include_in_schema=False)
    async def fixture_long_chat():
        with tenant_scope(tenant=tenant):
            root_id = world.create_goal("Long local conversation", owner=principal)
            conversation = world.get_or_create_conversation("web", f"{principal}/{root_id}")
            for index in range(26):
                world.append_turn(conversation.id, "user", f"Earlier request {index + 1}", goal_id=root_id)
                world.append_turn(conversation.id, "assistant", f"Earlier answer {index + 1}", goal_id=root_id)
            world.set_goal_status(root_id, "done", result="Earlier answer 26")
            current_id = world.create_goal("Current request", owner=principal, parent_id=root_id)
            world.append_turn(conversation.id, "user", "Current request", goal_id=current_id)
            world.set_goal_status(current_id, "done", result="Current answer")
            world.append_turn(conversation.id, "assistant", "Current answer", goal_id=current_id)
        return {"synthetic": True, "goal_id": current_id, "provider_calls": 0}

    @app.post("/__browser_fixture/conversation-share", include_in_schema=False)
    async def fixture_conversation_share():
        with tenant_scope(tenant=tenant):
            root_id = world.create_goal("Prior launch request", "INTERNAL ROOT NOTES", owner=principal,
                                        domain="finance_cash13w")
            world.set_goal_status(root_id, "done", result="Approved initial answer.")
            world.record_signoff(root_id, "approved", decided_by=principal)
            conversation = world.get_or_create_conversation("web", f"{principal}/{root_id}")
            world.append_turn(conversation.id, "user", "What can we automate first?", goal_id=root_id)
            world.append_turn(conversation.id, "assistant", "Approved initial answer.", goal_id=root_id)
            question_id = world.ask("Which location matters?", goal_id=root_id)
            world.answer(question_id, "Chattanooga")
            current_id = world.create_goal("Build the next step", owner=principal, parent_id=root_id)
            world.set_goal_status(current_id, "done", result="## Current answer\n\nStart with the next step.")
            world.append_turn(conversation.id, "user", "Build the next step", goal_id=current_id)
            world.append_turn(conversation.id, "assistant", "## Current answer\n\nStart with the next step.", goal_id=current_id)
            world.add_artifact(current_id, "text", "Private attachment", "PRIVATE ATTACHMENT BODY")
        return {"synthetic": True, "root_id": root_id, "goal_id": current_id}

    @app.post("/__browser_fixture/conversation-share/{root_id}/change-source", include_in_schema=False)
    async def fixture_share_change_source(root_id: int):
        with tenant_scope(tenant=tenant):
            world.set_goal_status(root_id, "done", result="Approved initial answer was amended.")
            world.record_signoff(root_id, "approved", decided_by=principal)
        return {"synthetic": True}

    @app.post("/__browser_fixture/conversation-share/{root_id}/reject", include_in_schema=False)
    async def fixture_share_reject(root_id: int):
        with tenant_scope(tenant=tenant):
            world.record_signoff(root_id, "rejected", decided_by=principal)
        return {"synthetic": True}

    @app.post("/__browser_fixture/chat/{chat_goal_id}/accept-reply", include_in_schema=False)
    async def fixture_accept_reply(chat_goal_id: int, message: str = Form(...), submission_key: str = Form(...)):
        # Use real submission storage and the ordinary receipt endpoint, with
        # a synthetic completion in place of provider execution.
        from maverick_dashboard.attachment_submission import submit

        with tenant_scope(tenant=tenant):
            parent = world.get_goal(chat_goal_id)
            root_id = parent.parent_id or parent.id
            text = message.strip()
            receipt = await submit(
                world, [], token=submission_key, owner=principal, title=text.splitlines()[0], description=text,
                parent_id=root_id, chat_root_id=root_id, chat_text=text,
            )
            world.set_goal_status(receipt["goal_id"], "done", result="Synthetic reply completed.")
        return {"goal_id": receipt["goal_id"], "created": receipt["created"]}
