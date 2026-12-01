"""The files a task saved, as the task page shows and serves them.

``maverick.task_files`` records what a task wrote and serves only those bytes;
this module adds the page's view: the list, the release rule (the same one the
answer's own download follows) and the answer text with links to the task's
files made into download links.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import SplitResult, quote, urlsplit

NOT_RELEASED = ("A reviewer must approve this task's result before its files can be "
                "downloaded.")
REJECTED = "A reviewer rejected this result. Its files are unavailable for download."
UNCHECKED = ("Downloads are unavailable until this task's review requirements can be "
             "checked.")
# A markdown link target the agent wrote for a file: the sandbox: scheme or an
# absolute workspace path (both render as dead or wrong links otherwise).
_LINK_TARGET = re.compile(r"\]\(((?:sandbox:|/)[^()\s]+)\)")
_ANSWER_FILE_LINK = re.compile(r"\]\(((?:https?://|/)[^()\s]+)\)", re.IGNORECASE)


def href(goal_id: int, number: int, revision: int) -> str:
    return f"/chat/goal/{int(goal_id)}/task-files/{int(number)}?revision={int(revision)}"


def release_state(world, goal) -> tuple[bool, str]:
    """Whether this task's files may be downloaded now, and why not."""
    try:
        from .deliverable_policy import goal_gate

        if goal_gate(goal.domain) is None:
            return True, ""
        signoff = world.signoff_for(goal.id)
    except Exception:  # an unreadable policy never releases files
        return False, UNCHECKED
    if signoff and signoff.get("decision") == "rejected":
        return False, REJECTED
    if signoff is None or signoff.get("decision") != "approved":
        return False, NOT_RELEASED
    return True, ""


def _size(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def linked_result(text: str, goal_id: int, files) -> str:
    """``text`` with links to this task's own saved files pointing at their
    downloads. Every other link is left exactly as written."""
    from maverick.task_files import sandbox_link_number

    if not text or not files:
        return text
    by_number = {item.number: item for item in files}

    def swap(match: re.Match) -> str:
        number = sandbox_link_number(files, match.group(1))
        return match.group(0) if number is None else f"]({href(goal_id, number, by_number[number].revision)})"

    return _LINK_TARGET.sub(swap, text)


def _origin(url: SplitResult) -> tuple[str, str, int] | None:
    if url.scheme not in {"http", "https"} or not url.hostname or url.username is not None:
        return None
    port = url.port
    return url.scheme, url.hostname, port if port is not None else (443 if url.scheme == "https" else 80)


def _answer_file_paths(text: str, request_url: str) -> dict[str, str]:
    try:
        same_origin = _origin(urlsplit(request_url))
    except ValueError:
        same_origin = None
    paths = {}
    for link in _ANSWER_FILE_LINK.findall(text):
        if link.startswith("/") and not link.startswith("//"):
            paths[link] = link
        elif same_origin is not None:
            try:
                target = urlsplit(link)
                if _origin(target) == same_origin and not target.query and not target.fragment:
                    paths[link] = target.path
            except ValueError:
                continue
    return paths


def _response_attachments(world, goal) -> list:
    """Post-completion uploads eligible to be explicitly selected for an answer."""
    completed = getattr(goal, "completed_at", None)
    if not completed or goal.status != "done":
        return []
    try:
        from .deliverable_policy import goal_gate

        # Attachment downloads have their own access checks. Only present these
        # links as completed work where downloads require no result sign-off.
        if goal_gate(goal.domain) is not None:
            return []
        return [row for row in world.list_attachments(goal.id) if row.created_at > completed]
    except Exception:  # an unavailable list must not designate an unresolved file
        return []


def context(world, goal, *, request_url: str = "") -> dict[str, Any]:
    """Template values for the answer panel: never raises."""
    from maverick.task_files import output_files

    try:
        files, selection = output_files(world, goal.id, completed_at=getattr(goal, "completed_at", None))
    except Exception:  # the answer still renders without its file list
        files, selection = [], None
    shown = [{"number": f.number, "name": f.name, "size_text": _size(f.size),
              "href": href(goal.id, f.number, f.revision),
              "saved_at": f.saved_at,
              "kind_label": "Delivered file" if f.delivered else "Saved file"} for f in files]
    delivered = [row for row, file in zip(shown, files, strict=True) if file.delivered]
    result = goal.result or ""
    linked = linked_result(result, goal.id, files)
    links = _answer_file_paths(linked, request_url)
    paths = set(links.values())
    attachments = _response_attachments(world, goal)
    pinned = {row["href"].split("?", 1)[0]: row["href"] for row in shown}
    selected = None
    for item in attachments:
        path = f"/api/v1/goals/{goal.id}/attachments/{item.id}/download"
        row = {"name": item.filename, "size_text": _size(item.size_bytes),
               "href": f"{path}?revision={item.sha256}", "kind_label": "Attached file",
               "saved_at": item.created_at}
        if selection and item.id == selection.id and item.sha256 == selection.sha256:
            selected = row
        if path in paths or selected is row:
            shown.append(row)
            pinned[path] = row["href"]
    if pinned:
        linked = _ANSWER_FILE_LINK.sub(
            lambda match: f"]({pinned[links[match[1]]]})" if links.get(match[1]) in pinned else match[0],
            linked,
        )
    primary = selected if selection else (delivered[0] if len(delivered) == 1 else None)
    if primary:
        shown.remove(primary)
        shown.insert(0, primary)
    released, note = release_state(world, goal) if shown else (True, "")
    return {
        "task_files": shown,
        "task_files_primary_href": primary["href"] if primary else "",
        "task_files_released": released,
        "task_files_note": note,
        "task_file_final_choices": [{"id": item.id, "name": item.filename} for item in attachments],
        "task_files_selection_note": (
            "The selected final file is unavailable. Open the saved answer to review its files."
            if selection and selected is None else ""
        ),
        "result_display": linked if released else result,
    }


def content_disposition(name: str) -> str:
    """An attachment header safe for any file name."""
    ascii_name = re.sub(r"[^A-Za-z0-9._ -]", "_", name).strip(" .") or "file"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name, safe='')}"
