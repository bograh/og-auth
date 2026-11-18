"""In-memory storage: tasks per organization, and the latest webhook events.

Everything runs on the event loop, so no locking is needed. A real app would
use a database and key every row by the organization, as here.
"""

from __future__ import annotations

import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class Task:
    id: str
    title: str
    done: bool
    created_by: str
    created_at: int  # Unix seconds

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Event:
    id: str
    type: str
    created_at: Any  # as Og-Auth sent it (an RFC 3339 string)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


class TaskStore:
    def __init__(self) -> None:
        # org_id -> task id -> task. Dicts keep insertion order: oldest first.
        self._tasks: dict[str, dict[str, Task]] = {}

    def in_org(self, org_id: str) -> list[Task]:
        return list(self._tasks.get(org_id, {}).values())

    def create(self, org_id: str, title: str, created_by: str) -> Task:
        task = Task(id=str(uuid.uuid4()), title=title, done=False, created_by=created_by, created_at=int(time.time()))
        self._tasks.setdefault(org_id, {})[task.id] = task
        return task

    def get(self, org_id: str, task_id: str) -> Task | None:
        # Looking up within the caller's org is what keeps organizations apart:
        # another org's task ID is simply "not found".
        return self._tasks.get(org_id, {}).get(task_id)

    def delete(self, org_id: str, task_id: str) -> bool:
        return self._tasks.get(org_id, {}).pop(task_id, None) is not None

    def summary(self) -> list[dict[str, Any]]:
        return [
            {"org_id": org_id, "total": len(tasks), "done": sum(t.done for t in tasks.values())}
            for org_id, tasks in self._tasks.items()
        ]


class EventLog:
    """The latest webhook events, newest first."""

    def __init__(self, size: int = 20) -> None:
        self._events: deque[Event] = deque(maxlen=size)

    def add(self, event: Event) -> None:
        # Deliveries are at least once: a retried event is recorded once.
        if any(e.id == event.id for e in self._events):
            return
        self._events.appendleft(event)

    def latest(self) -> list[Event]:
        return list(self._events)
