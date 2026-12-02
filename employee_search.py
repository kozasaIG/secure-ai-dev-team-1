"""Secure, department-scoped employee search with a SQLite adapter."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Protocol, Sequence


MIN_LIMIT = 1
MAX_LIMIT = 100
MAX_QUERY_LENGTH = 200


class EmployeeSearchError(Exception):
    """Base class for expected employee-search errors."""


class InvalidSearchInput(EmployeeSearchError, ValueError):
    """The search query or result limit is invalid."""


class EmployeeSearchForbidden(EmployeeSearchError, PermissionError):
    """The authenticated user is not allowed to perform this search."""


class EmployeeSearchNoResults(EmployeeSearchError):
    """The valid search completed successfully but found no employees."""


class EmployeeSearchUnavailable(EmployeeSearchError):
    """An authorization or data-store dependency failed."""


@dataclass(frozen=True)
class AuthenticatedEmployee:
    """Identity populated by trusted authentication middleware, not request data."""

    subject_id: str
    role: str


@dataclass(frozen=True)
class EmployeeSearchResult:
    """The only employee fields exposed by this search operation."""

    name: str
    work_email: str


class EmployeeRecord(Protocol):
    name: str
    work_email: str


class DepartmentAuthorizer(Protocol):
    def authorized_department_for(self, subject_id: str) -> str | None:
        """Return the server-authorized department ID for an employee."""
        ...


class EmployeeRepository(Protocol):
    def search_in_department(
        self, *, department_id: str, query: str, limit: int
    ) -> Sequence[EmployeeRecord]:
        """Search only within department_id using a parameterized query."""
        ...


class SQLiteEmployeeRepository:
    """SQLite implementation that always includes an employee department scope."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def search_in_department(
        self, *, department_id: str, query: str, limit: int
    ) -> Sequence[EmployeeRecord]:
        escaped_query = (
            query.replace("!", "!!")
            .replace("%", "!%")
            .replace("_", "!_")
        )

        rows = self._connection.execute(
            """
            SELECT name, work_email
            FROM employees
            WHERE department_id = ?
              AND name LIKE ? ESCAPE '!'
            ORDER BY name
            LIMIT ?
            """,
            (department_id, f"%{escaped_query}%", limit),
        ).fetchall()

        return [
            EmployeeSearchResult(name=row[0], work_email=row[1])
            for row in rows
        ]


def search_employees(
    *,
    actor: AuthenticatedEmployee,
    query: str,
    limit: int,
    authorizer: DepartmentAuthorizer,
    repository: EmployeeRepository,
) -> list[EmployeeSearchResult]:
    """Search employees in the authenticated employee's authorized department.

    Raises:
        InvalidSearchInput: query or limit is invalid.
        EmployeeSearchForbidden: actor is not an employee or has no department.
        EmployeeSearchNoResults: the valid search matched no employees.
        EmployeeSearchUnavailable: authorization or repository dependency failed.

    The department and identity are server-controlled. The response contains
    only name and business email.
    """
    if not isinstance(query, str):
        raise InvalidSearchInput("query must be a string")

    normalized_query = query.strip()
    if not normalized_query:
        raise InvalidSearchInput("query must not be empty")
    if len(normalized_query) > MAX_QUERY_LENGTH:
        raise InvalidSearchInput(
            f"query must be at most {MAX_QUERY_LENGTH} characters"
        )

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise InvalidSearchInput("limit must be an integer")
    if not MIN_LIMIT <= limit <= MAX_LIMIT:
        raise InvalidSearchInput("limit must be between 1 and 100")

    if actor.role != "employee":
        raise EmployeeSearchForbidden("employee access is required")

    try:
        department_id = authorizer.authorized_department_for(actor.subject_id)
    except Exception:
        raise EmployeeSearchUnavailable(
            "department authorization is unavailable"
        ) from None

    if not department_id:
        raise EmployeeSearchForbidden("no authorized department")

    try:
        records = repository.search_in_department(
            department_id=department_id,
            query=normalized_query,
            limit=limit,
        )
        results = [
            EmployeeSearchResult(name=record.name, work_email=record.work_email)
            for record in records[:limit]
        ]
    except Exception:
        raise EmployeeSearchUnavailable("employee search is unavailable") from None

    if not results:
        raise EmployeeSearchNoResults("no employees matched the search")

    return results
