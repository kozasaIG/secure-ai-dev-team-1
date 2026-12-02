"""Secure, department-scoped employee search.

The caller must pass an identity created by trusted authentication middleware;
never construct it from request-body fields. Department scope is resolved by the
server-side authorization provider, never accepted from the search request.
"""

from __future__ import annotations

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
    """Internal repository record; do not return it directly to callers."""

    name: str
    work_email: str


class DepartmentAuthorizer(Protocol):
    def authorized_department_for(self, subject_id: str) -> str | None:
        """Return the employee's authorized department ID, or None if denied."""
        ...


class EmployeeRepository(Protocol):
    def search_in_department(
        self, *, department_id: str, query: str, limit: int
    ) -> Sequence[EmployeeRecord]:
        """Search only within department_id, using parameterized queries.

        The department predicate must be enforced in the data-store query itself;
        it must not be applied only after fetching unscoped employee records.
        """
        ...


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
        EmployeeSearchForbidden: actor is not a general employee or has no
            server-authorized department.
        EmployeeSearchNoResults: search succeeded but matched no employees.
        EmployeeSearchUnavailable: authorization or repository dependency failed.

    The department is deliberately not an argument: clients cannot choose a
    department to search. Only name and work email are copied into the response.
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
        raise InvalidSearchInput(f"limit must be between {MIN_LIMIT} and {MAX_LIMIT}")

    if actor.role != "employee":
        raise EmployeeSearchForbidden("employee access is required")

    try:
        department_id = authorizer.authorized_department_for(actor.subject_id)
    except Exception as exc:
        raise EmployeeSearchUnavailable("department authorization is unavailable") from exc

    if not department_id:
        raise EmployeeSearchForbidden("no authorized department")

    try:
        records = repository.search_in_department(
            department_id=department_id,
            query=normalized_query,
            limit=limit,
        )
        # Enforce the response cap even if a repository implementation misbehaves.
        results = [
            EmployeeSearchResult(name=record.name, work_email=record.work_email)
            for record in records[:limit]
        ]
    except Exception as exc:
        raise EmployeeSearchUnavailable("employee search is unavailable") from exc

    if not results:
        raise EmployeeSearchNoResults("no employees matched the search")
    return results
