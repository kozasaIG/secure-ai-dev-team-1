"""Department-scoped employee search using SQLite."""

from dataclasses import dataclass
import sqlite3
from typing import Protocol


MAX_QUERY_LENGTH = 200
MIN_LIMIT = 1
MAX_LIMIT = 100


class InvalidSearchInput(ValueError):
    """検索条件が不正。"""


class EmployeeSearchForbidden(PermissionError):
    """検索を許可されていない。"""


class EmployeeSearchNoResults(Exception):
    """検索は成功したが、該当者がいない。"""


class EmployeeSearchUnavailable(Exception):
    """認可またはデータベースを利用できない。"""


@dataclass(frozen=True)
class AuthenticatedEmployee:
    # 信頼できる認証ミドルウェアが設定する。リクエスト本文から作らない。
    subject_id: str
    role: str


@dataclass(frozen=True)
class EmployeeSearchResult:
    name: str
    work_email: str


class DepartmentAuthorizer(Protocol):
    def authorized_department_for(self, subject_id: str) -> str | None:
        """サーバー側で認可した部署IDを返す。"""
        ...


def search_employees(
    *,
    connection: sqlite3.Connection,
    actor: AuthenticatedEmployee,
    query: str,
    limit: int,
    authorizer: DepartmentAuthorizer,
) -> list[EmployeeSearchResult]:
    if not isinstance(query, str):
        raise InvalidSearchInput("検索名は文字列で指定してください")

    search_name = query.strip()
    if not search_name or len(search_name) > MAX_QUERY_LENGTH:
        raise InvalidSearchInput("検索名が空、または許容長を超えています")

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise InvalidSearchInput("件数は整数で指定してください")
    if not MIN_LIMIT <= limit <= MAX_LIMIT:
        raise InvalidSearchInput("件数は1〜100で指定してください")

    if actor.role != "employee":
        raise EmployeeSearchForbidden("この検索は許可されていません")

    try:
        department_id = authorizer.authorized_department_for(actor.subject_id)
    except Exception:
        # 例外の詳細に個人情報が含まれる可能性があるため、ここでは出力しない。
        raise EmployeeSearchUnavailable("部署認可を利用できません") from None

    if not department_id:
        raise EmployeeSearchForbidden("検索可能な部署がありません")

    # %, _ とエスケープ文字 ! をLIKEのワイルドカードとして扱わない。
    escaped_name = (
        search_name.replace("!", "!!")
        .replace("%", "!%")
        .replace("_", "!_")
    )
    pattern = f"%{escaped_name}%"

    try:
        rows = connection.execute(
            """
            SELECT name, work_email
            FROM employees
            WHERE department_id = ?
              AND name LIKE ? ESCAPE '!'
            ORDER BY name
            LIMIT ?
            """,
            (department_id, pattern, limit),
        ).fetchall()
    except Exception:
        # SQLや検索条件を含む例外詳細を呼び出し元へ渡さない。
        raise EmployeeSearchUnavailable("社員検索を利用できません") from None

    if not rows:
        raise EmployeeSearchNoResults("該当する社員はいません")

    return [
        EmployeeSearchResult(name=row[0], work_email=row[1])
        for row in rows
    ]
