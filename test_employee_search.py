from employee_search import (
    AuthenticatedEmployee,
    InvalidSearchInput,
    EmployeeSearchForbidden,
    EmployeeSearchNoResults,
    EmployeeSearchUnavailable,
)


def test_employee_search_errors_are_distinct():
    assert issubclass(InvalidSearchInput, ValueError)
    assert issubclass(EmployeeSearchForbidden, PermissionError)
    assert EmployeeSearchNoResults is not EmployeeSearchUnavailable
