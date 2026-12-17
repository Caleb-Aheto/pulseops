"""The generated OpenAPI matches the ARCHITECTURE §10 route table exactly (#13, #38, #50, #52).

The expected routes are parsed from ``ARCHITECTURE.md`` itself, so an undocumented route, a
missing route or a drifted path fails here until the code and the document agree again.
"""

import re
from pathlib import Path
from typing import Final

from fastapi import FastAPI

ARCHITECTURE = Path(__file__).resolve().parents[2] / "ARCHITECTURE.md"
HTTP_METHODS: Final = frozenset({"get", "put", "post", "patch", "delete", "head", "options"})
ROW: Final = re.compile(r"^\| (\d+) \| ([A-Z]+) \| `([^`]+)` \|", re.MULTILINE)


def contract_rows() -> list[tuple[int, str, str]]:
    """``(row, METHOD, path)`` for every row of the §10 table."""
    text = ARCHITECTURE.read_text(encoding="utf-8")
    section = text[text.index("## 10. HTTP API contract") : text.index("### 10.1")]
    return [(int(row), method, path) for row, method, path in ROW.findall(section)]


def openapi_routes(app: FastAPI) -> set[tuple[str, str]]:
    """``(METHOD, path)`` for every operation in the generated OpenAPI document."""
    return {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
        if method in HTTP_METHODS
    }


def test_the_contract_table_has_rows_1_to_23():
    assert [row for row, _, _ in contract_rows()] == list(range(1, 24))


def test_openapi_routes_equal_the_contract_table_exactly(app: FastAPI):
    documented = {(method, path) for _, method, path in contract_rows()}

    generated = openapi_routes(app)

    assert generated - documented == set(), "routes missing from ARCHITECTURE §10"
    assert documented - generated == set(), "§10 routes the API does not serve"
    assert len(generated) == 23


def test_every_operation_has_a_summary_tag_and_unique_id(app: FastAPI):
    operations = [
        operation
        for path_item in app.openapi()["paths"].values()
        for method, operation in path_item.items()
        if method in HTTP_METHODS
    ]

    assert all(operation.get("tags") for operation in operations)
    assert all(operation.get("description") for operation in operations)
    ids = [operation["operationId"] for operation in operations]
    assert len(ids) == len(set(ids))


def test_the_upload_documents_its_multipart_body(app: FastAPI):
    operation = app.openapi()["paths"]["/api/v1/audit-reports"]["post"]

    schema = operation["requestBody"]["content"]["multipart/form-data"]["schema"]

    assert schema["required"] == ["file", "log_format"]
    assert schema["properties"]["file"]["format"] == "binary"
    assert set(schema["properties"]["log_format"]["enum"]) == {"jsonl", "nginx_combined"}


def test_the_dashboard_is_documented_as_unauthenticated_html(app: FastAPI):
    paths = app.openapi()["paths"]
    operation = paths["/dashboard"]["get"]

    assert operation["tags"] == ["dashboard"]
    assert set(operation["responses"]["200"]["content"]) == {"text/html"}
    assert "security" not in operation
    # ...while every /api/v1 operation outside /api/v1/public/ still declares the bearer scheme
    # (#52, ADR-14: the anonymous status data is the only exception).
    api_operations = [
        operation
        for path, path_item in paths.items()
        if path.startswith("/api/v1/") and not path.startswith("/api/v1/public/")
        for method, operation in path_item.items()
        if method in HTTP_METHODS
    ]
    assert api_operations
    assert all(operation.get("security") == [{"HTTPBearer": []}] for operation in api_operations)


def test_the_public_status_routes_are_the_only_anonymous_api_operations(app: FastAPI):
    paths = app.openapi()["paths"]
    anonymous = {
        (method.upper(), path)
        for path, path_item in paths.items()
        if path.startswith("/api/v1/")
        for method, operation in path_item.items()
        if method in HTTP_METHODS and "security" not in operation
    }

    assert anonymous == {("GET", "/api/v1/public/status")}
    page = paths["/status"]["get"]
    assert page["tags"] == ["status"]
    assert set(page["responses"]["200"]["content"]) == {"text/html"}
    assert "security" not in page
    assert paths["/api/v1/public/status"]["get"]["tags"] == ["status"]
    # The favicon is an asset, not part of the contract.
    assert "/favicon.svg" not in paths
