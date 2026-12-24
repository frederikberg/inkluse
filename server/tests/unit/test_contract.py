"""
The vault's generated OpenAPI against the hand-written contract in spec/api/openapi.yaml.

The contract is the source: every operation it names is served, under its path,
method and operationId, with the same parameters, request body types, success
status, and the same top-level fields in JSON bodies; the vault serves nothing else.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from inkluse_vault.app import create_app
from inkluse_vault.config import VaultConfig

SPEC = Path(__file__).resolve().parents[3] / "spec" / "api" / "openapi.yaml"
METHODS = {"get", "put", "post", "delete", "patch", "head"}


def operations(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Every operation of a document, by "METHOD path"."""
    found = {}
    for path, item in document["paths"].items():
        shared = item.get("parameters", [])
        for method, operation in item.items():
            if method in METHODS:
                found[f"{method.upper()} {path}"] = {
                    **operation,
                    "parameters": shared + operation.get("parameters", []),
                }
    return found


def resolve(document: dict[str, Any], node: Any) -> Any:
    """Follow $ref chains inside one document."""
    while isinstance(node, dict) and "$ref" in node:
        target: Any = document
        for part in node["$ref"].removeprefix("#/").split("/"):
            target = target[part]
        node = target
    return node


def parameters(document: dict[str, Any], operation: dict[str, Any]) -> set[tuple[str, str, bool]]:
    """(name, in, required) of every parameter."""
    found = set()
    for raw in operation["parameters"]:
        p = resolve(document, raw)
        found.add(
            (
                p["name"].lower() if p["in"] == "header" else p["name"],
                p["in"],
                bool(p.get("required")),
            )
        )
    return found


def path_patterns(document: dict[str, Any], operation: dict[str, Any]) -> dict[str, str | None]:
    """The pattern each path parameter is held to."""
    found = {}
    for raw in operation["parameters"]:
        p = resolve(document, raw)
        if p["in"] == "path":
            found[p["name"]] = resolve(document, p.get("schema", {})).get("pattern")
    return found


def success(operation: dict[str, Any]) -> str:
    """The first 2xx status."""
    return min(code for code in operation["responses"] if str(code).startswith("2"))


def json_fields(
    document: dict[str, Any], content: dict[str, Any] | None
) -> tuple[set[str], set[str]] | None:
    """(properties, required) of a JSON body schema, or None when there is none."""
    if not content or "application/json" not in content:
        return None
    schema = resolve(document, content["application/json"].get("schema", {}))
    if "properties" not in schema:
        return None
    return set(schema["properties"]), set(schema.get("required", []))


@pytest.fixture(scope="module")
def documents(request: pytest.FixtureRequest) -> tuple[dict[str, Any], dict[str, Any]]:
    """The contract and the generated document."""
    config: VaultConfig = request.getfixturevalue("config")
    generated = create_app(config, sweeper=False).openapi()
    return yaml.safe_load(SPEC.read_text()), generated


@pytest.fixture(scope="module")
def config() -> VaultConfig:
    """A configuration from the committed defaults plus the required values."""
    import os

    from inkluse_vault.config import load_config
    from tests.unit.test_app import REQUIRED_ENV

    saved = {k: os.environ.get(k) for k in REQUIRED_ENV}
    os.environ.update(REQUIRED_ENV)
    try:
        return load_config(override_path=Path("/nonexistent"))
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_the_same_operations(documents: tuple[dict[str, Any], dict[str, Any]]) -> None:
    """Every contract operation is served, and nothing beyond it."""
    spec, generated = documents
    assert set(operations(generated)) == set(operations(spec))


def test_each_operation_matches(documents: tuple[dict[str, Any], dict[str, Any]]) -> None:
    """operationId, parameters, path patterns, body types, success status and JSON fields."""
    spec, generated = documents
    served = operations(generated)
    problems = []
    for key, want in operations(spec).items():
        have = served.get(key)
        if have is None:
            continue
        checks = {
            "operationId": (want["operationId"], have.get("operationId")),
            "parameters": (parameters(spec, want), parameters(generated, have)),
            "path patterns": (path_patterns(spec, want), path_patterns(generated, have)),
            "request types": (
                set(want.get("requestBody", {}).get("content", {})),
                set(resolve(generated, have.get("requestBody", {})).get("content", {})),
            ),
            "request fields": (
                json_fields(spec, want.get("requestBody", {}).get("content")),
                json_fields(
                    generated, resolve(generated, have.get("requestBody", {})).get("content")
                ),
            ),
            "success": (success(want), success(have)),
        }
        response = want["responses"][success(want)]
        spec_fields = json_fields(spec, resolve(spec, response).get("content"))
        if spec_fields is not None:
            checks["response fields"] = (
                spec_fields,
                json_fields(generated, have["responses"][success(have)].get("content")),
            )
        problems += [
            f"{key}: {name}: contract {w!r}, served {h!r}"
            for name, (w, h) in checks.items()
            if w != h
        ]
    assert not problems, "\n".join(problems)
