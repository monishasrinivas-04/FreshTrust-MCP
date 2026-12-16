import json

from mcp_layer.knowledge_sources.dependency_parser import parse_dependency_manifests


def test_requirements_parses_exact_pins_and_skips_ranges():
    result = parse_dependency_manifests([{
        "path": "requirements.txt",
        "content": "# comment\nflask==2.0.1\nrequests>=2.0\nuvicorn==0.30.0; python_version >= '3.10'\n",
    }])
    assert {(p["name"], p["version"], p["ecosystem"]) for p in result["packages"]} == {
        ("flask", "2.0.1", "PyPI"),
        ("uvicorn", "0.30.0", "PyPI"),
    }
    assert len(result["skipped"]) == 1


def test_pyproject_parses_exact_pep508_and_poetry_versions():
    content = '''
[project]
dependencies = ["fastapi==0.115.0", "numpy>=1.26"]

[tool.poetry.dependencies]
python = "^3.12"
requests = "2.31.0"
rich = "^13.0"
'''
    result = parse_dependency_manifests([{"path": "pyproject.toml", "content": content}])
    assert {(p["name"], p["version"]) for p in result["packages"]} == {
        ("fastapi", "0.115.0"),
        ("requests", "2.31.0"),
    }
    assert len(result["skipped"]) == 2


def test_pipfile_and_poetry_lock_parse_locked_versions():
    pipfile = json.dumps({"default": {"flask": {"version": "==2.3.0"}}, "develop": {}})
    poetry = '[[package]]\nname = "urllib3"\nversion = "2.2.1"\n'
    result = parse_dependency_manifests([
        {"path": "Pipfile.lock", "content": pipfile},
        {"path": "poetry.lock", "content": poetry},
    ])
    assert {(p["name"], p["version"]) for p in result["packages"]} == {
        ("flask", "2.3.0"),
        ("urllib3", "2.2.1"),
    }


def test_duplicate_packages_are_deduplicated():
    result = parse_dependency_manifests([
        {"path": "requirements.txt", "content": "requests==2.31.0"},
        {"path": "dev/requirements.txt", "content": "requests==2.31.0"},
    ])
    assert len(result["packages"]) == 1
