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
        ("fastapi", "0.115.0"), ("requests", "2.31.0")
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
        ("flask", "2.3.0"), ("urllib3", "2.2.1")
    }


def test_duplicate_packages_are_deduplicated():
    result = parse_dependency_manifests([
        {"path": "requirements.txt", "content": "requests==2.31.0"},
        {"path": "dev/requirements.txt", "content": "requests==2.31.0"},
    ])
    assert len(result["packages"]) == 1


def test_uv_and_pep751_pylock_parse_resolved_registry_versions():
    uv_lock = '''version = 1
requires-python = ">=3.10"

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "local-lib"
version = "1.0.0"
source = { git = "https://example.com/repo.git" }
'''
    pylock = '''lock-version = "1.0"
created-by = "test"

[[packages]]
name = "urllib3"
version = "2.2.3"
'''
    result = parse_dependency_manifests([
        {"path": "uv.lock", "content": uv_lock},
        {"path": "pylock.toml", "content": pylock},
    ])
    assert {(p["name"], p["version"]) for p in result["packages"]} == {
        ("requests", "2.32.3"), ("urllib3", "2.2.3")
    }
    assert len(result["skipped"]) == 1
    assert "Non-registry" in result["skipped"][0]["reason"]


def test_pdm_lock_parses_locked_versions():
    pdm = json.dumps({"metadata": {"lock_version": "4.5"}, "packages": [
        {"name": "flask", "version": "3.0.2"},
        {"name": "requests", "version": "2.31.0"},
    ]})
    result = parse_dependency_manifests([{"path": "pdm.lock", "content": pdm}])
    assert {(p["name"], p["version"]) for p in result["packages"]} == {
        ("flask", "3.0.2"), ("requests", "2.31.0")
    }


def test_named_pylock_variant_is_recognized():
    pylock = '''lock-version = "1.0"
created-by = "test"

[[packages]]
name = "idna"
version = "3.7"
'''
    result = parse_dependency_manifests([{"path": "pylock.production.toml", "content": pylock}])
    assert [(p["name"], p["version"]) for p in result["packages"]] == [("idna", "3.7")]


def test_pyproject_unpinned_declaration_is_resolved_by_matching_lockfile():
    result = parse_dependency_manifests([
        {"path": "pyproject.toml", "content": '[project]\ndependencies = ["requests>=2.0", "numpy>=1.26"]\n'},
        {"path": "uv.lock", "content": '[[package]]\nname = "requests"\nversion = "2.32.3"\n'},
    ])
    assert [(p["name"], p["version"]) for p in result["packages"]] == [("requests", "2.32.3")]
    assert [item["dependency"] for item in result["skipped"]] == ["numpy"]


def test_unpinned_declaration_is_not_resolved_by_non_registry_entry():
    result = parse_dependency_manifests([
        {"path": "pyproject.toml", "content": '[project]\ndependencies = ["local-lib>=1.0"]\n'},
        {"path": "uv.lock", "content": '[[package]]\nname = "local_lib"\nversion = "1.0.0"\nsource = { git = "https://example.test/repo.git" }\n'},
    ])
    assert result["packages"] == []
    assert len(result["skipped"]) == 2


def test_exact_pins_and_lockfile_duplicates_remain_deduplicated():
    result = parse_dependency_manifests([
        {"path": "requirements.txt", "content": "flask==3.0.0"},
        {"path": "uv.lock", "content": '[[package]]\nname = "flask"\nversion = "3.0.0"\n'},
    ])
    assert len(result["packages"]) == 1
    assert result["skipped"] == []
