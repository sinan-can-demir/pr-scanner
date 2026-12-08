"""EXEC-DROPPER: the name of a download tool used as a variable name in source code is not a download signal.

Found when our own scan flagged ``curl = snippet(...)`` in a test. The exemption is deliberately
narrow (an assignment target, an attribute, a definition, a subscript, outside shell scripts); a
real command in a string, an argv list, a call or a shell script still counts. Cases live in
tests/fixtures/dropper_identifier_cases.json so this file stays free of attack-like literals.
"""

import json
from pathlib import Path

import pytest

from pr_scanner.models import ChangedFile, Diff
from pr_scanner.rules.dropper import RemoteBinaryExec

DATA = json.loads((Path(__file__).resolve().parent / "fixtures" / "dropper_identifier_cases.json").read_text())


def scan(path, lines):
    f = ChangedFile(path=path, status="added", added_lines=tuple(enumerate(lines, 1)))
    return RemoteBinaryExec().evaluate(Diff(head_sha="a" * 40, base_sha="b" * 40, files=(f,)))


def spawn_for(path):
    if path.endswith(".sh"):
        return DATA["sh_spawn"]
    return DATA["js_spawn"] if path.endswith((".js", ".ts")) else DATA["py_spawn"]


@pytest.mark.parametrize("case", DATA["identifier_cases"], ids=lambda c: c["name"])
def test_a_variable_named_like_a_download_tool_is_not_a_download(case):
    assert scan(case["path"], [spawn_for(case["path"]), case["line"]]) == []


@pytest.mark.parametrize("case", DATA["real_cases"], ids=lambda c: c["name"])
def test_a_real_download_command_still_counts(case):
    found = scan(case["path"], [spawn_for(case["path"]), case["line"]])
    assert found and found[0].severity >= 3  # HIGH or CRITICAL: spawn or chmod plus a download


def test_a_real_download_next_to_an_identifier_still_counts():
    lines = [DATA["py_spawn"], DATA["identifier_cases"][0]["line"], DATA["real_cases"][0]["line"]]
    assert scan("t.py", lines)


def test_other_download_signals_are_unaffected():
    assert scan("t.py", [DATA["py_spawn"], "urllib.request.urlopen(u)"])
