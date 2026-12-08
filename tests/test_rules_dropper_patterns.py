"""The speed rewrite of the EXEC-DROPPER spawn and CI patterns must not change what they match.

The old patterns live in tests/fixtures/dropper_regex_v1.txt. Every comparison is on the full match
(start and end), because the end of a spawn match decides the package-manager exemption.
"""

import random
import re
from pathlib import Path

from hypothesis import given, settings, strategies as st

from pr_scanner.rules import dropper as D

_FIX = Path(__file__).resolve().parent / "fixtures" / "dropper_regex_v1.txt"
_OLD = {}
for _line in _FIX.read_text(encoding="utf-8").splitlines():
    if _line and not _line.startswith("#"):
        _name, _pat = _line.split(": ", 1)
        _OLD[_name] = _pat
OLD_SPAWN = re.compile(_OLD["SPAWN"])
OLD_CI = re.compile(_OLD["CI"], re.IGNORECASE)

# Fragments that sit on the edges of every branch: the words themselves, their near misses, and the
# characters that decide a word boundary.
PIECES = [
    "subprocess", "subprocess.", "run", "os", "os.", "system", "popen", "exec", "execl", "spawn", "spawnl",
    "pty", "pty.spawn", "child_process", "execSync", "spawnSync", "execFileSync", "execFile", "exec.Command",
    "CommandContext", "Runtime", ".getRuntime()", ".exec", "ProcessBuilder", "Open3", "Process", ".Start",
    "(", ")", " ", "\t", ".", "_", "-", "x", "A", "1", "$", "{", "}", "'", '"', "[", "=", "é",
    "GITHUB_ACTIONS", "GITLAB_CI", "TRAVIS", "CIRCLECI", "JENKINS_URL", "BUILDKITE", "TF_BUILD", "APPVEYOR",
    "CODEBUILD_BUILD_ID", "is_ci", "isci", "is-ci", "ci-info", "CI", "ci", "environ", ".get", "process.env.CI",
    "getenv", "in", "not", "os.environ", "github_actions", "Is_Ci", "CI-INFO",
]


def spans(rx, s):
    return [(m.start(), m.end()) for m in rx.finditer(s)]


@given(st.lists(st.sampled_from(PIECES), max_size=14).map("".join))
@settings(max_examples=800, deadline=None)
def test_spawn_pattern_matches_exactly_what_it_did(s):
    assert spans(D._SPAWN, s) == spans(OLD_SPAWN, s)


@given(st.lists(st.sampled_from(PIECES), max_size=14).map("".join))
@settings(max_examples=800, deadline=None)
def test_ci_pattern_matches_exactly_what_it_did(s):
    assert spans(D._CI, s) == spans(OLD_CI, s)


@given(st.text(max_size=60))
@settings(max_examples=300, deadline=None)
def test_patterns_agree_on_arbitrary_text(s):
    assert spans(D._SPAWN, s) == spans(OLD_SPAWN, s)
    assert spans(D._CI, s) == spans(OLD_CI, s)


def test_patterns_agree_on_a_long_random_line_with_planted_words():
    rnd = random.Random(7)
    for _ in range(50):
        s = "".join(rnd.choice(PIECES) for _ in range(3000))
        assert spans(D._SPAWN, s) == spans(OLD_SPAWN, s)
        assert spans(D._CI, s) == spans(OLD_CI, s)


def test_the_fixture_file_is_not_a_kind_the_dropper_rule_reads():
    from pr_scanner.classify import FileKind, classify

    assert classify("tests/fixtures/dropper_regex_v1.txt") is FileKind.OTHER
