"""BINARY-IN-TESTS: opaque binaries that arrive where no reviewer can read them (xz, 2024).

Measured on 2,937 real merged PRs (docs/PROGRESS.md): the xz shape (a non-media binary in a test
path while no source file changes) occurs in 0 of them, so MEDIUM there is cheap. Executable or
archive binaries elsewhere are LOW (about 0.4% of PRs).
"""

from __future__ import annotations

import pytest

from pr_scanner.models import ChangedFile, Diff, Severity
from pr_scanner.rules import default_registry
from pr_scanner.rules.binary import BinaryInTests


def cf(path, status="added", binary=True, added=(), old_path=None):
    return ChangedFile(
        path=path, status=status, is_binary=binary, old_path=old_path,
        added_lines=tuple(enumerate(added, 1)),
    )


def run(*files):
    return list(BinaryInTests().evaluate(Diff("a" * 40, "b" * 40, tuple(files))))


def sev(findings):
    return sorted(f.severity for f in findings)


# ---- the xz shape: MEDIUM -------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "tests/files/bad-3-corrupt_lzma2.xz",
    "test/fixtures/data.bin",
    "src/liblzma/tests/files/good-large_compressed.lzma",
    "pkg/testdata/blob.dat",
    "__tests__/payload.db",
    "Tests/Files/x.xz",
])
def test_non_media_binary_in_test_path_with_no_source_is_medium(path):
    found = run(cf(path))
    assert sev(found) == [Severity.MEDIUM]
    assert found[0].rule_id == "BINARY-IN-TESTS" and found[0].file == path


def test_modified_binary_counts_like_added():
    assert sev(run(cf("tests/files/a.xz", status="modified"))) == [Severity.MEDIUM]


def test_docs_and_other_binaries_do_not_count_as_source():
    found = run(cf("tests/files/a.xz"), cf("README.md", binary=False, status="modified", added=("hi",)),
                cf("docs/guide.rst", binary=False, added=("x",)))
    assert sev(found) == [Severity.MEDIUM]


def test_other_test_files_do_not_count_as_source():
    found = run(cf("tests/files/a.xz"), cf("tests/test_x.py", binary=False, added=("assert 1",)))
    assert sev(found) == [Severity.MEDIUM]


# ---- not the xz shape -----------------------------------------------------------------------

def test_source_change_in_the_same_pr_downgrades_to_nothing_for_a_non_executable_blob():
    found = run(cf("tests/files/a.xz"), cf("src/lib.c", binary=False, status="modified", added=("int x;",)))
    assert sev(found) == [Severity.LOW]  # an archive is still worth a LOW; see below


def test_media_assets_in_test_paths_are_ignored():
    assert run(cf("tests/img/a.png"), cf("tests/img/b.JPG"), cf("test/fonts/x.woff2")) == []


def test_binary_outside_a_test_path_is_ignored_unless_archive_or_executable():
    assert run(cf("data/blob.db")) == []
    assert sev(run(cf("vendor/tool.exe"))) == [Severity.LOW]
    assert sev(run(cf("lib/x.so"))) == [Severity.LOW]
    assert sev(run(cf("a/b.wasm", status="modified"))) == [Severity.LOW]
    assert sev(run(cf("dist/pkg.tgz"))) == [Severity.LOW]
    assert sev(run(cf("x/y.whl"))) == [Severity.LOW]


def test_text_files_never_fire_even_with_binary_looking_names():
    assert run(cf("tests/files/a.xz", binary=False, added=("text",))) == []


def test_removed_and_pure_renamed_binaries_are_ignored():
    assert run(cf("tests/files/a.xz", status="removed")) == []
    assert run(cf("tests/files/b.xz", status="renamed", old_path="tests/files/a.xz")) == []


def test_extension_and_path_matching_is_case_insensitive_and_normalised():
    assert sev(run(cf("TESTS/FILES/A.XZ"))) == [Severity.MEDIUM]
    assert sev(run(cf("./tests//files/a.xz"))) == [Severity.MEDIUM]


def test_a_directory_merely_containing_test_in_its_name_is_not_a_test_path():
    assert run(cf("contest/data.dat")) == []
    assert run(cf("latest/data.dat")) == []


def test_no_files_no_findings():
    assert run() == []


def test_findings_are_capped_so_a_hostile_pr_cannot_flood_the_report():
    files = [cf(f"tests/files/{i}.xz") for i in range(200)]
    found = run(*files)
    assert 1 <= len(found) <= 10


def test_finding_is_explainable():
    f = run(cf("tests/files/a.xz"))[0]
    assert f.rationale.strip() and f.remediation.strip() and f.evidence.strip()


def test_registered_with_a_unique_id():
    ids = [r.id for r in default_registry().rules()]
    assert ids.count("BINARY-IN-TESTS") == 1
