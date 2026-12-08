"""BINARY-IN-TESTS: opaque binaries that arrive where a reviewer cannot read them.

The xz backdoor (2024) hid its payload in "corrupted" binary test files; the diff showed no text
at all, so every text rule was blind. This rule looks at paths and the parser's binary flag only
(ADR-0004): the file is never opened.

* MEDIUM: a binary that is not a plain media asset (image, font, audio, video, PDF) is added or
  modified in a test or fixture path while no source file changes in the same PR.
* LOW: an added or modified executable or archive (``.exe``, ``.so``, ``.node``, ``.wasm``,
  ``.zip``, ``.tgz``, ``.whl`` ...) anywhere else, or beside source changes.

Evidence (2,937 real merged PRs, docs/PROGRESS.md): the MEDIUM shape occurs in 0, the LOW signal
in about 0.4%. Known limits: an attacker can put source changes in the same PR to avoid MEDIUM
(it then drops to LOW for archives and executables, and to nothing for other blobs); a blob
outside test paths with an unknown extension is not flagged; the contents are never inspected.
"""

from __future__ import annotations

import posixpath
import re
from typing import Sequence

from ..models import ChangedFile, Diff, Finding, Severity
from .base import Rule

_TEST_DIRS = frozenset({"test", "tests", "testdata", "test_data", "fixture", "fixtures", "__tests__", "spec", "e2e"})
_MEDIA = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".icns", ".webp", ".bmp", ".avif", ".tif", ".tiff",
    ".ttf", ".otf", ".woff", ".woff2", ".eot", ".mp3", ".mp4", ".mov", ".wav", ".ogg", ".webm",
    ".pdf", ".psd", ".ai", ".sketch",
})
_ARCHIVE_OR_EXEC = frozenset({
    ".xz", ".gz", ".tgz", ".bz2", ".zip", ".7z", ".tar", ".zst", ".lzma", ".jar", ".whl",
    ".so", ".dll", ".exe", ".dylib", ".a", ".o", ".class", ".wasm", ".node", ".pyc",
})
_DOC_EXT = frozenset({".md", ".rst", ".txt", ".adoc"})
_MAX_FINDINGS = 5


def _norm(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/").lower())


def _in_test_path(p: str) -> bool:
    return any(part in _TEST_DIRS for part in p.split("/")[:-1])


def _ext(p: str) -> str:
    return posixpath.splitext(p)[1]


def _is_source_change(f: ChangedFile) -> bool:
    if f.is_binary:
        return False
    p = _norm(f.path)
    return not (_ext(p) in _DOC_EXT or _in_test_path(p) or p.startswith("docs/"))


class BinaryInTests(Rule):
    id = "BINARY-IN-TESTS"
    version = "1"
    category = "opaque-content"
    description = "binary files added where no reviewer can read them (xz-style test blobs)"

    def evaluate(self, diff: Diff) -> Sequence[Finding]:
        binaries = [f for f in diff.files if f.is_binary and f.status in ("added", "modified")]
        if not binaries:
            return ()
        no_source = not any(_is_source_change(f) for f in diff.files)
        out: list[Finding] = []
        for f in binaries:
            p = _norm(f.path)
            ext = _ext(p)
            if ext in _MEDIA:
                continue
            if no_source and _in_test_path(p):
                sev = Severity.MEDIUM
                why = (
                    "A binary file changed in a test or fixture path and nothing else in this PR is "
                    "source code. The xz backdoor (2024) was hidden in exactly such files; a "
                    "reviewer cannot read the diff."
                )
            elif ext in _ARCHIVE_OR_EXEC:
                sev = Severity.LOW
                why = "An executable or archive was added or changed; its contents are not visible in the diff."
            else:
                continue
            out.append(
                Finding(
                    rule_id=self.id, severity=sev, file=f.path, line=1,
                    evidence=f"{f.status} binary {posixpath.basename(f.path)[:120]}",
                    rationale=why,
                    remediation="Check where the file came from and why it is needed; prefer generating it "
                    "in the test from readable source, or record its origin and checksum in the PR.",
                    confidence=0.6,
                )
            )
            if len(out) >= _MAX_FINDINGS:
                break
        return tuple(out)
