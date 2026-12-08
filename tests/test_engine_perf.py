"""NFR-06: a bundle as large as the byte cap must scan inside the time budget, with room to spare.

The cap was raised from 5 to 16 MiB because EXEC-DROPPER got about 5x faster on bundles. If a rule
change makes any rule slower again, this test fails before a real bundle PR turns INCOMPLETE.
Run with: pytest -m perf
"""

import random
import time
from pathlib import Path

import pytest

from pr_scanner.engine import Engine, Limits
from pr_scanner.models import ChangedFile, Diff
from pr_scanner.policy import Policy
from pr_scanner.rules import default_registry

pytestmark = pytest.mark.perf

# Local runs take about 30 s for 16 MiB. The test allows 45 s (the budget is 60 s), so a slower CI
# machine is tolerated but a real regression is not.
CEILING_SECONDS = 45.0

_PLAIN = ["function", "var", "return", "this", "require", "const", "if", "else", "for", "module.exports",
          "=>", "Buffer", "push", "apply", "prototype", "length", "'use strict'", "new Promise"]
# Words the rules look for (tests/fixtures/bundle_hot_words.txt), planted often so the rules do real work
# and not only the fast skip path.
_HOT = [
    w for w in (Path(__file__).resolve().parent / "fixtures" / "bundle_hot_words.txt").read_text(encoding="utf-8").splitlines()
    if w and not w.startswith("#")
]


def _bundle(megabytes: int, density: float) -> Diff:
    rnd = random.Random(2)
    lines, total, n = [], 0, 0
    while total < megabytes * 1024 * 1024:
        size, out, used = rnd.choice([120, 2000, 50000]), [], 0
        while used < size:
            word = rnd.choice(_HOT) if rnd.random() < density else rnd.choice(_PLAIN)
            piece = f"{word}{rnd.choice('(){};,. ')}{rnd.choice('abcdefghij')}{rnd.randint(0, 999)} "
            out.append(piece)
            used += len(piece)
        text = "".join(out)
        n += 1
        lines.append((n, text))
        total += len(text)
    f = ChangedFile(path="dist/index.cjs", status="added", added_lines=tuple(lines))
    return Diff(head_sha="a" * 40, base_sha="b" * 40, files=(f,))


@pytest.mark.parametrize("density", [0.0005, 0.3], ids=["ordinary-bundle", "dense-signals"])
def test_a_bundle_at_the_byte_cap_scans_inside_the_budget(density):
    cap = Limits().max_added_bytes
    d = _bundle(15, density)  # just under the cap, so the byte limit itself is not hit
    assert d.total_added_bytes < cap
    t0 = time.perf_counter()
    r = Engine(default_registry()).scan(d, Policy())
    elapsed = time.perf_counter() - t0
    assert not r.incomplete and not r.errors
    assert elapsed < CEILING_SECONDS, f"{elapsed:.1f}s"
