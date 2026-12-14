# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz the rule for moving 'latest'.

Contract, in scripts/latest.py's words: "A release moves an image's
'latest' when its version is at least the highest release version
already in that image's repository, by SemVer 2.0.0 precedence."

* "Only tags that parse as SemVer count", with "an optional leading
  'v', and '_' before build metadata".
* "Pre-releases never move 'latest' and never count as the highest."
* "Build metadata does not count, in SemVer's '+' form or the '_'
  form Docker tags carry instead: 1.2.3_build.5 equals 1.2.3."
* "Equal counts as highest, so re-running the highest release
  converges."
* "A tag longer than Docker's 128-character limit is not a tag, so a
  registry listing one has it ignored rather than failing the step."

So ``decide(candidate, tags).move`` holds exactly when the candidate
is a release at least as high as every release in ``tags``, or tags
hold none; ``highest`` is "" or a tag of the highest release. Neither
the order of ``tags`` nor added non-SemVer and pre-release tags
change that. ``parse`` and ``is_release`` are checked against an
independent reading of the SemVer grammar.

Input: lines of UTF-8 (undecodable bytes as surrogate escapes). The
first line is the candidate, the rest the repository's tags. Every
line reaches the rule as it is: a registry's tag list comes from crane
unchecked against refs.TAG, so SemVer's '+' form, overlong tags and
numbers past int()'s 4,300-digit limit all arrive. Run with no
arguments to fuzz from the seeds below.
"""

from __future__ import annotations

import string
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import cast

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.latest import Decision, Version, decide, is_release, parse  # noqa: E402
from tests.fuzz import Atheris, fuzz_argv  # noqa: E402

_DIGITS = frozenset(string.digits)
_IDENTIFIER = frozenset(string.ascii_letters + string.digits + "-")
# Docker's tag grammar caps a tag at 128 characters (refs.TAG).
LONGEST_TAG = 128
# Tags that must never change a decision: not SemVer, or a pre-release
# that would outrank nearly every release if pre-releases counted.
NOISE = ("latest", "v1.2", "1.2.3.4", "sha256-0a.sig", f"{'9' * 120}.0.0-rc")

SemVer = tuple[tuple[int, int, int], bool]


def _number(text: str) -> bool:
    """A SemVer numeric identifier: digits, with no leading zero."""
    if text == "0":
        return True
    return text[:1] in _DIGITS - {"0"} and all(char in _DIGITS for char in text)


def _identifiers(text: str, numbers_canonical: bool) -> bool:
    for part in text.split("."):
        if not part or not all(char in _IDENTIFIER for char in part):
            return False
        numeric = all(char in _DIGITS for char in part)
        if numbers_canonical and numeric and not _number(part):
            return False
    return True


def semver(tag: str) -> SemVer | None:
    """(release, is pre-release) of ``tag`` by SemVer 2.0.0, or None."""
    if len(tag) > LONGEST_TAG:
        return None
    rest = tag[1:] if tag.startswith("v") else tag
    cuts = [index for index in (rest.find("+"), rest.find("_")) if index >= 0]
    if cuts:
        cut = min(cuts)
        if not _identifiers(rest[cut + 1 :], numbers_canonical=False):
            return None
        rest = rest[:cut]
    core, dash, prerelease = rest.partition("-")
    if dash and not _identifiers(prerelease, numbers_canonical=True):
        return None
    fields = core.split(".")
    if len(fields) != 3 or not all(_number(field) for field in fields):
        return None
    major, minor, patch = (int(field) for field in fields)
    return (major, minor, patch), bool(dash)


def verify_parse(tag: str, version: object) -> None:
    """``version`` is ``tag`` read as SemVer, or None when it is not."""
    expected = semver(tag)
    if expected is None:
        if version is not None:
            raise AssertionError(f"parse({tag!r}) is {version!r}, not None")
        return
    if not isinstance(version, Version):
        raise AssertionError(f"parse({tag!r}) is {version!r}, not a Version")
    release = version.release
    if (
        version.tag != tag
        or type(release) is not tuple
        or any(type(field) is not int for field in release)
        or (release, version.prerelease) != expected
        or type(version.prerelease) is not bool
    ):
        raise AssertionError(f"parse({tag!r}) is {version!r}, not {expected!r}")


def verify_is_release(tag: str, result: object) -> None:
    """``result`` says whether ``tag`` is a SemVer release."""
    expected = semver(tag)
    if result is not (expected is not None and not expected[1]):
        raise AssertionError(f"is_release({tag!r}) is {result!r}")


def verify_decision(candidate: str, tags: Sequence[str], decision: object) -> None:
    """``decision`` follows the rule for ``candidate`` against ``tags``."""
    if not isinstance(decision, Decision) or type(decision.move) is not bool:
        raise AssertionError(f"decide returned {decision!r}")
    if type(decision.reason) is not str or not decision.reason:
        raise AssertionError(f"decide gave no reason: {decision!r}")
    version = semver(candidate)
    releases = [found[0] for found in map(semver, tags) if found and not found[1]]
    top = max(releases, default=None)
    if version is None or version[1]:
        move, highest = False, None
    else:
        move = top is None or version[0] >= top
        highest = top
    if decision.move is not move:
        raise AssertionError(f"decide({candidate!r}, {tags!r}) moved: {decision}")
    if highest is None or top is None:
        if decision.highest != "":
            raise AssertionError(f"decide names highest {decision.highest!r}")
        return
    named = semver(decision.highest)
    if decision.highest not in tags or named is None or named != (top, False):
        raise AssertionError(
            f"decide names {decision.highest!r}, not a tag of release {top}"
        )


def verify_same_outcome(first: Decision, second: Decision) -> None:
    """Two decisions on the same releases move alike, past one release."""
    highest = semver(first.highest) if first.highest else None
    other = semver(second.highest) if second.highest else None
    if first.move is not second.move or highest != other:
        raise AssertionError(f"{first} and {second} differ")


def check(data: bytes) -> None:
    """Raise when ``data``, as candidate and tags, breaks the rule."""
    text = data.decode("utf-8", "surrogateescape")
    lines = text.split("\n")
    for line in lines:
        verify_parse(line, parse(line))
        verify_is_release(line, is_release(line))
    candidate, tags = lines[0], lines[1:]
    decision = decide(candidate, list(tags))
    verify_decision(candidate, tags, decision)
    # Each call gets its own copy, so a decide that alters its argument
    # cannot change the tags the oracle judges it by, and every decision
    # is judged in full against the tags it was given.
    for given in (tags[::-1], [*NOISE, *tags, *NOISE]):
        other = decide(candidate, list(given))
        verify_decision(candidate, given, other)
        verify_same_outcome(decision, other)
    other = decide(candidate, iter(list(tags)))
    verify_decision(candidate, tags, other)
    verify_same_outcome(decision, other)


SEEDS: tuple[bytes, ...] = (
    b"2.0.1\n2.0.0\n1.9.9",
    b"1.2.5\n2.0.0\n1.0.0",
    b"2.0.0\n2.0.0",
    b"v1.2.3\n1.2.3_build.5\n1.2.3+b.1\nv1.2.3",
    b"1.2.3_build.5\n1.2.3",
    b"1.2.3-rc.1\n1.0.0",
    b"1.0.0\n2.0.0-rc.1\nlatest\nsha256-ab.sig\n1.2-STAGING-latest",
    b"1.0.0\nlatest",
    b"1.0.0",
    b"01.2.3\n1.2.3-01\n1.2.3-0a\n1.2.3-\n1.2.3+\n1.2.3_b_c\nV1.2.3\n1.2",
    b"1.2.3-alpha-1.0.x-y\n1.2.3-rc_build\n1.2.3+0001\n1.2.3-rc+build",
    b"10.0.0\n9.99.99\n10.0.0-rc\n10.0.0_1",
    b"1" * 42 + b"." + b"1" * 42 + b"." + b"1" * 42 + b"\n1.0.0",
    b"1.2.3-" + b"a" * 122 + b"\n1.2.4",
    b"0.0.0\n0.0.0-0",
    b"\xff1.0.0\n1.0.0\n\xed\xa0\x80",
    b"",
    # Registry tags outside Docker's grammar: '+' metadata, and lengths
    # either side of its 128-character cap.
    b"1.2.3+b.1\n1.2.3+b.2\n1.2.4+b\n1.2.4-rc+b",
    b"1.0." + b"1" * 124 + b"\n1.0." + b"1" * 125 + b"\n1.0.0+" + b"b" * 123,
    b"1.0.0\n" + b"9" * 4301 + b".0.0\n0.9.0",
)


def main() -> None:
    """Fuzz ``check`` under Atheris, from the seeds unless given inputs."""
    # Atheris is an optional dependency used only when fuzzing.
    import atheris  # type: ignore[import-not-found,unused-ignore]

    fuzzer = cast(Atheris, atheris)
    fuzzer.instrument_all()
    fuzzer.Setup(fuzz_argv(sys.argv, SEEDS), check)
    fuzzer.Fuzz()


if __name__ == "__main__":
    main()
