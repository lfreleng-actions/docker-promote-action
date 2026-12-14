# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz the release-file inputs, containers_json and images_json.

Contracts, in scripts/settings.py's words: "Everything here runs
before the first registry call, so a malformed release file or input
fails the step having touched nothing." It fails with
``ActionError``, which main() reports as an error annotation.

* ``parse_containers``: "The (name, version) pairs of containers_json,
  checked in full": a non-empty JSON array of {name, version} objects
  with string values, each name a repository path (refs.PATH), each
  version a Docker tag, and no name twice, since "each name promotes
  to one destination".
* ``parse_images``: "The images of images_json, checked in full; other
  keys are ignored": a non-empty JSON array of {image, digest} objects
  with string values, each image a registry base with a repository
  path of at most 255 characters, each digest a digest. There is "One
  entry per repository, the first given", with Docker Hub's forms and
  the host's case folded, and a repository given two digests is
  refused.

The expected result is derived from the decoded JSON, in order and in
full, and a refusal must match an input the contract refuses. Paths,
tags, images, digests and repository aliases are read by
tests/fuzz/grammar.py, which shares no code with scripts.refs, so a
validator there that accepts too much or too little is caught.
Nesting past json's recursion limit is refused, and where that limit
falls depends on the stack: the oracle's decoder sits deeper than
production's, so a refusal of input it could not decode stands, and an
acceptance is judged on a decode with more headroom. Each
refusal is then printed by ``gha.annotate``, as main() does, to a
strict UTF-8 stream, where it must come out as one annotation line.

Input: the first byte picks the target (even: containers_json, odd:
images_json); the rest is the input's value as the runner hands it to
Python, UTF-8 with undecodable bytes as surrogate escapes. Run with no
arguments to fuzz from the seeds below.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from typing import cast

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import gha  # noqa: E402  (needs the path above)
from scripts.gha import ActionError  # noqa: E402
from scripts.settings import parse_containers, parse_images  # noqa: E402
from tests.fuzz import Atheris, fuzz_argv, grammar  # noqa: E402

PREFIX = "::error::"


HEADROOM = 100


def _decoded(raw: str) -> list[object] | None:
    """The non-empty JSON array ``raw`` holds, or None.

    Raises RecursionError, unlike a refusal, when ``raw`` nests too
    deeply for this decoder to tell.
    """
    try:
        data: object = json.loads(raw)
    except ValueError:
        return None
    return cast(list[object], data) if isinstance(data, list) and data else None


def _strings(entry: object, keys: tuple[str, str]) -> tuple[str, str] | None:
    if not isinstance(entry, dict):
        return None
    fields = cast(dict[str, object], entry)
    first, second = fields.get(keys[0]), fields.get(keys[1])
    if not isinstance(first, str) or not isinstance(second, str):
        return None
    return first, second


def expected_containers(raw: str) -> list[tuple[str, str]] | None:
    """The pairs ``raw`` names, or None when the contract refuses it.

    Raises RecursionError when ``raw`` nests too deeply to decode.
    """
    data = _decoded(raw)
    if data is None:
        return None
    pairs: list[tuple[str, str]] = []
    names: set[str] = set()
    for entry in data:
        pair = _strings(entry, ("name", "version"))
        if pair is None or not grammar.path_ok(pair[0]):
            return None
        if not grammar.tag_ok(pair[1]):
            return None
        if pair[0] in names:
            return None
        names.add(pair[0])
        pairs.append(pair)
    return pairs


def expected_images(raw: str) -> list[tuple[str, str]] | None:
    """(image, digest) per repository, first given, or None if refused.

    Raises RecursionError when ``raw`` nests too deeply to decode.
    """
    data = _decoded(raw)
    if data is None:
        return None
    first: dict[str, tuple[str, str]] = {}
    conflict = False
    for entry in data:
        pair = _strings(entry, ("image", "digest"))
        if pair is None or not grammar.image_ok(pair[0]):
            return None
        if not grammar.digest_ok(pair[1]):
            return None
        kept = first.setdefault(grammar.canonical(pair[0]), pair)
        conflict = conflict or kept[1] != pair[1]
    return None if conflict else list(first.values())


def verify_accepted(
    raw: str, expected: list[tuple[str, str]] | None, got: list[tuple[str, str]]
) -> None:
    """An accepted input is one the contract accepts, with its values."""
    if expected is None:
        raise AssertionError(f"accepted {raw!r}, which the contract refuses")
    if got != expected or any(type(a) is not str or type(b) is not str for a, b in got):
        raise AssertionError(f"{raw!r} gave {got!r}, not {expected!r}")


def verify_refused(raw: str, expected: list[tuple[str, str]] | None) -> None:
    """A refused input is one the contract refuses."""
    if expected is not None:
        raise AssertionError(f"refused {raw!r}, which names {expected!r}")


def annotation(message: str) -> bytes:
    """What gha.annotate writes for ``message``, on a strict UTF-8 stream."""
    buffer = io.BytesIO()
    stream = io.TextIOWrapper(buffer, encoding="utf-8", errors="strict", newline="")
    with contextlib.redirect_stdout(stream):
        gha.annotate("error", message)
    stream.flush()
    return buffer.getvalue()


def _unescape(payload: str) -> str:
    """Undo the workflow command escapes: %25, %0D and %0A.

    Any other '%' is a character the escaping should have encoded.
    """
    codes = {"%25": "%", "%0D": "\r", "%0A": "\n"}
    out: list[str] = []
    index = 0
    while index < len(payload):
        code = payload[index : index + 3]
        if code in codes:
            out.append(codes[code])
            index += 3
        elif payload[index] == "%":
            raise AssertionError(f"unescaped '%' in {payload!r}")
        else:
            out.append(payload[index])
            index += 1
    return "".join(out)


def verify_annotation(message: str, written: bytes) -> None:
    """``written`` is one error annotation line carrying ``message``.

    gha.annotate documents that a lone surrogate, which UTF-8 cannot
    carry, is shown as its backslash escape.
    """
    text = written.decode("utf-8")
    if not text.startswith(PREFIX) or not text.endswith("\n"):
        raise AssertionError(f"{written!r} is not an error annotation line")
    payload = text[len(PREFIX) : -1]
    if "\n" in payload or "\r" in payload:
        raise AssertionError(f"{written!r} spans more than one line")
    shown = message.encode("utf-8", "backslashreplace").decode("utf-8")
    if _unescape(payload) != shown:
        raise AssertionError(f"{written!r} does not carry {message!r}")


def _expected(raw: str, images: bool) -> list[tuple[str, str]] | None:
    return expected_images(raw) if images else expected_containers(raw)


def expected_with_headroom(raw: str, images: bool) -> list[tuple[str, str]] | None:
    """``_expected`` with ``HEADROOM`` more frames than the caller had.

    Settles an input production decoded but the oracle, called from
    deeper in the stack, could not. Raises RecursionError when even
    that is not enough.
    """
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(limit + HEADROOM)
    try:
        return _expected(raw, images)
    finally:
        sys.setrecursionlimit(limit)


def check(data: bytes) -> None:
    """Raise when ``data``, as a release-file input, breaks a contract."""
    raw = data[1:].decode("utf-8", "surrogateescape")
    images = bool(data[:1]) and data[0] % 2 == 1
    try:
        expected = _expected(raw, images)
        decided = True
    except RecursionError:
        expected, decided = None, False
    try:
        if images:
            got = [(pushed.image, pushed.digest) for pushed in parse_images(raw)]
        else:
            got = parse_containers(raw)
    except ActionError as err:
        # settings.py: "Nesting past json's recursion limit raises
        # RecursionError", which it refuses; input the oracle could not
        # decode either is past that limit.
        if decided:
            verify_refused(raw, expected)
        verify_annotation(str(err), annotation(str(err)))
        return
    if not decided:
        try:
            expected = expected_with_headroom(raw, images)
        except RecursionError:
            # From CPython 3.12 the recursion limit does not bound
            # json, and the extra frames cannot help: undecided.
            return
    verify_accepted(raw, expected, got)


_DIGEST = "sha256:" + "0" * 64
_OTHER = "sha512:" + "f" * 128


def _containers(*entries: object) -> bytes:
    return b"\x00" + json.dumps(list(entries)).encode()


def _images(*entries: object) -> bytes:
    return b"\x01" + json.dumps(list(entries)).encode()


def _pushed(image: str, digest: str = _DIGEST) -> dict[str, str]:
    return {"image": image, "digest": digest}


NEST = "@nest@"


def nested(data: bytes, depth: int) -> bytes:
    """``data`` with its one ``NEST`` value as ``depth`` nested arrays."""
    return data.replace(json.dumps(NEST).encode(), b"[" * depth + b"]" * depth)


SEEDS: tuple[bytes, ...] = (
    _containers({"name": "app", "version": "1.0.0-STAGING"}),
    _containers(
        {"name": "onap/policy-api", "version": "4.1.0-STAGING-latest"},
        {"name": "a.b_c__d-e", "version": "1"},
    ),
    _containers({"name": "a", "version": "1"}, {"name": "a", "version": "2"}),
    _containers({"name": "a", "version": "v" * 128}),
    _containers({"name": "a", "version": "v" * 129}),
    _containers({"name": "App", "version": "1"}),
    _containers({"name": "a__b/c-d", "version": "_1.-"}),
    _containers({"name": "a___b", "version": "1"}),
    _containers({"name": "a", "version": ".1"}),
    _containers({"name": "a", "version": 1}, {"name": "a"}),
    _containers({"name": "a", "version": "\ud800"}),
    _containers({"name": "\udcff\n::warning::x", "version": "-1"}),
    _containers("a:1", True, None),
    b"\x00" + '[{"name": "\u00e4", "version": "1"}]'.encode(),
    b"\x00{}",
    b"\x00[]",
    b"\x00\xff",
    b"",
    b"\x00" + b"[" * 10_050,
    _images(_pushed("ghcr.io/org/app"), _pushed("nexus3.onap.org:10002/app")),
    _images(_pushed("docker.io/app"), _pushed("index.docker.io/library/app")),
    _images(_pushed("docker.io/app"), _pushed("DOCKER.IO/library/app", _OTHER)),
    _images(_pushed("ghcr.io/" + "a" * grammar.PATH_LIMIT)),
    _images(_pushed("ghcr.io/" + "a" * (grammar.PATH_LIMIT + 1))),
    _images(_pushed("[::1]:5000/team/app", _OTHER), {**_pushed("a.b/c"), "x": 1}),
    _images(_pushed("ghcr.io"), _pushed("onap/app"), _pushed("ghcr.io/a:1.0")),
    _images(_pushed("ghcr.io/a", "sha256:abc"), _pushed("ghcr.io/a", "\ud800")),
    _images(_pushed("ghcr.io/a", "sha256:" + "0" * 63)),
    _images(_pushed("ghcr.io/a", "sha384:" + "a" * 96), _pushed("ghcr.io/b")),
    _images(_pushed("ghcr.io/a", "sha256:" + "A" * 64)),
    _images(_pushed("ghcr.io/a", "md5:" + "0" * 32)),
    _images(_pushed("localhost:0/a")),
    _images(_pushed("[deadbeef]:5000/a")),
    b"\x01" + b"[" * 10_050,
    nested(_images({**_pushed("ghcr.io/a"), "x": NEST}), 995),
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
