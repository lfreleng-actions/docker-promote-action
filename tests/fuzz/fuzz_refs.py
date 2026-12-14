# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz registry bases, login endpoints and canonical repositories.

Contracts, in scripts/refs.py's words:

* ``base_problem``: "Why base is not a usable registry base, or None
  when it is". A base is ``host[:port]`` with an optional repository
  path; the host follows "Docker's domain grammar: dot-separated
  labels of at most 63 characters (DNS's limit), each starting and
  ending alphanumeric with hyphens only inside, and an optional port
  of at most 5 digits", or a bracketed IPv6 address. It must also be a
  registry by "Docker's rule: a leading component with '.' or ':', or
  localhost", carry a port in "1-65535, read as decimal", and a path
  of "lowercase alphanumeric runs joined by '.', '_', '__' or '-', in
  '/'-separated parts". The verdict is checked against an independent
  reading of that grammar, for refusals as well as acceptances.
* ``login_endpoint``: "everything before the first '/'". For an
  accepted base it holds no '/', matches ``REGISTRY`` in full, is a
  registry, and carries any port in 1-65535.
* ``canonical_repository``: "Hosts are case-insensitive, and Docker
  Hub's familiar forms name one repository: docker.io/app,
  index.docker.io/app and docker.io/library/app". It is idempotent,
  lower-cases the host alone, and maps those three forms to one string.

Input: the bytes as the runner hands an input to Python, UTF-8 with
undecodable bytes as surrogate escapes. Run with no arguments to fuzz
from the seeds below.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import cast

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.refs import (  # noqa: E402  (needs the path above)
    REGISTRY,
    base_problem,
    canonical_repository,
    is_registry,
    login_endpoint,
)
from tests.fuzz import Atheris, fuzz_argv, grammar  # noqa: E402


def expected_base_ok(base: str) -> bool:
    """Whether ``base`` is a usable registry base, read from the grammar."""
    return grammar.base_ok(base)


def verify_base_problem(base: str, problem: object) -> None:
    """``problem`` is a reason exactly when the grammar refuses ``base``."""
    if problem is not None and not (type(problem) is str and problem):
        raise AssertionError(f"base_problem({base!r}) returned {problem!r}")
    if (problem is None) != expected_base_ok(base):
        verdict = "accepted" if problem is None else f"refused ({problem})"
        raise AssertionError(f"base_problem {verdict} {base!r}")


def verify_login_endpoint(base: str, endpoint: object) -> None:
    """``endpoint`` is the host[:port] of the accepted ``base``."""
    slash = base.find("/")
    expected = base if slash < 0 else base[:slash]
    if type(endpoint) is not str or endpoint != expected:
        raise AssertionError(f"login_endpoint({base!r}) is {endpoint!r}")
    if "/" in endpoint or not REGISTRY.fullmatch(endpoint):
        raise AssertionError(f"login endpoint {endpoint!r} is not a host[:port]")
    if not is_registry(endpoint):
        raise AssertionError(f"login endpoint {endpoint!r} is not a registry")
    parts = grammar.split_host(endpoint)
    port = parts[1] if parts else None
    if port is not None and not 1 <= (grammar.port(port) or 0) <= 65535:
        raise AssertionError(f"login endpoint {endpoint!r} has port {port!r}")


def verify_canonical(repository: str, canonical: object) -> None:
    """``canonical`` lower-cases the host alone, Docker Hub folded."""
    expected = grammar.canonical(repository)
    if type(canonical) is not str or canonical != expected:
        raise AssertionError(
            f"canonical_repository({repository!r}) is {canonical!r}, not {expected!r}"
        )


def verify_idempotent(canonical: str, again: object) -> None:
    """Canonicalising a canonical repository changes nothing."""
    if again != canonical:
        raise AssertionError(f"canonical_repository({canonical!r}) is {again!r}")


def verify_hub_forms(name: str, forms: dict[str, str]) -> None:
    """The Docker Hub spellings of ``name`` all canonicalise alike."""
    expected = f"docker.io/library/{name}"
    for form, canonical in forms.items():
        if canonical != expected:
            raise AssertionError(
                f"{form!r} canonicalises to {canonical!r}, not {expected!r}"
            )


def _hub_forms(name: str) -> dict[str, str]:
    """Docker Hub's spellings of ``name``, canonicalised."""
    hosts = [*grammar.HUB, *(host.upper() for host in grammar.HUB)]
    spellings = [f"{host}/{name}" for host in hosts]
    spellings += [f"{host}/library/{name}" for host in hosts]
    return {form: canonical_repository(form) for form in spellings}


def check(data: bytes) -> None:
    """Raise when ``data``, as a base, breaks a contract above."""
    base = data.decode("utf-8", "surrogateescape")
    problem = base_problem(base)
    verify_base_problem(base, problem)
    canonical = canonical_repository(base)
    verify_canonical(base, canonical)
    verify_idempotent(canonical, canonical_repository(canonical))
    if problem is not None:
        return
    verify_login_endpoint(base, login_endpoint(base))
    slash = base.find("/")
    path = "" if slash < 0 else base[slash + 1 :]
    if path and "/" not in path:
        verify_hub_forms(path, _hub_forms(path))


SEEDS: tuple[bytes, ...] = (
    b"nexus3.onap.org:10003",
    b"nexus3.onap.org:10002/",
    b"acme.jfrog.io/docker-release",
    b"acme.jfrog.io/Docker-Release",
    b"localhost",
    b"localhost:5000/team",
    b"localhost:0",
    b"localhost:65535",
    b"localhost:65536",
    b"nexus3.onap.org:08080",
    b"nexus3.onap.org:000080",
    b"nexus3.onap.org:99999999999999999999",
    b"[::1]:5000/team",
    b"[::1]",
    b"[:::]:5000",
    b"[deadbeef]:5000",
    b"[::1]x:5000",
    b"registry/team",
    b"https://nexus3.onap.org:10002",
    b"ghcr.io/org/a.b_c__d-e---f",
    b"ghcr.io/a___b",
    b"ghcr.io/a..b",
    b"ghcr.io//a",
    b"bad-.example.org",
    b"a" * 63 + b".example:5000",
    b"a" * 64 + b".example:5000",
    b"docker.io/app",
    b"Docker.IO/app",
    b"index.docker.io/library/app",
    b"INDEX.DOCKER.IO/org/app",
    b"ghcr.io/" + b"a" * 255,
    b"ghcr.io/\xff",
    b"\xc3\x84.example.org",
    b"",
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
