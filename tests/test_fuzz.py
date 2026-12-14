# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""The fuzz harnesses: every seed replayed, every oracle shown to fail.

Atheris is not needed here; the harnesses import it only to fuzz.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Iterable
from types import SimpleNamespace
from unittest import mock

from scripts import settings
from scripts.latest import Decision, Version
from tests.fuzz import fuzz_argv, fuzz_latest, fuzz_refs, fuzz_release_inputs
from tests.support import ROOT

HARNESSES = (fuzz_refs, fuzz_release_inputs, fuzz_latest)
# A release tag exactly as long as Docker's 128-character tag limit.
LONGEST = "1.0." + "1" * 124


class SeedTest(unittest.TestCase):
    """Every seed holds the contract its harness checks."""

    def test_seeds_replay(self) -> None:
        for harness in HARNESSES:
            for index, seed in enumerate(harness.SEEDS):
                with self.subTest(harness=harness.__name__, seed=index):
                    harness.check(seed)


class HarnessContractTest(unittest.TestCase):
    """Arguments, seeds and discovery, as the central fuzz job expects."""

    def test_seeds_appended_without_a_named_file(self) -> None:
        seeds = (b"one", b"", b"\xff")
        args = fuzz_argv(["harness.py", "-runs=0"], seeds)
        directory = args.pop()
        self.addCleanup(shutil.rmtree, directory)
        self.assertEqual(args, ["harness.py", "-runs=0"])
        written: list[bytes] = []
        for name in sorted(os.listdir(directory)):
            with open(os.path.join(directory, name), "rb") as handle:
                written.append(handle.read())
        self.assertEqual(written, list(seeds))

    def test_named_file_replayed_alone(self) -> None:
        with tempfile.NamedTemporaryFile() as handle:
            argv = ["harness.py", "-runs=1", handle.name]
            self.assertEqual(fuzz_argv(argv, (b"seed",)), argv)

    def test_only_harnesses_import_atheris(self) -> None:
        try:
            listed = subprocess.run(
                ["git", "ls-files", "-z", "--", "*.py"],
                cwd=ROOT,
                capture_output=True,
                check=True,
            ).stdout.decode("utf-8")
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("not a git checkout")
        # Spelt in two parts, or this file would match the rule itself.
        needle = "import " + "atheris"
        found = sorted(
            path
            for path in listed.split("\0")
            if path and needle in (ROOT / path).read_text(encoding="utf-8")
        )
        expected = sorted(
            f"tests/fuzz/{harness.__name__.rpartition('.')[2]}.py"
            for harness in HARNESSES
        )
        self.assertEqual(found, expected)


class RefsOracleTest(unittest.TestCase):
    """fuzz_refs rejects wrong answers."""

    def test_base_problem_verdicts(self) -> None:
        wrong = {
            "localhost:0": None,
            "ghcr.io/a___b": None,
            "[deadbeef]:5000": None,
            "a" * 64 + ".example": None,
            "registry/team": None,
            "localhost:5000": "refused",
            "ghcr.io/a.b_c__d---e": "refused",
            "localhost": "",
        }
        for base, problem in wrong.items():
            with self.subTest(base=base), self.assertRaises(AssertionError):
                fuzz_refs.verify_base_problem(base, problem)

    def test_login_endpoint(self) -> None:
        for base, endpoint in (
            ("a.b:5000/c", "a.b"),
            ("a.b/c", "a.b/c"),
            ("a.b/c/d", "a.b/c"),
        ):
            with self.subTest(base=base), self.assertRaises(AssertionError):
                fuzz_refs.verify_login_endpoint(base, endpoint)

    def test_canonical_repository(self) -> None:
        for repository, canonical in (
            ("Docker.io/app", "Docker.io/app"),
            ("docker.io/app", "docker.io/app"),
            ("ghcr.io/Org/App", "ghcr.io/org/app"),
            ("GHCR.io/a", "GHCR.io/a"),
            ("index.docker.io/a/b", "index.docker.io/a/b"),
        ):
            with self.subTest(repository=repository):
                with self.assertRaises(AssertionError):
                    fuzz_refs.verify_canonical(repository, canonical)
        with self.assertRaises(AssertionError):
            fuzz_refs.verify_idempotent(
                "docker.io/library/a", "docker.io/library/library/a"
            )
        with self.assertRaises(AssertionError):
            fuzz_refs.verify_hub_forms(
                "app",
                {
                    "docker.io/app": "docker.io/library/app",
                    "index.docker.io/app": "index.docker.io/library/app",
                },
            )


class LatestOracleTest(unittest.TestCase):
    """fuzz_latest rejects wrong answers."""

    def test_parse(self) -> None:
        for tag, version in (
            ("1.2.3", None),
            ("1.2.3", Version("1.2.3", (1, 2, 4), False)),
            ("1.2.3", Version("v1.2.3", (1, 2, 3), False)),
            ("1.2.3", Version("1.2.3", (True, 2, 3), False)),
            ("1.2.3-rc", Version("1.2.3-rc", (1, 2, 3), False)),
            ("01.2.3", Version("01.2.3", (1, 2, 3), False)),
            ("1.2.3-01", Version("1.2.3-01", (1, 2, 3), True)),
            ("1.2.3_a_b", Version("1.2.3_a_b", (1, 2, 3), False)),
            ("1.2.3+b", None),
            # Docker's 128-character cap, either side.
            (LONGEST, None),
            (LONGEST + "1", Version(LONGEST + "1", (1, 0, int("1" * 125)), False)),
        ):
            with self.subTest(tag=tag, version=version):
                with self.assertRaises(AssertionError):
                    fuzz_latest.verify_parse(tag, version)

    def test_is_release(self) -> None:
        for tag, result in (("1.2.3-rc", True), ("1.2.3", 1), ("latest", True)):
            with self.subTest(tag=tag), self.assertRaises(AssertionError):
                fuzz_latest.verify_is_release(tag, result)

    def test_decide(self) -> None:
        cases: tuple[tuple[str, list[str], Decision], ...] = (
            # An older line's patch must not move latest.
            ("1.2.5", ["2.0.0"], Decision(True, "2.0.0", "r")),
            # Equal counts as highest.
            ("2.0.0", ["v2.0.0_b"], Decision(False, "v2.0.0_b", "r")),
            # Pre-releases never count as the highest.
            ("2.0.0", ["3.0.0-rc"], Decision(False, "3.0.0-rc", "r")),
            ("1.0.0-rc", [], Decision(True, "", "r")),
            ("2.0.1", ["2.0.0", "1.0.0"], Decision(True, "1.0.0", "r")),
            ("2.0.1", ["2.0.0"], Decision(True, "9.0.0", "r")),
            ("2.0.1", ["2.0.0"], Decision(True, "", "r")),
            ("2.0.1", [], Decision(True, "2.0.1", "r")),
            ("2.0.1", ["2.0.0"], Decision(True, "2.0.0", "")),
            # An integer must not pass as a boolean in the decision.
            ("2.0.1", ["2.0.0"], Decision(1, "2.0.0", "r")),  # type: ignore[arg-type]
            # A tag past Docker's cap never counts as the highest.
            ("1.0.0", [LONGEST + "1"], Decision(False, LONGEST + "1", "r")),
            ("1.0.0", ["1.2.3+b"], Decision(True, "", "r")),
        )
        for candidate, tags, decision in cases:
            with self.subTest(candidate=candidate, tags=tags, decision=decision):
                with self.assertRaises(AssertionError):
                    fuzz_latest.verify_decision(candidate, tags, decision)

    def test_decide_cannot_alter_the_tags(self) -> None:
        # A decide that empties the list it is given would otherwise
        # also empty the oracle's tags and pass a downgrade.
        real = fuzz_latest.decide

        def clearing(candidate: str, tags: Iterable[str]) -> Decision:
            if isinstance(tags, list):
                tags.clear()
            return real(candidate, tags)

        data = b"1.2.5\n2.0.0"
        fuzz_latest.check(data)
        with mock.patch.object(fuzz_latest, "decide", clearing):
            with self.assertRaises(AssertionError):
                fuzz_latest.check(data)

    def test_alternate_decisions_judged_in_full(self) -> None:
        # A decide that names an equivalent but unlisted tag, or gives no
        # reason, on an iterator alone must not pass as the same outcome.
        real = fuzz_latest.decide

        def fabricating(candidate: str, tags: Iterable[str]) -> Decision:
            decision = real(candidate, tags)
            if isinstance(tags, list):
                return decision
            return Decision(decision.move, "v" + decision.highest, decision.reason)

        def reasonless(candidate: str, tags: Iterable[str]) -> Decision:
            decision = real(candidate, tags)
            if isinstance(tags, list):
                return decision
            return Decision(decision.move, decision.highest, "")

        data = b"2.0.1\n2.0.0\n1.9.9"
        fuzz_latest.check(data)
        for wrong in (fabricating, reasonless):
            with self.subTest(wrong=wrong.__name__):
                with mock.patch.object(fuzz_latest, "decide", wrong):
                    with self.assertRaises(AssertionError):
                        fuzz_latest.check(data)

    def test_same_outcome(self) -> None:
        for second in (Decision(False, "2.0.0", "r"), Decision(True, "1.0.0", "r")):
            with self.subTest(second=second), self.assertRaises(AssertionError):
                fuzz_latest.verify_same_outcome(Decision(True, "2.0.0", "r"), second)


class ReleaseInputsOracleTest(unittest.TestCase):
    """fuzz_release_inputs rejects wrong answers."""

    def test_containers(self) -> None:
        raw = json.dumps([{"name": "a", "version": "1"}, {"name": "b", "version": "2"}])
        expected = fuzz_release_inputs.expected_containers(raw)
        for got in (
            [("b", "2"), ("a", "1")],
            [("a", "1")],
            [("a", "1"), ("b", "2"), ("b", "2")],
            [("a", "1"), ("b", "3")],
        ):
            with self.subTest(got=got), self.assertRaises(AssertionError):
                fuzz_release_inputs.verify_accepted(raw, expected, got)
        with self.assertRaises(AssertionError):
            fuzz_release_inputs.verify_refused(raw, expected)
        duplicate = json.dumps([{"name": "a", "version": "1"}] * 2)
        with self.assertRaises(AssertionError):
            fuzz_release_inputs.verify_accepted(
                duplicate,
                fuzz_release_inputs.expected_containers(duplicate),
                [("a", "1"), ("a", "1")],
            )

    def test_images(self) -> None:
        first, second = "sha256:" + "0" * 64, "sha256:" + "1" * 64
        same = json.dumps(
            [
                {"image": "docker.io/app", "digest": first},
                {"image": "index.docker.io/library/app", "digest": first},
            ]
        )
        expected = fuzz_release_inputs.expected_images(same)
        for got in (
            [("index.docker.io/library/app", first)],
            [("docker.io/app", first), ("index.docker.io/library/app", first)],
        ):
            with self.subTest(got=got), self.assertRaises(AssertionError):
                fuzz_release_inputs.verify_accepted(same, expected, got)
        conflict = json.dumps(
            [
                {"image": "ghcr.io/app", "digest": first},
                {"image": "GHCR.io/app", "digest": second},
            ]
        )
        with self.assertRaises(AssertionError):
            fuzz_release_inputs.verify_accepted(
                conflict,
                fuzz_release_inputs.expected_images(conflict),
                [("ghcr.io/app", first)],
            )
        long_path = json.dumps([{"image": "ghcr.io/" + "a" * 256, "digest": first}])
        with self.assertRaises(AssertionError):
            fuzz_release_inputs.verify_accepted(
                long_path,
                fuzz_release_inputs.expected_images(long_path),
                [("ghcr.io/" + "a" * 256, first)],
            )

    def test_validators_out_of_step(self) -> None:
        # Production validators made too permissive, or too strict, in
        # scripts.settings must disagree with the oracle's own reading.
        sha = "sha256:" + "0" * 64

        def containers(name: str, version: str) -> bytes:
            return b"\x00" + json.dumps([{"name": name, "version": version}]).encode()

        def images(*names: str, digest: str = sha) -> bytes:
            pushed = [{"image": name, "digest": digest} for name in names]
            return b"\x01" + json.dumps(pushed).encode()

        def no_base_problem(_base: str) -> None:
            return None

        def identity_repository(repository: str) -> str:
            return repository

        def remove_library(repository: str) -> str:
            return repository.replace("/library/", "/")

        cases: tuple[tuple[str, object, bytes], ...] = (
            (
                "TAG",
                re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,128}"),
                containers("a", "v" * 129),
            ),
            (
                "TAG",
                re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,126}"),
                containers("a", "v" * 128),
            ),
            ("TAG", re.compile(r"[A-Za-z0-9._-]+"), containers("a", ".1")),
            ("PATH", re.compile(r"[A-Za-z0-9._/-]+"), containers("App", "1")),
            (
                "PATH",
                re.compile(r"[a-z0-9]+(/[a-z0-9]+)*"),
                containers("a__b/c-d", "1"),
            ),
            (
                "DIGEST",
                re.compile(r"sha256:[0-9a-f]{1,64}"),
                images("ghcr.io/a", digest="sha256:abc"),
            ),
            (
                "DIGEST",
                re.compile(r"sha256:[0-9a-fA-F]{64}"),
                images("ghcr.io/a", digest="sha256:" + "A" * 64),
            ),
            (
                "DIGEST",
                re.compile(r"sha256:[0-9a-f]{64}"),
                images("ghcr.io/a", digest="sha512:" + "f" * 128),
            ),
            ("base_problem", no_base_problem, images("localhost:0/a")),
            ("base_problem", no_base_problem, images("[deadbeef]:5000/a")),
            ("MAX_PATH", 256, images("ghcr.io/" + "a" * 256)),
            (
                "canonical_repository",
                identity_repository,
                images("docker.io/app", "index.docker.io/library/app"),
            ),
            (
                "canonical_repository",
                identity_repository,
                images("GHCR.io/app", "ghcr.io/app"),
            ),
            (
                "canonical_repository",
                remove_library,
                images("ghcr.io/library/a", "ghcr.io/a"),
            ),
        )
        for name, wrong, data in cases:
            with self.subTest(validator=name, data=data):
                fuzz_release_inputs.check(data)
                with mock.patch.object(settings, name, wrong):
                    with self.assertRaises(AssertionError):
                        fuzz_release_inputs.check(data)

    @staticmethod
    def _nested_containers(depth: int) -> bytes:
        entry = {"name": "a", "version": "1", "x": fuzz_release_inputs.NEST}
        data = b"\x00" + json.dumps([entry]).encode()
        return fuzz_release_inputs.nested(data, depth)

    def test_nesting_at_the_recursion_limit(self) -> None:
        # The oracle decodes from deeper in the stack than production,
        # so on CPython 3.11 it ran out first and called a correct
        # acceptance a defect.
        def accepted(depth: int) -> bool:
            try:
                settings.parse_containers(self._nested_containers(depth)[1:].decode())
            except settings.ActionError:
                return False
            return True

        low, high = 1, 1 << 20
        while high - low > 1:
            middle = (low + high) // 2
            low, high = (middle, high) if accepted(middle) else (low, middle)
        for depth in range(low - 5, low + 5):
            with self.subTest(depth=depth):
                fuzz_release_inputs.check(self._nested_containers(depth))

    def test_oracle_short_of_headroom(self) -> None:
        # An oracle decoder that needs the extra headroom stands for
        # one that ran out of stack before production did.
        limit = sys.getrecursionlimit()

        def loads(raw: str) -> object:
            if sys.getrecursionlimit() <= limit:
                raise RecursionError
            return json.loads(raw)

        data = self._nested_containers(3)
        with mock.patch.object(
            fuzz_release_inputs, "json", SimpleNamespace(loads=loads)
        ):
            fuzz_release_inputs.check(data)
            wrong_results: tuple[list[tuple[str, str]], ...] = (
                [("a", "2")],
                [("a", "1"), ("a", "1")],
            )
            for got in wrong_results:
                with self.subTest(got=got), self.assertRaises(AssertionError):

                    def wrong_parser(
                        raw: str, result: list[tuple[str, str]] = got
                    ) -> list[tuple[str, str]]:
                        return result

                    with mock.patch.object(
                        fuzz_release_inputs,
                        "parse_containers",
                        wrong_parser,
                    ):
                        fuzz_release_inputs.check(data)
        self.assertEqual(sys.getrecursionlimit(), limit)

    def test_annotation(self) -> None:
        for message, written in (
            ("bad\nx", b"::error::bad\nx\n"),
            ("100%0A", b"::error::100%0A\n"),
            ("a%b", b"::error::a%b\n"),
            ("x\ud800", b"::error::x\n"),
            ("x\ud800", b"::error::x?\n"),
            ("x", b"::warning::x\n"),
            ("x", b"::error::x"),
            ("x", b"::error::y\n"),
        ):
            with self.subTest(message=message, written=written):
                with self.assertRaises(AssertionError):
                    fuzz_release_inputs.verify_annotation(message, written)


if __name__ == "__main__":
    unittest.main()
