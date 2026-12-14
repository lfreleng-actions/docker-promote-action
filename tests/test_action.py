# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Behaviour beyond the lane: checks, skips, verify mode and logins.

Defaults are proven equivalent to the lane's promotion in
test_equivalence; everything here is what the action adds.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from typing import Any
from unittest import mock

from scripts import crane, gha, install, latest, promote
from scripts.gha import ActionError
from scripts.refs import base_problem, login_endpoint
from tests.support import ROOT, SandboxTestCase, digest, run_action

PULL = "nexus3.example.org:10003"
PUSH = "nexus3.example.org:10002"
UNAUTHORIZED = "UNAUTHORIZED: authentication required"


def containers(*pairs: tuple[str, str]) -> str:
    return json.dumps([{"name": n, "version": v} for n, v in pairs])


def inputs(*pairs: tuple[str, str], **extra: str) -> dict[str, str]:
    return {
        "containers_json": containers(*(pairs or (("app", "1-s"),))),
        "release_tag": "1.0.0",
        "pull_registry": PULL,
        "push_registry": PUSH,
        **extra,
    }


def statuses(run: Any) -> list[str]:
    return [entry["status"] for entry in run.json("promoted")]


def listings(run: Any) -> list[list[str]]:
    """The crane ls calls a run made."""
    return [call for call in run.calls if call[:1] == ["ls"]]


def decided(run: Any) -> list[tuple[str, str, bool, bool]]:
    """(image, highest, move, moved) of each latest decision."""
    return [
        (entry["image"], entry["highest"], entry["move"], entry["moved"])
        for entry in run.json("latest_decisions")
    ]


class ValidationTest(SandboxTestCase):
    """Every input is checked before any registry is contacted."""

    def refused(self, message: str, **overrides: str) -> None:
        run = run_action(self.sandbox, **{**inputs(), **overrides})
        self.assertEqual(run.status, 1, run.stdout)
        self.assertEqual(run.calls, [], "a registry was contacted")
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertEqual(len(errors), 1, run.annotations)
        self.assertIn(message, errors[0])

    def test_containers_json(self) -> None:
        cases = {
            "": "containers_json must be",
            "not json": "containers_json must be",
            "[]": "containers_json must be",
            '{"name": "a", "version": "1"}': "containers_json must be",
            '["a:1"]': "entry #1 is not an object",
            '[{"name": "a"}]': "entry a needs a string 'version'",
            # check-release normalises versions to strings; a number
            # here means the release file skipped that job.
            '[{"name": "a", "version": 1}]': "entry a needs a string 'version'",
            '[{"name": "App", "version": "1"}]': "has a 'name' that is not",
            '[{"name": "a//b", "version": "1"}]': "has a 'name' that is not",
            '[{"name": "a", "version": "-1"}]': "not a valid Docker tag",
            '[{"name": "a", "version": "1"}, {"name": "a", "version": "2"}]': (
                "names a more than once"
            ),
            # Deeper than json's recursion limit, which raises
            # RecursionError rather than ValueError.
            "[" * 50_000: "containers_json must be",
            # A lone surrogate, which UTF-8 cannot carry, in the message.
            '[{"name": "a", "version": "\\ud800"}]': "tag: '\\ud800'",
        }
        for raw, message in cases.items():
            with self.subTest(containers_json=raw):
                self.refused(message, containers_json=raw)

    def test_release_tag(self) -> None:
        for tag in ("", "-1", "v1 2", "a" * 129):
            with self.subTest(release_tag=tag):
                self.refused("release_tag must be a valid Docker tag", release_tag=tag)
        self.refused("'latest' is a moving tag", release_tag="latest")

    def test_registry_bases(self) -> None:
        cases = {
            "": "is required",
            # Docker would read these as Docker Hub namespaces.
            "registry/team": "not a registry host",
            "onap": "not a registry host",
            "bad-.example.org": "invalid registry host",
            "bad..example.org": "invalid registry host",
            "host.example.org/Team": "invalid repository path",
            "host.example.org//team": "invalid repository path",
            "host.example.org/team/": "ends with '/'",
            "[:::]:5000/team": "invalid registry host",
            "[deadbeef]:5000": "invalid registry host",
            "localhost:65536": "invalid registry host",
            "localhost:0": "invalid registry host",
        }
        for base, message in cases.items():
            for key in ("pull_registry", "push_registry"):
                with self.subTest(**{key: base}):
                    self.refused(message, **{key: base})

    def test_repository_path_length(self) -> None:
        self.refused(
            "over Docker's limit of 255",
            containers_json=containers(("a" * 251, "1")),
            push_registry=f"{PUSH}/team",
        )

    def test_choices_and_booleans(self) -> None:
        self.refused("mode must be one of promote, verify", mode="copy")
        self.refused("on_conflict must be one of fail, overwrite", on_conflict="skip")
        self.refused("push_latest must be 'true' or 'false'", push_latest="maybe")
        self.refused("dry_run must be 'true' or 'false'", dry_run="yes please")
        self.refused(
            "dry_run and mode: verify are exclusive", dry_run="true", mode="verify"
        )

    def test_credentials(self) -> None:
        self.refused("registry_user is empty", registry_password="pw")
        self.refused("registry_password is empty", registry_user="robot")
        self.refused(
            "registry_user may hold only",
            registry_user="robot\nx",
            registry_password="p",
        )

    def test_base_problem_accepts_what_the_lanes_use(self) -> None:
        for base in (
            "nexus3.onap.org:10003",
            "acme.jfrog.io/docker-snapshot",
            "docker-snapshot.acme.jfrog.io",
            "localhost:5000/team",
            "localhost",
            "[::1]:5000",
            "ghcr.io/org/a.b_c__d-e",
            "acme.jfrog.io/docker-release",
            f"{'a' * 63}.example:5000",
            "registry:5000",
            "nexus3.onap.org:65535",
            # Leading zeros still read as decimal.
            "nexus3.onap.org:08080",
            "localhost/team",
            "linuxfoundation.jfrog.io/docker-local",
        ):
            with self.subTest(base=base):
                self.assertIsNone(base_problem(base))

    def test_base_problem_refuses_what_the_lanes_refuse(self) -> None:
        cases = {
            "https://nexus3.onap.org:10002": "invalid registry host",
            "acme.jfrog.io/Docker-Release": "invalid repository path",
            "nexus3.onap.org:10002/": "ends with '/'",
            "nexus3..onap.org:10002": "invalid registry host",
            ".": "invalid registry host",
            f"{'a' * 64}.example:5000": "invalid registry host",
            "registry/team": "not a registry host",
            "nexus3.onap.org:0": "invalid registry host",
            "nexus3.onap.org:65536": "invalid registry host",
            "nexus3.onap.org:123456": "invalid registry host",
            "nexus3.onap.org:000080": "invalid registry host",
            "nexus3.onap.org:99999999999999999999": "invalid registry host",
            "acme.jfrog.io:70000/docker-release": "invalid registry host",
        }
        for base, message in cases.items():
            with self.subTest(base=base):
                self.assertIn(message, base_problem(base) or "")

    def test_login_endpoint(self) -> None:
        self.assertEqual(
            login_endpoint("acme.jfrog.io/docker-release"), "acme.jfrog.io"
        )
        self.assertEqual(
            login_endpoint("nexus3.onap.org:10002"), "nexus3.onap.org:10002"
        )
        self.assertEqual(login_endpoint("localhost:5000/a/b"), "localhost:5000")


class PromoteTest(SandboxTestCase):
    """Promotion: check everything, copy by digest, then move latest."""

    def test_promotes_by_digest_without_clobbering(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/onap/app:1-s", "app")
        run = run_action(self.sandbox, **inputs(("onap/app", "1-s")))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(
            run.mutations,
            [
                [
                    "copy",
                    "--no-clobber",
                    f"{PULL}/onap/app@{staged}",
                    f"{PUSH}/onap/app:1.0.0",
                ]
            ],
        )
        self.assertEqual(
            run.json("promoted"),
            [
                {
                    "name": "onap/app",
                    "source": f"{PULL}/onap/app:1-s",
                    "destination": f"{PUSH}/onap/app:1.0.0",
                    "image": f"{PUSH}/onap/app",
                    "digest": staged,
                    "status": "promoted",
                }
            ],
        )
        self.assertEqual(
            (run.outputs["promoted_count"], run.outputs["skipped_count"]), ("1", "0")
        )
        self.assertEqual(run.outputs["latest"], "[]")

    def test_multi_architecture_index_keeps_its_digest(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "index", ["amd64", "arm64"])
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.tags[f"{PUSH}/app:1.0.0"], staged)
        held = run.state["manifests"][f"{PUSH}/app"]
        self.assertEqual(
            held, [staged, digest("index/amd64"), digest("index/arm64")], "children"
        )

    def test_second_run_skips(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        first = run_action(self.sandbox, **inputs(push_latest="true"))
        second = run_action(self.sandbox, **inputs(push_latest="true"))
        self.assertEqual((first.status, second.status), (0, 0), second.stdout)
        self.assertEqual(statuses(second), ["skipped"])
        self.assertEqual(
            (second.outputs["promoted_count"], second.outputs["skipped_count"]),
            ("0", "1"),
        )
        # Re-running moves 'latest' again, idempotently, but copies nothing.
        self.assertEqual([call[0] for call in second.mutations], ["tag"])
        self.assertEqual(second.tags, first.tags)

    def test_conflict_fails_before_any_write(self) -> None:
        self.sandbox.stage(f"{PULL}/a:1-s", "a")
        staged_b = self.sandbox.stage(f"{PULL}/b:1-s", "b new")
        released = self.sandbox.stage(f"{PUSH}/b:1.0.0", "b old")
        run = run_action(
            self.sandbox, **inputs(("a", "1-s"), ("b", "1-s"), push_latest="true")
        )
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [], "wrote despite a conflict")
        self.assertEqual(statuses(run), ["pending", "conflict"])
        self.assertEqual(run.tags[f"{PUSH}/b:1.0.0"], released)
        error = [a for a in run.annotations if a.startswith("::error::")]
        self.assertEqual(len(error), 1)
        self.assertIn(released, error[0])
        self.assertIn(staged_b, error[0])
        self.assertIn("on_conflict: overwrite", error[0])
        self.assertEqual(run.outputs["latest"], "[]")

    def test_overwrite_replaces_with_a_warning(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "new")
        self.sandbox.stage(f"{PUSH}/app:1.0.0", "old")
        run = run_action(self.sandbox, **inputs(on_conflict="overwrite"))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.mutations[0][:2], ["copy", f"{PULL}/app@{staged}"])
        self.assertEqual(run.tags[f"{PUSH}/app:1.0.0"], staged)
        self.assertTrue(any(a.startswith("::warning::") for a in run.annotations))
        self.assertEqual(statuses(run), ["promoted"])

    def test_every_missing_source_reported_nothing_written(self) -> None:
        self.sandbox.stage(f"{PULL}/a:1-s", "a")
        run = run_action(
            self.sandbox, **inputs(("a", "1-s"), ("b", "1-s"), ("c", "2-s"))
        )
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["pending", "missing", "missing"])
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertEqual(len(errors), 2)
        self.assertIn(f"{PULL}/c:2-s not found", errors[1])

    def test_unreadable_destination_is_not_absent(self) -> None:
        # An auth failure read as 'absent' would let the copy run over
        # whatever the tag holds.
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        self.sandbox.seed(fail={f"{PUSH}/app:1.0.0": UNAUTHORIZED})
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["failed"])
        self.assertTrue(any(UNAUTHORIZED in a for a in run.annotations))

    def test_unreadable_source_is_not_missing(self) -> None:
        self.sandbox.seed(fail={f"{PULL}/app": "GET: 503 Service Unavailable"})
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 1)
        self.assertEqual(statuses(run), ["failed"])
        self.assertTrue(any("503" in a for a in run.annotations))

    def test_destination_read_despite_missing_source(self) -> None:
        self.sandbox.seed(fail={f"{PUSH}/app:1.0.0": UNAUTHORIZED})
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["failed"])
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertTrue(any("not found" in e for e in errors), errors)
        self.assertTrue(any(UNAUTHORIZED in e for e in errors), errors)

    def test_destination_read_despite_unreadable_source(self) -> None:
        self.sandbox.seed(
            fail={
                f"{PULL}/app": "GET: 503 Service Unavailable",
                f"{PUSH}/app:1.0.0": UNAUTHORIZED,
            }
        )
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 1)
        self.assertEqual(statuses(run), ["failed"])
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertTrue(any("503" in e for e in errors), errors)
        self.assertTrue(any(UNAUTHORIZED in e for e in errors), errors)

    def test_accepts_sha384_digests(self) -> None:
        sha384 = f"sha384:{hashlib.sha384(b'app').hexdigest()}"
        self.sandbox.seed(
            tags={f"{PULL}/app:1-s": sha384}, manifests={f"{PULL}/app": [sha384]}
        )
        run = run_action(self.sandbox, **inputs(mode="verify"))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["ready"])
        self.assertEqual(run.json("promoted")[0]["digest"], sha384)

    def test_bare_404_counts_as_absent(self) -> None:
        # Registries that send no error body: crane reports the status.
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        self.sandbox.seed(
            fail={f"{PUSH}/app:1.0.0": "unexpected status code 404 Not Found: "}
        )
        run = run_action(self.sandbox, **inputs(mode="verify"))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["ready"])

    def test_404_with_a_body_is_not_absent(self) -> None:
        # crane appends an unstructured body; only an empty one is bare.
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        self.sandbox.seed(
            fail={f"{PUSH}/app:1.0.0": "unexpected status code 404 Not Found: denied"}
        )
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["failed"])

    def test_concurrent_identical_release_is_skipped(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "app")
        self.sandbox.seed(race={f"{PUSH}/app:1.0.0": staged})
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["skipped"])

    def test_concurrent_different_release_is_a_conflict(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        other = digest("someone else")
        self.sandbox.seed(race={f"{PUSH}/app:1.0.0": other}, children={other: []})
        run = run_action(self.sandbox, **inputs(push_latest="true"))
        self.assertEqual(run.status, 1)
        self.assertEqual(statuses(run), ["conflict"])
        self.assertEqual(run.tags[f"{PUSH}/app:1.0.0"], other)
        self.assertNotIn(f"{PUSH}/app:latest", run.tags)

    def test_failed_copy_stops_before_latest(self) -> None:
        for name in ("a", "b", "c"):
            self.sandbox.stage(f"{PULL}/{name}:1-s", name)
        self.sandbox.seed(
            fail_copy={f"{PUSH}/b:1.0.0": "PUT: 500 Internal Server Error"}
        )
        run = run_action(
            self.sandbox,
            **inputs(("a", "1-s"), ("b", "1-s"), ("c", "1-s"), push_latest="true"),
        )
        self.assertEqual(run.status, 1)
        self.assertEqual(statuses(run), ["promoted", "failed", "pending"])
        self.assertFalse([t for t in run.tags if t.endswith(":latest")], run.tags)
        self.assertEqual(run.outputs["latest"], "[]")
        self.assertTrue(any("500 Internal Server Error" in a for a in run.annotations))

    def test_read_back_mismatch_fails(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        self.sandbox.seed(after_copy={f"{PUSH}/app:1.0.0": digest("converted")})
        run = run_action(self.sandbox, **inputs(push_latest="true"))
        self.assertEqual(run.status, 1)
        self.assertEqual(statuses(run), ["failed"])
        self.assertTrue(any("reads back as" in a for a in run.annotations))
        self.assertNotIn(f"{PUSH}/app:latest", run.tags)

    def test_latest_moves_last_and_by_digest(self) -> None:
        staged = {n: self.sandbox.stage(f"{PULL}/{n}:1-s", n) for n in ("a", "b")}
        run = run_action(
            self.sandbox, **inputs(("a", "1-s"), ("b", "1-s"), push_latest="true")
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(
            [call[0] for call in run.mutations], ["copy", "copy", "tag", "tag"]
        )
        self.assertEqual(run.mutations[2], ["tag", f"{PUSH}/a@{staged['a']}", "latest"])
        self.assertEqual(run.json("latest"), [f"{PUSH}/a:latest", f"{PUSH}/b:latest"])
        for name, value in staged.items():
            self.assertEqual(run.tags[f"{PUSH}/{name}:latest"], value)

    def test_failed_latest_fails_the_step(self) -> None:
        for name in ("a", "b"):
            self.sandbox.stage(f"{PULL}/{name}:1-s", name)
        self.sandbox.seed(fail_tag={f"{PUSH}/b:latest": "PUT: 403 DENIED"})
        run = run_action(
            self.sandbox, **inputs(("a", "1-s"), ("b", "1-s"), push_latest="true")
        )
        self.assertEqual(run.status, 1)
        self.assertEqual(statuses(run), ["promoted", "promoted"])
        self.assertEqual(run.json("latest"), [f"{PUSH}/a:latest"])

    def test_rerun_with_everything_skipped_moves_latest(self) -> None:
        # A run that copied everything but failed on 'latest' leaves a
        # release that only a re-run, skipping every copy, completes.
        for name in ("a", "b"):
            self.sandbox.stage(f"{PULL}/{name}:1-s", name)
        self.sandbox.seed(fail_tag={f"{PUSH}/b:latest": "PUT: 403 DENIED"})
        pairs = (("a", "1-s"), ("b", "1-s"))
        first = run_action(self.sandbox, **inputs(*pairs, push_latest="true"))
        self.assertEqual(first.status, 1)
        self.assertNotIn(f"{PUSH}/b:latest", first.tags)
        state = self.sandbox.state()
        del state["fail_tag"]
        self.sandbox.state_file.write_text(json.dumps(state))
        second = run_action(self.sandbox, **inputs(*pairs, push_latest="true"))
        self.assertEqual(second.status, 0, second.stdout)
        self.assertEqual(statuses(second), ["skipped", "skipped"])
        self.assertEqual([call[0] for call in second.mutations], ["tag", "tag"])
        for name in ("a", "b"):
            self.assertEqual(
                second.tags[f"{PUSH}/{name}:latest"],
                second.tags[f"{PUSH}/{name}:1.0.0"],
            )

    def test_summary_table(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        run = run_action(self.sandbox, **inputs(push_latest="true"))
        self.assertIn("Promoted **1** and skipped **0**", run.summary)
        self.assertIn("| app | nexus3.example.org:10003/app:1-s |", run.summary)
        self.assertIn(f"- `{PUSH}/app:latest`", run.summary)
        quiet = run_action(self.sandbox, **inputs(summary="false"))
        self.assertEqual(quiet.summary, "")

    def test_crane_output_cannot_issue_workflow_commands(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        self.sandbox.seed(fail_copy={f"{PUSH}/app:1.0.0": "x\n::set-env name=A::b"})
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 1)
        # Every line the runner would execute, given ::stop-commands::.
        live: list[str] = []
        resume = ""
        for line in run.stdout.splitlines():
            if resume:
                resume = "" if line == resume else resume
            elif line.startswith("::stop-commands::"):
                resume = f"::{line.removeprefix('::stop-commands::')}::"
            elif line.startswith("::"):
                live.append(line)
        self.assertIn("::set-env name=A::b", run.stdout)
        self.assertFalse([line for line in live if "set-env" in line], live)
        self.assertTrue(any("Copying" in line for line in live), live)


class VerifyTest(SandboxTestCase):
    """mode: verify reads everything and writes nothing."""

    def test_reports_ready_and_skipped_without_writing(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/a:1-s", "a")
        self.sandbox.stage(f"{PULL}/b:1-s", "b")
        self.sandbox.stage(f"{PUSH}/b:1.0.0", "b")
        run = run_action(
            self.sandbox,
            **inputs(("a", "1-s"), ("b", "1-s"), mode="verify", push_latest="true"),
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["ready", "skipped"])
        self.assertEqual(run.json("promoted")[0]["digest"], staged)
        self.assertEqual(run.json("latest"), [f"{PUSH}/a:latest", f"{PUSH}/b:latest"])
        self.assertIn("**1** ready to promote, **1** already released", run.summary)
        self.assertIn("Would move `latest`", run.summary)

    def test_reports_every_problem(self) -> None:
        self.sandbox.stage(f"{PULL}/a:1-s", "a")
        self.sandbox.stage(f"{PUSH}/a:1.0.0", "different")
        run = run_action(
            self.sandbox, **inputs(("a", "1-s"), ("b", "1-s"), mode="verify")
        )
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["conflict", "missing"])

    def test_overwrite_predicts_the_replacement(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/a:1-s", "a")
        self.sandbox.stage(f"{PUSH}/a:1.0.0", "different")
        run = run_action(
            self.sandbox,
            **inputs(("a", "1-s"), mode="verify", on_conflict="overwrite"),
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["ready"])
        self.assertEqual(run.json("promoted")[0]["digest"], staged)
        warnings = [a for a in run.annotations if a.startswith("::warning::")]
        self.assertTrue(any("on_conflict: overwrite" in w for w in warnings))


class DryRunTest(SandboxTestCase):
    """dry_run contacts no registry, as the lane's does."""

    def test_no_crane_calls(self) -> None:
        run = run_action(self.sandbox, **inputs(dry_run="true", push_latest="true"))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.calls, [])
        self.assertEqual(statuses(run), ["planned"])
        self.assertEqual(run.json("promoted")[0]["digest"], "")
        self.assertEqual(run.json("latest"), [f"{PUSH}/app:latest"])

    def test_no_install_and_no_login(self) -> None:
        env = {
            "INPUT_CONTAINERS_JSON": containers(("app", "1")),
            "INPUT_RELEASE_TAG": "1.0.0",
            "INPUT_PULL_REGISTRY": PULL,
            "INPUT_PUSH_REGISTRY": PUSH,
            "INPUT_DRY_RUN": "true",
            "INPUT_INSTALL_CRANE": "true",
            "INPUT_REGISTRY_USER": "robot",
            "INPUT_REGISTRY_PASSWORD": "hunter2",
            "GITHUB_OUTPUT": "",
            "GITHUB_STEP_SUMMARY": "",
        }
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(
                install, "install", side_effect=AssertionError("install")
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(promote.main(), 0)


class VersionTest(unittest.TestCase):
    """The latest rule itself: SemVer precedence over registry tags."""

    def test_decide(self) -> None:
        noise = [
            "latest",
            "2.1-STAGING-latest",
            f"sha256-{'0' * 64}.sig",
            "3.0.0-20260101T000000Z",
            "99.0.0-rc1",
            "01.0.0",
            "1.2",
            "v3",
            "9.0.0-01",
        ]
        cases: list[tuple[str, list[str], bool, str]] = [
            # (candidate, existing tags, move, highest)
            ("1.0.0", [], True, ""),
            ("2.0.1", ["2.0.0", "latest"], True, "2.0.0"),
            ("1.2.5", ["2.0.0", "1.2.4"], False, "2.0.0"),
            ("2.0.0", ["2.0.0", "2.0.1"], False, "2.0.1"),
            ("2.0.1", ["2.0.0", "2.0.1"], True, "2.0.1"),
            ("1.10.0", ["1.9.0"], True, "1.9.0"),
            ("1.9.0", ["1.10.0"], False, "1.10.0"),
            # Build metadata, in Docker's '_' form or SemVer's '+'.
            ("1.2.3_build.5", ["1.2.3"], True, "1.2.3"),
            ("1.2.3", ["1.2.3_build.5"], True, "1.2.3_build.5"),
            ("1.2.3+build.5", ["1.2.4"], False, "1.2.4"),
            ("1.2.3", ["1.2.4_build.1"], False, "1.2.4_build.1"),
            # Registries carrying a 'v' on their version tags.
            ("1.2.5", ["v2.0.0"], False, "v2.0.0"),
            ("v2.0.1", ["2.0.0"], True, "2.0.0"),
            # Nothing but noise: no release version there yet.
            ("2.0.1", noise, True, ""),
            ("0.0.1", [*noise, "0.0.0"], True, "0.0.0"),
            # Pre-releases and other non-releases never move latest.
            ("3.0.0-rc1", ["2.0.1"], False, ""),
            ("3.0.0-rc1", [], False, ""),
            ("1.0.0-20260101T000000Z", [], False, ""),
            ("nightly", [], False, ""),
            ("1.2", [], False, ""),
            ("01.2.3", [], False, ""),
        ]
        for candidate, tags, move, highest in cases:
            with self.subTest(candidate=candidate, tags=tags):
                decision = latest.decide(candidate, tags)
                self.assertEqual((decision.move, decision.highest), (move, highest))
                self.assertTrue(decision.reason)

    def test_is_release(self) -> None:
        for tag in ("1.0.0", "v1.0.0", "0.0.0", "1.2.3_b.1", "1.2.3+b-1.x"):
            with self.subTest(tag=tag):
                self.assertTrue(latest.is_release(tag))
        for tag in ("1.0.0-rc1", "1.0", "latest", "1.0.0-", "1.0.0_", "V1.0.0"):
            with self.subTest(tag=tag):
                self.assertFalse(latest.is_release(tag))

    def test_overlong_registry_tags_ignored(self) -> None:
        # A registry tag list is not checked against refs.TAG; past
        # 4,300 digits int() raised ValueError out of decide().
        longest = "1.0." + "1" * 124
        self.assertEqual(len(longest), latest.MAX_TAG)
        self.assertTrue(latest.is_release(longest))
        self.assertTrue(latest.is_release("1.0.0+" + "b" * 122))
        for tag in (longest + "1", "9" * 4301 + ".0.0", "1.0.0+" + "b" * 123):
            with self.subTest(length=len(tag)):
                self.assertIsNone(latest.parse(tag))
                decision = latest.decide("1.0.0", [tag, "0.9.0"])
                self.assertEqual((decision.move, decision.highest), (True, "0.9.0"))


def history(sandbox: Any, name: str, *tags: str, latest: str = "") -> None:
    """Earlier releases of ``name`` on PUSH, each its own image."""
    for tag in tags:
        sandbox.stage(f"{PUSH}/{name}:{tag}", f"{name} {tag}")
    if latest:
        sandbox.stage(f"{PUSH}/{name}:latest", f"{name} {latest}")


class LatestPolicyTest(SandboxTestCase):
    """latest moves only to the highest release (docker-workflows#115)."""

    def release(self, tag: str, *names: str, **extra: str) -> Any:
        pairs = tuple((name, "1-s") for name in names or ("app",))
        return run_action(
            self.sandbox, **inputs(*pairs, release_tag=tag, push_latest="true", **extra)
        )

    def test_first_release_moves(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "app")
        run = self.release("1.0.0")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], staged)
        # Listed in the check, then again just before latest moves.
        self.assertEqual(listings(run), [["ls", f"{PUSH}/app"]] * 2)
        self.assertEqual(
            run.json("latest_decisions"),
            [
                {
                    "image": f"{PUSH}/app",
                    "digest": staged,
                    "candidate": "1.0.0",
                    "highest": "",
                    "move": True,
                    "moved": True,
                    "reason": "no release version there yet",
                }
            ],
        )
        self.assertEqual(run.json("latest"), [f"{PUSH}/app:latest"])

    def test_newer_release_moves(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "app")
        history(self.sandbox, "app", "2.0.0", latest="2.0.0")
        run = self.release("2.0.1")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], staged)
        self.assertEqual(decided(run), [(f"{PUSH}/app", "2.0.0", True, True)])
        self.assertIn("| moved |", run.summary)

    def test_older_release_does_not_move(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "app")
        history(self.sandbox, "app", "2.0.0", latest="2.0.0")
        run = self.release("1.2.5")
        self.assertEqual(run.status, 0, run.stdout)
        # The release itself still publishes; only latest stays.
        self.assertEqual(statuses(run), ["promoted"])
        self.assertEqual(run.tags[f"{PUSH}/app:1.2.5"], staged)
        self.assertEqual([call[0] for call in run.mutations], ["copy"])
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], digest("app 2.0.0"))
        self.assertEqual(decided(run), [(f"{PUSH}/app", "2.0.0", False, False)])
        self.assertEqual(run.json("latest"), [])
        self.assertIn("| stays |", run.summary)
        self.assertIn("2.0.0", run.json("latest_decisions")[0]["reason"])

    def test_concurrent_higher_release_stops_the_move(self) -> None:
        # Another run releases 2.0.0 between this run's check and its
        # move: latest must not then move back to 1.2.5.
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "app")
        history(self.sandbox, "app", "1.2.4", latest="1.2.4")
        newer = {f"{PUSH}/app:2.0.0": digest("app 2.0.0")}
        self.sandbox.seed(after_ls={f"{PUSH}/app": newer})
        run = self.release("1.2.5")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["promoted"])
        self.assertEqual(run.tags[f"{PUSH}/app:1.2.5"], staged)
        self.assertEqual([call[0] for call in run.mutations], ["copy"])
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], digest("app 1.2.4"))
        self.assertEqual(decided(run), [(f"{PUSH}/app", "2.0.0", False, False)])
        self.assertEqual(run.json("latest"), [])
        self.assertIn("| stays |", run.summary)

    def test_rerun_of_an_older_release_does_not_move(self) -> None:
        # The docker-workflows#112 case: an old release re-detected.
        self.sandbox.stage(f"{PULL}/app:1-s", "app 2.0.0")
        history(self.sandbox, "app", "2.0.0", "2.0.1", latest="2.0.1")
        run = self.release("2.0.0")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["skipped"])
        self.assertEqual(run.mutations, [])
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], digest("app 2.0.1"))
        self.assertEqual(decided(run), [(f"{PUSH}/app", "2.0.1", False, False)])

    def test_rerun_with_everything_skipped_converges(self) -> None:
        # A 2.0.1 run that failed before latest moved: re-running it,
        # every copy skipped, completes the release.
        for name in ("a", "b"):
            self.sandbox.stage(f"{PULL}/{name}:1-s", f"{name} 2.0.1")
            history(self.sandbox, name, "2.0.0", "2.0.1", latest="2.0.0")
        run = self.release("2.0.1", "a", "b")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["skipped", "skipped"])
        self.assertEqual([call[0] for call in run.mutations], ["tag", "tag"])
        for name in ("a", "b"):
            self.assertEqual(run.tags[f"{PUSH}/{name}:latest"], digest(f"{name} 2.0.1"))
        self.assertEqual(
            decided(run),
            [(f"{PUSH}/a", "2.0.1", True, True), (f"{PUSH}/b", "2.0.1", True, True)],
        )

    def test_pre_release_does_not_move(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        history(self.sandbox, "app", "2.0.1", latest="2.0.1")
        run = self.release("3.0.0-rc1")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["promoted"])
        self.assertEqual([call[0] for call in run.mutations], ["copy"])
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], digest("app 2.0.1"))
        # A pre-release never moves latest, so there is nothing to compare.
        self.assertEqual(listings(run), [])
        self.assertEqual(decided(run), [(f"{PUSH}/app", "", False, False)])
        notices = [a for a in run.annotations if a.startswith("::notice::")]
        self.assertTrue(any("pre-release" in n for n in notices), run.annotations)

    def test_non_semver_tags_are_ignored(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "app")
        history(
            self.sandbox,
            "app",
            "2.0.0",
            "2.1-STAGING-latest",
            f"sha256-{'a' * 64}.sig",
            "3.0.0-20260101T000000Z",
            "99.0.0-rc1",
            "10.0",
            "v-next",
            latest="2.1-STAGING-latest",
        )
        run = self.release("2.0.1")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], staged)
        self.assertEqual(decided(run), [(f"{PUSH}/app", "2.0.0", True, True)])

    def test_build_metadata_does_not_count(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "app")
        history(self.sandbox, "app", "2.0.1_build.7", latest="2.0.1_build.7")
        run = self.release("2.0.1")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], staged)
        self.assertEqual(decided(run), [(f"{PUSH}/app", "2.0.1_build.7", True, True)])

    def test_each_image_compares_against_its_own_repository(self) -> None:
        staged = {n: self.sandbox.stage(f"{PULL}/{n}:1-s", n) for n in ("a", "b")}
        history(self.sandbox, "a", "2.0.0", latest="2.0.0")
        run = self.release("1.5.0", "a", "b")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.tags[f"{PUSH}/a:latest"], digest("a 2.0.0"))
        self.assertEqual(run.tags[f"{PUSH}/b:latest"], staged["b"])
        self.assertEqual(run.json("latest"), [f"{PUSH}/b:latest"])
        self.assertEqual(
            decided(run),
            [(f"{PUSH}/a", "2.0.0", False, False), (f"{PUSH}/b", "", True, True)],
        )

    def test_always_moves_regardless(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/app:1-s", "app")
        history(self.sandbox, "app", "2.0.0", latest="2.0.0")
        run = self.release("1.2.5", latest_policy="always")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], staged)
        self.assertEqual(listings(run), [])
        self.assertEqual(decided(run), [(f"{PUSH}/app", "", True, True)])
        warnings = [a for a in run.annotations if a.startswith("::warning::")]
        self.assertEqual(len(warnings), 1, run.annotations)
        self.assertIn("latest_policy: always", warnings[0])

    def test_unreadable_tag_list_fails_before_any_write(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        self.sandbox.seed(fail_ls={f"{PUSH}/app": UNAUTHORIZED})
        run = self.release("1.0.0")
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [])
        self.assertNotIn(f"{PUSH}/app:1.0.0", run.tags)
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertEqual(len(errors), 1, run.annotations)
        self.assertIn("UNAUTHORIZED", errors[0])

    def test_without_push_latest_nothing_is_listed(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(listings(run), [])
        self.assertEqual(run.json("latest_decisions"), [])

    def test_verify_reports_the_decision(self) -> None:
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        history(self.sandbox, "app", "2.0.0", latest="2.0.0")
        older = self.release("1.2.5", mode="verify")
        self.assertEqual(older.status, 0, older.stdout)
        self.assertEqual(older.mutations, [])
        self.assertEqual(older.json("latest"), [])
        self.assertEqual(decided(older), [(f"{PUSH}/app", "2.0.0", False, False)])
        self.assertIn("| stays |", older.summary)
        newer = self.release("2.0.1", mode="verify")
        self.assertEqual(newer.mutations, [])
        self.assertEqual(newer.json("latest"), [f"{PUSH}/app:latest"])
        self.assertEqual(decided(newer), [(f"{PUSH}/app", "2.0.0", True, False)])
        self.assertIn("| would move |", newer.summary)

    def test_dry_run_reports_what_it_can_offline(self) -> None:
        run = self.release("2.0.1", dry_run="true")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.calls, [])
        self.assertEqual(run.json("latest"), [f"{PUSH}/app:latest"])
        self.assertEqual(decided(run), [(f"{PUSH}/app", "", True, False)])
        self.assertIn("not checked", run.json("latest_decisions")[0]["reason"])
        self.assertIn("| would move |", run.summary)
        pre = self.release("3.0.0-rc1", dry_run="true")
        self.assertEqual(pre.calls, [])
        self.assertEqual(pre.json("latest"), [])
        self.assertEqual(decided(pre), [(f"{PUSH}/app", "", False, False)])
        self.assertNotIn("as latest", pre.stdout)

    def test_policy_validated(self) -> None:
        run = self.release("1.0.0", latest_policy="newest")
        self.assertEqual(run.status, 1, run.stdout)
        self.assertEqual(run.calls, [])
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertEqual(len(errors), 1, run.annotations)
        self.assertIn("latest_policy must be one of highest, always", errors[0])


GHCR = "ghcr.io/lfreleng-actions/app"


def pushed(*entries: tuple[str, str]) -> str:
    """docker-workflows' build job 'pushed' output: {name, image, digest}."""
    return json.dumps(
        [{"name": "app", "image": image, "digest": value} for image, value in entries]
    )


class LatestModeTest(SandboxTestCase):
    """mode: latest applies the rule alone, to already-pushed images."""

    def latest(self, images: str, tag: str = "2.0.1", **extra: str) -> Any:
        return run_action(
            self.sandbox, mode="latest", images_json=images, release_tag=tag, **extra
        )

    def refused(self, message: str, **extra: str) -> None:
        run = run_action(self.sandbox, **extra)
        self.assertEqual(run.status, 1, run.stdout)
        self.assertEqual(run.calls, [], "a registry was contacted")
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertEqual(len(errors), 1, run.annotations)
        self.assertIn(message, errors[0])

    def test_moves_each_image_to_the_highest_release(self) -> None:
        history(self.sandbox, "app", "2.0.0", "2.0.1", latest="2.0.0")
        ghcr = self.sandbox.stage(f"{GHCR}:2.0.1", "app 2.0.1")
        run = self.latest(pushed((f"{PUSH}/app", digest("app 2.0.1")), (GHCR, ghcr)))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(
            run.mutations,
            [
                ["tag", f"{PUSH}/app@{digest('app 2.0.1')}", "latest"],
                ["tag", f"{GHCR}@{ghcr}", "latest"],
            ],
        )
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], digest("app 2.0.1"))
        self.assertEqual(run.tags[f"{GHCR}:latest"], ghcr)
        self.assertEqual(
            decided(run),
            [(f"{PUSH}/app", "2.0.1", True, True), (GHCR, "2.0.1", True, True)],
        )
        self.assertEqual(run.json("latest"), [f"{PUSH}/app:latest", f"{GHCR}:latest"])
        self.assertEqual(run.json("promoted"), [])
        self.assertIn("| moved |", run.summary)

    def test_older_release_does_not_move(self) -> None:
        history(self.sandbox, "app", "1.2.5", "2.0.0", latest="2.0.0")
        run = self.latest(pushed((f"{PUSH}/app", digest("app 1.2.5"))), "1.2.5")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.mutations, [])
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], digest("app 2.0.0"))
        self.assertEqual(decided(run), [(f"{PUSH}/app", "2.0.0", False, False)])
        self.assertIn("| stays |", run.summary)

    def test_always_moves_regardless(self) -> None:
        history(self.sandbox, "app", "1.2.5", "2.0.0", latest="2.0.0")
        run = self.latest(
            pushed((f"{PUSH}/app", digest("app 1.2.5"))),
            "1.2.5",
            latest_policy="always",
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.tags[f"{PUSH}/app:latest"], digest("app 1.2.5"))
        self.assertEqual(listings(run), [])
        self.assertTrue(
            any("latest_policy: always" in a for a in run.annotations), run.annotations
        )

    def test_digest_must_be_the_release_tag(self) -> None:
        history(self.sandbox, "app", "2.0.1")
        for images in (
            pushed((f"{PUSH}/app", digest("something else"))),
            # No 2.0.1 there at all.
            pushed((f"{PUSH}/other", digest("app 2.0.1"))),
        ):
            with self.subTest(images=images):
                run = self.latest(images)
                self.assertEqual(run.status, 1, run.stdout)
                self.assertEqual(run.mutations, [])
                errors = [a for a in run.annotations if a.startswith("::error::")]
                self.assertEqual(len(errors), 1, run.annotations)
                self.assertIn(":2.0.1", errors[0])
                # The summary must not claim the image was released.
                self.assertIn("**1** image(s) given for `2.0.1`", run.summary)
                self.assertNotIn("released", run.summary)

    def test_dry_run_reads_nothing(self) -> None:
        run = self.latest(pushed((GHCR, digest("app"))), dry_run="true")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.calls, [])
        self.assertEqual(run.json("latest"), [f"{GHCR}:latest"])
        self.assertEqual(decided(run), [(GHCR, "", True, False)])
        self.assertIn(f"Dry run: would tag {GHCR}:2.0.1 as latest", run.stdout)

    def test_logs_in_to_each_image_host(self) -> None:
        history(self.sandbox, "app", "2.0.1")
        ghcr = self.sandbox.stage(f"{GHCR}:2.0.1", "app 2.0.1")
        self.sandbox.seed(protected={PUSH: "robot:s3cret", "ghcr.io": "robot:s3cret"})
        run = self.latest(
            pushed((f"{PUSH}/app", digest("app 2.0.1")), (GHCR, ghcr)),
            registry_user="robot",
            registry_password="s3cret",
        )
        self.assertEqual(run.status, 0, run.stdout)
        logins = [call[2] for call in run.calls if call[:2] == ["auth", "login"]]
        self.assertEqual(logins, [PUSH, "ghcr.io"])
        self.assertEqual(
            (run.outputs["pull_endpoint"], run.outputs["push_endpoint"]), ("", "")
        )

    def test_images_json_validated(self) -> None:
        good = {"image": GHCR, "digest": digest("app")}
        cases = {
            "": "images_json must be",
            "[]": "images_json must be",
            '{"image": "x"}': "images_json must be",
            '["ghcr.io/a"]': "entry #1 is not an object",
            json.dumps([{"image": GHCR}]): "needs a string 'digest'",
            json.dumps([{**good, "digest": "sha256:abc"}]): "not a digest",
            json.dumps([{**good, "image": f"{GHCR}:1.0"}]): "not an image repository",
            json.dumps([{**good, "image": "onap/app"}]): "not an image repository",
            json.dumps([{**good, "image": "ghcr.io"}]): "not an image repository",
            "[" * 50_000: "images_json must be",
        }
        for raw, message in cases.items():
            with self.subTest(images_json=raw):
                self.refused(
                    message, mode="latest", images_json=raw, release_tag="2.0.1"
                )

    def test_two_digests_for_one_repository_refused(self) -> None:
        # One repository has one latest, so two digests conflict, in
        # any spelling of the repository.
        for image in (GHCR, GHCR.replace("ghcr.io", "GHCR.io")):
            with self.subTest(image=image):
                self.refused(
                    f"images_json gives {GHCR} more than one digest",
                    mode="latest",
                    images_json=pushed((GHCR, digest("app")), (image, digest("b"))),
                    release_tag="2.0.1",
                )

    def moved_once(self, *images: str) -> None:
        """Entries naming one repository, canonical form first, move it once."""
        staged = self.sandbox.stage(f"{images[0]}:2.0.1", "app 2.0.1")
        run = self.latest(pushed(*((image, staged) for image in images)))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.mutations, [["tag", f"{images[0]}@{staged}", "latest"]])
        self.assertEqual(run.tags[f"{images[0]}:latest"], staged)
        self.assertEqual(decided(run), [(images[0], "2.0.1", True, True)])
        self.assertEqual(run.json("latest"), [f"{images[0]}:latest"])

    def test_identical_entries_move_latest_once(self) -> None:
        self.moved_once(GHCR, GHCR)

    def test_host_case_variants_move_latest_once(self) -> None:
        self.moved_once(GHCR, GHCR.replace("ghcr.io", "GHCR.io"))

    def test_docker_hub_forms_move_latest_once(self) -> None:
        self.moved_once("docker.io/library/app", "index.docker.io/app")

    def test_inputs_of_other_modes_refused(self) -> None:
        images = pushed((GHCR, digest("app")))
        others = {
            "containers_json": containers(("app", "1-s")),
            "pull_registry": PULL,
            "push_registry": PUSH,
            "namespace": "onap",
        }
        for key, value in others.items():
            with self.subTest(key=key):
                self.refused(
                    f"{key} does not apply to mode: latest",
                    **{
                        "mode": "latest",
                        "images_json": images,
                        "release_tag": "2.0.1",
                        key: value,
                    },
                )
        self.refused(
            "images_json applies only to mode: latest",
            **inputs(images_json=images),
        )


class ValidateModeTest(SandboxTestCase):
    """mode: validate checks registry bases alone, contacting nothing."""

    def validate(self, **extra: str) -> Any:
        return run_action(self.sandbox, mode="validate", **extra)

    def refused(self, message: str, **extra: str) -> None:
        run = self.validate(**extra)
        self.assertEqual(run.status, 1, run.stdout)
        self.assertEqual(run.calls, [], "a registry was contacted")
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertEqual(len(errors), 1, run.annotations)
        self.assertIn(message, errors[0])

    def test_valid_bases_output_endpoints(self) -> None:
        run = self.validate(
            pull_registry="acme.jfrog.io/docker-snapshot",
            push_registry=PUSH,
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.calls, [])
        self.assertEqual(
            (run.outputs["pull_endpoint"], run.outputs["push_endpoint"]),
            ("acme.jfrog.io", PUSH),
        )
        self.assertIn(
            "`pull_registry` `acme.jfrog.io/docker-snapshot` is valid", run.summary
        )
        self.assertIn(f"`push_registry` `{PUSH}` is valid", run.summary)

    def test_invalid_base_named_and_quoted(self) -> None:
        bad = "acme.jfrog.io/Docker-Release"
        for key in ("pull_registry", "push_registry"):
            with self.subTest(key=key):
                self.refused(
                    f"{key} '{bad}' has an invalid repository path",
                    **{"pull_registry": PULL, "push_registry": PUSH, key: bad},
                )

    def test_one_base_empty(self) -> None:
        for key, other in (
            ("pull_registry", "push_registry"),
            ("push_registry", "pull_registry"),
        ):
            with self.subTest(key=key):
                run = self.validate(**{key: PULL})
                self.assertEqual(run.status, 0, run.stdout)
                self.assertEqual(run.calls, [])
                endpoint = key.replace("registry", "endpoint")
                self.assertEqual(run.outputs[endpoint], PULL)
                self.assertEqual(run.outputs[other.replace("registry", "endpoint")], "")
                self.assertIn(f"`{key}`", run.summary)
                self.assertNotIn(f"`{other}`", run.summary)

    def test_both_bases_empty_refused(self) -> None:
        self.refused("mode: validate needs pull_registry, push_registry or both")
        self.refused(
            "mode: validate needs pull_registry, push_registry or both",
            pull_registry="  ",
            push_registry="",
        )

    def test_inputs_of_other_modes_refused(self) -> None:
        others = {
            "containers_json": containers(("app", "1-s")),
            "images_json": pushed((GHCR, digest("app"))),
            "namespace": "onap",
        }
        for key, value in others.items():
            with self.subTest(key=key):
                self.refused(
                    f"{key} does not apply to mode: validate",
                    **{"pull_registry": PULL, key: value},
                )

    def test_never_installs_crane_logs_in_or_reads(self) -> None:
        self.sandbox.seed(protected={PULL: "robot:s3cret", PUSH: "robot:s3cret"})
        for dry_run in ("false", "true"):
            with self.subTest(dry_run=dry_run):
                # A crane download would fail through this proxy.
                run = run_action(
                    self.sandbox,
                    {"https_proxy": "http://127.0.0.1:9"},
                    mode="validate",
                    pull_registry=PULL,
                    push_registry=PUSH,
                    install_crane="true",
                    dry_run=dry_run,
                    push_latest="true",
                    registry_user="robot",
                    registry_password="s3cret",
                )
                self.assertEqual(run.status, 0, run.stdout)
                self.assertEqual(run.calls, [])
                self.assertEqual(list(self.sandbox.temp.iterdir()), [])

    def test_summary_optional(self) -> None:
        run = self.validate(pull_registry=PULL, summary="false")
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.summary, "")


GRAMMAR = "is not a repository path"
NOT_MANUAL = "is set but namespace_mode is '{mode}'; set namespace_mode to 'manual'"
DOCKERHUB = (
    "dockerhub_publish requires namespace_mode 'auto' or 'manual' resolving to a "
    "single path component (the Docker Hub organisation or user); got '{ns}' "
    "from namespace_mode {mode}"
)


class NamespaceModeTest(SandboxTestCase):
    """mode: namespace resolves the image namespace, contacting nothing."""

    def resolve(self, **extra: str) -> Any:
        return run_action(self.sandbox, mode="namespace", **extra)

    def resolved(self, expected: str, **extra: str) -> None:
        run = self.resolve(**extra)
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.calls, [])
        self.assertEqual(run.outputs["namespace"], expected)
        mode = extra.get("namespace_mode", "none")
        shown = expected or "&lt;none&gt;"
        self.assertIn(f"Image namespace ({mode}): {shown}", run.summary)

    def refused(self, message: str, **extra: str) -> None:
        run = self.resolve(**extra)
        self.assertEqual(run.status, 1, run.stdout)
        self.assertEqual(run.calls, [], "a registry was contacted")
        errors = [a for a in run.annotations if a.startswith("::error::")]
        self.assertEqual(len(errors), 1, run.annotations)
        self.assertIn(message, errors[0])

    def test_none(self) -> None:
        self.resolved("")
        self.resolved("", namespace_mode="none", repository="Acme/app")

    def test_namespace_without_manual_refused(self) -> None:
        for mode in ("none", "auto"):
            with self.subTest(mode=mode):
                self.refused(
                    f"namespace 'team' {NOT_MANUAL.format(mode=mode)}",
                    namespace_mode=mode,
                    namespace="team",
                    repository="acme/app",
                )

    def test_auto_is_the_owner_lowercased(self) -> None:
        for repository, expected in (
            ("Acme/app", "acme"),
            ("lfreleng-actions/x", "lfreleng-actions"),
            ("ACME-Corp/x", "acme-corp"),
        ):
            with self.subTest(repository=repository):
                self.resolved(expected, namespace_mode="auto", repository=repository)

    def test_auto_owner_outside_the_grammar_refused(self) -> None:
        for repository, owner in (
            ("acme_/x", "acme_"),
            ("acme-/x", "acme-"),
            # The Kelvin sign lowercases to an ASCII 'k' under str.lower().
            ("\u212aelvin/x", "\u212aelvin"),
        ):
            with self.subTest(repository=repository):
                self.refused(
                    f"namespace '{owner}' from namespace_mode auto {GRAMMAR}",
                    namespace_mode="auto",
                    repository=repository,
                )

    def test_auto_needs_a_repository(self) -> None:
        for repository in ("", "acme", "/app"):
            with self.subTest(repository=repository):
                self.refused(
                    "namespace_mode 'auto' requires the repository input as owner/name",
                    namespace_mode="auto",
                    repository=repository,
                )

    def test_manual_accepted(self) -> None:
        for namespace in ("team/api", "team", "a__b", "a_b", "a--b", "a.b"):
            with self.subTest(namespace=namespace):
                self.resolved(namespace, namespace_mode="manual", namespace=namespace)

    def test_manual_outside_the_grammar_refused(self) -> None:
        for namespace in ("Team", "/team", "team/", "team//api", "a___b"):
            with self.subTest(namespace=namespace):
                self.refused(
                    f"namespace '{namespace}' from namespace_mode manual {GRAMMAR}",
                    namespace_mode="manual",
                    namespace=namespace,
                )

    def test_manual_needs_a_namespace(self) -> None:
        self.refused(
            "namespace_mode 'manual' requires the namespace input",
            namespace_mode="manual",
        )

    def test_invalid_namespace_mode_refused(self) -> None:
        for mode in ("automatic", "", "Auto", " auto"):
            with self.subTest(mode=mode):
                self.refused(
                    f"Invalid namespace_mode '{mode}' (expected none, auto or manual)",
                    namespace_mode=mode,
                )

    def test_dockerhub_publish(self) -> None:
        self.resolved(
            "team", namespace_mode="manual", namespace="team", dockerhub_publish="true"
        )
        self.resolved(
            "acme",
            namespace_mode="auto",
            repository="Acme/app",
            dockerhub_publish="true",
        )
        self.refused(
            DOCKERHUB.format(ns="", mode="none"),
            namespace_mode="none",
            dockerhub_publish="true",
        )
        self.refused(
            DOCKERHUB.format(ns="team/api", mode="manual"),
            namespace_mode="manual",
            namespace="team/api",
            dockerhub_publish="true",
        )

    def test_dockerhub_publish_is_a_strict_boolean(self) -> None:
        self.refused(
            "dockerhub_publish must be 'true' or 'false', got 'maybe'",
            namespace_mode="manual",
            namespace="team",
            dockerhub_publish="maybe",
        )

    def test_inputs_of_other_modes_refused(self) -> None:
        others = {
            "containers_json": containers(("app", "1-s")),
            "images_json": pushed((GHCR, digest("app"))),
            "pull_registry": PULL,
            "push_registry": PUSH,
        }
        for key, value in others.items():
            with self.subTest(key=key):
                self.refused(f"{key} does not apply to mode: namespace", **{key: value})

    def test_never_installs_crane_logs_in_or_reads(self) -> None:
        self.sandbox.seed(protected={PULL: "robot:s3cret"})
        for install_crane, dry_run in (("false", "false"), ("true", "true")):
            with self.subTest(install_crane=install_crane, dry_run=dry_run):
                # A crane download would fail through this proxy.
                run = run_action(
                    self.sandbox,
                    {"https_proxy": "http://127.0.0.1:9"},
                    mode="namespace",
                    namespace_mode="auto",
                    repository="acme/app",
                    install_crane=install_crane,
                    dry_run=dry_run,
                    push_latest="true",
                    registry_user="robot",
                    registry_password="s3cret",
                )
                self.assertEqual(run.status, 0, run.stdout)
                self.assertEqual(run.outputs["namespace"], "acme")
                self.assertEqual(run.calls, [])
                self.assertEqual(list(self.sandbox.temp.iterdir()), [])

    def test_whitespace_kept(self) -> None:
        # The lanes read namespace and repository untrimmed.
        for mode in ("none", "auto"):
            with self.subTest(mode=mode):
                self.refused(
                    f"namespace ' ' {NOT_MANUAL.format(mode=mode)}",
                    namespace_mode=mode,
                    namespace=" ",
                    repository="acme/app",
                )
        self.refused(
            f"namespace ' team ' from namespace_mode manual {GRAMMAR}",
            namespace_mode="manual",
            namespace=" team ",
        )
        self.refused(
            f"namespace ' acme' from namespace_mode auto {GRAMMAR}",
            namespace_mode="auto",
            repository=" Acme/app",
        )

    def test_credentials_ignored(self) -> None:
        for credentials in (
            {"registry_user": "robot"},
            {"registry_password": "s3cret"},
            {"registry_user": "robot\nx", "registry_password": "s3cret"},
        ):
            with self.subTest(credentials=credentials):
                self.resolved(
                    "acme",
                    namespace_mode="auto",
                    repository="acme/app",
                    **credentials,
                )
        # Not even read to mask it.
        run = self.resolve(
            namespace_mode="auto", repository="acme/app", registry_password="s3cret"
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertNotIn("::add-mask::s3cret", run.annotations)

    def test_summary_optional(self) -> None:
        run = self.resolve(
            namespace_mode="auto", repository="acme/app", summary="false"
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.outputs["namespace"], "acme")
        self.assertEqual(run.summary, "")

    def test_namespace_inputs_refused_by_other_modes(self) -> None:
        for key, value in (
            ("namespace_mode", "auto"),
            ("repository", "acme/app"),
            ("dockerhub_publish", "true"),
        ):
            with self.subTest(key=key):
                run = run_action(
                    self.sandbox, mode="validate", pull_registry=PULL, **{key: value}
                )
                self.assertEqual(run.status, 1, run.stdout)
                errors = [a for a in run.annotations if a.startswith("::error::")]
                self.assertEqual(len(errors), 1, run.annotations)
                self.assertIn(f"{key} applies only to mode: namespace", errors[0])

    def test_namespace_input_defaults_accepted_by_other_modes(self) -> None:
        run = run_action(
            self.sandbox,
            mode="validate",
            pull_registry=PULL,
            namespace_mode="none",
            dockerhub_publish="false",
        )
        self.assertEqual(run.status, 0, run.stdout)


class SameReferenceTest(SandboxTestCase):
    """A release file naming the release itself: skipped, with a notice."""

    def same(self, run: Any) -> list[str]:
        return [
            a
            for a in run.annotations
            if a.startswith("::notice::") and "same reference" in a
        ]

    def test_promote_skips_with_a_notice(self) -> None:
        self.sandbox.stage(f"{PUSH}/app:1.0.0", "app")
        run = run_action(
            self.sandbox,
            **inputs(("app", "1.0.0"), pull_registry=PUSH, push_latest="true"),
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["skipped"])
        self.assertEqual([call[0] for call in run.mutations], ["tag"])
        self.assertEqual(len(self.same(run)), 1, run.annotations)
        self.assertIn(f"{PUSH}/app:1.0.0", self.same(run)[0])
        self.assertIn("same reference", run.summary)
        self.assertIn(f"- `app`: `{PUSH}/app:1.0.0`", run.summary)

    def test_verify_skips_with_a_notice(self) -> None:
        self.sandbox.stage(f"{PUSH}/app:1.0.0", "app")
        run = run_action(
            self.sandbox,
            **inputs(("app", "1.0.0"), pull_registry=PUSH, mode="verify"),
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(statuses(run), ["skipped"])
        self.assertEqual(run.mutations, [])
        self.assertEqual(len(self.same(run)), 1, run.annotations)
        self.assertIn("same reference", run.summary)

    def test_dry_run_notices_offline(self) -> None:
        run = run_action(
            self.sandbox,
            **inputs(("app", "1.0.0"), pull_registry=PUSH, dry_run="true"),
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.calls, [])
        self.assertEqual(statuses(run), ["planned"])
        self.assertEqual(len(self.same(run)), 1, run.annotations)
        self.assertIn("same reference", run.summary)

    def test_normalised_before_comparing(self) -> None:
        cases = [
            # (pull_registry, push_registry, name, version, same)
            ("NEXUS3.Example.org:10002", PUSH, "app", "1.0.0", True),
            ("docker.io/library", "docker.io", "app", "1.0.0", True),
            ("index.docker.io", "docker.io", "onap/app", "1.0.0", True),
            ("docker.io/library", "docker.io", "onap/app", "1.0.0", False),
            ("ghcr.io/org", "ghcr.io", "app", "1.0.0", False),
            ("ghcr.io/org", "ghcr.io/org", "app", "1.0.0", True),
            (PUSH, PUSH, "app", "1.0.0-s", False),
            (PULL, PUSH, "app", "1.0.0", False),
        ]
        for pull, push, name, version, same in cases:
            with self.subTest(pull=pull, push=push, name=name, version=version):
                run = run_action(
                    self.sandbox,
                    **inputs(
                        (name, version),
                        pull_registry=pull,
                        push_registry=push,
                        dry_run="true",
                    ),
                )
                self.assertEqual(run.status, 0, run.stdout)
                self.assertEqual(len(self.same(run)), int(same), run.annotations)
                self.assertEqual("same reference" in run.summary, same)


class NamespaceTest(SandboxTestCase):
    """namespace prefixes both sides, as global-jjb's lfn_umbrella does."""

    def notices(self, run: Any, text: str) -> list[str]:
        return [a for a in run.annotations if a.startswith("::notice::") and text in a]

    def test_promotes_below_the_namespace_on_both_sides(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/onap/so/adapter:1-s", "adapter")
        run = run_action(
            self.sandbox,
            **inputs(("so/adapter", "1-s"), namespace="onap", push_latest="true"),
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(
            run.mutations,
            [
                [
                    "copy",
                    "--no-clobber",
                    f"{PULL}/onap/so/adapter@{staged}",
                    f"{PUSH}/onap/so/adapter:1.0.0",
                ],
                ["tag", f"{PUSH}/onap/so/adapter@{staged}", "latest"],
            ],
        )
        self.assertEqual(
            run.json("promoted"),
            [
                {
                    "name": "so/adapter",
                    "source": f"{PULL}/onap/so/adapter:1-s",
                    "destination": f"{PUSH}/onap/so/adapter:1.0.0",
                    "image": f"{PUSH}/onap/so/adapter",
                    "digest": staged,
                    "status": "promoted",
                }
            ],
        )
        self.assertEqual(run.json("latest"), [f"{PUSH}/onap/so/adapter:latest"])
        self.assertIn(
            f"| so/adapter | {PULL}/onap/so/adapter:1-s | "
            f"{PUSH}/onap/so/adapter:1.0.0 |",
            run.summary,
        )
        self.assertEqual(self.notices(run, "namespace"), [])

    def test_registry_base_paths_dry_run(self) -> None:
        pull, push = "acme.jfrog.io/docker-snapshot", "acme.jfrog.io/docker-release"
        run = run_action(
            self.sandbox,
            **inputs(
                ("app", "1-s"),
                namespace="onap/sub",
                pull_registry=pull,
                push_registry=push,
                dry_run="true",
                push_latest="true",
            ),
        )
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.calls, [])
        entry = run.json("promoted")[0]
        self.assertEqual(entry["source"], f"{pull}/onap/sub/app:1-s")
        self.assertEqual(entry["destination"], f"{push}/onap/sub/app:1.0.0")
        self.assertEqual(entry["image"], f"{push}/onap/sub/app")
        self.assertEqual(run.json("latest"), [f"{push}/onap/sub/app:latest"])
        self.assertIn(f"- `{push}/onap/sub/app:1.0.0`", run.summary)
        self.assertEqual(run.outputs["push_endpoint"], "acme.jfrog.io")

    def test_verify_reads_below_the_namespace(self) -> None:
        staged = self.sandbox.stage(f"{PULL}/onap/app:1-s", "app")
        run = run_action(self.sandbox, **inputs(namespace="onap", mode="verify"))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["ready"])
        self.assertEqual(run.json("promoted")[0]["digest"], staged)
        # Without the namespace the same staging is not found.
        bare = run_action(self.sandbox, **inputs(mode="verify"))
        self.assertEqual(statuses(bare), ["missing"])

    def test_conflict_below_the_namespace(self) -> None:
        self.sandbox.stage(f"{PULL}/onap/app:1-s", "new")
        released = self.sandbox.stage(f"{PUSH}/onap/app:1.0.0", "old")
        # The same tag outside the namespace is another repository.
        self.sandbox.stage(f"{PUSH}/app:1.0.0", "new")
        run = run_action(self.sandbox, **inputs(namespace="onap"))
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["conflict"])
        self.assertEqual(run.tags[f"{PUSH}/onap/app:1.0.0"], released)

    def test_skip_below_the_namespace(self) -> None:
        self.sandbox.stage(f"{PULL}/onap/app:1-s", "app")
        self.sandbox.stage(f"{PUSH}/onap/app:1.0.0", "app")
        run = run_action(self.sandbox, **inputs(namespace="onap"))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.mutations, [])
        self.assertEqual(statuses(run), ["skipped"])

    def test_same_reference_below_the_namespace(self) -> None:
        run = run_action(
            self.sandbox,
            **inputs(
                ("app", "1.0.0"), namespace="onap", pull_registry=PUSH, dry_run="true"
            ),
        )
        self.assertEqual(run.status, 0, run.stdout)
        same = self.notices(run, "same reference")
        self.assertEqual(len(same), 1, run.annotations)
        self.assertIn(f"{PUSH}/onap/app:1.0.0", same[0])
        self.assertIn(f"- `app`: `{PUSH}/onap/app:1.0.0`", run.summary)

    def test_double_prefix_kept_with_a_notice(self) -> None:
        run = run_action(
            self.sandbox,
            **inputs(
                ("onap/app", "1-s"),
                ("onapx/b", "1-s"),
                ("onap", "1-s"),
                namespace="onap",
                dry_run="true",
            ),
        )
        self.assertEqual(run.status, 0, run.stdout)
        destinations = [e["destination"] for e in run.json("promoted")]
        self.assertEqual(
            destinations,
            [
                f"{PUSH}/onap/onap/app:1.0.0",
                f"{PUSH}/onap/onapx/b:1.0.0",
                f"{PUSH}/onap/onap:1.0.0",
            ],
        )
        notices = self.notices(run, "double-prefixed")
        self.assertEqual(len(notices), 1, run.annotations)
        self.assertIn("onap/app", notices[0])
        self.assertIn(f"{PUSH}/onap/onap/app", notices[0])
        self.assertIn("relative to the namespace", notices[0])

    def test_invalid_namespaces_refused(self) -> None:
        for namespace in ("/onap", "onap/", "onap//so", "ONAP", "on ap", "-onap", "/"):
            with self.subTest(namespace=namespace):
                run = run_action(self.sandbox, **inputs(namespace=namespace))
                self.assertEqual(run.status, 1, run.stdout)
                self.assertEqual(run.calls, [])
                errors = [a for a in run.annotations if a.startswith("::error::")]
                self.assertEqual(len(errors), 1, run.annotations)
                self.assertIn("namespace", errors[0])

    def test_path_length_counts_the_namespace(self) -> None:
        name = "a" * 250
        ok = run_action(self.sandbox, **inputs((name, "1"), dry_run="true"))
        self.assertEqual(ok.status, 0, ok.stdout)
        run = run_action(
            self.sandbox, **inputs((name, "1"), namespace="onap/x", dry_run="true")
        )
        self.assertEqual(run.status, 1, run.stdout)
        self.assertIn("over Docker's limit of 255", run.stdout)

    def test_blank_namespace_adds_nothing(self) -> None:
        run = run_action(self.sandbox, **inputs(namespace=" ", dry_run="true"))
        self.assertEqual(run.status, 0, run.stdout)
        self.assertEqual(run.json("promoted")[0]["source"], f"{PULL}/app:1-s")


class LoginTest(SandboxTestCase):
    """Credentials reach crane only, for this step only."""

    def setUp(self) -> None:
        super().setUp()
        self.sandbox.stage(f"{PULL}/app:1-s", "app")
        self.sandbox.seed(
            protected={
                "nexus3.example.org:10003": "robot:s3cret",
                "nexus3.example.org:10002": "robot:s3cret",
            }
        )

    def test_without_credentials_unauthorised_fails(self) -> None:
        run = run_action(self.sandbox, **inputs())
        self.assertEqual(run.status, 1)
        self.assertEqual(statuses(run), ["failed"])
        self.assertEqual(run.mutations, [])

    def test_logs_in_to_each_endpoint_privately(self) -> None:
        ambient = self.sandbox.root / ".docker" / "config.json"
        ambient.parent.mkdir()
        caller = {
            "auths": {"ghcr.io": {"auth": base64.b64encode(b"caller:x").decode()}}
        }
        ambient.write_text(json.dumps(caller))
        run = run_action(
            self.sandbox, **inputs(registry_user="robot", registry_password="s3cret")
        )
        self.assertEqual(run.status, 0, run.stdout)
        logins = [call for call in run.calls if call[:2] == ["auth", "login"]]
        self.assertEqual(
            [call[2] for call in logins], ["nexus3.example.org:10003", PUSH]
        )
        for call in run.calls:
            self.assertNotIn("s3cret", " ".join(call), "password in argv")
        self.assertIn("::add-mask::s3cret", run.annotations)
        self.assertNotIn("s3cret", run.stdout.replace("::add-mask::s3cret", ""))
        # The caller's own logins are untouched, and the private config
        # is gone with the step.
        self.assertEqual(json.loads(ambient.read_text()), caller)
        self.assertEqual(list(self.sandbox.temp.iterdir()), [])

    def test_one_login_per_host_through_repository_paths(self) -> None:
        self.sandbox.stage("acme.jfrog.io/docker-snapshot/app:1-s", "app")
        self.sandbox.seed(protected={"acme.jfrog.io": "robot:s3cret"})
        run = run_action(
            self.sandbox,
            **inputs(
                pull_registry="acme.jfrog.io/docker-snapshot",
                push_registry="acme.jfrog.io/docker-release",
                registry_user="robot",
                registry_password="s3cret",
            ),
        )
        self.assertEqual(run.status, 0, run.stdout)
        logins = [call for call in run.calls if call[:2] == ["auth", "login"]]
        self.assertEqual([call[2] for call in logins], ["acme.jfrog.io"])
        self.assertEqual(
            (run.outputs["pull_endpoint"], run.outputs["push_endpoint"]),
            ("acme.jfrog.io", "acme.jfrog.io"),
        )
        self.assertIn("acme.jfrog.io/docker-release/app:1.0.0", run.tags)

    def test_wrong_password_fails_on_first_read(self) -> None:
        run = run_action(
            self.sandbox, **inputs(registry_user="robot", registry_password="wrong")
        )
        self.assertEqual(run.status, 1)
        self.assertEqual(run.mutations, [])
        self.assertTrue(any("UNAUTHORIZED" in a for a in run.annotations))


def _archive(binary: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo("crane")
        info.size = len(binary)
        tar.addfile(info, io.BytesIO(binary))
    return buffer.getvalue()


class AnnotateTest(unittest.TestCase):
    """Annotations reach a strict UTF-8 log whatever the message holds."""

    def test_lone_surrogate_shown_as_escape(self) -> None:
        buffer = io.BytesIO()
        stream = io.TextIOWrapper(buffer, encoding="utf-8", errors="strict")
        with contextlib.redirect_stdout(stream):
            gha.annotate("error", "bad '\ud800'\n100%")
        self.assertEqual(buffer.getvalue(), b"::error::bad '\\ud800'%0A100%25\n")


class CraneEnvironmentTest(unittest.TestCase):
    """crane's children never see the action's inputs."""

    def test_password_input_not_inherited(self) -> None:
        secret = {"INPUT_REGISTRY_PASSWORD": "pw", "KEEP": "1"}
        with mock.patch.dict(os.environ, secret):
            action = crane.Crane("crane", "/tmp/config")
            # The test deliberately exercises the private environment filter.
            env = action._env()  # pyright: ignore[reportPrivateUsage]
        self.assertNotIn("INPUT_REGISTRY_PASSWORD", env)
        self.assertEqual(env["KEEP"], "1")
        self.assertEqual(env["DOCKER_CONFIG"], "/tmp/config")


class InstallTest(unittest.TestCase):
    """The pinned crane: refused unless it matches its recorded digest."""

    def setUp(self) -> None:
        self.archive = _archive(b"#!/bin/sh\necho crane\n")
        self.platform = mock.patch.multiple(
            install.platform, system=lambda: "Linux", machine=lambda: "x86_64"
        )
        self.platform.start()
        self.addCleanup(self.platform.stop)

    def _fetch(self, archive: bytes) -> Any:
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = archive
        return mock.patch.object(
            install.urllib.request, "urlopen", return_value=response
        )

    def test_matching_archive_installs(self) -> None:
        pinned = {("Linux", "x86_64"): hashlib.sha256(self.archive).hexdigest()}
        with (
            self._fetch(self.archive) as urlopen,
            mock.patch.dict(install.SHA256, pinned),
            tempfile.TemporaryDirectory() as directory,
        ):
            path = install.install(directory)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"#!/bin/sh\necho crane\n")
            self.assertTrue(os.access(path, os.X_OK))
        self.assertIn(
            "/v0.22.1/go-containerregistry_Linux_x86_64.tar.gz",
            urlopen.call_args.args[0],
        )

    def test_tampered_archive_refused(self) -> None:
        with self._fetch(self.archive), tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ActionError, "refusing to run it"):
                install.install(directory)
            self.assertEqual(os.listdir(directory), [])

    def test_unpinned_platform_refused(self) -> None:
        with (
            mock.patch.object(install.platform, "machine", return_value="s390x"),
            self.assertRaisesRegex(ActionError, "no pinned crane for Linux/s390x"),
        ):
            install.target()

    def test_every_runner_platform_pinned(self) -> None:
        self.assertEqual(
            set(install.SHA256),
            {
                ("Linux", "x86_64"),
                ("Linux", "arm64"),
                ("Darwin", "x86_64"),
                ("Darwin", "arm64"),
            },
        )
        for value in install.SHA256.values():
            self.assertRegex(value, r"^[0-9a-f]{64}$")


class ActionYamlTest(unittest.TestCase):
    """action.yaml passes every input through to the entry point."""

    def test_inputs_wired(self) -> None:
        text = (ROOT / "action.yaml").read_text()
        inputs_block = text.split("\ninputs:\n", 1)[1].split("\noutputs:\n", 1)[0]
        names = [
            line.strip().rstrip(":")
            for line in inputs_block.splitlines()
            if line.startswith("  ")
            and not line.startswith("   ")
            and line.strip()
            and not line.strip().startswith("#")
        ]
        self.assertTrue(names)
        for name in names:
            self.assertIn(f"INPUT_{name.upper()}: ${{{{ inputs.{name} }}}}", text, name)

    def test_readme_tables_match(self) -> None:
        text = (ROOT / "action.yaml").read_text()
        readme = (ROOT / "README.md").read_text()
        for section, end in (("inputs", "outputs"), ("outputs", "runs")):
            with self.subTest(section=section):
                block = text.split(f"\n{section}:\n", 1)[1].split(f"\n{end}:\n", 1)[0]
                names = [
                    line.strip().rstrip(":")
                    for line in block.splitlines()
                    if line.startswith("  ")
                    and not line.startswith("   ")
                    and not line.strip().startswith("#")
                ]
                part = readme.split(f"\n## {section.title()}\n", 1)[1]
                table = part[part.index("\n| ") :].split("\n\n", 1)[0]
                # A header row and its separator, then one row per name.
                rows = table.strip().splitlines()[2:]
                self.assertEqual([row.split("|")[1].strip() for row in rows], names)
