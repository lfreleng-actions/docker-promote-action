# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Action inputs: parsing, validation and the promotion plan.

Everything here runs before the first registry call, so a malformed
release file or input fails the step having touched nothing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import cast

from scripts import gha, image_namespace
from scripts.gha import ActionError
from scripts.latest import POLICIES
from scripts.refs import (
    DIGEST,
    MAX_PATH,
    PATH,
    TAG,
    base_problem,
    canonical_repository,
    login_endpoint,
)

# 'latest' applies the latest rule alone, to images already pushed;
# 'validate' checks the registry bases alone; 'namespace' resolves the
# image namespace alone.
MODES = ("promote", "verify", "latest", "validate", "namespace")
# Modes that contact no registry, whatever dry_run says.
OFFLINE_MODES = ("validate", "namespace")
ON_CONFLICT = ("fail", "overwrite")
# The lanes' constraint: registry accounts use '@' and '+' (Artifactory
# SaaS identities are often email addresses).
_USERNAME = re.compile(r"[A-Za-z0-9._@+-]+")

CONTAINERS_ERROR = (
    "containers_json must be a non-empty JSON array of {name, version} objects "
    "with string values, as docker-workflows' check-release job emits"
)
IMAGES_ERROR = (
    "images_json must be a non-empty JSON array of {image, digest} objects "
    "with string values, as docker-workflows' build job's pushed output"
)
# Inputs naming what promote and verify copy, unused by mode: latest.
PROMOTION_INPUTS = ("containers_json", "pull_registry", "push_registry", "namespace")
# Inputs naming images, unused by mode: validate.
IMAGE_INPUTS = ("containers_json", "images_json", "namespace")


@dataclass(frozen=True)
class Container:
    """One release file entry, resolved against the registry bases."""

    name: str
    version: str
    source: str
    destination: str
    # The destination repository: with the digest, the signing subject.
    image: str

    @property
    def source_repository(self) -> str:
        """The source reference without its tag."""
        return self.source.rsplit(":", 1)[0]

    @property
    def same_reference(self) -> bool:
        """Whether source and destination name one tag in one repository.

        The staged version is then the release tag on the release
        registry: nothing to copy, and most likely a release file
        naming the release rather than the staged build.
        """
        source_tag = self.source.rsplit(":", 1)[1]
        release_tag = self.destination.rsplit(":", 1)[1]
        return source_tag == release_tag and canonical_repository(
            self.source_repository
        ) == canonical_repository(self.image)


@dataclass(frozen=True)
class Pushed:
    """An image already released under release_tag, for mode: latest."""

    image: str
    digest: str


def _image_problem(entry: object) -> str | None:
    if not isinstance(entry, dict):
        return "is not an object"
    fields = cast(dict[str, object], entry)
    image, digest = fields.get("image"), fields.get("digest")
    if not isinstance(image, str):
        return "needs a string 'image'"
    if not isinstance(digest, str):
        return "needs a string 'digest'"
    if (
        "/" not in image
        or base_problem(image)
        or len(image.split("/", 1)[1]) > MAX_PATH
    ):
        return (
            f"has an 'image' that is not an image repository (a registry host and "
            f"repository path, with no tag or digest): '{image}'"
        )
    if not DIGEST.fullmatch(digest):
        return f"has a 'digest' that is not a digest: '{digest}'"
    return None


def parse_images(raw: str) -> list[Pushed]:
    """The images of images_json, checked in full; other keys are ignored."""
    try:
        data: object = json.loads(raw)
    # Nesting past json's recursion limit raises RecursionError.
    except (ValueError, RecursionError) as err:
        raise ActionError(IMAGES_ERROR) from err
    if not isinstance(data, list) or not data:
        raise ActionError(IMAGES_ERROR)
    # One entry per repository, the first given. A build pushing one
    # image to one repository twice lists it twice, and both entries
    # name the same 'latest' move; two digests would be two targets.
    images: dict[str, Pushed] = {}
    conflicts: set[str] = set()
    for index, entry in enumerate(cast(list[object], data)):
        problem = _image_problem(entry)
        if problem:
            raise ActionError(f"{IMAGES_ERROR}; entry #{index + 1} {problem}")
        fields = cast(dict[str, object], entry)
        image = cast(str, fields["image"])
        digest = cast(str, fields["digest"])
        repository = canonical_repository(image)
        first = images.setdefault(repository, Pushed(image, digest))
        if first.digest != digest:
            conflicts.add(repository)
    if conflicts:
        raise ActionError(
            f"images_json gives {', '.join(sorted(conflicts))} more than one "
            "digest; each repository has one latest"
        )
    return list(images.values())


def _container_problem(entry: object) -> str | None:
    if not isinstance(entry, dict):
        return "is not an object"
    fields = cast(dict[str, object], entry)
    name, version = fields.get("name"), fields.get("version")
    if not isinstance(name, str):
        return "needs a string 'name'"
    if not isinstance(version, str):
        return "needs a string 'version'"
    if not PATH.fullmatch(name):
        return (
            "has a 'name' that is not a repository path (lowercase alphanumeric "
            "runs joined by '.', '_', '__' or '-', in '/'-separated parts)"
        )
    if not TAG.fullmatch(version):
        return f"has a 'version' that is not a valid Docker tag: '{version}'"
    return None


def parse_containers(raw: str) -> list[tuple[str, str]]:
    """The (name, version) pairs of containers_json, checked in full."""
    try:
        data: object = json.loads(raw)
    # Nesting past json's recursion limit raises RecursionError.
    except (ValueError, RecursionError) as err:
        raise ActionError(CONTAINERS_ERROR) from err
    if not isinstance(data, list) or not data:
        raise ActionError(CONTAINERS_ERROR)
    pairs: list[tuple[str, str]] = []
    for index, entry in enumerate(cast(list[object], data)):
        problem = _container_problem(entry)
        if problem:
            name = (
                cast(dict[str, object], entry).get("name")
                if isinstance(entry, dict)
                else None
            )
            label = name if isinstance(name, str) and name else f"#{index + 1}"
            raise ActionError(f"{CONTAINERS_ERROR}; entry {label} {problem}")
        fields = cast(dict[str, object], entry)
        pairs.append((cast(str, fields["name"]), cast(str, fields["version"])))
    names = [name for name, _ in pairs]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        # Two entries would promote to one destination, and only the
        # last would survive.
        raise ActionError(
            f"containers_json names {', '.join(duplicates)} more than once; "
            "each name promotes to one destination"
        )
    return pairs


def _base(name: str, raw: str, required: bool = True) -> str:
    base = raw.strip()
    if not base:
        if not required:
            return ""
        raise ActionError(f"{name} is required (a registry base, host[:port][/path])")
    problem = base_problem(base)
    if problem:
        raise ActionError(f"{name} '{base}' {problem}")
    return base


def _release_tag(raw: str) -> str:
    release_tag = raw.strip()
    if not TAG.fullmatch(release_tag):
        raise ActionError(
            f"release_tag must be a valid Docker tag; got '{release_tag}'"
        )
    if release_tag == "latest":
        # Release tags are immutable here; 'latest' moves by design,
        # so every later release would read as a conflict.
        raise ActionError(
            "release_tag 'latest' is a moving tag; promote to the release "
            "version and set push_latest instead"
        )
    return release_tag


def _refuse(mode: str, names: tuple[str, ...], why: str) -> None:
    """Refuse any of ``names`` given to ``mode``, which does not use them."""
    for name in names:
        if gha.env(f"INPUT_{name.upper()}").strip():
            raise ActionError(f"{name} does not apply to mode: {mode}, which {why}")


def _choice(name: str, raw: str, choices: tuple[str, ...]) -> str:
    value = raw.strip() or choices[0]
    if value not in choices:
        raise ActionError(f"{name} must be one of {', '.join(choices)}; got '{value}'")
    return value


def _containers(
    pull: str, push: str, namespace: str, release_tag: str
) -> list[Container]:
    """containers_json, resolved against the registry bases."""
    containers: list[Container] = []
    for name, version in parse_containers(gha.env("INPUT_CONTAINERS_JSON")):
        # Release-file names are relative to the namespace, as in
        # global-jjb's release-job.sh.
        relative = f"{namespace}/{name}" if namespace else name
        image = f"{push}/{relative}"
        for repository in (f"{pull}/{relative}", image):
            path = repository.split("/", 1)[1]
            if len(path) > MAX_PATH:
                raise ActionError(
                    f"containers_json entry {name} resolves to {repository}, a "
                    f"{len(path)}-character repository path, over Docker's "
                    f"limit of {MAX_PATH}"
                )
        containers.append(
            Container(
                name=name,
                version=version,
                source=f"{pull}/{relative}:{version}",
                destination=f"{image}:{release_tag}",
                image=image,
            )
        )
    return containers


@dataclass(frozen=True)
class Settings:
    """The action inputs, parsed and validated."""

    containers: tuple[Container, ...]
    release_tag: str
    pull_registry: str
    push_registry: str
    namespace: str = ""
    push_latest: bool = False
    latest_policy: str = "highest"
    dry_run: bool = False
    mode: str = "promote"
    on_conflict: str = "fail"
    registry_user: str = ""
    registry_password: str = ""
    install_crane: bool = True
    summary: bool = True
    # mode: latest's subjects, in place of containers.
    images: tuple[Pushed, ...] = ()
    namespace_mode: str = "none"

    @property
    def endpoints(self) -> tuple[str, ...]:
        """Distinct login endpoints: pull registry first, or each image's host."""
        if self.mode == "latest":
            return tuple(dict.fromkeys(login_endpoint(i.image) for i in self.images))
        pull, push = (
            login_endpoint(self.pull_registry),
            login_endpoint(self.push_registry),
        )
        return (pull,) if pull == push else (pull, push)

    @property
    def reads(self) -> bool:
        """Whether the run queries registries (not a dry run, validate or namespace)."""
        return not self.dry_run and self.mode not in OFFLINE_MODES

    @property
    def writes(self) -> bool:
        """Whether the run may change registry state."""
        return self.reads and self.mode != "verify"

    @property
    def moves_latest(self) -> bool:
        """Whether the run decides on 'latest': push_latest, or mode: latest."""
        return self.push_latest or self.mode == "latest"

    def double_prefixed(self) -> list[Container]:
        """Containers whose release-file name already starts with the namespace."""
        if not self.namespace:
            return []
        prefix = f"{self.namespace}/"
        return [c for c in self.containers if c.name.startswith(prefix)]

    @classmethod
    def from_env(cls) -> Settings:
        """Read and cross-check the INPUT_* variables."""
        env = gha.env
        mode = _choice("mode", env("INPUT_MODE"), MODES)
        # mode: validate and mode: namespace name no images: no release tag.
        release_tag = (
            "" if mode in OFFLINE_MODES else _release_tag(env("INPUT_RELEASE_TAG"))
        )
        images: tuple[Pushed, ...] = ()
        containers: list[Container] = []
        pull = push = namespace = ""
        rule = "none"
        if mode == "namespace":
            _refuse(mode, image_namespace.REFUSED, "resolves the image namespace alone")
            rule, namespace = image_namespace.read()
        else:
            image_namespace.refuse_inputs()
        if mode == "latest":
            _refuse(
                mode,
                PROMOTION_INPUTS,
                "moves latest for the images already pushed in images_json",
            )
            images = tuple(parse_images(env("INPUT_IMAGES_JSON")))
        elif mode == "validate":
            _refuse(mode, IMAGE_INPUTS, "checks pull_registry and push_registry alone")
            pull = _base("pull_registry", env("INPUT_PULL_REGISTRY"), required=False)
            push = _base("push_registry", env("INPUT_PUSH_REGISTRY"), required=False)
            if not pull and not push:
                raise ActionError(
                    "mode: validate needs pull_registry, push_registry or both; "
                    "both are empty, so there is nothing to validate"
                )
        elif mode != "namespace":
            if env("INPUT_IMAGES_JSON").strip():
                raise ActionError(
                    "images_json applies only to mode: latest; promote and verify "
                    "take containers_json"
                )
            pull = _base("pull_registry", env("INPUT_PULL_REGISTRY"))
            push = _base("push_registry", env("INPUT_PUSH_REGISTRY"))
            namespace = image_namespace.check(env("INPUT_NAMESPACE").strip())
            containers = _containers(pull, push, namespace, release_tag)
        # mode: namespace logs in nowhere, so it ignores the credentials,
        # whatever they hold, rather than refuse an incomplete pair.
        user = password = ""
        if mode != "namespace":
            user = env("INPUT_REGISTRY_USER").strip()
            password = env("INPUT_REGISTRY_PASSWORD")
        settings = cls(
            containers=tuple(containers),
            release_tag=release_tag,
            pull_registry=pull,
            push_registry=push,
            namespace=namespace,
            push_latest=gha.env_bool("INPUT_PUSH_LATEST", "push_latest", False),
            latest_policy=_choice(
                "latest_policy", env("INPUT_LATEST_POLICY"), POLICIES
            ),
            dry_run=gha.env_bool("INPUT_DRY_RUN", "dry_run", False),
            mode=mode,
            on_conflict=_choice("on_conflict", env("INPUT_ON_CONFLICT"), ON_CONFLICT),
            registry_user=user,
            registry_password=password,
            install_crane=gha.env_bool("INPUT_INSTALL_CRANE", "install_crane", True),
            summary=gha.env_bool("INPUT_SUMMARY", "summary", True),
            images=images,
            namespace_mode=rule,
        )
        settings.check()
        return settings

    def check(self) -> None:
        """Refuse combinations that cannot be honoured."""
        if self.dry_run and self.mode == "verify":
            raise ActionError(
                "dry_run and mode: verify are exclusive: a dry run never contacts a "
                "registry, while verify reads every source and destination"
            )
        if self.registry_password and not self.registry_user:
            raise ActionError("registry_password is set but registry_user is empty")
        if self.registry_user and not self.registry_password:
            # Most likely a credential that failed to load; carrying on
            # anonymously would only fail later, less clearly.
            raise ActionError(
                "registry_user is set but registry_password is empty; pass both to "
                "log in, or neither to use the runner's existing registry logins"
            )
        if self.registry_user and not _USERNAME.fullmatch(self.registry_user):
            raise ActionError(
                "registry_user may hold only letters, digits and '.', '_', '@', '+', '-'"
            )
