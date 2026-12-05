# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Docker's reference grammar, read again for the oracles.

The harnesses take their expected answers from here, never from
scripts.refs, so a validator that grows too permissive or too strict
there disagrees with this reading. Nothing here uses a regex, and
nothing imports the code under test. The rules are scripts/refs.py's
documented ones:

* a host is "dot-separated labels of at most 63 characters (DNS's
  limit), each starting and ending alphanumeric with hyphens only
  inside, and an optional port of at most 5 digits", or a bracketed
  IPv6 address, and a registry by "a leading component with '.' or
  ':', or localhost", with a port in "1-65535, read as decimal";
* a path is "lowercase alphanumeric runs joined by '.', '_', '__' or
  '-', in '/'-separated parts", and "Docker caps the repository path,
  the part after the registry" at 255 characters;
* a tag is Docker's: a word character, then at most 127 word
  characters, '.' or '-';
* a digest is sha256, sha384 or sha512 with its lowercase hex hash;
* "Hosts are case-insensitive, and Docker Hub's familiar forms name
  one repository: docker.io/app, index.docker.io/app and
  docker.io/library/app".
"""

from __future__ import annotations

import ipaddress
import string

ALNUM = frozenset(string.ascii_letters + string.digits)
LOWER_ALNUM = frozenset(string.ascii_lowercase + string.digits)
DIGITS = frozenset(string.digits)
HEX = frozenset(string.hexdigits)
LOWER_HEX = frozenset(string.digits + "abcdef")
HUB = ("docker.io", "index.docker.io")
PATH_LIMIT = 255
TAG_LIMIT = 128
HASH_LENGTHS = {"sha256": 64, "sha384": 96, "sha512": 128}


def label_ok(label: str) -> bool:
    return (
        1 <= len(label) <= 63
        and label[0] in ALNUM
        and label[-1] in ALNUM
        and all(char in ALNUM or char == "-" for char in label)
    )


def port(text: str) -> int | None:
    """``text`` as a port of 1-5 ASCII digits, or None."""
    if not 1 <= len(text) <= 5 or not all(char in DIGITS for char in text):
        return None
    return int(text)


def split_host(host: str) -> tuple[str, str | None] | None:
    """(name, port text or None) of a host, or None when malformed."""
    if host.startswith("["):
        end = host.find("]")
        if end < 0:
            return None
        rest = host[end + 1 :]
        if rest and not rest.startswith(":"):
            return None
        return host[: end + 1], (rest[1:] if rest else None)
    name, colon, port_text = host.partition(":")
    return name, (port_text if colon else None)


def host_ok(host: str) -> bool:
    """Whether ``host`` is a registry host[:port]."""
    if not ("." in host or ":" in host or host == "localhost"):
        return False
    parts = split_host(host)
    if parts is None:
        return False
    name, port_text = parts
    if port_text is not None:
        number = port(port_text)
        if number is None or not 1 <= number <= 65535:
            return False
    if name.startswith("["):
        literal = name[1:-1]
        if not literal or not all(char in HEX or char == ":" for char in literal):
            return False
        try:
            ipaddress.IPv6Address(literal)
        except ValueError:
            return False
        return True
    return all(label_ok(label) for label in name.split("."))


def component_ok(component: str) -> bool:
    """Whether ``component`` is one repository path component."""
    if not component or component[0] not in LOWER_ALNUM:
        return False
    if component[-1] not in LOWER_ALNUM:
        return False
    separator = ""
    for char in component:
        if char in LOWER_ALNUM:
            # '.', '_', '__' or a run of '-' may join two runs.
            if separator not in ("", ".", "_", "__") and separator.strip("-"):
                return False
            separator = ""
        elif char in "._-":
            separator += char
        else:
            return False
    return True


def path_ok(path: str) -> bool:
    """Whether ``path`` is a '/'-separated repository path."""
    return all(component_ok(part) for part in path.split("/"))


def base_ok(base: str) -> bool:
    """Whether ``base`` is a usable registry base, host[:port][/path]."""
    if base.endswith("/"):
        return False
    host, slash, path = base.partition("/")
    return host_ok(host) and (not slash or path_ok(path))


def image_ok(image: str) -> bool:
    """Whether ``image`` is a registry host and a capped repository path."""
    _, slash, path = image.partition("/")
    return bool(slash) and base_ok(image) and len(path) <= PATH_LIMIT


def tag_ok(tag: str) -> bool:
    """Whether ``tag`` is a Docker tag."""
    return (
        1 <= len(tag) <= TAG_LIMIT
        and (tag[0] in ALNUM or tag[0] == "_")
        and all(char in ALNUM or char in "._-" for char in tag)
    )


def digest_ok(digest: str) -> bool:
    """Whether ``digest`` is a sha256, sha384 or sha512 manifest digest."""
    algorithm, colon, hashed = digest.partition(":")
    length = HASH_LENGTHS.get(algorithm)
    return (
        bool(colon)
        and length is not None
        and len(hashed) == length
        and all(char in LOWER_HEX for char in hashed)
    )


def canonical(repository: str) -> str:
    """``repository`` with its host lower-cased and Docker Hub folded."""
    host, _, path = repository.partition("/")
    host = host.lower()
    if host in HUB:
        host = HUB[0]
        if "/" not in path:
            path = f"library/{path}"
    return f"{host}/{path}"
