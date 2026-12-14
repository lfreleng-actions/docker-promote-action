# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz harnesses, and the argument handling they share.

Each harness is a plain ``check(data: bytes)`` that raises when an
input breaks the contract it names, plus seeds kept as literals. Run
one by path to fuzz it; the unit suite replays every seed through
``check`` without Atheris (tests/test_fuzz.py).
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable, Sequence
from typing import Protocol


class Atheris(Protocol):
    """The subset of Atheris used by the optional fuzz harnesses."""

    def instrument_all(self) -> None: ...

    def Setup(self, argv: Sequence[str], callback: Callable[[bytes], None]) -> None: ...

    def Fuzz(self) -> None: ...


def write_seeds(directory: str, seeds: Sequence[bytes]) -> None:
    """Write each seed to its own file in ``directory``."""
    for index, seed in enumerate(seeds):
        with open(os.path.join(directory, f"seed-{index:03d}"), "wb") as handle:
            handle.write(seed)


def fuzz_argv(argv: Sequence[str], seeds: Sequence[bytes]) -> list[str]:
    """libFuzzer's arguments: ``argv``, then a directory of the seeds.

    Named files mean a replay of just those inputs, so the seeds are
    added only when no argument after the program names a file.
    """
    args = list(argv)
    if any(os.path.isfile(arg) for arg in args[1:]):
        return args
    directory = tempfile.mkdtemp(prefix="fuzz-seeds-")
    write_seeds(directory, seeds)
    return [*args, directory]
