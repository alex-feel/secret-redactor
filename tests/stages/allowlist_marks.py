"""What the allowlist marks in a text, read the ways its tests compare it."""

import random

from benchmark import synth
from secret_redactor import PlaceholderFormat
from secret_redactor.stages import Allowlist
from secret_redactor.stages import builtin_token_shapes

SHAPES = {shape.id: shape for shape in builtin_token_shapes()}
ALLOWLIST = Allowlist()
WORD_LIKE_PLACEHOLDER = PlaceholderFormat('Redacted{kind}No{n}x')
"""A placeholder form made only of letters and digits, which reads like a capitalized word."""


def marked(text: str, stage: Allowlist = ALLOWLIST) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in stage.detect(text)]


def marked_characters(text: str, stage: Allowlist = ALLOWLIST) -> set[int]:
    return {offset for span in stage.detect(text) for offset in range(span.start, span.end)}


def unmarked_runs(text: str, stage: Allowlist = ALLOWLIST) -> list[str]:
    """Return the runs of characters a veto by the allowlist leaves of a finding that covers the whole text."""
    characters = marked_characters(text, stage)
    runs: list[str] = []
    run = ''
    for offset, character in enumerate(text):
        if offset in characters:
            if run:
                runs.append(run)
            run = ''
        else:
            run += character
    return [*runs, run] if run else runs


def hex_value(seed: int, length: int = 40) -> str:
    return synth.make_hex(random.Random(seed), length)


def token(shape_id: str, seed: int = 0) -> str:
    return synth.make_token(SHAPES[shape_id], random.Random(seed))
