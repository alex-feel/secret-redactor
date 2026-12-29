"""The like-for-like cases: the generated cases without two kinds of text some redactors skip by design.

`like_for_like(cases)` returns new cases built from the generated ones, with no randomness of its own,
and changes only two things in them:

- every host under `example.com`, `example.net` or `example.org`, the bare domain included, becomes the
  same labels under `ex-com.test`, `ex-net.test` or `ex-org.test`, a name of the same length, so no
  offset moves: `db.example.com` becomes `db.ex-com.test`;
- every secret that is a full match of the library's built-in `jwt` token shape and whose third
  character is not `J` gets `J` as its third character, at every occurrence of that value in the text,
  so that it starts with `eyJ` as an encoded JSON header does.

The checks below raise `VariantError`: the same ids, categories and languages in the same order; every
text and every secret span of unchanged length and position; every secret equal to the original but
for that one character; every negative case still without a secret; no renamed host overlapping a
secret; no `example.com`, `example.net` or `example.org` left; no JWT-shaped run outside a secret.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass

from benchmark.generate import Case
from secret_redactor.stages import builtin_token_shapes

NAME = 'like-for-like'
"""The name of the set, as `--variant` takes it and `comparison.json` stores it."""

HOST = re.compile(r'(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9-]+\.)*)example\.(com|net|org)(?![A-Za-z0-9_-])')
"""A host under `example.com`, `.net` or `.org`; group 1 holds the labels before it, group 2 its last label."""

PLAIN_HOST = re.compile(r'example\.(?:com|net|org)')
"""Any `example.com`, `.net` or `.org`, which no variant text may hold."""

JWT = re.compile(next(shape.pattern for shape in builtin_token_shapes() if shape.id == 'jwt'), re.ASCII)
"""The library's built-in `jwt` token shape."""


class VariantError(ValueError):
    """The like-for-like cases fail a check; the message names the case and never quotes its text."""


@dataclass(frozen=True, slots=True)
class Variant:
    """The like-for-like cases and what changed in them.

    Attributes:
        cases: The new cases, in the order of the generated ones.
        counts: The cases changed, the hosts renamed and the secret values given `J`, summed per case.
    """

    cases: tuple[Case, ...]
    counts: dict[str, int]


def _renamed(match: re.Match[str]) -> str:
    return f'{match.group(1)}ex-{match.group(2)}.test'


def _inside(start: int, end: int, case: Case) -> bool:
    return any(secret_start <= start and end <= secret_end for secret_start, secret_end, _ in case.secrets)


def _problem(case: Case, new: Case, values: set[str]) -> str | None:
    if (new.id, new.category, new.language) != (case.id, case.category, case.language):
        return 'changed its id, category or language'
    if len(new.text) != len(case.text) or new.secrets != case.secrets or bool(new.secrets) != bool(case.secrets):
        return 'changed the length of its text or a secret span'
    for start, end, _ in case.secrets:
        old, value = case.text[start:end], new.text[start:end]
        changed = [index for index, (a, b) in enumerate(zip(old, value, strict=True)) if a != b]
        if changed and (changed != [2] or old not in values):
            return 'changed a secret beyond the third character of a JWT value'
    if PLAIN_HOST.search(new.text):
        return 'still holds an example.com, example.net or example.org host'
    for match in JWT.finditer(new.text):
        if not _inside(*match.span(1), new):
            return 'holds a JWT-shaped run outside a secret'
    return None


def _variant(case: Case) -> tuple[Case, int, int] | str:
    hosts = list(HOST.finditer(case.text))
    for match in hosts:
        if any(match.start() < end and start < match.end() for start, end, _ in case.secrets):
            return 'holds a host that overlaps a secret'
    characters = list(HOST.sub(_renamed, case.text))
    values = {case.text[start:end] for start, end, _ in case.secrets}
    values = {value for value in values if JWT.fullmatch(value) and value[2] != 'J'}
    for value in values:
        at = case.text.find(value)
        while at != -1:
            characters[at + 2] = 'J'
            at = case.text.find(value, at + 1)
    new = Case(case.id, case.language, case.category, ''.join(characters), list(case.secrets))
    return _problem(case, new, values) or (new, len(hosts), len(values))


def like_for_like(cases: Sequence[Case]) -> Variant:
    """Build the like-for-like cases from generated ones.

    Args:
        cases: The generated cases.

    Returns:
        The new cases and the counts of what changed.

    Raises:
        VariantError: When a check fails: a renamed host would overlap a secret, an `example.com`,
            `example.net` or `example.org` host is left, a JWT-shaped run lies outside a secret, or a
            text or secret changed beyond the two renames.
    """
    built: list[Case] = []
    counts = {'cases_changed': 0, 'hosts_renamed': 0, 'values_changed': 0}
    for case in cases:
        made = _variant(case)
        if isinstance(made, str):
            raise VariantError(f'case {case.id} {made}')
        new, hosts, values = made
        built.append(new)
        counts['cases_changed'] += new.text != case.text
        counts['hosts_renamed'] += hosts
        counts['values_changed'] += values
    return Variant(tuple(built), counts)
