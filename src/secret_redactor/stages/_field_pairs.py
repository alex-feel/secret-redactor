"""A setting written as two fields, the first holding its name and the second its value.

Many formats write one setting as a pair of fields: `Key=Name,Value=web-01` is a tag in the
shorthand syntax of the AWS command line, `{"Key": "Environment", "Value": "production"}` the same
tag as JSON, `- name: DB_PASSWORD` over `value: ...` an entry of the `env` list of a Kubernetes
container or of the `environment` list of an ECS task definition, `{"key": "password", "value": "..."}`
a variable of a Postman collection, and `ParameterKey=DbPassword,ParameterValue=...` a parameter of a
CloudFormation stack. The first field's own name (`key`, `name` or `ParameterKey`) names the field,
never the setting, so it names no secret; the setting's name is the first value, and the second
value is the value of an assignment under that name (`field_pairs`). Which field names make a pair
is data: the `[fields]` table of the naming words (`NamingWords.fields`).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache

from secret_redactor._intervals import Interval
from secret_redactor.stages._text import TextView

__all__ = ['FieldPair', 'field_pairs']


@dataclass(frozen=True, slots=True)
class FieldPair:
    """A pair of fields that writes one setting.

    Attributes:
        head: The first field's own name, without quotes, as `Key` in `Key=Name,Value=web-01`.
        first: The first value, without quotes: the setting's name.
        second: The offset where the second value starts, after its field name, separator and blanks.
    """

    head: Interval
    first: Interval
    second: int


def _alternation(names: frozenset[str]) -> str:
    return '|'.join(re.escape(name) for name in sorted(names, key=lambda name: (-len(name), name)))


@cache
def _pair_pattern(fields: frozenset[tuple[str, frozenset[str]]]) -> re.Pattern[str]:
    """Compile the pattern of the pairs a `[fields]` table makes.

    A first field, its `:` or `=`, an identifier-like first value of any length, the joint, and the
    second field with its own `:` or `=`. The joint is a `,` or `;` with optional blanks, blanks
    alone, or a line break with an optional `,` before it and blanks and an optional `- ` after it,
    as a YAML list entry writes its second field. The first value is one run of name characters
    that ends before a quote, a blank, a `,`, a `;` or a line break, so the pattern reads it once.

    Returns:
        The compiled pattern, case-insensitive, its first and second field names those of the table.
    """
    heads = frozenset(head for head, _ in fields)
    tails = frozenset(tail for _, second in fields for tail in second)
    return re.compile(
        rf'(?<![A-Za-z0-9_.-])(?P<hq>["\']?)(?P<head>{_alternation(heads)})(?P=hq)[ \t]*[:=][ \t]*'
        r'(?P<fq>["\']?)(?P<first>[A-Za-z_][A-Za-z0-9_.-]*+)(?P=fq)'
        r'(?:[ \t]*[,;][ \t]*|[ \t]+|[ \t]*,?[ \t]*\r?\n[ \t]*(?:-[ \t]+)?)'
        rf'(?P<sq>["\']?)(?P<tail>{_alternation(tails)})(?P=sq)[ \t]*[:=][ \t]*',
        re.ASCII | re.IGNORECASE,
    )


def field_pairs(view: TextView, fields: Mapping[str, frozenset[str]]) -> list[FieldPair]:
    """Find the pairs of fields of a text that write a setting.

    A pair is a first field named in `fields`, in any case and quoted or not, its `:` or `=`, a first
    value of an identifier-like name, quoted or not, then on the same line after a `,`, a `;` or
    blanks, or on the next line, a field that `fields` gives that first field as the one that holds
    the value, with its own `:` or `=`. A pair that shares a character with a placeholder before
    its second value gives none, while a placeholder that only borders it leaves it. A text is
    scanned once per view and table: the view keeps the pairs found for each table
    (`TextView.field_pairs`), and a later call for the same table returns the kept list, which no
    reader changes.

    Args:
        view: The scanned text.
        fields: Each first field name, lowercased, with the names of the fields that hold its value.

    Returns:
        The pairs, in the order they stand.
    """
    if not fields:
        return []
    table = frozenset((head, frozenset(second)) for head, second in fields.items())
    kept = view.field_pairs.get(table)
    if kept is not None:
        return kept
    text = view.text
    lowered = text.lower()
    found: list[FieldPair] = []
    if any(tail in lowered for second in fields.values() for tail in second):
        for match in _pair_pattern(table).finditer(text):
            if match.group('tail').lower() not in fields.get(match.group('head').lower(), ()):
                continue
            if view.overlaps_placeholder(match.start(), match.end()):
                continue
            found.append(FieldPair(match.span('head'), match.span('first'), match.end()))
    view.field_pairs[table] = found
    return found
