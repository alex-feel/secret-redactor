"""The public verification records of a text: the strings a provider issues to be published, read the same way by two stages.

A provider issues a string and asks for it to be published, in DNS or in a file at a public URL, so
that it can check who controls a site or a domain, as in `example-site-verification=...`; the
string is public by design. `Entropy` leaves such a record out of its findings where one token holds
it from its name through its value (`one_piece`), and the `Allowlist` marks every such value
(`verification_records`).
"""

import re
from bisect import bisect_right
from collections.abc import Iterator
from collections.abc import Sequence
from dataclasses import dataclass

from secret_redactor._intervals import Interval
from secret_redactor._intervals import union
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._html_comments import html_comments
from secret_redactor.stages._html_comments import inside_any
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._setting_names import record_minimum
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView

__all__ = ['Record', 'holding_tokens', 'one_piece', 'verification_records']

_LABEL = re.compile(r'[A-Za-z0-9-]+', re.ASCII)
"""One label of a host name: ASCII letters, digits and hyphens."""
_RUN = re.compile(r'[A-Za-z0-9_-]+', re.ASCII)
"""The run of a record value: ASCII letters, digits, `_` and `-`."""


def _run_length(text: str, start: int, end: int) -> int | None:
    """Return the length of the run of a record value, when the value has the form of one.

    The value is optionally a host name, two or more labels joined by single dots, and a comma,
    then one run of ASCII letters, digits, `_` and `-`; the host name is read label by label, so the
    work stays linear in the value.

    Returns:
        The number of characters of the run after the comma, or of the whole value without one, or
        `None` when the value has another form.
    """
    run_start = start
    comma = text.find(',', start, end)
    if comma != -1:
        labels = text[start:comma].split('.')
        if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
            return None
        run_start = comma + 1
    if _RUN.fullmatch(text, run_start, end) is None:
        return None
    return end - run_start


@dataclass(frozen=True, slots=True)
class Record:
    """A public verification record of a text.

    Attributes:
        name: The name of the record, such as `example-site-verification`.
        value: The value, without the punctuation a sentence puts after it, a host name and its
            comma included.
    """

    name: Interval
    value: Interval


def verification_records(view: TextView, naming_words: NamingWords) -> list[Record]:
    """Find the public verification records of a text.

    A record is an assignment (`assignments`), in any form that reading takes, whose name ends in a
    record ending of the naming words and names no secret (`record_minimum`), and whose value,
    without the punctuation a sentence puts after it (`strip_trailing_marks`), is one run of at
    least that ending's minimum of ASCII letters, digits, `_` and `-`, optionally after a host name
    and a comma, as in `acme-domain-verify=app.example.com,...`; the minimum counts the run alone.
    An assignment whose value starts inside an HTML comment (`html_comments`) is no record, and
    neither is one whose name starts inside the value of an assignment whose name names a secret
    (`secret_name_kind`), as in `password: example-site-verification=...`; an assignment inside the
    value of any other assignment, as in `Value: example-site-verification=...`, is a record. A
    record value holds no `<`, so one that starts outside every comment lies wholly outside it.

    Args:
        view: The view of the text.
        naming_words: The naming words whose record endings name a record and whose identifier
            words and forms make a name name a secret.

    Returns:
        The records, sorted by the start of their name.
    """
    if not naming_words.records:
        return []
    text = view.text
    found = assignments(view, naming_words.fields)
    named = [
        (assignment, minimum)
        for assignment in found
        if (minimum := record_minimum(naming_words, text[slice(*assignment.name)])) is not None
    ]
    if not named:
        return []
    comments = list(html_comments(text))
    comment_starts = [start for start, _ in comments]
    secret_values = union(
        assignment.value for assignment in found if secret_name_kind(naming_words, text[slice(*assignment.name)]) is not None
    )
    secret_starts = [start for start, _ in secret_values]
    records: list[Record] = []
    for assignment, minimum in named:
        start, end = assignment.value
        if inside_any(comments, comment_starts, start) or inside_any(secret_values, secret_starts, assignment.name[0]):
            continue
        form_end = strip_trailing_marks(text, start, end)
        run = _run_length(text, start, form_end)
        if run is not None and run >= minimum:
            records.append(Record(assignment.name, (start, form_end)))
    return records


def _holding_tokens(view: TextView, records: Sequence[Record]) -> Iterator[tuple[Record, Interval]]:
    """Yield each record one token of a text holds from the first character of its name through the last of its value.

    Each record comes with that token. The starts of the tokens are listed once, so the work stays
    linear in the text and the records.
    """
    tokens = view.tokens
    starts = [start for start, _ in tokens]
    for record in records:
        index = bisect_right(starts, record.name[0]) - 1
        if index >= 0 and record.value[1] <= tokens[index][1]:
            yield record, tokens[index]


def one_piece(view: TextView, records: Sequence[Record]) -> list[Record]:
    """Keep the records written in one piece: those one token of the text (`TextView.tokens`) holds whole.

    So `name=VALUE`, `--name=VALUE`, `"name=VALUE"` and `Value: name=VALUE` are one piece, while
    `name: VALUE`, `name = VALUE`, `"name": "VALUE"` and `name="VALUE"`, where a blank, a quote or a
    backtick ends the token, are not.

    Args:
        view: The view of the text.
        records: The records of the text, as `verification_records` returns them.

    Returns:
        The records written in one piece, in the order given.
    """
    return [record for record, _ in _holding_tokens(view, records)]


def holding_tokens(view: TextView, records: Sequence[Record]) -> list[Interval]:
    """Return the tokens that hold the records written in one piece, merged and sorted.

    Args:
        view: The view of the text.
        records: The records of the text written in one piece, as `one_piece` keeps them.

    Returns:
        The tokens, as a set in normal form.
    """
    return union(token for _, token in _holding_tokens(view, records))
