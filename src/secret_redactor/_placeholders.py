"""The placeholder form: how a replaced secret is written, and how such placeholders are recognized.

A form is a template holding the fields `{kind}` and `{n}` once each, separated and surrounded by
non-empty literal text that holds no other brace. A kind word has no digits and a number has no
letters, so with fixed literals on both sides every rendered placeholder reads back as exactly the kind
and number it was rendered from. Building a form confirms this by rendering every built-in kind with
several numbers and reading each placeholder back.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from dataclasses import field

from secret_redactor._types import KIND_GRAMMAR
from secret_redactor._types import Kind
from secret_redactor.errors import ConfigurationError

_KIND_FIELD = '{kind}'
_NUMBER_FIELD = '{n}'
_NUMBER_GRAMMAR = r'[1-9][0-9]*'
_ROUND_TRIP_NUMBERS = (1, 9, 10, 123)
"""The numbers the round trip is checked with: one and two digits, and a run of distinct digits."""


@dataclass(frozen=True, slots=True)
class PlaceholderFormat:
    """The form of the placeholders that replace secrets.

    Rendering replaces the two fields literally, never through `str.format`. The recognizer finds only
    placeholders of this form, with any kind word that `KIND_GRAMMAR` allows and a number from 1 up
    written without leading zeros.

    Attributes:
        template: The template, such as `[redacted {kind} {n}]`.
    """

    template: str = '[redacted {kind} {n}]'
    _before: str = field(init=False, repr=False, compare=False)
    _between: str = field(init=False, repr=False, compare=False)
    _after: str = field(init=False, repr=False, compare=False)
    _kind_first: bool = field(init=False, repr=False, compare=False)
    _pattern: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Check the template, build its recognizer and confirm that its placeholders read back.

        Raises:
            ConfigurationError: When the template breaks a rule of the form, or when a placeholder it
                renders for a built-in kind does not read back whole as that kind and number.
        """
        template = self.template
        for name in (_KIND_FIELD, _NUMBER_FIELD):
            if template.count(name) != 1:
                raise ConfigurationError(f'the placeholder template must hold {name} exactly once')
        kind_at = template.index(_KIND_FIELD)
        number_at = template.index(_NUMBER_FIELD)
        kind_first = kind_at < number_at
        first_end = min(kind_at + len(_KIND_FIELD), number_at + len(_NUMBER_FIELD))
        before = template[: min(kind_at, number_at)]
        between = template[first_end : max(kind_at, number_at)]
        after = template[max(kind_at + len(_KIND_FIELD), number_at + len(_NUMBER_FIELD)) :]
        if any(brace in literal for literal in (before, between, after) for brace in '{}'):
            raise ConfigurationError('the placeholder template must hold no brace outside its {kind} and {n} fields')
        places = ('before the first field', 'between the fields', 'after the last field')
        for literal, place in zip((before, between, after), places, strict=True):
            if not literal:
                raise ConfigurationError(f'the placeholder template must hold text {place}')
        kind_group = f'(?P<kind>{KIND_GRAMMAR})'
        number_group = f'(?P<n>{_NUMBER_GRAMMAR})'
        first_group, second_group = (kind_group, number_group) if kind_first else (number_group, kind_group)
        pattern = re.compile(
            re.escape(before) + first_group + re.escape(between) + second_group + re.escape(after),
            re.ASCII,
        )
        object.__setattr__(self, '_before', before)
        object.__setattr__(self, '_between', between)
        object.__setattr__(self, '_after', after)
        object.__setattr__(self, '_kind_first', kind_first)
        object.__setattr__(self, '_pattern', pattern)
        for kind in Kind:
            for n in _ROUND_TRIP_NUMBERS:
                rendered = self.render(kind, n)
                if list(self.finditer(rendered)) != [(0, len(rendered), kind, n)]:
                    raise ConfigurationError(
                        f'the placeholder template must read back every placeholder it writes, and {rendered!r} does not'
                    )

    def render(self, kind: str, n: int) -> str:
        """Write the placeholder for one kind and number.

        Args:
            kind: The kind word, matching `KIND_GRAMMAR`.
            n: The number, 1 or more.

        Returns:
            The placeholder text.
        """
        number = str(n)
        first, second = (kind, number) if self._kind_first else (number, kind)
        return f'{self._before}{first}{self._between}{second}{self._after}'

    def finditer(self, text: str) -> Iterator[tuple[int, int, str, int]]:
        """Find the placeholders of this form in a text.

        Args:
            text: The text to search.

        Yields:
            The start and end offsets, the kind word and the number of each placeholder, left to right
            and never overlapping.
        """
        for match in self._pattern.finditer(text):
            yield match.start(), match.end(), match['kind'], int(match['n'])


DEFAULT_PLACEHOLDER = PlaceholderFormat()
"""The default placeholder form, `[redacted {kind} {n}]`."""
