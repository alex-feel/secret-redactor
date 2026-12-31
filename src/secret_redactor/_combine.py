"""How the findings of a pipeline's steps combine into the regions a redactor replaces.

A pipeline is a list of steps. A step is a stage, or a combinator over a step: `veto` cuts the
regions of a stage out of a step's findings, `confirm` keeps the findings of a step that a stage
agrees with, and `widen` grows the findings of a step to the token components they share a
character with, and `drop_prose` drops the findings of a step that are ordinary words of a sentence
with no naming word near them. Listing steps means union.

One run protects the placeholders already in the text, runs each distinct stage once, clips every
finding against the placeholders, evaluates the steps, clips again, merges overlapping and touching
findings into regions, resolves one kind for each found value, and adds every free copy of a found
value, the value of a region or of a single finding inside one whose first and last characters are
letters or digits, as a region of its own, but of a value that stands under its own name, as in
`password=password`, only the copies right after a one-letter option such as `-p`. The spans of a
`by=` stage only mark characters, so they are used as the stage returned them.
"""

import re
from abc import ABC
from abc import abstractmethod
from bisect import bisect_right
from collections.abc import Collection
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import NamedTuple

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import subtract
from secret_redactor._intervals import union
from secret_redactor._occurrences import after_option_letter
from secret_redactor._occurrences import free_occurrences
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._prose import ProseFindings
from secret_redactor._quote_levels import quote_level
from secret_redactor._stage import Stage
from secret_redactor._types import KIND_GRAMMAR
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import StageError
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._client_ports import client_ports_setting
from secret_redactor.stages._components import token_components
from secret_redactor.stages._endpoint_suffixes import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages._endpoint_suffixes import endpoint_suffixes_setting
from secret_redactor.stages._field_name_letters import DEFAULT_MIN_FIELD_NAME_LETTERS
from secret_redactor.stages._field_name_letters import min_field_name_letters_setting
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._own_names import under_own_name
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._password_option_clients import password_option_clients_setting
from secret_redactor.stages._password_option_clients import password_options
from secret_redactor.stages._text import TextView
from secret_redactor.stages._typography import plain_quotes
from secret_redactor.stages._url_examples import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_USERS
from secret_redactor.stages._url_examples import url_examples_setting

type Step = Stage | Combined
"""A pipeline step: a stage, or what `veto`, `confirm`, `widen` or `drop_prose` returns."""

_KIND = re.compile(KIND_GRAMMAR, re.ASCII)


class _Role(Enum):
    """How a stage serves in a step tree."""

    FINDING = 'finding'
    VETO = 'veto'
    CONFIRM = 'confirm'


class _Piece(NamedTuple):
    """A finding while the steps are evaluated: offsets, kind, and the run index of its stage."""

    start: int
    end: int
    kind: str
    stage: int


class _Found(NamedTuple):
    """A finding of a top-level step, with the index of that step."""

    start: int
    end: int
    kind: str
    stage: int
    step: int


def _has_alnum(text: str, start: int, end: int) -> bool:
    return any(character.isalnum() for character in text[start:end])


def _before_quote_escape(text: str, start: int, end: int) -> int:
    """Return the end of a finding, moved back off the escape of the quote after it.

    A run of backslashes of odd length right before `"` escapes that quote, at one level of nesting or
    more: `\\"` in `{\\"token\\":\\"VALUE\\"}`, `\\\\\\"` in a document escaped twice (`quote_level`).
    A finding that ends inside the quote's escape or at its end stops before the escape, so the quote
    keeps every level of its escaping; backslashes of the value before the escape stay with the value.
    Before `'` the last backslash of an odd run escapes the quote and stays in the text. A run of even
    length is escaped itself and belongs to the value, as in `C:\\\\dir\\\\"`.
    """
    after = end
    while after < len(text) and text[after] == '\\':
        after += 1
    if after >= len(text) or text[after] not in '"\'':
        return end
    run = end
    while run > 0 and text[run - 1] == '\\':
        run -= 1
    if (after - run) % 2 == 0:
        return end
    if text[after] == "'":
        return end - 1 if after == end and end - 1 > start else end
    escape = after - quote_level(after - run)[1]
    return escape if start < escape < end else end


def _cut(text: str, interval: Interval, removed: Sequence[Interval]) -> list[Interval]:
    """Cut a set of characters out of an interval.

    Returns:
        The interval whole when `removed` does not touch it, whatever it holds; otherwise the pieces
        left over that hold a letter or a digit.
    """
    pieces = subtract(interval, removed)
    if pieces == [interval]:
        return pieces
    return [(start, end) for start, end in pieces if _has_alnum(text, start, end)]


def _components(view: TextView) -> list[Interval]:
    """Return the token components that `widen` grows findings to."""
    return token_components(view)


class _Call:
    """The state of one run: the text, the protected placeholders and the spans each stage returned."""

    __slots__ = (
        '_client_ports',
        '_components',
        '_mark_kind_words',
        '_marked',
        '_placeholder',
        '_returned',
        '_spans',
        '_view',
        'protected',
        'text',
    )

    def __init__(
        self,
        text: str,
        protected: list[Interval],
        returned: dict[int, list[_Piece]],
        placeholder: PlaceholderFormat,
        client_ports: frozenset[str],
        mark_kind_words: frozenset[str],
    ) -> None:
        self.text = text
        self.protected = protected
        self._returned = returned
        self._placeholder = placeholder
        self._client_ports = client_ports
        self._mark_kind_words = mark_kind_words
        self._spans: dict[int, list[_Piece]] = {}
        self._marked: dict[int, list[Interval]] = {}
        self._components: tuple[list[Interval], list[int]] | None = None
        self._view: TextView | None = None

    def pieces(self, stage: Stage) -> list[_Piece]:
        """Return the spans of a stage as findings, clipped against the placeholders."""
        key = id(stage)
        if key not in self._spans:
            self._spans[key] = [
                piece._replace(start=start, end=end)
                for piece in self._returned[key]
                for start, end in _cut(self.text, (piece.start, piece.end), self.protected)
            ]
        return self._spans[key]

    def marked(self, stage: Stage) -> list[Interval]:
        """Return every character of the spans a stage returned, in normal form."""
        key = id(stage)
        if key not in self._marked:
            self._marked[key] = union((piece.start, piece.end) for piece in self._returned[key])
        return self._marked[key]

    def view(self) -> TextView:
        """Return the view of the text that `widen` reads, built once per run."""
        if self._view is None:
            self._view = TextView(
                self.text,
                self._placeholder,
                client_ports=self._client_ports,
                mark_kind_words=self._mark_kind_words,
            )
        return self._view

    def components(self) -> tuple[list[Interval], list[int]]:
        """Return the token components of the text and their end offsets, computed once per run."""
        if self._components is None:
            found = _components(self.view())
            self._components = (found, [end for _, end in found])
        return self._components


class Combined(ABC):
    """A step built from another step by `veto`, `confirm`, `widen` or `drop_prose`.

    Attributes:
        step: The step whose findings this one changes.
    """

    __slots__ = ('step',)

    def __init__(self, step: Step) -> None:
        """Wrap a step.

        Args:
            step: The step whose findings this one changes.
        """
        self.step = step

    def _parts(self) -> Iterator[tuple[object, _Role]]:
        yield self.step, _Role.FINDING

    def _evaluate(self, call: _Call) -> list[_Piece]:
        return self._apply(_evaluate(self.step, call), call)

    @abstractmethod
    def _apply(self, pieces: list[_Piece], call: _Call) -> list[_Piece]: ...


class _Veto(Combined):
    __slots__ = ('by',)

    def __init__(self, step: Step, by: Stage) -> None:
        super().__init__(step)
        self.by = by

    def __repr__(self) -> str:
        return f'veto({self.step!r}, by={self.by!r})'

    def _parts(self) -> Iterator[tuple[object, _Role]]:
        yield from super()._parts()
        yield self.by, _Role.VETO

    def _apply(self, pieces: list[_Piece], call: _Call) -> list[_Piece]:
        marked = call.marked(self.by)
        return [
            piece._replace(start=start, end=end)
            for piece in pieces
            for start, end in _cut(call.text, (piece.start, piece.end), marked)
        ]


class _Confirm(Combined):
    __slots__ = ('by',)

    def __init__(self, step: Step, by: Stage) -> None:
        super().__init__(step)
        self.by = by

    def __repr__(self) -> str:
        return f'confirm({self.step!r}, by={self.by!r})'

    def _parts(self) -> Iterator[tuple[object, _Role]]:
        yield from super()._parts()
        yield self.by, _Role.CONFIRM

    def _apply(self, pieces: list[_Piece], call: _Call) -> list[_Piece]:
        marked = call.marked(self.by)
        return [piece for piece in pieces if intersect((piece.start, piece.end), marked)]


class _Widen(Combined):
    __slots__ = ()

    def __repr__(self) -> str:
        return f'widen({self.step!r})'

    def _apply(self, pieces: list[_Piece], call: _Call) -> list[_Piece]:
        components, ends = call.components()
        grown: list[_Piece] = []
        for piece in pieces:
            start, end = piece.start, piece.end
            index = bisect_right(ends, piece.start)
            while index < len(components) and components[index][0] < piece.end:
                start = min(start, components[index][0])
                end = max(end, components[index][1])
                index += 1
            closer = call.view().substitution_closer(piece.start)
            if closer is None or end <= closer:
                grown.append(piece._replace(start=start, end=end))
                continue
            grown.append(piece._replace(start=start, end=closer))
            if _has_alnum(call.text, closer + 1, piece.end):
                grown.append(piece._replace(start=closer + 1))
        return grown


class _DropProse(Combined):
    __slots__ = ('_prose',)

    def __init__(self, step: Step, naming_words: NamingWords) -> None:
        super().__init__(step)
        self._prose = ProseFindings(naming_words)

    def __repr__(self) -> str:
        return f'drop_prose({self.step!r})'

    def _apply(self, pieces: list[_Piece], call: _Call) -> list[_Piece]:
        generic = [(piece.start, piece.end) for piece in pieces if piece.kind == Kind.SECRET]
        dropped = self._prose.dropped(call.text, generic, call.protected) if generic else set()
        return [piece for piece in pieces if piece.kind != Kind.SECRET or (piece.start, piece.end) not in dropped]


def veto(step: Step, *, by: Stage) -> Combined:
    """Cut the regions a stage finds out of the findings of a step.

    The characters of every span `by` returns are removed from each finding of `step`; a piece left
    over that holds no letter and no digit is dropped. The kinds of `by`'s spans are ignored, and the
    veto touches no finding of any other step.

    Args:
        step: The step whose findings are cut.
        by: The stage whose spans mark the characters to cut out.

    Returns:
        The vetoed step.
    """
    return _Veto(step, by)


def confirm(step: Step, *, by: Stage) -> Combined:
    """Keep only the findings of a step that a stage agrees with.

    A finding of `step` is kept, with its own extent and kind, when some span of `by` shares at least
    one character with it. The spans of `by` become findings only where `by` is also a step of its own.

    Args:
        step: The step whose findings need confirmation.
        by: The stage whose spans confirm them.

    Returns:
        The confirmed step.
    """
    return _Confirm(step, by)


def widen(step: Step) -> Combined:
    """Grow each finding of a step to the token components it shares at least one character with.

    A component that only borders a finding, across a separator such as `:`, `=` or `@`, is not
    taken, so `:p4ss` in `admin:p4ss` stays `:p4ss`. A token is a run of characters other than
    whitespace, backticks and quotes. A URL splits into its parts, Markdown link syntax into label
    and target, and an assignment into name and value, so a finding grows to the whole value it
    covers part of and never swallows the name the value belongs to. A command-line option at the
    start of a token, as `--password=VALUE` or `-Dpassword=VALUE`, splits into its name and value at
    the `=`, its dashes in neither, so a finding on the value never grows over the option. A token
    splits at the first `=` of an assignment only, so in `a=b=c` the value is `b=c`, except that an
    option value that opens with an inner name that names a secret, as in
    `--from-literal=password=VALUE`, splits into the inner name and its value, so a finding on the
    value never grows over `password=`.
    A value that is a token of its own, as in `NAME: VALUE`, splits again when it
    opens with a name and `=`, so a finding after that inner `=` grows to the part after it only. A
    finding that starts inside a shell command substitution that spans tokens and opens where a
    value can never takes its closing parenthesis, also when the step reported it, so a second pass
    reads the same substitution (`TextView.substitution_closer`); what the step reported past that
    parenthesis stays a finding of its own when it holds a letter or a digit and is dropped
    otherwise. A `$(` glued to other characters, as in `mysql -p$(echo VALUE)`, opens no such
    substitution, so a finding inside it grows over its closing parenthesis as inside plain
    parentheses. A substitution of one token, as `$(VALUE)`, is one component, so a finding inside
    it grows to the whole of it, both brackets included. A component ends before a sentence tail,
    a period (`.` or `…`) or a paired closing `»`, when spaces or tabs and more text follow the tail directly on
    its line, unless the character right
    before the component is `=` (`token_components`), so a finding grows to the value without that
    tail, while a finding the step reported with its tail keeps it. A component that holds a letter
    of a script written without blanks between words, as Chinese, Japanese or Thai, splits where
    ASCII and other characters meet, so a finding on a value glued to such a sentence grows to the
    value and not over the sentence, and a finding on part of a value that itself mixes such letters
    with ASCII characters grows to that part only. A placeholder ends every token, so a finding
    never grows into one.

    Args:
        step: The step whose findings grow.

    Returns:
        The widened step.
    """
    return _Widen(step)


def drop_prose(step: Step, *, naming_words: NamingWords | None = None) -> Combined:
    """Drop the findings of a step that are ordinary words of a sentence.

    A finding of the generic kind `secret` is dropped when its text is words of lowercase letters of
    one script joined by blanks and sentence marks, a letter follows it on its line, its line holds
    no `=`, and neither its line nor the line before it holds a naming word (`ProseFindings`). A
    naming word is a form of the naming words' kinds, matched as a whole word; a naming word inside
    the finding keeps it, while a naming word or a `=` inside a placeholder of the run, such as the
    kind word of `[redacted secret 1]`, keeps nothing. A finding of another kind, one with a capital,
    a digit, a hyphen, an apostrophe or another mark, and one that ends its line are kept as the step
    reported it. Wrap the step after `widen`, so the test reads the grown finding, and inside `veto`.

    Args:
        step: The step whose findings are tested.
        naming_words: The naming words whose presence keeps a finding; the built-in English and
            Russian words when omitted.

    Returns:
        The step without its prose findings.
    """
    return _DropProse(step, naming_words if naming_words is not None else NamingWords.builtin())


def _evaluate(step: Step, call: _Call) -> list[_Piece]:
    if isinstance(step, Combined):
        return step._evaluate(call)
    return call.pieces(step)


def _span_problem(span: object, length: int) -> str | None:
    """Check a span a stage returned.

    Returns:
        What makes the span invalid, never quoting the text, or `None` for a valid span.
    """
    if not isinstance(span, Span):
        return f'it returned a {type(span).__name__} where a Span belongs'
    offsets = (span.start, span.end)
    if any(not isinstance(offset, int) or isinstance(offset, bool) for offset in offsets):
        return 'it returned a span whose offsets are not integers'
    if not 0 <= span.start < span.end <= length:
        return f'it returned the span {span.start}..{span.end}, empty or outside a text of {length} characters'
    if not isinstance(span.kind, str) or _KIND.fullmatch(span.kind) is None:
        return 'it returned a kind that is not one or more lowercase ASCII words separated by single spaces'
    return None


@dataclass(frozen=True, slots=True)
class Region:
    """A region of the input text to replace.

    Attributes:
        start: The offset of the first character.
        end: The offset just past the last character.
        kind: The kind of the value the region holds.
        stages: The names of the stages that found it, in pipeline order; empty for a copy.
    """

    start: int
    end: int
    kind: str
    stages: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Combination:
    """What one run found, or the regions of every run of a call mapped to the caller's text.

    Attributes:
        regions: The regions to replace, sorted by start and never overlapping.
        numbers: The highest number of each kind among the placeholders already in the text.
    """

    regions: tuple[Region, ...]
    numbers: Mapping[str, int]


_FREE_RUN = re.compile(rb'\x00+')
"""A run of characters that no region holds, in the bytes of `_Occupied`."""


class _Occupied:
    """A growing set of the characters of a text that regions hold.

    Each answer and each addition reads or writes only the characters of the interval it is given,
    so the cost of a call grows with the interval and never with how many intervals were added.
    """

    __slots__ = ('_taken',)

    def __init__(self, length: int, intervals: list[Interval]) -> None:
        self._taken = bytearray(length)
        for start, end in intervals:
            self.add(start, end)

    def overlaps(self, start: int, end: int) -> bool:
        return self._taken.find(1, start, end) >= 0

    def add(self, start: int, end: int) -> None:
        self._taken[start:end] = b'\x01' * (end - start)

    def longest_free(self) -> int:
        """Return the length of the longest run of characters that no region holds."""
        return max((match.end() - match.start() for match in _FREE_RUN.finditer(self._taken)), default=0)


def _precedence(found: _Found) -> tuple[bool, int, int, int, int, str]:
    """Order findings by how strongly they decide a kind.

    A specific kind beats `secret`; then the earliest top-level step wins, then the longest finding,
    then the leftmost. The stage run order and the kind word break the last ties, so the result never
    depends on the order a stage returned its spans in.

    Returns:
        The sort key; the smallest key decides the kind.
    """
    return (found.kind == Kind.SECRET, found.step, found.start - found.end, found.start, found.stage, found.kind)


class Pipeline:
    """A validated list of steps, with the stages it runs in first-use order.

    Attributes:
        steps: The top-level steps.
        stages: Each distinct stage object once, in first-use order over the step tree, depth first
            and left to right.
    """

    __slots__ = (
        '_clients',
        '_endpoints',
        '_kinds',
        '_letters',
        '_min_repeat_length',
        '_placeholder',
        '_ports',
        '_url_passwords',
        '_url_users',
        '_url_words',
        'stages',
        'steps',
    )

    def __init__(
        self,
        steps: Sequence[Step],
        *,
        placeholder: PlaceholderFormat,
        min_repeat_length: int,
        client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
        endpoint_suffixes: Collection[str] = DEFAULT_ENDPOINT_SUFFIXES,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        min_field_name_letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
        password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
        url_example_words: Collection[str] = DEFAULT_URL_EXAMPLE_WORDS,
        url_template_passwords: Collection[str] = DEFAULT_URL_TEMPLATE_PASSWORDS,
        url_template_users: Collection[str] = DEFAULT_URL_TEMPLATE_USERS,
    ) -> None:
        """Validate a step list.

        Args:
            steps: The top-level steps.
            placeholder: The placeholder form of the redactor.
            min_repeat_length: The shortest value whose free copies are replaced too.
            client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port,
                as a collection of digit strings; every stage with a `client_ports` attribute must
                hold the same ones.
            endpoint_suffixes: The endings of the host names of service endpoints that admit no caller
                by the host alone, as a collection such as `['.rds.amazonaws.com']`; every stage with an
                `endpoint_suffixes` attribute must hold the same ones.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a
                collection of words of ASCII letters and digits; every stage with a `mark_kind_words`
                attribute must hold the same ones.
            min_field_name_letters: The fewest ASCII letters of a field name whose plain field the rule
                stages cut out of a finding over a run of fields joined by `&`; every stage with a
                `min_field_name_letters` attribute must hold the same value.
            password_option_clients: The clients that take their password as the word after one of
                their options, as a collection of entries such as `'sqlcmd -P'`; every stage with a
                `password_option_clients` attribute must hold the same ones.
            url_example_words: The words left as a URL userinfo password at a local or documentation
                host, as a collection of strings; every stage with a `url_example_words` attribute must
                hold the same ones.
            url_template_passwords: The passwords of the template pair, as a collection of strings;
                every stage with a `url_template_passwords` attribute must hold the same ones.
            url_template_users: The user names of the template pair, as a collection of strings; every
                stage with a `url_template_users` attribute must hold the same ones.

        Raises:
            ConfigurationError: When the list is empty, a step is neither a stage nor a combined step, a
                `by=` is not a stage, two different stages share a name, one stage both finds and vetoes,
                a veto-only stage finds, a stage recognizes another placeholder form, a stage's
                `min_repeat_length` attribute is lower than the pipeline's, a stage's `client_ports`
                attribute differs from the pipeline's, `client_ports` is a single string or a value
                that cannot be iterated or holds an entry that is not a string of ASCII digits, a stage's
                `endpoint_suffixes` attribute differs from the pipeline's, `endpoint_suffixes` is a single
                string or a value that cannot be iterated or holds an entry that is not a host ending, a
                stage's `mark_kind_words` attribute differs from the pipeline's, `mark_kind_words` is a single
                string or a value that cannot be iterated or holds an entry that is not a word of ASCII
                letters and digits, a stage's `min_field_name_letters` attribute differs from the
                pipeline's, `min_field_name_letters` is no integer of 1 or more, a stage's
                `password_option_clients` attribute differs from the pipeline's, `password_option_clients`
                is a single string or a value that cannot be iterated or holds an entry that is not client
                words followed by one option, a stage's `url_example_words`, `url_template_users` or
                `url_template_passwords` attribute differs from the pipeline's, one of those three is a single
                string or a value that cannot be iterated or holds an entry that is not a non-empty string
                free of whitespace, `/`, `?`, `#` and `@` (and, for the users, `:`), or `min_repeat_length`
                is below 1. A stage is what the
                run-time check of the `Stage` protocol accepts, so a stage class passed without parentheses
                is built into the pipeline and its first call raises `StageError`.
        """
        if min_repeat_length < 1:
            raise ConfigurationError('min_repeat_length must be 1 or more')
        self.steps: tuple[Step, ...] = tuple(steps)
        if not self.steps:
            raise ConfigurationError('a redactor needs at least one step')
        self._placeholder = placeholder
        self._min_repeat_length = min_repeat_length
        self._ports = client_ports_setting(client_ports)
        self._kinds = mark_kind_words_setting(mark_kind_words)
        self._endpoints = endpoint_suffixes_setting(endpoint_suffixes)
        self._letters = min_field_name_letters_setting(min_field_name_letters)
        self._clients = password_option_clients_setting(password_option_clients)
        self._url_words = url_examples_setting('url_example_words', url_example_words)
        self._url_passwords = url_examples_setting('url_template_passwords', url_template_passwords)
        self._url_users = url_examples_setting('url_template_users', url_template_users, user=True)
        roles: dict[int, set[_Role]] = {}
        stages: dict[int, Stage] = {}
        names: dict[str, Stage] = {}
        pending: list[tuple[object, _Role]] = [(step, _Role.FINDING) for step in reversed(self.steps)]
        while pending:
            item, role = pending.pop()
            if isinstance(item, Combined):
                if role is not _Role.FINDING:
                    raise ConfigurationError('the by= of a veto or a confirm must be a stage, not a combined step')
                pending.extend(reversed(list(item._parts())))
                continue
            stage = self._check_stage(item, names)
            stages.setdefault(id(stage), stage)
            roles.setdefault(id(stage), set()).add(role)
            if role is _Role.FINDING and getattr(stage, 'veto_only', False):
                raise ConfigurationError(f'the stage {stage.name!r} can only veto, so it cannot be a finding step')
            if {_Role.FINDING, _Role.VETO} <= roles[id(stage)]:
                raise ConfigurationError(f'the stage {stage.name!r} cannot both find secrets and veto them')
        self.stages: tuple[Stage, ...] = tuple(stages.values())

    def _check_stage(self, item: object, names: dict[str, Stage]) -> Stage:
        if not isinstance(item, Stage) or not isinstance(item.name, str):
            raise ConfigurationError(f'a step must be a stage or a combined step, not a {type(item).__name__}')
        known = names.setdefault(item.name, item)
        if known is not item:
            raise ConfigurationError(f'two different stages share the name {item.name!r}')
        if getattr(item, 'placeholder', self._placeholder) != self._placeholder:
            raise ConfigurationError(f'the stage {item.name!r} recognizes a placeholder form other than the redactor uses')
        if getattr(item, 'client_ports', self._ports) != self._ports:
            raise ConfigurationError(f'the stage {item.name!r} leaves other client ports than the redactor')
        if getattr(item, 'mark_kind_words', self._kinds) != self._kinds:
            raise ConfigurationError(f'the stage {item.name!r} leaves other mark kinds than the redactor')
        if getattr(item, 'endpoint_suffixes', self._endpoints) != self._endpoints:
            raise ConfigurationError(f'the stage {item.name!r} leaves other endpoint hosts than the redactor')
        if getattr(item, 'min_field_name_letters', self._letters) != self._letters:
            raise ConfigurationError(f'the stage {item.name!r} cuts field names of another letter count than the redactor')
        if getattr(item, 'password_option_clients', self._clients) != self._clients:
            raise ConfigurationError(f'the stage {item.name!r} reads other password option clients than the redactor')
        if getattr(item, 'url_example_words', self._url_words) != self._url_words:
            raise ConfigurationError(f'the stage {item.name!r} leaves other URL example words than the redactor')
        if getattr(item, 'url_template_users', self._url_users) != self._url_users:
            raise ConfigurationError(f'the stage {item.name!r} leaves other URL template users than the redactor')
        if getattr(item, 'url_template_passwords', self._url_passwords) != self._url_passwords:
            raise ConfigurationError(f'the stage {item.name!r} leaves other URL template passwords than the redactor')
        counted = getattr(item, 'min_repeat_length', None)
        if isinstance(counted, int) and counted < self._min_repeat_length:
            raise ConfigurationError(
                f'the stage {item.name!r} counts copies from {counted} characters and the redactor from '
                f"{self._min_repeat_length}; give the stage the redactor's min_repeat_length"
            )
        return item

    def combine(self, text: str) -> Combination:
        """Find the regions of a text to replace.

        Args:
            text: The input text.

        Returns:
            The regions and the highest existing placeholder number of each kind.
        """
        existing = list(self._placeholder.finditer(text))
        protected = union((start, end) for start, end, _, _ in existing)
        numbers: dict[str, int] = {}
        for _, _, kind, number in existing:
            numbers[kind] = max(numbers.get(kind, 0), number)
        returned = {id(stage): self._run(index, stage, text) for index, stage in enumerate(self.stages)}
        call = _Call(text, protected, returned, self._placeholder, self._ports, self._kinds)
        found = [
            _Found(start, end, piece.kind, piece.stage, step_index)
            for step_index, step in enumerate(self.steps)
            for piece in _evaluate(step, call)
            for start, end in _cut(text, (piece.start, _before_quote_escape(text, piece.start, piece.end)), protected)
        ]
        regions = self._merge(text, found)
        regions += self._copies(text, protected, regions, found)
        return Combination(tuple(sorted(regions, key=lambda region: region.start)), numbers)

    def _run(self, index: int, stage: Stage, text: str) -> list[_Piece]:
        try:
            spans = list(stage.detect(text))
        except Exception as error:
            raise StageError(stage.name, f'it raised {type(error).__name__}') from error
        pieces: list[_Piece] = []
        for span in spans:
            problem = _span_problem(span, len(text))
            if problem is not None:
                raise StageError(stage.name, problem)
            pieces.append(_Piece(span.start, span.end, str.__str__(span.kind), index))
        return pieces

    def _merge(self, text: str, found: list[_Found]) -> list[Region]:
        groups: list[list[_Found]] = []
        group_end = -1
        for item in sorted(found, key=lambda item: (item.start, item.end)):
            if groups and item.start <= group_end:
                groups[-1].append(item)
                group_end = max(group_end, item.end)
            else:
                groups.append([item])
                group_end = item.end
        by_value: dict[str, list[list[_Found]]] = {}
        for group in groups:
            by_value.setdefault(text[group[0].start : max(item.end for item in group)], []).append(group)
        regions: list[Region] = []
        for value_groups in by_value.values():
            kind = min((item for group in value_groups for item in group), key=_precedence).kind
            for group in value_groups:
                stages = tuple(self.stages[index].name for index in sorted({item.stage for item in group}))
                regions.append(Region(group[0].start, max(item.end for item in group), kind, stages))
        return regions

    def _copies(self, text: str, protected: list[Interval], regions: list[Region], found: list[_Found]) -> list[Region]:
        """Find the free copies of the found values.

        The values are the texts of the regions, in the order of their starts, and then the text of
        each single finding whose first and last characters are letters or digits, which counts where
        it is shorter than its region. Such an inner value stands at its leftmost finding, the values
        in the order of those findings, and takes its kind from the findings that give its text, chosen
        as a region's kind is among them. The first entry of a text is kept, so where an inner value
        equals a region's text, the region's kind is used. Values are searched longest first, and a
        copy is taken only where it overlaps no placeholder, region or earlier copy. No copy is taken
        of a value that stands under its own name at a place that gives it, a region with its text or a
        single finding that gives the inner value, as in `password=password`, except right after a
        one-letter option such as `-p`. The name is read with typographic quotes as plain ones
        (`plain_quotes`), so `password=“password”` is such a place as `password="password"` is.
        A value longer than every stretch of the text that no placeholder or region holds has no
        copy, so it is never searched for, nor its text taken.

        Returns:
            The copies, as regions that report no stage.
        """
        occupied = _Occupied(len(text), [*protected, *((region.start, region.end) for region in regions)])
        room = occupied.longest_free()
        fitting = [region for region in regions if region.end - region.start <= room]
        values: dict[str, Region] = {}
        for region in sorted(fitting, key=lambda region: region.start):
            value = text[region.start : region.end]
            if len(value) >= self._min_repeat_length:
                values.setdefault(value, region)
        inner: dict[str, list[_Found]] = {}
        for item in sorted(found, key=lambda item: (item.start, item.end)):
            if item.end - item.start <= room and text[item.start].isalnum() and text[item.end - 1].isalnum():
                inner.setdefault(text[item.start : item.end], []).append(item)
        options = password_options(self._clients)
        read = plain_quotes(text)
        named = {
            text[region.start : region.end]
            for region in fitting
            if under_own_name(read, region.start, region.end, password_options=options)
        }
        named.update(
            value
            for value, items in inner.items()
            if any(under_own_name(read, item.start, item.end, password_options=options) for item in items)
        )
        for value, items in inner.items():
            if len(value) >= self._min_repeat_length:
                values.setdefault(value, Region(items[0].start, items[0].end, min(items, key=_precedence).kind, ()))
        if not values:
            return []
        occurrences = free_occurrences(text, values)
        copies: list[Region] = []
        for value, first in sorted(values.items(), key=lambda item: (-len(item[0]), item[1].start)):
            for at in occurrences[value]:
                end = at + len(value)
                if value in named and not after_option_letter(text, at):
                    continue
                if not occupied.overlaps(at, end):
                    occupied.add(at, end)
                    copies.append(Region(at, end, first.kind, ()))
        return copies
