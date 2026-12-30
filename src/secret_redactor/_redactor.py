"""The redactor: the entry object that runs a pipeline of steps and replaces what it finds.

Build a redactor once and call it many times. It is immutable after construction and keeps the state
of each call local, so one redactor may serve any number of threads and tasks whenever its stages may.
"""

import asyncio
import os
from bisect import bisect_right
from collections.abc import Collection
from collections.abc import Sequence
from typing import Self

from secret_redactor._combine import Combination
from secret_redactor._combine import Pipeline
from secret_redactor._combine import Region
from secret_redactor._combine import Step
from secret_redactor._defaults import default_steps
from secret_redactor._occurrences import DEFAULT_MIN_REPEAT_LENGTH
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import SupportsClose
from secret_redactor._types import Finding
from secret_redactor._types import Redaction
from secret_redactor.errors import RedactorClosedError
from secret_redactor.stages._assignments import removes_next_assignment
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._client_ports import client_ports_setting
from secret_redactor.stages._closed_tokens import skip_semicolons
from secret_redactor.stages._endpoint_suffixes import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages._endpoint_suffixes import endpoint_suffixes_setting
from secret_redactor.stages._field_name_letters import DEFAULT_MIN_FIELD_NAME_LETTERS
from secret_redactor.stages._field_name_letters import min_field_name_letters_setting
from secret_redactor.stages._link_phrases import DEFAULT_LINK_PHRASES
from secret_redactor.stages._link_phrases import link_phrases_setting
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._marks import changes_open_brackets
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._password_option_clients import password_option_clients_setting
from secret_redactor.stages._resource_names import DEFAULT_RESOURCE_WORDS
from secret_redactor.stages._resource_names import resource_words_setting
from secret_redactor.stages._url_examples import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_USERS
from secret_redactor.stages._url_examples import url_examples_setting
from secret_redactor.stages.newmean import NewmeanStage


class _Offsets:
    """Maps the offsets of a run's text back to the caller's text.

    A run's text is the caller's text with the placeholders of the earlier runs written over regions.
    Each anchor is an offset of the run's text with what to add to reach the caller's text, set just
    past each such placeholder; an offset outside the placeholders maps by the last anchor at or
    before it.
    """

    __slots__ = ('_deltas', '_ends')

    def __init__(self, ends: list[int], deltas: list[int]) -> None:
        self._ends = ends
        self._deltas = deltas

    def caller(self, offset: int) -> int:
        """Map an offset of the run's text that no placeholder of an earlier run holds.

        Returns:
            The offset in the caller's text.
        """
        return offset + self._deltas[bisect_right(self._ends, offset) - 1]

    def written(self, regions: Sequence[Region], rendered: Sequence[str]) -> '_Offsets':
        """Map the text a run writes: each region replaced with its placeholder, in one walk.

        Args:
            regions: The run's regions, sorted and never overlapping.
            rendered: The placeholder written over each region.

        Returns:
            The offsets of the written text.
        """
        ends, deltas = [0], [self._deltas[0]]
        index, shift = 1, 0
        for region, placeholder in zip(regions, rendered, strict=True):
            while index < len(self._ends) and self._ends[index] <= region.start:
                ends.append(self._ends[index] + shift)
                deltas.append(self._deltas[index] - shift)
                index += 1
            caller_end = self.caller(region.end)
            shift += len(placeholder) - (region.end - region.start)
            ends.append(region.end + shift)
            deltas.append(caller_end - region.end - shift)
        for end, delta in zip(self._ends[index:], self._deltas[index:], strict=True):
            ends.append(end + shift)
            deltas.append(delta - shift)
        return _Offsets(ends, deltas)


def _replace(text: str, combination: Combination, placeholder: PlaceholderFormat) -> Redaction:
    """Number the regions of one run, or of every run of a call mapped to its text, and write their placeholders.

    A value is the exact text of a region. Each value gets one number per kind, in order of its first
    occurrence, continuing after the highest number of that kind already in the text.

    Returns:
        The redacted text and its findings.
    """
    numbers = dict(combination.numbers)
    placeholders: dict[str, str] = {}
    findings: list[Finding] = []
    parts: list[str] = []
    position = 0
    for region in combination.regions:
        value = text[region.start : region.end]
        rendered = placeholders.get(value)
        if rendered is None:
            numbers[region.kind] = numbers.get(region.kind, 0) + 1
            rendered = placeholders[value] = placeholder.render(region.kind, numbers[region.kind])
        findings.append(Finding(region.start, region.end, region.kind, region.stages, rendered))
        parts.extend((text[position : region.start], rendered))
        position = region.end
    parts.append(text[position:])
    return Redaction(''.join(parts), tuple(findings))


class Redactor:
    """Finds secrets in text through a pipeline of steps and replaces each with a numbered placeholder.

    Every stage sees the caller's text, and, when a run replaced a `;` that a skipped token rested on,
    a bracket without its pair before an `=` on its line, or a stretch that starts in the name, the
    sign or a blank past the first of the next assignment after a list comma, the redactor's own
    output in a further run. A failing stage fails the whole call with
    `StageError`, and no call returns anything before every stage returned and every span was
    checked.
    """

    __slots__ = ('_closed', '_owned', '_pipeline', '_placeholder')

    def __init__(
        self,
        steps: Sequence[Step],
        *,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
        min_repeat_length: int = DEFAULT_MIN_REPEAT_LENGTH,
        client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
        endpoint_suffixes: Collection[str] = DEFAULT_ENDPOINT_SUFFIXES,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        min_field_name_letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
        password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
        url_example_words: Collection[str] = DEFAULT_URL_EXAMPLE_WORDS,
        url_template_passwords: Collection[str] = DEFAULT_URL_TEMPLATE_PASSWORDS,
        url_template_users: Collection[str] = DEFAULT_URL_TEMPLATE_USERS,
    ) -> None:
        """Build a redactor.

        Building raises `ConfigurationError` when the steps are empty or malformed, two different
        stages share a name, one stage both finds and vetoes, a veto-only stage finds, a stage
        recognizes another placeholder form, a stage's `min_repeat_length` attribute is lower than
        the redactor's, a stage's `client_ports` attribute differs from the redactor's, `client_ports`
        is a single string or a value that cannot be iterated or holds an entry that is not a string of
        ASCII digits, a stage's `endpoint_suffixes` attribute differs from the redactor's,
        `endpoint_suffixes` is a single string or a value that cannot be iterated or holds an entry that
        is not a host ending, a stage's `mark_kind_words` attribute differs from the redactor's,
        `mark_kind_words` is a single string or a value that cannot be iterated or holds an entry that
        is not a word of ASCII letters and digits, a stage's `min_field_name_letters` attribute differs
        from the redactor's, `min_field_name_letters` is no integer of 1 or more, a stage's
        `password_option_clients` attribute differs from the redactor's, `password_option_clients` is a
        single string or a value that cannot be iterated or holds an entry that is not client words
        followed by one option, a stage's `url_example_words`, `url_template_users` or
        `url_template_passwords` attribute differs from the redactor's, one of those three is a single
        string or a value that cannot be iterated or holds an entry that is not a non-empty string free of
        whitespace, `/`, `?`, `#` and `@` (and, for the users, `:`), or `min_repeat_length` is below 1.

        Args:
            steps: The pipeline: stages, and steps built with `veto`, `confirm`, `widen` and `drop_prose`, whose
                findings are united.
            placeholder: The form of the placeholders the redactor writes and protects.
            min_repeat_length: The shortest found value whose other free occurrences are replaced too.
                A `Keywords` stage among the steps takes the same value, as
                `default_rules(min_repeat_length=...)` gives it.
            client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port,
                not a password, as a collection of digit strings. Every stage among the steps that
                reads the password glued to a client's `-p` takes the same value, as
                `default_rules(client_ports=...)` gives it.
            endpoint_suffixes: The endings of the host names of service endpoints that admit no caller
                by the host alone. Every stage among the steps that reads them, `Entropy` and
                `Allowlist`, takes the same value, as `default_rules(endpoint_suffixes=...)` gives it.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, as a collection of words of ASCII letters and digits. Every stage
                among the steps that reads the inert test takes the same value, as
                `default_rules(mark_kind_words=...)` gives it.
            min_field_name_letters: The fewest ASCII letters of a field name whose plain field the rule
                stages cut out of a finding over a run of fields joined by `&`. Every stage among the
                steps that cuts such fields takes the same value, as
                `default_rules(min_field_name_letters=...)` gives it.
            password_option_clients: The clients that take their password as the word after one of
                their options, as a collection of entries such as `'sqlcmd -P'`. Every stage among the
                steps that reads the credential positions takes the same value, as
                `default_rules(password_option_clients=...)` gives it.
            url_example_words: The words left as a URL userinfo password at a local or documentation
                host, compared as written, as in `DEFAULT_URL_EXAMPLE_WORDS | {'changeit'}`. Every stage
                among the steps that reads them, `UrlCredentials` and `Allowlist`, takes the same value,
                as `default_rules(url_example_words=...)` gives it.
            url_template_passwords: The passwords of the template pair, left with a user of
                `url_template_users` at any host. Every stage among the steps that reads them takes the
                same value, as `default_rules(url_template_passwords=...)` gives it.
            url_template_users: The user names of the template pair, left with a password of
                `url_template_passwords` at any host. Every stage among the steps that reads them takes
                the same value, as `default_rules(url_template_users=...)` gives it.
        """
        self._pipeline = Pipeline(
            steps,
            placeholder=placeholder,
            min_repeat_length=min_repeat_length,
            client_ports=client_ports,
            endpoint_suffixes=endpoint_suffixes,
            mark_kind_words=mark_kind_words,
            min_field_name_letters=min_field_name_letters,
            password_option_clients=password_option_clients,
            url_example_words=url_example_words,
            url_template_passwords=url_template_passwords,
            url_template_users=url_template_users,
        )
        self._placeholder = placeholder
        self._owned: list[SupportsClose] = []
        self._closed = False

    @classmethod
    def default(
        cls,
        model_dir: str | os.PathLike[str],
        *,
        client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
        endpoint_suffixes: Collection[str] = DEFAULT_ENDPOINT_SUFFIXES,
        link_phrases: Collection[str] = DEFAULT_LINK_PHRASES,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        min_field_name_letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
        password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
        url_example_words: Collection[str] = DEFAULT_URL_EXAMPLE_WORDS,
        url_template_passwords: Collection[str] = DEFAULT_URL_TEMPLATE_PASSWORDS,
        url_template_users: Collection[str] = DEFAULT_URL_TEMPLATE_USERS,
        resource_words: Collection[str] = DEFAULT_RESOURCE_WORDS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
        sensitivity: float = 0.0,
        naming_words: NamingWords | None = None,
        keep_prose_findings: bool = False,
    ) -> Self:
        """Build the default redactor: the default model stage followed by the built-in rule stages.

        The redactor runs `default_steps` around a `NewmeanStage` that it builds from the files in
        `model_dir`, and it closes that stage when it closes. Nothing is downloaded: fetch the files
        once with `fetch_model` or `python -m secret_redactor fetch-model DIR`.

        Args:
            model_dir: A directory holding the pinned model files, as `fetch_model` writes them.
            client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port,
                not a password, as a collection of digit strings, given to `default_steps` and to
                the redactor.
            endpoint_suffixes: The endings of the host names of service endpoints that admit no caller
                by the host alone, given to `default_steps` and to the redactor.
            link_phrases: The link phrases of issue trackers after which the allowlist marks an issue
                key, as a collection of phrases such as `'relates to'`, given to `default_steps`.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a
                collection of words of ASCII letters and digits, given to `default_steps` and to the
                redactor.
            min_field_name_letters: The fewest ASCII letters of a field name whose plain field the rule
                stages cut out of a finding over a run of fields joined by `&`, given to `default_steps`
                and to the redactor.
            password_option_clients: The clients that take their password as the word after one of
                their options, as a collection of entries such as `'sqlcmd -P'`, given to
                `default_steps` and to the redactor.
            url_example_words: The words left as a URL userinfo password at a local or documentation
                host, as a collection of strings, given to `default_steps` and to the redactor.
            url_template_passwords: The passwords of the template pair, left with a user of
                `url_template_users` at any host, given to `default_steps` and to the redactor.
            url_template_users: The user names of the template pair, left with a password of
                `url_template_passwords` at any host, given to `default_steps` and to the redactor.
            resource_words: The words after which the allowlist marks a token of the storage bucket
                name form `resource name`, as a collection of words, given to `default_steps`.
            placeholder: The form of the placeholders the redactor writes and protects.
            sensitivity: The model's threshold setting, passed to `NewmeanStage` unchanged.
            naming_words: The naming words, passed to `default_steps` unchanged; the built-in English
                and Russian words when omitted.
            keep_prose_findings: Whether the model's findings that are ordinary words of a sentence
                are kept, passed to `default_steps` unchanged; by default they are dropped.

        Returns:
            A redactor that owns its model stage.
        """
        client_ports = client_ports_setting(client_ports)
        endpoint_suffixes = endpoint_suffixes_setting(endpoint_suffixes)
        link_phrases = link_phrases_setting(link_phrases)
        mark_kind_words = mark_kind_words_setting(mark_kind_words)
        min_field_name_letters = min_field_name_letters_setting(min_field_name_letters)
        password_option_clients = password_option_clients_setting(password_option_clients)
        url_example_words = url_examples_setting('url_example_words', url_example_words)
        url_template_passwords = url_examples_setting('url_template_passwords', url_template_passwords)
        url_template_users = url_examples_setting('url_template_users', url_template_users, user=True)
        resource_words = resource_words_setting(resource_words)
        model = NewmeanStage(model_dir, sensitivity=sensitivity)
        steps = default_steps(
            model,
            placeholder=placeholder,
            naming_words=naming_words,
            client_ports=client_ports,
            endpoint_suffixes=endpoint_suffixes,
            link_phrases=link_phrases,
            mark_kind_words=mark_kind_words,
            min_field_name_letters=min_field_name_letters,
            password_option_clients=password_option_clients,
            url_example_words=url_example_words,
            url_template_passwords=url_template_passwords,
            url_template_users=url_template_users,
            resource_words=resource_words,
            keep_prose_findings=keep_prose_findings,
        )
        redactor = cls(
            steps,
            placeholder=placeholder,
            client_ports=client_ports,
            endpoint_suffixes=endpoint_suffixes,
            mark_kind_words=mark_kind_words,
            min_field_name_letters=min_field_name_letters,
            password_option_clients=password_option_clients,
            url_example_words=url_example_words,
            url_template_passwords=url_template_passwords,
            url_template_users=url_template_users,
        )
        redactor._take_ownership(model)
        return redactor

    def _take_ownership(self, stage: SupportsClose) -> None:
        """Make the redactor close a stage it was built with when the redactor closes."""
        self._owned.append(stage)

    def redact_with_findings(self, text: str) -> Redaction:
        """Replace the secrets in a text and report what was replaced.

        A run combines the steps' findings on a text and writes them into it. When a run replaces a
        `;` that the decision to skip a token rested on, a `;` whose parameter name could reach a word
        and its `=` behind a placeholder, or a `(`, `[` or `{` without its closer or a `)`, `]` or
        `}` without its opener in the replaced text, with an `=` after it on its line, which the
        brackets open before a later value may have counted, or a stretch that starts inside the
        blanks, name and sign of the next assignment after a `,` glued to a value, past the first
        blank, which that `,` was set aside for, the redactor runs its steps again on that run's
        output, and repeats while a run replaces such a `;`, bracket or name. The findings of
        every run are reported against `text`,
        with one numbering by each value's first occurrence there. The last run replaces none of
        them, so the second-pass guarantee of the built-in rule stages covers this case; a model
        stage reads context, so for a pipeline with one that guarantee is measured rather than built
        in.

        Args:
            text: The text to redact.

        Returns:
            The redacted text and the findings, sorted by start, with offsets into `text`.

        Raises:
            RedactorClosedError: When the redactor is closed.
            TypeError: When `text` is not a `str`.
        """
        if self._closed:
            raise RedactorClosedError('the redactor is closed')
        if not isinstance(text, str):
            raise TypeError(f'the text to redact must be a str, not {type(text).__name__}')
        if not text:
            return Redaction('', ())
        combination = self._pipeline.combine(text)
        if self._needs_another_run(text, combination.regions):
            combination = self._further_runs(text, combination)
        return _replace(text, combination, self._placeholder)

    def _needs_another_run(self, text: str, regions: Sequence[Region]) -> bool:
        """Tell whether a run's regions hold a `;` a skipped token rested on, a bracket without its pair, or a listed name.

        A region that holds a `(`, `[` or `{` without its closer, or a `)`, `]` or `}` without its
        opener, with an `=` after it on its line counts too (`changes_open_brackets`): the brackets
        open before a later value counted it. So does a region that starts inside the next
        assignment after a `,` glued to a value, past the first blank (`removes_next_assignment`):
        that `,` was set aside for it.

        Returns:
            Whether a region holds the offset of a `;` that `skip_semicolons` finds, such a bracket,
            or starts inside such an assignment.
        """
        stretches = [(region.start, region.end) for region in regions]
        if changes_open_brackets(text, stretches) or removes_next_assignment(text, stretches):
            return True
        if not regions or ';' not in text:
            return False
        placeholders = [(start, end) for start, end, _, _ in self._placeholder.finditer(text)]
        if not placeholders:
            return False
        starts = [region.start for region in regions]
        for offset in skip_semicolons(text, placeholders):
            index = bisect_right(starts, offset) - 1
            if index >= 0 and offset < regions[index].end:
                return True
        return False

    def _further_runs(self, text: str, first: Combination) -> Combination:
        """Run the steps again on each run's output while a run replaces a `;`, bracket or listed name a reading rested on.

        A later run's regions lie outside every placeholder of its text, so each maps to one stretch
        of `text` that no earlier region holds. A text gets the kind that the first run to report it
        gave it, wherever its regions stand.

        Returns:
            The regions of every run, in offsets of `text`, with the numbers the first run read.
        """
        runs = [first.regions]
        combination, current, offsets = first, text, _Offsets([0], [0])
        while True:
            written = _replace(current, combination, self._placeholder)
            offsets = offsets.written(combination.regions, [finding.placeholder for finding in written.findings])
            current = written.text
            combination = self._pipeline.combine(current)
            mapped = []
            for region in combination.regions:
                start = offsets.caller(region.start)
                mapped.append(Region(start, start + region.end - region.start, region.kind, region.stages))
            runs.append(tuple(mapped))
            if not self._needs_another_run(current, combination.regions):
                break
        kinds: dict[str, str] = {}
        for regions in runs:
            for region in regions:
                kinds.setdefault(text[region.start : region.end], region.kind)
        every = sorted((region for regions in runs for region in regions), key=lambda region: region.start)
        regions = tuple(
            Region(region.start, region.end, kinds[text[region.start : region.end]], region.stages) for region in every
        )
        return Combination(regions, first.numbers)

    def redact(self, text: str) -> str:
        """Replace the secrets in a text.

        Args:
            text: The text to redact.

        Returns:
            The redacted text.
        """
        return self.redact_with_findings(text).text

    def find(self, text: str) -> tuple[Finding, ...]:
        """Report the secrets in a text without changing it.

        Args:
            text: The text to search.

        Returns:
            The findings, sorted by start, each with the placeholder `redact` would write for it.
        """
        return self.redact_with_findings(text).findings

    async def aredact_with_findings(self, text: str) -> Redaction:
        """Run `redact_with_findings` in a worker thread.

        Args:
            text: The text to redact.

        Returns:
            The redacted text and the findings.
        """
        return await asyncio.to_thread(self.redact_with_findings, text)

    async def aredact(self, text: str) -> str:
        """Run `redact` in a worker thread.

        Args:
            text: The text to redact.

        Returns:
            The redacted text.
        """
        return await asyncio.to_thread(self.redact, text)

    async def afind(self, text: str) -> tuple[Finding, ...]:
        """Run `find` in a worker thread.

        Args:
            text: The text to search.

        Returns:
            The findings.
        """
        return await asyncio.to_thread(self.find, text)

    def close(self) -> None:
        """Close the redactor and the stages it owns; calling it again does nothing.

        Stages the caller passed in stay open: they are the caller's to close.
        """
        self._closed = True
        owned, self._owned = self._owned, []
        for stage in owned:
            stage.close()

    def __enter__(self) -> Self:
        """Enter a `with` block.

        Returns:
            The redactor itself.
        """
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the redactor when the `with` block ends."""
        self.close()
