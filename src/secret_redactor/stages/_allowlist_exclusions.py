"""The characters the allowlist never marks: everything a rule stage with its default settings could
report, computed by the same recognizers and the same value end the rule stages use, and the value
side of every assignment less what the allowlist frees in it.
"""

from collections.abc import Sequence

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import subtract
from secret_redactor._intervals import union
from secret_redactor.stages._allowlist_regions import connection_parts
from secret_redactor.stages._allowlist_regions import joined_uuid_path
from secret_redactor.stages._allowlist_regions import list_separators
from secret_redactor.stages._allowlist_regions import marked_addresses
from secret_redactor.stages._allowlist_regions import subtract_all
from secret_redactor.stages._assignments import Assignment
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import call_arguments
from secret_redactor.stages._candidates import link_targets
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._endpoint_suffixes import endpoint_pattern
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._entropy_shapes import hashed_path
from secret_redactor.stages._harmless import DIGEST
from secret_redactor.stages._harmless import HEX_ID
from secret_redactor.stages._harmless import ISSUE_REFERENCE
from secret_redactor.stages._inert import is_filler
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._positions import URL_STAND_IN_SOURCES
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._positions import is_url_stand_in
from secret_redactor.stages._text import TextView
from secret_redactor.stages._url_examples import UrlExamples
from secret_redactor.stages._urls import jdbc_prefixes
from secret_redactor.stages._urls import starts_url
from secret_redactor.stages.entropy import Entropy
from secret_redactor.stages.key_values import KeyValues
from secret_redactor.stages.lone_passwords import LonePasswords
from secret_redactor.stages.token_shapes import TokenShapes


class Exclusions:
    """The characters the allowlist never marks, read with the rule stages it is given.

    They hold every credential position but a URL userinfo password or a credential-named query or
    fragment value that is a capitals stand-in and a URL userinfo password that shows the URL is an
    example (`UrlExamples.leaves`), every token-shape match, every value read after a
    naming word, every finding of the entropy and lone-password stages, the quoted hex id arguments
    of a call assigned to a name that names a secret and every such argument `KeyValues` reports,
    and the value side of every assignment less
    what is freed there, the marked mail addresses among it (`excluded`).
    """

    def __init__(
        self,
        *,
        key_values: KeyValues,
        token_shapes: TokenShapes,
        naming_values: NamingValues,
        entropy: Entropy,
        url_examples: UrlExamples,
        lone_passwords: LonePasswords,
    ) -> None:
        """Take the rule stages the exclusions are read with.

        Args:
            key_values: The key-value stage, the one the allowlist reads its names with.
            token_shapes: The token-shape stage whose matches are never marked.
            naming_values: The values read after a naming word, with the default reach and length of `keywords.Keywords`.
            entropy: The entropy stage whose findings are never marked.
            url_examples: The reading of the URL userinfo passwords that are examples, which are no exclusion.
            lone_passwords: The lone-password stage whose findings are never marked.
        """
        self._key_values = key_values
        self._token_shapes = token_shapes
        self._naming_values = naming_values
        self._entropy = entropy
        self._uuid_joins = UuidJoinBounds(entropy.uuid_joined_long_part_length, entropy.uuid_joined_min_mean_word_length)
        self._endpoints = endpoint_pattern(entropy.endpoint_suffixes)
        self._min_length = entropy.min_length
        self._lone_passwords = lone_passwords
        self._url_examples = url_examples

    def excluded(
        self,
        view: TextView,
        shown: frozenset[Interval] = frozenset(),
        records: Sequence[Interval] = (),
        counts: Sequence[Interval] = (),
    ) -> list[Interval]:
        """Return the characters of a text that are never marked, merged and sorted.

        The assigned hex ids in `shown` and the record values in `records`, which hold the public key
        tokens, public keys and page cursors the stage marks too, are freed in every
        assignment whose value holds them, unless that assignment's name names a secret
        (`_assigned_value`), and so are the setting names a reading hands it in `shown`. The counts
        and token counts in `counts` are freed in every assignment whose value holds them, under a
        name that names a secret less every character `KeyValues` reports in the text. The freed
        intervals and the counts are merged once and handed to every plain-named assignment as one
        set, so the work stays linear in the text.
        The port values, endpoint lists and host values of the text (`connection_parts`) and its marked mail
        addresses (`marked_addresses`) are freed as the shown hex ids are. Every value the entropy
        stage or the lone-password stage reports is never marked. The `jdbc:` prefixes before the
        URLs of the text are left to the URL reading with the URLs, so an assigned value that opens
        with a JDBC URL leaves its prefix as it leaves its URL. A quoted argument of a call assigned
        to a name that names a secret for `KeyValues` (`call_arguments`) is never marked when it is a
        hex id of 32, 40 or 64 digits as a whole, no filler and not itself the value of an assignment.
        Every such argument `KeyValues` reports (`KeyValues.argument_spans`) is never marked either; a
        filler argument is none of them, because the value-shape test rejects it.
        A URL userinfo password or a credential-named query or fragment value that is a capitals
        stand-in (`is_url_stand_in`) is no exclusion, so the URL reading marks it, unless its own
        value runs on past it, as up to the `)` that closes a command substitution, and neither is a
        URL userinfo password that shows the URL is an example (`UrlExamples.leaves`).
        """
        urls = union(
            [
                *((url.start, url.end) for url in view.urls),
                *list_separators(view),
                *jdbc_prefixes(view.text, view.urls),
            ]
        )
        links = link_targets(view)
        addresses = [address for address, _ in marked_addresses(view)]
        freed = union(
            [
                *shown,
                *records,
                *(part for part, _ in connection_parts(view, self._endpoints, fields=self._key_values.naming_words.fields)),
                *addresses,
            ]
        )
        plain_counts: list[Interval] = []
        secret_counts: list[Interval] = []
        closed = None
        if counts:
            plain_counts = union(counts)
            reported = union([(span.start, span.end) for span in self._key_values.detect(view.text)])
            secret_counts = subtract_all(plain_counts, reported)
            closed = ClosedTokens(view)
        freed_plain = union([*freed, *plain_counts]) if plain_counts else freed
        found = assignments(view, self._key_values.naming_words.fields)
        assigned = {item.value for item in found}
        secret_values = [item.value for item in found if self._key_values.name_kind(view.text[slice(*item.name)]) is not None]
        return union(
            [
                *(
                    (position.start, position.end)
                    for position in credential_positions(view)
                    if not (
                        position.source in URL_STAND_IN_SOURCES and is_url_stand_in(view.text, position.start, position.end)
                    )
                    and not (
                        position.source is CredentialSource.USERINFO
                        and self._url_examples.leaves(view.text, position.start, position.end)
                    )
                ),
                *(
                    part
                    for assignment in found
                    for part in self._assigned_value(view, assignment, urls, links, freed_plain, secret_counts, closed)
                ),
                *(
                    argument
                    for argument in call_arguments(view, secret_values)
                    if argument not in assigned
                    and HEX_ID.fullmatch(view.text, *argument) is not None
                    and not is_filler(view.text, *argument)
                ),
                *((span.start, span.end) for span in self._key_values.argument_spans(view.text)),
                *((span.start, span.end) for span in self._token_shapes.matches(view.text)),
                *((value.start, value.end) for value in self._naming_values.find(view)),
                *((span.start, span.end) for span in self._entropy.detect(view.text)),
                *((span.start, span.end) for span in self._lone_passwords.detect(view.text)),
            ]
        )

    def _assigned_value(
        self,
        view: TextView,
        assignment: Assignment,
        urls: list[Interval],
        links: dict[int, int],
        shown: Sequence[Interval],
        secret_counts: Sequence[Interval] = (),
        closed: ClosedTokens | None = None,
    ) -> list[Interval]:
        """Return the parts of an assigned value that are never marked.

        A value that is filler as a whole (`is_filler`) has no such part, under any name. Otherwise,
        under a name that names a secret for `KeyValues`, that is the whole value less the counts in
        `secret_counts`, the counts and token counts of the text less every character `KeyValues`
        reports in it, a set in normal form searched by bisection (`intersect`); the
        whole value stays when `closed`, the closed tokens of the text, holds the value or the
        token the name starts in (`ClosedTokens.reportable`), because a placeholder there keeps
        `KeyValues` from reading the assignment at all. Under any other
        name, a value that is a URL, or a list of URLs, is left to the URL reading, which marks its
        harmless parts and never its credential positions; a value that opens with a Markdown link
        (`_opening_link_end`, over the link syntax `links` holds) is judged as the same link
        standing alone, its label and target marked or left as they are there, while what follows
        the link's `)` is never marked, the intervals of `shown` apart; a value that is a prefixed digest,
        such as `sha256:...` or `app@sha256:...`, is no secret, nor is an issue reference such as
        `owner/repo#123` (`ISSUE_REFERENCE`), nor a path or a file name that joins
        a uuid to plain parts (`joined_uuid_path`), nor a path the entropy rule leaves because of a
        content address it holds (`hashed_path`); any other value, a bare hex id or
        uuid that is no filler included, is never marked, because a secret has that shape too. Each interval in
        `shown` (sorted, no two overlapping) is freed in every such plain-named value that holds it:
        in the value it is itself, in the value of an assignment it stands inside, as in
        `Body: site-challenge=id`, and behind the URL or the link a value opens with. It is a bare
        hex id the text also shows where the stage marks it (`_allowlist_regions.shown_hex_ids`), the value of a
        public verification record (`_records.verification_records`) or a public key token, public
        key or page cursor the stage marks (`_plain_values.marked_plain_values`), a port value, an endpoint list or a
        host value (`connection_parts`), a mail address or an account no-reply address the stage marks
        (`marked_addresses`), or a setting name a reading hands over (`Allowlist._setting_names`); a value
        whose name names a secret frees none of them. `excluded` merges the counts and token counts
        of the text into `shown` once, so each is freed the same way in every plain-named value that
        holds it. The digest, the issue reference and the hex id are tested
        without the punctuation a sentence puts after a value, one unbalanced closer and one
        sentence mark in either order before whitespace or the end of the text
        (`strip_trailing_marks`), as in `(set NAME=digest).`. A value that opens with a command
        substitution, the stand-in that spans tokens and hides none of them
        (`TextView.hiding_stand_in`), is no value of its own here, under any name: what stands
        inside it is judged part by part, and every exclusion the rules read there still holds.
        """
        text = view.text
        start, end = assignment.value
        if view.stand_in_end(start) is not None and view.hiding_stand_in(start) is None:
            return []
        if is_filler(text, start, end):
            return []
        if self._key_values.name_kind(text[assignment.name[0] : assignment.name[1]]) is not None:
            if (
                closed is None
                or not intersect((start, end), secret_counts)
                or not closed.reportable(start, end, [assignment.name[0]])
            ):
                return [(start, end)]
            return subtract((start, end), secret_counts)
        if starts_url(text, start, end):
            parts = subtract((start, end), urls)
        elif (link_end := _opening_link_end(text, start, end, links)) is not None:
            parts = subtract((start, end), [(start, link_end)])
        else:
            form_end = strip_trailing_marks(text, start, end)
            if (
                DIGEST.fullmatch(text, start, form_end) is not None
                or ISSUE_REFERENCE.fullmatch(text, start, form_end) is not None
                or joined_uuid_path(text[start:form_end], self._uuid_joins)
                or hashed_path(text[start:form_end], self._uuid_joins, self._min_length)
            ):
                parts = subtract((start, end), [(start, form_end)])
            else:
                parts = [(start, end)]
        return subtract_all(parts, shown)


def _opening_link_end(text: str, start: int, end: int, links: dict[int, int]) -> int | None:
    """Return where the Markdown link a value opens with ends, just past its `)`, or `None` when it opens with none.

    The value opens with a link when its first character is the `[` that opens the label of a
    `[label](target)` the link reading takes for a link (`links`, as `link_targets` returns them),
    brackets inside the label included, and the `)` that closes the target lies inside the value,
    as in `[label](target)`, `[[label]](target)` and `[label](target).`.
    """
    if text[start] != '[':
        return None
    depth = 0
    for offset in range(start, end):
        if text[offset] == '[':
            depth += 1
        elif text[offset] == ']':
            depth -= 1
            if depth == 0:
                close = links.get(offset)
                return close + 1 if close is not None and close < end else None
    return None
