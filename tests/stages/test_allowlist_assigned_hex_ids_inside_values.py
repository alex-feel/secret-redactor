"""Tests of a bare hex id assigned inside the value of a plain-named assignment, which the allowlist frees when the
text shows it elsewhere.
"""

import pytest

from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import TokenShape
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked
from tests.stages.assigned_hex_ids import ID32
from tests.stages.assigned_hex_ids import ID40
from tests.stages.assigned_hex_ids import ID64
from tests.stages.assigned_hex_ids import VALUES
from tests.stages.assigned_hex_ids import all_marked_at
from tests.stages.assigned_hex_ids import assigned_at
from tests.stages.assigned_hex_ids import challenge_url
from tests.stages.assigned_hex_ids import marks_at
from tests.stages.assigned_hex_ids import unmarked_at
from tests.stages.assigned_hex_ids import vetoed

LABELLED_LINES = pytest.mark.parametrize(
    'line',
    [
        'Body: site-challenge={v}',
        'Response body: site-challenge={v}',
        '- Body: site-challenge={v}',
        'Body: `site-challenge={v}`',
        'Example: `site-challenge={v}`',
        '{{"status": 200, "body": "site-challenge={v}"}}',
        '  body: site-challenge={v}',
    ],
    ids=[
        'label',
        'two-word label',
        'list item',
        'backticks after a label',
        'backticks after example',
        'json field',
        'yaml field',
    ],
)
WITH_A_LINK = '[notes](docs/build.md)'
WITH_A_URL = 'https://example.com/files/a'


class TestAnAssignmentInsideAPlainNamedValue:
    @LABELLED_LINES
    @VALUES
    def test_the_id_is_marked_when_the_text_shows_it(self, line: str, value: str) -> None:
        url = challenge_url(value)
        text = f'{url}\n{line.format(v=value)}'

        assert marked(text) == [(url, 'url part'), (value, 'hex id')]

    @LABELLED_LINES
    @VALUES
    def test_with_no_copy_nothing_is_marked(self, line: str, value: str) -> None:
        assert marked(line.format(v=value)) == []

    @pytest.mark.parametrize('value', [ID32, ID40, ID64], ids=['32', '40', '64'])
    def test_the_id_standing_alone_in_a_sentence_shows_it(self, value: str) -> None:
        text = f'The fix landed in {value} today.\nBody: commit={value}'

        assert marked(text) == [(value, 'hex id'), (value, 'hex id')]

    @pytest.mark.parametrize(
        'line',
        [
            'Body: site-challenge={v}.',
            '(Body: site-challenge={v}).',
            'Body: site-challenge={v}, then reload',
            'Body: site-challenge={v}. Then reload',
        ],
        ids=['period at the end', 'closer and period', 'comma', 'period mid-line'],
    )
    def test_the_punctuation_a_sentence_puts_after_the_id_stays_unmarked(self, line: str) -> None:
        text = f'{challenge_url(ID64)}\n{line.format(v=ID64)}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', ID64), len(ID64) + 1) == [(ID64, 'hex id')]

    @pytest.mark.parametrize(
        ('line', 'head', 'control', 'control_head'),
        [
            ('DB_PASS: site-challenge={v}', 'site-challenge=', 'Body: site-challenge={v}', 'site-challenge='),
            (
                '{{"DB_PASS": "site-challenge={v}"}}',
                'site-challenge=',
                '{{"body": "site-challenge={v}"}}',
                'site-challenge=',
            ),
            ('DB_PASS: "note: site-challenge={v}"', 'site-challenge=', 'Body: "note: site-challenge={v}"', 'site-challenge='),
            ('Body: "DB_PASS: site-challenge={v}"', 'site-challenge=', 'Body: "note: site-challenge={v}"', 'site-challenge='),
            ('Body: "note: DB_PASS={v}"', 'DB_PASS=', 'Body: "note: build-ref={v}"', 'build-ref='),
        ],
        ids=['label', 'json field', 'outermost of three', 'middle of three', 'innermost of three'],
    )
    @VALUES
    def test_a_name_that_names_a_secret_keeps_the_id_unmarked(
        self, line: str, head: str, control: str, control_head: str, value: str
    ) -> None:
        url = challenge_url(value)
        text = f'{url}\n{line.format(v=value)}'
        plain = f'{url}\n{control.format(v=value)}'

        assert KeyValues().name_kind('DB_PASS') is not None
        assert unmarked_at(text, assigned_at(text, head, value), len(value))
        assert all_marked_at(text, text.index(value), len(value))
        assert marks_at(plain, assigned_at(plain, control_head, value), len(value)) == [(value, 'hex id')]

    def test_a_naming_word_given_to_the_stage_counts_like_a_built_in_one(self) -> None:
        words = NamingWords.builtin().merged(NamingWords(kinds={}, identifiers={'password': ['kennwort']}))
        stage = Allowlist(naming_words=words)
        text = f'{challenge_url(ID40)}\ndb-kennwort: site-challenge={ID40}'
        assigned = assigned_at(text, 'site-challenge=', ID40)

        assert unmarked_at(text, assigned, len(ID40), stage)
        assert all_marked_at(text, text.index(ID40), len(ID40), stage)
        assert marks_at(text, assigned, len(ID40)) == [(ID40, 'hex id')]

    @pytest.mark.parametrize(
        'line',
        ['DB_PASS: b: site-challenge={v}', '{{"DB_PASS": {{"b": "site-challenge={v}"}}}}'],
        ids=['label', 'json object'],
    )
    @VALUES
    def test_a_name_that_names_a_secret_keeps_only_its_own_value(self, line: str, value: str) -> None:
        text = f'{challenge_url(value)}\n{line.format(v=value)}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', value), len(value)) == [(value, 'hex id')]

    @pytest.mark.parametrize(
        'line', ['--from-literal=site-challenge={v}', 'reply=ok&site-challenge={v}'], ids=['option', 'query-like']
    )
    def test_a_value_entropy_reports_keeps_the_id_unmarked(self, line: str) -> None:
        text = f'{challenge_url(ID64)}\n{line.format(v=ID64)}'
        assigned = assigned_at(text, 'site-challenge=', ID64)

        assert any(span.start <= assigned and assigned + len(ID64) <= span.end for span in Entropy().detect(text))
        assert unmarked_at(text, assigned, len(ID64))
        assert all_marked_at(text, text.index(ID64), len(ID64))

    def test_a_token_shape_given_to_the_stage_that_matches_the_id(self) -> None:
        shape = TokenShape(id='acme-challenge', pattern=r'site-challenge=([0-9a-f]{40})', kind='api key', group=1)
        stage = Allowlist(token_shapes=[shape])
        text = f'{challenge_url(ID40)}\nBody: site-challenge={ID40}'
        assigned = assigned_at(text, 'site-challenge=', ID40)

        assert unmarked_at(text, assigned, len(ID40), stage)
        assert all_marked_at(text, text.index(ID40), len(ID40), stage)
        assert marks_at(text, assigned, len(ID40)) == [(ID40, 'hex id')]

    @pytest.mark.parametrize(
        ('line', 'label'),
        [('key: site-challenge={v}', 'key'), ('the password is body: site-challenge={v}', 'body')],
        ids=['naming word as the label', 'naming word before the label'],
    )
    @VALUES
    def test_a_value_keywords_reads_keeps_the_id_unmarked(self, line: str, label: str, value: str) -> None:
        text = f'{challenge_url(value)}\n{line.format(v=value)}'
        assigned = assigned_at(text, 'site-challenge=', value)

        assert KeyValues().name_kind(label) is None
        assert any(span.start <= assigned and assigned + len(value) <= span.end for span in Keywords().detect(text))
        assert unmarked_at(text, assigned, len(value))
        assert all_marked_at(text, text.index(value), len(value))

    def test_only_the_shown_id_is_freed(self) -> None:
        other = hex_value(55, 40)
        text = f'{challenge_url(ID40)}\nBody: "site-challenge={ID40} {other} end"'

        assert marks_at(text, assigned_at(text, 'site-challenge=', ID40), len(ID40)) == [(ID40, 'hex id')]
        assert unmarked_at(text, text.index(other), len(other))
        assert marked(f'see {other} end') == [(other, 'hex id')]

    @pytest.mark.parametrize(
        'line',
        [
            f'Docs: {WITH_A_LINK}site-challenge={{v}}',
            f'Docs: "{WITH_A_URL} site-challenge={{v}}"',
            f'Docs: "see site-challenge={{v}} at {WITH_A_URL}"',
        ],
        ids=['after a link', 'after a url', 'before a url'],
    )
    @VALUES
    def test_a_shown_id_behind_a_url_or_a_link_the_value_opens_with_is_marked(self, line: str, value: str) -> None:
        text = f'{challenge_url(value)}\n{line.format(v=value)}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', value), len(value)) == [(value, 'hex id')]

    @pytest.mark.parametrize(
        ('line', 'opening'),
        [
            (f'Docs: {WITH_A_LINK}site-challenge={{v}}', 'docs/build.md'),
            (f'Docs: "{WITH_A_URL} site-challenge={{v}}"', WITH_A_URL),
        ],
        ids=['after a link', 'after a url'],
    )
    @VALUES
    def test_with_no_copy_the_id_behind_a_url_or_a_link_stays_unmarked(self, line: str, opening: str, value: str) -> None:
        text = line.format(v=value)

        assert unmarked_at(text, assigned_at(text, 'site-challenge=', value), len(value))
        assert all_marked_at(text, text.index(opening), len(opening))

    @pytest.mark.parametrize('value', [ID32, ID64], ids=['32', '64'])
    def test_an_assignment_after_a_label_inside_an_html_comment_stays_unmarked(self, value: str) -> None:
        text = f'{challenge_url(value)}\n<!-- Body: site-challenge={value} -->'

        assert unmarked_at(text, assigned_at(text, 'site-challenge=', value), len(value))
        assert all_marked_at(text, text.index(value), len(value))

    @pytest.mark.parametrize('value', [ID32, ID40, ID64], ids=['32', '40', '64'])
    def test_a_finding_on_the_id_after_a_label_is_cut(self, value: str) -> None:
        text = f'{challenge_url(value)}\n\nResponse body: site-challenge={value}'
        start = assigned_at(text, 'site-challenge=', value)

        assert vetoed(text, start, start + len(value)) == (text, [])
        assert vetoed(text, start - 1, start + len(value)) == (text, [])

    def test_a_finding_on_the_id_in_a_json_field_is_cut(self) -> None:
        text = f'{challenge_url(ID64)}\n{{"status": 200, "body": "site-challenge={ID64}"}}'
        start = assigned_at(text, 'site-challenge=', ID64)

        assert vetoed(text, start, start + len(ID64)) == (text, [])

    def test_a_finding_under_a_name_that_names_a_secret_stands(self) -> None:
        text = f'{challenge_url(ID64)}\nDB_PASS: site-challenge={ID64}'
        start = assigned_at(text, 'site-challenge=', ID64)

        redacted, findings = vetoed(text, start, start + len(ID64))

        assert (start, ID64) in findings
        assert f'site-challenge={ID64}' not in redacted
