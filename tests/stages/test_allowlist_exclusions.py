"""Tests of what the allowlist never marks: the values the rule stages report."""

import random

import pytest

from benchmark import synth
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.stages import russian
from tests.stages.allowlist_marks import SHAPES
from tests.stages.allowlist_marks import WORD_LIKE_PLACEHOLDER
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters
from tests.stages.allowlist_marks import token
from tests.stages.allowlist_marks import unmarked_runs

ASSIGNMENT_FRAMES = ('(set {}). next', 'set {}). next', '(in {}.) next')
"""Sentences that put a closer and a sentence mark, in either order, after an assignment."""


def commit_link(seed: int) -> str:
    """Return a Markdown link whose label is a commit id and whose target is that commit's page."""
    commit = hex_value(seed)
    return f'[{commit}](https://git.example.com/team/app/commit/{commit})'


class TestExclusions:
    @pytest.mark.parametrize(
        'template',
        [
            'Token for the staging build: `{value}`',
            'api key {value}',
            'the password is {value}',
            f'{russian.TOKEN.capitalize()} для стенда: `{{value}}`',
            f'Сервисный {russian.KEY} — {{value}}',
            'creds admin:{value}',
        ],
    )
    def test_a_value_after_a_naming_word_is_never_marked(self, template: str) -> None:
        value = hex_value(14)
        text = template.format(value=value)

        assert Keywords().detect(text)
        assert not any(value in marked_value or marked_value in value for marked_value, _ in marked(text))

    @pytest.mark.parametrize(
        'template',
        [
            'NAME_KEY={value}',
            'export T={value}',
            '"build": "{value}"',
            "'build': '{value}'",
            'build_ref: {value}',
            'build := {value}',
            'Commit: {value}',
            'a=b={value}',
            'build = {value}',
            'build\t=\t{value}',
        ],
    )
    def test_the_value_of_any_assignment_is_never_marked(self, template: str) -> None:
        value = hex_value(15)

        assert marked(template.format(value=value)) == []

    def test_a_hex_id_after_a_blank_on_one_side_of_the_equals_sign_is_marked(self) -> None:
        value = hex_value(15)

        assert marked(f'build= {value}') == [(value, 'hex id')]

    @pytest.mark.parametrize(
        'template',
        [
            'NAME={value}',
            'NAME = {value}',
            'build_ref: {value}',
            '"commit": "{value}"',
            'export T={value}',
            *(frame.format('COMMIT={value}') for frame in ASSIGNMENT_FRAMES),
        ],
    )
    def test_a_bare_hex_id_or_uuid_assigned_to_a_plain_name_and_shown_nowhere_else_stays_unmarked(self, template: str) -> None:
        rng = random.Random(32)
        for value in (synth.make_hex(rng, 32), '-'.join(synth.make_hex(rng, length) for length in (8, 4, 4, 4, 12))):
            assert marked(template.format(value=value)) == [], value

    @pytest.mark.parametrize(
        'value',
        [
            'registry.example.com/team/app@sha256:{hex64}',
            'app@sha256:{hex64}',
            'sha256:{hex64}',
            'sha1:{hex40}',
            'sha512:{hex64}{hex64}',
        ],
    )
    @pytest.mark.parametrize(
        'template',
        [
            'image: {value}',
            'IMAGE={value}',
            'image = {value}',
            '"digest": "{value}"',
            *(frame.format('IMAGE_DIGEST={value}') for frame in ASSIGNMENT_FRAMES),
        ],
    )
    def test_a_prefixed_digest_assigned_to_a_plain_name_is_marked(self, template: str, value: str) -> None:
        rng = random.Random(33)
        digest = value.format(hex64=synth.make_hex(rng, 64), hex40=synth.make_hex(rng, 40))
        text = template.format(value=digest)
        start = text.index(digest)

        assert {kind for _, kind in marked(text)} == {'digest'}
        assert set(range(start, start + len(digest))) <= marked_characters(text)

    @pytest.mark.parametrize('name', ['DB_TOKEN', 'api_key', 'Password', 'SECRET'])
    def test_a_value_assigned_to_a_name_that_names_a_secret_is_never_marked(self, name: str) -> None:
        rng = random.Random(34)
        digest = f'sha256:{synth.make_hex(rng, 64)}'
        url = f'https://example.com/files/{synth.random_string(rng, synth.ALNUM, 64)}'

        framed = tuple(frame.format(f'{name}={digest}') for frame in ASSIGNMENT_FRAMES)
        plain = (f'{name}={digest}', f'{name}: {digest}', f'{name} = {digest}', f'{name}={url}', f'{name}: {url}')
        for text in (*plain, *framed):
            value = digest if digest in text else url
            start = text.index(value)

            assert marked_characters(text).isdisjoint(range(start, start + len(value))), text

    def test_a_url_assigned_to_a_plain_name_is_judged_part_by_part(self) -> None:
        rng = random.Random(35)
        segment = synth.random_string(rng, synth.ALNUM, 64)
        url = f'https://example.com/files/{segment}'

        assert TokenShapes().detect(segment) == []
        assert marked(f'Docs: {url}') == [(url, 'url part')]
        assert marked(f'DOCS_URL={url}') == [(url, 'url part')]

    def test_the_credentials_of_a_url_assigned_to_a_plain_name_are_never_marked(self) -> None:
        rng = random.Random(36)
        password = synth.make_password(rng, 20)
        placed = synth.make_credential_url(rng, password)
        query = synth.make_query_url(rng, 'token', hex_value(37, 32))
        key = hex_value(38, 64)
        endpoint = f'Endpoint=sb://ns.example.net/;SharedAccessKeyName=root;SharedAccessKey={key}'

        assert unmarked_runs(f'DATABASE={placed.text}') == ['DATABASE=', placed.text[placed.start : placed.end]]
        assert unmarked_runs(f'CALLBACK={query.text}') == ['CALLBACK=', query.text[query.start : query.end]]
        assert ('sb://ns.example.net/', 'url part') in marked(endpoint)
        assert marked_characters(endpoint).isdisjoint(range(endpoint.index(key), len(endpoint)))

    @pytest.mark.parametrize('frame', ['Built from: {}', 'Built from: {}.', 'Commit: {}', 'NOTE = {}', 'Built from: {}tail'])
    def test_a_link_assigned_to_a_plain_name_is_judged_as_the_link_standing_alone(self, frame: str) -> None:
        link = commit_link(80)
        alone = marked(link)

        assert {kind for _, kind in alone} == {'hex id', 'url part'}
        assert marked(frame.format(link)) == alone

    def test_a_link_whose_label_holds_brackets_is_judged_as_the_link_standing_alone(self) -> None:
        commit = hex_value(87)
        link = f'[[{commit}]](https://git.example.com/team/app/commit/{commit})'
        alone = marked(link)

        assert [kind for _, kind in alone] == ['url part']
        assert marked(f'Built from: {link}') == alone

    def test_a_link_glued_to_the_equals_sign_keeps_its_label_in_the_name_token(self) -> None:
        link = commit_link(88)
        target = link[link.index('(') + 1 : -1]

        assert marked(f'NOTE={link}') == [(target, 'url part')]

    def test_a_relative_link_target_under_a_plain_name_is_marked(self) -> None:
        assert marked('Note: [setup](docs/setup.md)') == [('docs/setup.md', 'link target')]

    def test_a_second_link_glued_to_the_first_in_an_assigned_value_is_never_marked(self) -> None:
        link = commit_link(81)
        second = f'[{hex_value(82)}](https://example.com/files/{synth.random_string(random.Random(83), synth.ALNUM, 24)})'

        assert marked(second)
        assert marked(f'Built from: {link}{second}') == marked(link)

    def test_a_link_with_credentials_assigned_to_a_plain_name_keeps_its_password_unmarked(self) -> None:
        password = synth.make_password(random.Random(84), 20, alphabet=synth.ALNUM)
        link = f'[mirror](https://deploy:{password}@git.example.com/team/app.git)'
        text = f'Mirror: {link}'
        start = text.index(password)
        user = link.index('deploy')

        assert set(range(user, user + len('deploy'))) <= marked_characters(link)
        assert marked(text) == marked(link)
        assert marked_characters(text).isdisjoint(range(start, start + len(password)))

    @pytest.mark.parametrize('assignment', ['token: {}', 'password: {}', 'secret: {}', 'api_key: {}', 'API_KEY={}'])
    def test_a_link_assigned_to_a_name_that_names_a_secret_is_never_marked(self, assignment: str) -> None:
        short = '[x](k9)'

        assert marked(short) == [('k9', 'link target')]
        assert Keywords().detect(assignment.format(short)) == []
        for link in (commit_link(85), short):
            assert marked(assignment.format(link)) == [], link

    @pytest.mark.parametrize(
        'value',
        [
            '[{commit}]',
            '[{commit}](https://git.example.com/team/app/commit/{commit}',
            'x[{commit}](https://git.example.com/team/app/commit/{commit})',
            '[{commit}](https://git.example.com/team/app/commit/{commit} "Commit")',
        ],
    )
    def test_a_value_under_a_plain_name_that_opens_with_no_whole_link_is_never_marked(self, value: str) -> None:
        assert marked('Built from: ' + value.format(commit=hex_value(86))) == []

    def test_a_digest_after_a_naming_word_is_never_marked(self) -> None:
        rng = random.Random(39)
        digest = f'sha256:{synth.make_hex(rng, 64)}'

        assert Keywords().detect(f'Key: {digest}')
        assert marked(f'Key: {digest}') == []

    def test_a_db_password_assigned_a_url_leaves_the_whole_value_unmarked(self) -> None:
        url = f'https://example.com/reset/{synth.random_string(random.Random(40), synth.ALNUM, 40)}'

        assert marked(f'DB_PASSWORD={url}') == []

    @pytest.mark.parametrize(
        'template',
        [
            'postgres://app:{value}@db.example.com/main',
            'Server=db.example.com;Password={value};',
            'host=db.example.com password={value}',
            'curl -u admin:{value} https://example.com',
            'Authorization: Bearer {value}',
            '-H "Private-Token: {value}"',
        ],
    )
    def test_a_credential_position_that_stands_in_for_nothing_is_never_marked(self, template: str) -> None:
        value = hex_value(16)
        text = template.format(value=value)
        start = text.index(value)

        assert marked_characters(text).isdisjoint(range(start, start + len(value)))

    def test_a_token_shape_match_is_never_marked(self) -> None:
        value = token('slack-app-token', 17)

        assert marked(f'`{value}`') == []
        assert unmarked_runs(f'https://example.com/a/{value}') == [value]

    @pytest.mark.parametrize(
        'template',
        [
            'https://example.com/a/{value}[redacted token 1]',
            'https://example.com/a/[redacted token 1]{value}',
            'https://example.com/a/{value};Data [redacted token 1]',
            'https://example.com/a/{value};Initial Catalog [redacted token 1]=x',
        ],
    )
    @pytest.mark.parametrize('shape_id', ['github-pat', 'slack-bot-token', 'stripe-access-token', 'npm-access-token'])
    def test_a_token_shape_match_in_a_closed_token_is_never_marked(self, template: str, shape_id: str) -> None:
        value = token(shape_id, 31)
        text = template.format(value=value)
        start = text.index(value)

        assert TokenShapes().detect(text) == []
        assert marked_characters(text).isdisjoint(range(start, start + len(value))), text

    def test_a_credential_position_anchored_in_a_cut_token_stays_excluded(self) -> None:
        value = hex_value(18)
        text = f'[redacted token 1]Authorization: Bearer {value}'
        start = text.index(value)

        assert AuthHeaders().detect(text) == []
        assert UrlCredentials().detect(text) == []
        assert marked_characters(text).isdisjoint(range(start, start + len(value)))

    def test_a_naming_word_glued_to_a_placeholder_still_excludes_its_value(self) -> None:
        value = hex_value(19)
        text = f'[redacted token 1]token `{value}`'

        assert Keywords().detect(text) == []
        assert marked(text) == [('[redacted token 1]', 'placeholder')]

    @pytest.mark.parametrize(
        'template',
        ['the password is [redacted token 1]{value}', 'DB_PASSWORD=[redacted token 1]{value}'],
    )
    def test_a_hex_id_glued_behind_the_placeholder_in_the_value_slot_is_marked(self, template: str) -> None:
        value = hex_value(41)
        text = template.format(value=value)

        assert (value, 'hex id') in marked(text)

    def test_a_naming_word_inside_a_placeholder_anchors_nothing(self) -> None:
        value = hex_value(30)
        text = f'[redacted password 1] `{value}`'

        assert (value, 'hex id') in marked(text)

    @pytest.mark.parametrize(
        'template',
        [
            'the password is {value}[redacted token 1]',
            'password: {value}[redacted token 1] rotated',
            'api key {value}[redacted token 1]',
            'creds admin:{value}[redacted token 1]',
            'the password is {value};Data [redacted token 1]=x',
            'password: {value};Initial Catalog [redacted token 1]',
            'api key {value};User [redacted token 1] ID=app',
        ],
    )
    @pytest.mark.parametrize('seed', range(6))
    def test_a_value_after_a_naming_word_in_a_closed_token_is_never_marked(self, template: str, seed: int) -> None:
        rng = random.Random(seed)
        values = (
            synth.make_hex(rng, rng.choice([32, 40, 64])),
            '-'.join(synth.make_hex(rng, length) for length in (8, 4, 4, 4, 12)),
            synth.make_password(rng, 20, alphabet=synth.ALNUM + '!#$%*+=^~'),
        )
        for value in values:
            text = template.format(value=value)
            start = text.index(value)

            assert Keywords().detect(text) == []
            assert marked_characters(text).isdisjoint(range(start, start + len(value))), text

    @pytest.mark.parametrize(
        'template',
        [
            '[note]: {value}',
            '[1]: {value}',
            '   [setup guide]:\t{value} "The setup guide"',
            '[redacted password 1]: {value}',
            'See the links below.\r\n[note]: {value}\r\n',
        ],
    )
    @pytest.mark.parametrize('mark', ['.', '/', '#'])
    def test_a_reference_definition_target_the_entropy_rule_reports_is_never_marked(self, template: str, mark: str) -> None:
        rng = random.Random(42)
        value = synth.random_string(rng, synth.ALNUM, 20) + mark + synth.random_string(rng, synth.ALNUM, 20)
        text = template.format(value=value)
        start = text.index(value)

        assert [(span.start, span.end) for span in Entropy().detect(text)] == [(start, start + len(value))]
        assert marked_characters(text).isdisjoint(range(start, start + len(value)))

    def test_a_reference_definition_target_the_entropy_rule_leaves_alone_is_still_marked(self) -> None:
        path = 'docs/guides/getting-started/installation-on-windows.md'
        text = f'[guide]: {path}'

        assert len(path) >= Entropy().min_length
        assert Entropy().detect(text) == []
        assert marked(text) == [(path, 'link target')]

    def test_only_the_mark_after_a_reference_definition_target_the_entropy_rule_reports_stays_marked(self) -> None:
        rng = random.Random(43)
        value = f'{synth.random_string(rng, synth.ALNUM, 20)}/{synth.random_string(rng, synth.ALNUM, 20)}'

        assert marked(f'[note]: {value}.') == [('.', 'link target')]

    def test_a_header_name_the_entropy_rule_reports_is_never_marked(self) -> None:
        name = f'X-{synth.random_string(random.Random(44), synth.ALNUM, 40)}'
        text = f'send `{name}` with it'

        assert [text[span.start : span.end] for span in Entropy().detect(text)] == [name]
        assert marked(text) == []
        assert marked('send `X-Request-Id` with it') == [('X-Request-Id', 'header name')]

    def test_a_hex_id_in_braces_is_marked_unless_the_entropy_rule_reports_it(self) -> None:
        texts = [f'commit {{{hex_value(seed, 32)}}} landed' for seed in range(200)]
        reported = [text for text in texts if Entropy().detect(text)]

        assert 0 < len(reported) < len(texts)
        for text in texts:
            hex_id = set(range(text.index('{') + 1, text.index('}')))

            assert marked_characters(text) == (set() if text in reported else hex_id), text

    def test_a_target_of_the_shortest_length_the_entropy_rule_scores_is_never_marked(self) -> None:
        stage = Entropy()
        rng = random.Random(45)
        value = f'{synth.random_string(rng, synth.ALNUM, 15)}/{synth.random_string(rng, synth.ALNUM, stage.min_length - 16)}'
        text = f'[note]: {value}'

        assert len(value) == stage.min_length
        assert [(span.start, span.end) for span in stage.detect(text)] == [(text.index(value), len(text))]
        assert marked(text) == []
        assert marked(text[:-1]) == [(value[:-1], 'link target')]

    def test_the_entropy_rule_reads_the_placeholder_form_of_the_allowlist(self) -> None:
        rng = random.Random(46)
        value = f'{synth.random_string(rng, synth.ALNUM, 20)}/{synth.random_string(rng, synth.ALNUM, 20)}'
        text = f'[note]: {value}RedactedtokenNo1x'
        start = text.index(value)

        assert Entropy().detect(text)
        assert marked(text) == []
        assert Entropy(placeholder=WORD_LIKE_PLACEHOLDER).detect(text) == []
        assert set(range(start, len(text))) <= marked_characters(text, Allowlist(placeholder=WORD_LIKE_PLACEHOLDER))

    def test_the_entropy_rule_reads_the_naming_words_of_the_allowlist(self) -> None:
        words = NamingWords.builtin().merged(
            NamingWords(kinds={'password': ['kennwort']}, identifiers={'password': ['kennwort']})
        )
        rng = random.Random(47)
        value = f'{synth.random_string(rng, synth.ALNUM, 10)}/{synth.random_string(rng, synth.ALNUM, 10)}'
        name = 'DB_KENNWORT='
        text = f'[note]: {name}{value}'

        assert [text[span.start : span.end] for span in Entropy().detect(text)] == [name + value]
        assert [text[span.start : span.end] for span in Entropy(naming_words=words).detect(text)] == [value]
        assert marked(text) == []
        assert marked(text, Allowlist(naming_words=words)) == [(name, 'link target')]

    def test_custom_naming_words_are_excluded_too(self) -> None:
        words = NamingWords.builtin().merged(
            NamingWords(kinds={'password': ['kennwort']}, identifiers={'password': ['kennwort']})
        )
        custom = Allowlist(naming_words=words)
        value = hex_value(20)
        prose = f'Kennwort `{value}`'
        query = f'https://example.com/login?kennwort={value}'

        assert (value, 'hex id') in marked(prose)
        assert marked(prose, custom) == []
        assert unmarked_runs(query) == []
        assert unmarked_runs(query, custom) == [value]

    def test_the_credential_positions_read_the_client_ports_of_the_allowlist(self) -> None:
        digits = '1' * 16
        text = f"mysql -p'{digits}'"

        assert marked(text) == []
        assert marked(text, Allowlist(client_ports=[digits])) == [(digits, 'filler')]

    def test_the_credential_positions_read_the_password_option_clients_of_the_allowlist(self) -> None:
        digits = '1' * 16
        text = f'sqlcmd -U sa -P {digits}'

        assert marked(text) == []
        assert marked(text, Allowlist(password_option_clients=[])) == [(digits, 'filler')]

    def test_the_raw_view_reads_the_password_option_clients_of_the_allowlist(self) -> None:
        text = 'redis-cli -a redis://app:[redacted password 1]@cache.example.com/0'

        own = marked(text)
        empty = marked(text, Allowlist(password_option_clients=[]))

        assert ('[redacted password 1]', 'placeholder') in own
        assert ('redis://app:', 'url part') not in own
        assert ('redis://app:', 'url part') in empty
        assert ('@cache.example.com/0', 'url part') in empty


def test_nothing_any_built_in_rule_reports_is_marked() -> None:
    rng = random.Random(21)
    pieces = [
        f'Token for X: `{synth.make_hex(rng, 40)}`',
        synth.make_credential_url(rng, synth.make_password(rng, 16)).text,
        synth.make_query_url(rng, 'token', synth.make_hex(rng, 32)).text,
        f'Server=db.example.com;Password={synth.make_hex(rng, 32)};',
        f'curl -u admin:{synth.make_hex(rng, 32)} https://example.com',
        f'Authorization: Bearer {synth.make_hex(rng, 64)}',
        f'API_KEY={synth.make_hex(rng, 32)}',
        f'https://api.example.org/bot{synth.make_token(SHAPES["telegram-bot-token"], rng)}/getMe',
        synth.make_pem_block(rng, size=48),
        synth.make_token(SHAPES['github-pat'], rng),
        synth.make_password(rng, 40),
    ]
    text = '\n'.join(pieces)
    reported = {offset for stage in default_rules() for span in stage.detect(text) for offset in range(span.start, span.end)}

    assert len(reported) > 300
    assert marked_characters(text).isdisjoint(reported)
