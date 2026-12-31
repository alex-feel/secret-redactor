"""Tests of `Redactor.default`, with the newmean-pii package replaced by a double so no model files are needed."""

import random
from collections.abc import Callable
from collections.abc import Collection
from dataclasses import dataclass
from dataclasses import field
from pathlib import Path
from typing import cast

import newmean_pii
import pytest

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import RedactorClosedError
from secret_redactor import Stage
from secret_redactor import Step
from secret_redactor import _redactor
from secret_redactor import default_steps
from secret_redactor.stages import DEFAULT_LINK_PHRASES
from secret_redactor.stages import DEFAULT_RESOURCE_WORDS
from secret_redactor.stages import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages import DEFAULT_URL_TEMPLATE_USERS
from secret_redactor.stages import NamingWords
from secret_redactor.stages import NewmeanStage

FORM = PlaceholderFormat('<<{kind}:{n}>>')
GERMAN = NamingWords(kinds={'password': ['kennwort']}, connectors=['lautet'], identifiers={'password': ['kennwort']})


class VendorRedactor:
    """Stands in for one `newmean_pii.Redactor`, reporting each configured value as a secret."""

    def __init__(self, values: tuple[str, ...]) -> None:
        self.values = values
        self.close_calls = 0

    def detect(self, text: str) -> list[newmean_pii.Span]:
        spans = []
        for value in self.values:
            start = text.find(value)
            if start >= 0:
                spans.append(newmean_pii.Span(start, start + len(value), 'SECRET', 'model'))
        return spans

    def close(self) -> None:
        self.close_calls += 1


@dataclass
class Vendor:
    """Stands in for `newmean_pii.Redactor`, recording the options of every redactor it builds."""

    values: tuple[str, ...] = ()
    options: list[dict[str, object]] = field(default_factory=list[dict[str, object]])
    built: list[VendorRedactor] = field(default_factory=list[VendorRedactor])

    def build(self, size: str, **options: object) -> VendorRedactor:
        assert size == 'large'
        self.options.append(options)
        redactor = VendorRedactor(self.values)
        self.built.append(redactor)
        return redactor


@pytest.fixture
def vendor(monkeypatch: pytest.MonkeyPatch) -> Vendor:
    double = Vendor(values=('x7Kp2qZr',))
    monkeypatch.setattr(newmean_pii, 'Redactor', double.build)
    return double


def test_loads_the_model_from_the_directory_and_redacts_with_the_default_steps(vendor: Vendor, tmp_path: Path) -> None:
    with Redactor.default(tmp_path) as redactor:
        redacted = redactor.redact('send x7Kp2qZr to the desk, DB_PASSWORD=hunter2hunter2')

    assert redacted == 'send [redacted secret 1] to the desk, DB_PASSWORD=[redacted password 1]'
    [options] = vendor.options
    assert options['model_dir'] == tmp_path
    assert options['sensitivity'] == 0.0


def test_the_sensitivity_reaches_the_model(vendor: Vendor, tmp_path: Path) -> None:
    Redactor.default(tmp_path, sensitivity=0.5).close()

    assert [options['sensitivity'] for options in vendor.options] == [0.5]


def test_an_invalid_sensitivity_fails_construction(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        Redactor.default(tmp_path, sensitivity=float('nan'))


def test_closing_the_redactor_closes_the_model_it_built_once(vendor: Vendor, tmp_path: Path) -> None:
    redactor = Redactor.default(tmp_path)
    [model] = vendor.built

    redactor.close()
    redactor.close()

    assert model.close_calls == 1
    with pytest.raises(RedactorClosedError):
        redactor.redact('text')


def test_leaving_the_with_block_closes_the_model(vendor: Vendor, tmp_path: Path) -> None:
    with Redactor.default(tmp_path):
        pass

    assert [model.close_calls for model in vendor.built] == [1]


def test_a_model_passed_to_the_default_steps_stays_open(vendor: Vendor, tmp_path: Path) -> None:
    model = NewmeanStage(tmp_path)

    with Redactor(default_steps(model)) as redactor:
        assert redactor.redact('send x7Kp2qZr now') == 'send [redacted secret 1] now'

    assert [built.close_calls for built in vendor.built] == [0]
    model.close()


@pytest.mark.usefixtures('vendor')
def test_the_placeholder_form_reaches_every_stage(tmp_path: Path) -> None:
    with Redactor.default(tmp_path, placeholder=FORM) as redactor:
        redacted = redactor.redact('send x7Kp2qZr to <<secret:2>> and DB_PASSWORD=hunter2hunter2')

    assert redacted == 'send <<secret:3>> to <<secret:2>> and DB_PASSWORD=<<password:1>>'


def test_naming_words_reach_the_default_steps(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    rng = random.Random(20261210)
    named, value = synth.make_hex(rng, 40), synth.random_string(rng, synth.ALNUM, 16)
    double = Vendor(values=(named,))
    monkeypatch.setattr(newmean_pii, 'Redactor', double.build)
    words = NamingWords.builtin().merged(GERMAN)
    given: list[NamingWords | None] = []

    def recording_steps(
        model: Stage,
        *,
        placeholder: PlaceholderFormat,
        naming_words: NamingWords | None,
        client_ports: Collection[str],
        endpoint_suffixes: Collection[str],
        link_phrases: Collection[str],
        mark_kind_words: Collection[str],
        min_field_name_letters: int,
        password_option_clients: Collection[str],
        url_example_words: Collection[str],
        url_template_passwords: Collection[str],
        url_template_users: Collection[str],
        resource_words: Collection[str],
        keep_prose_findings: bool,
    ) -> list[Step]:
        given.append(naming_words)
        return default_steps(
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

    monkeypatch.setattr(_redactor, 'default_steps', recording_steps)
    with Redactor.default(tmp_path, naming_words=words) as redactor:
        findings = redactor.find(f'das neue Kennwort lautet {named}, DB_KENNWORT={value}')

    assert [(finding.kind, finding.stages) for finding in findings] == [
        (Kind.PASSWORD, ('newmean', 'keywords')),
        (Kind.PASSWORD, ('key-values',)),
    ]
    assert given == [words]
    assert given[0] is words


@pytest.mark.parametrize('ports', ['3306', ['33a6']], ids=['single string', 'letter'])
def test_the_default_redactor_refuses_client_ports_that_are_no_collection_of_digit_strings_before_it_loads_the_model(
    vendor: Vendor, tmp_path: Path, ports: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match='client_ports'):
        Redactor.default(tmp_path, client_ports=ports)

    assert vendor.built == []


@pytest.mark.usefixtures('vendor')
def test_the_default_redactor_leaves_the_client_ports_it_is_given(tmp_path: Path) -> None:
    with Redactor.default(tmp_path, client_ports=['3307']) as redactor:
        assert redactor.redact('mysql -h db -u root -p3307') == 'mysql -h db -u root -p3307'


@pytest.mark.parametrize('words', ['token', 5, ['api-key'], [1]], ids=['single string', 'number', 'dash', 'no string'])
def test_the_default_redactor_refuses_malformed_mark_kind_words_before_it_loads_the_model(
    vendor: Vendor, tmp_path: Path, words: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match='mark_kind_words'):
        Redactor.default(tmp_path, mark_kind_words=words)

    assert vendor.built == []


@pytest.mark.parametrize('value', [0, -1, True, 2.0, '2', None])
def test_the_default_redactor_refuses_a_field_name_letter_count_before_it_builds_the_model(
    vendor: Vendor, tmp_path: Path, value: object
) -> None:
    with pytest.raises(ConfigurationError, match='min_field_name_letters must be an integer of 1 or more'):
        Redactor.default(tmp_path, min_field_name_letters=cast('int', value))

    assert vendor.built == []


@pytest.mark.parametrize(
    'clients',
    ['sqlcmd -P', 5, ['sqlcmd'], ['-P'], [5]],
    ids=['single string', 'number', 'no option', 'no client', 'no string'],
)
def test_the_default_redactor_refuses_malformed_password_option_clients_before_it_builds_the_model(
    vendor: Vendor, tmp_path: Path, clients: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match='password_option_clients'):
        Redactor.default(tmp_path, password_option_clients=clients)

    assert vendor.built == []


@pytest.mark.usefixtures('vendor')
def test_the_default_redactor_reads_the_password_option_clients_it_is_given(tmp_path: Path) -> None:
    value = 'Qz7' + 'mwK2pL'
    with Redactor.default(tmp_path) as redactor:
        assert redactor.redact(f'oc login -u dev -p {value}') == f'oc login -u dev -p {value}'
    with Redactor.default(tmp_path, password_option_clients=['oc login -p']) as redactor:
        assert redactor.redact(f'oc login -u dev -p {value}') == 'oc login -u dev -p [redacted password 1]'
        assert redactor.redact(f'sqlcmd -U sa -P {value}') == f'sqlcmd -U sa -P {value}'


@pytest.mark.parametrize(
    'suffixes',
    ['.rds.amazonaws.com', ['rds.amazonaws.com'], [5]],
    ids=['single string', 'no leading dot', 'no string'],
)
def test_the_default_redactor_refuses_malformed_endpoint_suffixes_before_it_builds_the_model(
    vendor: Vendor, tmp_path: Path, suffixes: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match='endpoint_suffixes'):
        Redactor.default(tmp_path, endpoint_suffixes=suffixes)

    assert vendor.built == []


@pytest.mark.usefixtures('vendor')
def test_the_default_redactor_reads_the_endpoint_suffixes_it_is_given(tmp_path: Path) -> None:
    text = 'connect to prod-orders.cq7v2kx9m4tz.us-east-1.rds.amazonaws.com now'
    with Redactor.default(tmp_path) as redactor:
        assert redactor.redact(text) == text
    with Redactor.default(tmp_path, endpoint_suffixes=[]) as redactor:
        assert redactor.redact(text) == 'connect to [redacted secret 1] now'


URL_EXAMPLE_LISTS: dict[str, Callable[[Path, Collection[str]], Redactor]] = {
    'url_example_words': lambda path, value: Redactor.default(path, url_example_words=value),
    'url_template_users': lambda path, value: Redactor.default(path, url_template_users=value),
    'url_template_passwords': lambda path, value: Redactor.default(path, url_template_passwords=value),
}


@pytest.mark.parametrize('setting', URL_EXAMPLE_LISTS)
@pytest.mark.parametrize(
    'value', ['changeit', [cast(str, 5)], ['change it'], ['p@ss']], ids=['single string', 'no string', 'blank', 'at sign']
)
def test_the_default_redactor_refuses_malformed_url_example_lists_before_it_builds_the_model(
    vendor: Vendor, tmp_path: Path, setting: str, value: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match=setting):
        URL_EXAMPLE_LISTS[setting](tmp_path, value)

    assert vendor.built == []


@pytest.mark.usefixtures('vendor')
def test_the_default_redactor_reads_the_url_example_lists_it_is_given(tmp_path: Path) -> None:
    lines = ['postgres://app:changeit@localhost/app', 'postgres://dbuser:letmein@db.corp.internal/app']
    with Redactor.default(tmp_path) as redactor:
        assert [redactor.redact(line) for line in lines] == [
            'postgres://app:[redacted password 1]@localhost/app',
            'postgres://dbuser:[redacted password 1]@db.corp.internal/app',
        ]
    with Redactor.default(
        tmp_path,
        url_example_words=DEFAULT_URL_EXAMPLE_WORDS | {'changeit'},
        url_template_users=DEFAULT_URL_TEMPLATE_USERS | {'dbuser'},
        url_template_passwords=DEFAULT_URL_TEMPLATE_PASSWORDS | {'letmein'},
    ) as redactor:
        assert [redactor.redact(line) for line in lines] == lines


@pytest.mark.parametrize('words', ['bucket', ['s3 bucket']], ids=['single string', 'blank'])
def test_the_default_redactor_refuses_resource_words_no_token_can_equal_before_it_builds_the_model(
    vendor: Vendor, tmp_path: Path, words: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match='resource_words'):
        Redactor.default(tmp_path, resource_words=words)

    assert vendor.built == []


def test_the_default_redactor_reads_the_resource_words_it_is_given(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    name = 'ab3cdef7-metrics-backups'
    text = f'the key for the bucket {name}'
    double = Vendor(values=(name,))
    monkeypatch.setattr(newmean_pii, 'Redactor', double.build)

    with Redactor.default(tmp_path) as redactor:
        assert redactor.redact(text) == text
    with Redactor.default(tmp_path, resource_words=[]) as redactor:
        assert redactor.redact(text) == 'the key for the bucket [redacted secret 1]'
    with Redactor.default(tmp_path, resource_words=DEFAULT_RESOURCE_WORDS | {'container'}) as redactor:
        assert redactor.redact(f'the key for the container {name}') == f'the key for the container {name}'


@pytest.mark.parametrize('phrases', ['relates to', ['   ']], ids=['single string', 'blanks'])
def test_the_default_redactor_refuses_link_phrases_that_hold_no_phrase_before_it_builds_the_model(
    vendor: Vendor, tmp_path: Path, phrases: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match='link_phrases'):
        Redactor.default(tmp_path, link_phrases=phrases)

    assert vendor.built == []


def test_the_default_redactor_reads_the_link_phrases_it_is_given(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    key = 'cBilling-37'
    text = f'relates to {key}'
    double = Vendor(values=(key,))
    monkeypatch.setattr(newmean_pii, 'Redactor', double.build)

    with Redactor.default(tmp_path) as redactor:
        assert redactor.redact(text) == text
    with Redactor.default(tmp_path, link_phrases=[]) as redactor:
        assert redactor.redact(text) == 'relates to [redacted secret 1]'
    with Redactor.default(tmp_path, link_phrases=DEFAULT_LINK_PHRASES | {'fixes'}) as redactor:
        assert redactor.redact(f'fixes {key}') == f'fixes {key}'


def test_the_default_redactor_keeps_the_model_s_findings_of_ordinary_words_when_it_is_told(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    words = 'purple tiger eats cold soup'
    text = f'I set the router to {words} so you can join'
    double = Vendor(values=(words,))
    monkeypatch.setattr(newmean_pii, 'Redactor', double.build)

    with Redactor.default(tmp_path) as redactor:
        assert redactor.redact(text) == text
    with Redactor.default(tmp_path, keep_prose_findings=True) as redactor:
        assert redactor.redact(text) == 'I set the router to [redacted secret 1] so you can join'


@pytest.mark.usefixtures('vendor')
def test_the_default_redactor_leaves_the_marks_of_the_mark_kind_words_it_is_given(tmp_path: Path) -> None:
    with Redactor.default(tmp_path, mark_kind_words=['mytool']) as redactor:
        assert redactor.redact('PASSWORD=[REDACTED:mytool]') == 'PASSWORD=[REDACTED:mytool]'
        assert redactor.redact('PASSWORD=[REDACTED:password]') == 'PASSWORD=[redacted password 1]'


@pytest.mark.usefixtures('vendor')
def test_the_default_redactor_cuts_fields_by_the_letter_count_it_is_given(tmp_path: Path) -> None:
    value = synth.random_string(random.Random(20261226), synth.ALNUM, 16) + 'K7'
    text = f'username=bob&token={value}&sc=read'

    with Redactor.default(tmp_path) as redactor:
        assert redactor.redact(text) == 'username=bob&token=[redacted token 1]&sc=read'
    with Redactor.default(tmp_path, min_field_name_letters=3) as redactor:
        assert redactor.redact(text) == 'username=bob&token=[redacted token 1]'


@pytest.mark.usefixtures('vendor')
def test_without_naming_words_the_default_redactor_reads_only_the_built_in_words(tmp_path: Path) -> None:
    value = synth.random_string(random.Random(20261210), synth.ALNUM, 16)
    text = f'das neue Kennwort lautet {value}, DB_KENNWORT={value}'

    with Redactor.default(tmp_path) as redactor:
        assert redactor.redact(text) == text
