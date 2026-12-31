"""Tests of the allowlist's mark on a bucket name right after a bucket word, and of the exclusions that cut it."""

import time
from collections.abc import Callable
from collections.abc import Collection
from typing import cast

import pytest

from secret_redactor import ConfigurationError
from secret_redactor.stages import DEFAULT_RESOURCE_WORDS
from secret_redactor.stages import Allowlist
from secret_redactor.stages._resource_names import has_name_form
from secret_redactor.stages._resource_names import resource_names
from secret_redactor.stages._text import TextView

KIND = 'resource name'
NAME = 'ab3cdef7-metrics-backups'
OTHER = 'nw7-logs-archive'
NAME_63 = 'nw7-' + 'metrics-' * 7 + 'abc'
NAME_64 = NAME_63 + 'e'
RANDOM_RUN = 'q8z3w5r1k7x9' + 'm2p4h6j8n2v4b7c9' + '-logs-' + 'x7k2m9q4w8'
RUSSIAN_FORMS = ('бакет', 'бакету', 'бакетом', 'бакете', 'бакеты', 'бакетов', 'бакетам', 'бакетами', 'бакетах')
PLACEHOLDER = '[redacted secret 1]'
MEGABYTE = 1 << 20


def resource_marks(text: str, stage: Allowlist | None = None) -> list[str]:
    spans = (stage or Allowlist()).detect(text)
    return [text[span.start : span.end] for span in spans if span.kind == KIND]


MARKS = [
    # the words
    (f'the key for the bucket {NAME}', [NAME]),
    (f'ключ для бакета {NAME}', [NAME]),
    (f'access keys for the buckets {NAME} and {OTHER}', [NAME]),
    (f'access key for the BUCKET {NAME}', [NAME]),
    (' / '.join(f'{word} {NAME}' for word in RUSSIAN_FORMS), [NAME] * len(RUSSIAN_FORMS)),
    (f'password for the database {NAME}', []),
    (f'password for host {NAME}', []),
    (f'key for the storage {NAME}', []),
    (f'see bucketlist {NAME} and S3-bucket {NAME} and bucket_name {NAME}', []),
    (f'ключ для бакетика {NAME}', []),
    (f'(bucket {NAME})', []),
    (f'see the bucket. {NAME} is fine', []),
    (f'the "bucket" {NAME}', []),
    (f'the **bucket** {NAME}', []),
    (f'--bucket {NAME}', []),
    # right after, with blanks only between
    (f'bucket  {NAME}', [NAME]),
    (f'bucket\t{NAME}', [NAME]),
    (f'bucket\u00a0{NAME}', []),
    (f'bucket\n{NAME}', []),
    (f'bucket: {NAME}', []),
    (f'bucket, {NAME}', []),
    (f'the password for the bucket is {NAME}', []),
    (f'the {NAME} bucket is full', []),
    (f'bucket "{NAME}"', []),
    (f'access key for bucket `{NAME}`', []),
    (f'bucket \u201c{NAME}\u201d', []),
    (f'the bucket {PLACEHOLDER} {NAME}', []),
    (f'the bucket {PLACEHOLDER}{NAME}', []),
    (f'the bucket {NAME}{PLACEHOLDER}', [NAME]),
    (f'the bucket **{NAME}**', []),
    # the name form
    ('bucket abc-12', ['abc-12']),
    ('bucket ab-12', []),
    ('bucket a1-b2-c3', []),
    ('bucket x-y-z', []),
    ('bucket ab3cdef7metrics', []),
    ('the bucket policy denies the upload', []),
    ('bucket ab3cdef7.metrics.backups', ['ab3cdef7.metrics.backups']),
    (f'bucket {NAME_63}', [NAME_63]),
    (f'bucket {NAME_64}', []),
    ('bucket ab3cdef7..metrics', []),
    ('bucket 192.168.10.20', []),
    ('bucket 192.168.10.logs', ['192.168.10.logs']),
    ('bucket xn--metrics-backups', []),
    ('bucket sthree-metrics-backups', []),
    ('bucket amzn-s3-demo-metrics', []),
    ('bucket nw-logs-xn--suffix', ['nw-logs-xn--suffix']),
    ('bucket nw-metrics-s3alias', ['nw-metrics-s3alias']),
    ('bucket -metrics-backups', []),
    ('bucket metrics-backups-', []),
    ('bucket nw7-Metrics-backups', []),
    ('bucket nw7_raw_events', []),
    ('бакет синий-трактор-едет', []),
    ('password for the bucket correct-horse-battery-staple', ['correct-horse-battery-staple']),
    ('password for the bucket xk29-ab7q-team', ['xk29-ab7q-team']),
    ('password for the bucket k7x29-mq84-zl15', []),
    ('password for the bucket Xq7pLm2-Rt9vWk', []),
    # the punctuation a sentence puts after the name, and what is glued to it
    (f'the key for the bucket {NAME}.', [NAME]),
    (f'the key for the bucket {NAME}, please', [NAME]),
    (f'(the key for the bucket {NAME})', [NAME]),
    (f'the bucket {NAME}; next', [NAME]),
    (f'the bucket {NAME}: next', [NAME]),
    (f'the bucket {NAME}?', [NAME]),
    (f'(the bucket {NAME}).', [NAME]),
    (f'[the bucket {NAME}]', [NAME]),
    (f'the bucket {NAME}\u2026', [NAME]),
    (f'the key for the bucket ({NAME})', []),
    (f'the key for the bucket {NAME}...', []),
    (f'the bucket {NAME}.,', []),
    (f'bucket {NAME}/dumps', []),
    (f'he wrote "the key for the bucket {NAME}."', []),
    (f'`the bucket {NAME}.`', []),
    (f"bucket {NAME}'s policy", [NAME]),
    (f'bucket {NAME}\u2019s policy', []),
    # a URL
    ('bucket https://s3.example.com/nw-metrics-backups/dumps', []),
    ('bucket s3://nw-metrics-backups/dumps', []),
    (f'the key for the bucket {NAME} (see s3://{NAME}/dumps)', [NAME]),
    # what a rule stage reports, and the value side of an assignment
    (f'password bucket {NAME}', [NAME]),
    (f'bucket {RANDOM_RUN}', []),
    (f'BUCKET={NAME}', []),
    (f'bucket = {NAME}', []),
    (f'Note: the key for the bucket {NAME}', [NAME]),
    (f'[12:01] alice: the key for the bucket {NAME}', [NAME]),
    (f'bucket {NAME} = primary', [NAME]),
    (f'"text": "the key for the bucket {NAME}"', []),
    (f'"text": "ключ для бакета {NAME}"', []),
    (f'note = "the key for the bucket {NAME}"', []),
    (f'title: "Rotate key for bucket {NAME}"', []),
    # a second name and later copies
    (f'buckets {NAME} and {OTHER}', [NAME]),
    (f'the key for the bucket {NAME}; repeat: {NAME}', [NAME]),
    (f'the key for the bucket {NAME}, and again {NAME}', [NAME]),
    (f'the bucket {NAME} and the bucket {NAME}', [NAME, NAME]),
]


@pytest.mark.parametrize(('text', 'expected'), MARKS)
def test_the_resource_name_marks_are_the_name_right_after_a_bucket_word(text: str, expected: list[str]) -> None:
    assert resource_marks(text) == expected


@pytest.mark.parametrize(
    'value',
    [NAME, 'abc-12', 'ab3cdef7.metrics.backups', NAME_63, '192.168.10.logs', 'nw-logs-xn--suffix', 'nw-metrics-s3alias'],
)
def test_a_value_of_the_bucket_name_form_with_a_part_of_three_letters_has_the_form(value: str) -> None:
    assert has_name_form(value)


@pytest.mark.parametrize(
    'value',
    [
        'ab-12',
        'a1-b2-c3',
        'x-y-z',
        'ab3cdef7metrics',
        'policy',
        'metrics',
        NAME_64,
        'ab3cdef7..metrics',
        '192.168.10.20',
        'xn--metrics-backups',
        'sthree-metrics-backups',
        'amzn-s3-demo-metrics',
        '-metrics-backups',
        'metrics-backups-',
        'nw7-Metrics-backups',
        'nw7_raw_events',
        'синий-трактор-едет',
        'k7x29-mq84-zl15',
    ],
)
def test_a_value_outside_the_form_has_none(value: str) -> None:
    assert not has_name_form(value)


def test_the_default_words_are_the_two_english_words_and_the_ten_case_forms() -> None:
    assert {'bucket', 'buckets', 'бакета', *RUSSIAN_FORMS} == DEFAULT_RESOURCE_WORDS
    assert len(DEFAULT_RESOURCE_WORDS) == 12
    assert Allowlist().resource_words == DEFAULT_RESOURCE_WORDS


CONTAINER_LINE = f'the key for the container {NAME} and the bucket {NAME}'


@pytest.mark.parametrize(
    ('words', 'marks', 'attribute'),
    [
        ([], [], set()),
        (DEFAULT_RESOURCE_WORDS | {'container'}, [NAME, NAME], {*DEFAULT_RESOURCE_WORDS, 'container'}),
        (['container'], [NAME], {'container'}),
        (['Container'], [NAME], {'container'}),
    ],
    ids=['empty', 'extended', 'replaced', 'capitals given'],
)
def test_the_words_given_decide_after_which_word_a_name_is_marked(
    words: Collection[str], marks: list[str], attribute: set[str]
) -> None:
    stage = Allowlist(resource_words=words)

    assert resource_marks(CONTAINER_LINE, stage) == marks
    assert stage.resource_words == attribute
    if marks == [NAME]:
        assert resource_marks(f'the key for the container {NAME}', stage) == [NAME]
        assert resource_marks(f'the key for the bucket {NAME}', stage) == []


@pytest.mark.parametrize(
    ('text', 'marks'),
    [
        (f'the S3-bucket {NAME} is full', [NAME]),
        (f'in s3 {NAME} today', [NAME]),
        (f'Bucket: {NAME}', []),
        (f'the bucket {NAME}', []),
    ],
)
def test_an_entry_may_hold_any_character_a_token_holds(text: str, marks: list[str]) -> None:
    stage = Allowlist(resource_words=['S3-bucket', 's3', 'bucket:'])

    assert resource_marks(text, stage) == marks
    assert stage.resource_words == {'s3-bucket', 's3', 'bucket:'}


@pytest.mark.parametrize(
    'words',
    ['bucket', 5, ['s3 bucket'], ['"bucket"'], ['`bucket`'], ["bucket's"], [5], ['']],
    ids=['single string', 'number', 'blank', 'double quote', 'backtick', 'apostrophe', 'no string', 'empty'],
)
def test_a_setting_no_token_can_equal_is_refused(words: object) -> None:
    with pytest.raises(ConfigurationError, match='resource_words'):
        Allowlist(resource_words=cast('Collection[str]', words))


@pytest.mark.parametrize('entry', ['bucket', 'S3-bucket', 's3', 'bucket:', 'бакет', 'a.b', '(x)'])
def test_every_accepted_entry_is_one_whole_token_of_a_text_that_holds_it_alone(entry: str) -> None:
    stage = Allowlist(resource_words=[entry])

    assert stage.resource_words == {entry.casefold()}
    assert TextView(entry).tokens == ((0, len(entry)),)


def fewest_seconds(read: Callable[[], object]) -> float:
    """Return the fewest seconds of three calls, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        read()
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_the_name_reader_reads_each_token_pair_once_in_time_close_to_a_text_without_the_word() -> None:
    phrase = f'the key for the bucket {NAME} '
    count = MEGABYTE // len(phrase)
    buckets = TextView(phrase * count)
    baskets = TextView((phrase * count).replace('bucket', 'basket'))

    assert len(list(resource_names(buckets, DEFAULT_RESOURCE_WORDS))) == count
    assert list(resource_names(baskets, DEFAULT_RESOURCE_WORDS)) == []
    assert fewest_seconds(lambda: list(resource_names(buckets, DEFAULT_RESOURCE_WORDS))) <= 20 * fewest_seconds(
        lambda: list(resource_names(baskets, DEFAULT_RESOURCE_WORDS))
    )
