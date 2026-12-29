"""Tests of the classes of `benchmark.comparison`: how a replaced value and an uncovered line are read."""

from collections import Counter

import pytest

from benchmark import comparison
from benchmark import rule_tests
from benchmark.generate import Case
from benchmark.score import Prediction

RUN = 'repetitive or low-entropy value: run'
PATH = 'path or URL: path'
URL = 'URL that carries the credential (webhook URL, URI)'


@pytest.mark.parametrize(
    ('value', 'code'),
    [
        ('""', 'blank'),
        ('${API_TOKEN}', 'reference to a variable or template'),
        ('{{ secrets.deploy }}', 'reference to a variable or template'),
        ('https://example.org/a', 'path or URL'),
        ('/etc/app/conf', PATH),
        ('C:\\Users\\user\\app', PATH),
        ('aaaaaaaaQ1', RUN),
        ('aaaaaaab', 'repetitive or low-entropy value'),
        ('-.-.-.-.-.-.-.ab', 'repetitive or low-entropy value'),
        ('123e4567-e89b-12d3-a456-426614174000', 'UUID'),
        ('9f8e7d6c5b4a3f2e1d0c', 'hex digest or id'),
        ('getToken()', 'code expression'),
        ('build_number', 'word or identifier'),
        ('your_api_key', 'placeholder word'),
        ('token-123', 'placeholder word'),
        ('Zq8vR2m' + 'Xk4LpT9', 'random-looking value'),
        ('p4ss!', 'short value'),
        ('Qwrtz Plmnb Vxck', 'other value'),
    ],
)
def test_a_replaced_value_gets_the_class_of_its_shape(value: str, code: str) -> None:
    assert comparison.classify_value(value) == code


def test_the_run_code_needs_eight_of_one_character_among_the_letters_and_digits() -> None:
    assert comparison.classify_value('x-' + 'b' * 8 + '-1') == RUN
    assert comparison.classify_value('x-' + 'b' * 7 + '-1') == 'repetitive or low-entropy value'


def test_the_path_code_is_a_path_or_url_that_is_not_a_web_address() -> None:
    assert comparison.classify_value('/srv/keys/app') == PATH
    assert comparison.classify_value('http://example.net/srv/keys') == 'path or URL'


def test_a_line_takes_the_class_of_its_value_that_reads_most_like_a_secret() -> None:
    random = 'Zq8vR2m' + 'Xk4LpT9'
    text = f'id: {random} name: build_number'

    assert comparison.classify_line(text, [(4, 4 + len(random)), (len(text) - 12, len(text))], 'a-rule', {}) == (
        'random-looking value'
    )


def test_a_line_holding_both_codes_of_one_class_takes_the_narrower() -> None:
    text = 'one aaaaaaaaaa1 two abababab'
    assert comparison.classify_line(text, [(4, 15), (20, 28)], 'r', {}) == RUN
    text = 'one https://example.org/x/y two /a/b/c'
    assert comparison.classify_line(text, [(4, 27), (32, 38)], 'r', {}) == PATH


def test_a_value_another_rules_test_expects_as_its_secret_decides_the_line() -> None:
    value = 'Zq8vR2m' + 'Xk4LpT9'
    text = f'key "{value}"'
    spans = [(4, len(text))]

    assert comparison.classify_line(text, spans, 'this-rule', {value: {'other-rule'}}) == 'expected secret of another rule'
    assert comparison.classify_line(text, spans, 'this-rule', {value: {'this-rule'}}) == 'random-looking value'


@pytest.mark.parametrize(
    ('text', 'secret', 'rule', 'has_path', 'code'),
    [
        ('see https://u:p@example.org', 'https://u:p@example.org', 'any-rule', False, URL),
        ('hook abc', 'abc', 'chat-webhook-url', False, URL),
        ('curl -u ann:pw', 'ann:pw', 'curl-auth-user', True, 'credential in a curl command'),
        ('key: Wq3r', 'Wq3r', 'config-password', True, 'line from a test that sets a file path'),
        ('a:\n  key: Wq3r', 'Wq3r', 'config-password', False, 'value in a multi-line block (YAML, JSON, XML, config)'),
        ('password = Wq3r', 'Wq3r', 'generic-password', False, 'generic password or key after a naming word'),
        ('t abcd_' + 'x' * 20, 'abcd_' + 'x' * 20, 'sample-token', False, 'provider token with a fixed prefix'),
        ('t Wq3r', 'Wq3r', 'sample-id', False, 'short provider value (under 16 characters)'),
        ('t ' + 'Wq3r' * 5, 'Wq3r' * 5, 'sample-secret', False, 'provider value with no fixed prefix'),
    ],
)
def test_an_uncovered_line_gets_the_class_of_its_context(text: str, secret: str, rule: str, has_path: bool, code: str) -> None:
    assert comparison.classify_context(text, secret, rule, has_path=has_path) == code


def test_each_narrower_code_stands_directly_before_its_class() -> None:
    order = comparison.ORDER
    assert order.index(RUN) + 1 == order.index('repetitive or low-entropy value')
    assert order.index(PATH) + 1 == order.index('path or URL')


def test_the_codes_sum_into_the_seven_classes_of_the_page() -> None:
    codes = [code for code in comparison.ORDER if code != 'blank']
    codes.append('expected secret of another rule')

    sums = comparison.page_classes(codes)

    assert list(comparison.PAGE_CLASSES) == list(sums)
    assert len(sums) == 7
    assert list(sums.values()) == [1, 1, 2, 2, 2, 4, 2]
    assert comparison.page_classes([RUN, 'repetitive or low-entropy value', PATH]) == Counter(
        {
            'Dummy value: one character repeated, few distinct characters or low entropy, often after a provider prefix': 2,
            'Code, identifier, path or URL': 1,
        }
    )
    with pytest.raises(ValueError, match='blank'):
        comparison.page_classes(['blank'])


def test_only_replaced_no_match_lines_and_uncovered_match_lines_get_a_class() -> None:
    owned, component, random = 'Wq3r' + 'Pz8vKm2Lx7', 'Mc4t' + 'Rb9wQe3Ny6', 'Zq8vR2m' + 'Xk4LpT9'
    lines = [
        ('no-match', 'this-rule', f'key "{owned}"', (), (5, 5 + len(owned)), 'x'),
        ('no-match', 'this-rule', f'id: {random}', (), (4, 4 + len(random)), 'x'),
        ('no-match', 'this-rule', 'nothing here', (), None, '-'),
        ('match', 'sample-id', 't Wq3r', ('Wq3r',), None, 'm'),
        ('match', 'other-rule', f'k {owned}', (owned,), (2, 2 + len(owned)), 'f'),
        ('match', 'sample-id', 't Wq3r-made-up', ('Wq3r-made-up',), (2, 6), 'p'),
        ('match-component', 'part-rule', f'c {component}', (component,), None, 'm'),
        ('no-match-component', 'part-rule', f'c {random}', (), (2, 2 + len(random)), 'x'),
        ('no-match', 'this-rule', f'value "{component}"', (), (7, 7 + len(component)), 'x'),
        ('match', 'path-rule', 'key: Wq3r', ('Wq3r',), None, 'm'),
    ]
    cases = tuple(Case(f'rt-{n}', '-', kind, text, []) for n, (kind, _, text, _, _, _) in enumerate(lines, start=1))
    tests = rule_tests.RuleTests(
        cases,
        tuple(rule for _, rule, _, _, _, _ in lines),
        (*(None,) * (len(lines) - 1), 'app.cfg'),
        tuple(expected for _, _, _, expected, _, _ in lines),
        'c' * 40,
        4,
        {},
        0,
    )
    predictions = [Prediction(() if span is None else (span,)) for _, _, _, _, span, _ in lines]

    classes = comparison.line_classes(tests, ''.join(letter for *_, letter in lines), predictions)

    assert classes == [
        'expected secret of another rule',
        'random-looking value',
        None,
        'short provider value (under 16 characters)',
        None,
        None,
        None,
        None,
        'expected secret of another rule',
        'line from a test that sets a file path',
    ]
