"""Tests of `benchmark.variant`: the like-for-like cases, with reserved hosts and `eyJ` JWT values."""

import re

import pytest

from benchmark import configs
from benchmark import variant
from benchmark.generate import Case
from benchmark.generate import generate

PLAIN_HOST = re.compile(r'example\.(?:com|net|org)')
HOST = re.compile(r'(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9-]+\.)*example\.(?:com|net|org)(?![A-Za-z0-9_-])')
JWT_BODY = 'ab12CD34ef56GH78ij90'


def jwt(third: str) -> str:
    return 'e' + 'y' + third + JWT_BODY + '.e' + 'y' + JWT_BODY + '.' + JWT_BODY


def changed_positions(case: Case, other: Case) -> list[int]:
    return [index for index, (a, b) in enumerate(zip(case.text, other.text, strict=True)) if a != b]


def test_the_variant_keeps_every_length_and_span_and_changes_only_hosts_and_jwt_characters() -> None:
    cases = generate()

    result = variant.like_for_like(cases)

    assert len(result.cases) == len(cases)
    hosts = jwt_values = changed = 0
    for case, new in zip(cases, result.cases, strict=True):
        assert (new.id, new.category, new.language, new.secrets) == (case.id, case.category, case.language, case.secrets)
        assert len(new.text) == len(case.text)
        assert not PLAIN_HOST.search(new.text)
        allowed = {index for match in HOST.finditer(case.text) for index in range(*match.span())}
        hosts += len(HOST.findall(case.text))
        values = {case.text[start:end] for start, end, _ in case.secrets}
        values = {value for value in values if variant.JWT.fullmatch(value) and value[2] != 'J'}
        jwt_values += len(values)
        for value in values:
            at = case.text.find(value)
            while at != -1:
                allowed.add(at + 2)
                at = case.text.find(value, at + 1)
        positions = changed_positions(case, new)
        assert set(positions) <= allowed, case.id
        changed += bool(positions)
    assert hosts > 0
    assert jwt_values > 0
    assert result.counts == {'cases_changed': changed, 'hosts_renamed': hosts, 'values_changed': jwt_values}


def test_a_host_keeps_its_labels_under_a_reserved_name_of_the_same_length() -> None:
    case = Case('h', 'en', 'chat', 'see db.example.com, a.b.example.net and mail@example.org', [])

    (new,) = variant.like_for_like([case]).cases

    assert new.text == 'see db.ex-com.test, a.b.ex-net.test and mail@ex-org.test'


def test_a_jwt_value_gets_j_as_its_third_character_at_every_occurrence() -> None:
    value = jwt('x')
    text = f'token {value} and again {value}'
    first, second = text.index(value), text.rindex(value)
    case = Case('j', 'en', 'chat', text, [(first, first + len(value), 'token'), (second, second + len(value), 'token')])

    result = variant.like_for_like([case])

    (new,) = result.cases
    assert new.text == text.replace(value, jwt('J'))
    assert result.counts == {'cases_changed': 1, 'hosts_renamed': 0, 'values_changed': 1}


def test_a_value_that_already_starts_eyj_is_left_as_it_is() -> None:
    value = jwt('J')
    case = Case('j', 'en', 'chat', f'token {value}', [(6, 6 + len(value), 'token')])

    result = variant.like_for_like([case])

    assert result.cases[0].text == case.text
    assert result.counts == {'cases_changed': 0, 'hosts_renamed': 0, 'values_changed': 0}


def test_a_host_overlapping_a_secret_raises() -> None:
    text = 'password: db.example.com'
    case = Case('o', 'en', 'named-password', text, [(10, len(text), 'password')])

    with pytest.raises(variant.VariantError, match=r'^case o holds a host that overlaps a secret$'):
        variant.like_for_like([case])


def test_a_secret_ending_in_the_labels_a_rename_keeps_raises() -> None:
    text = 'host db.example.com'
    case = Case('k', 'en', 'chat', text, [(5, 7, 'password')])

    with pytest.raises(variant.VariantError, match=r'^case k holds a host that overlaps a secret$'):
        variant.like_for_like([case])


def test_a_jwt_shaped_run_outside_a_secret_raises() -> None:
    case = Case('s', 'en', 'chat', f'token {jwt("x")}', [])

    with pytest.raises(variant.VariantError, match=r'^case s holds a JWT-shaped run outside a secret$'):
        variant.like_for_like([case])


def test_the_rule_stages_find_the_same_spans_after_the_rename() -> None:
    value = 'Qm7vR2' + 'xk9LpW4t'
    texts = [
        f'password for mail-relay-eu-west-01.example.org: {value}',
        f'password for user@mail.example.net: {value}',
        f'the password for the db.example.com box is: {value}',
    ]
    cases = [Case(str(n), 'en', 'chat', text, [(text.index(value), len(text), 'password')]) for n, text in enumerate(texts)]

    renamed = variant.like_for_like(cases).cases

    with configs.open_redactor('rules') as redactor:
        before = [[(f.start, f.end) for f in redactor.redact_with_findings(case.text).findings] for case in cases]
        after = [[(f.start, f.end) for f in redactor.redact_with_findings(case.text).findings] for case in renamed]
        longer = redactor.redact_with_findings(texts[0].replace('example.org', 'example-org.test')).findings
    assert before == after
    assert all(spans == [(case.secrets[0][0], case.secrets[0][1])] for spans, case in zip(before, cases, strict=True))
    assert not longer
