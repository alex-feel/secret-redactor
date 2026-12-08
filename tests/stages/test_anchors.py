"""Tests of the rule that nothing anchors in a token a placeholder cuts."""

from secret_redactor.stages._anchors import in_cut_token
from secret_redactor.stages._text import TextView


def test_an_offset_in_a_token_bordering_a_placeholder_is_in_a_cut_token() -> None:
    text = 'ab [redacted token 1]cd ef[redacted token 2] gh'
    view = TextView(text)

    assert in_cut_token(view, text.index('cd'))
    assert in_cut_token(view, text.index('ef'))
    assert not in_cut_token(view, text.index('ab'))
    assert not in_cut_token(view, text.index('gh'))


def test_an_offset_outside_every_token_is_in_no_cut_token() -> None:
    text = '  ab[redacted token 1]  cd'
    view = TextView(text)

    assert in_cut_token(view, text.index('ab'))
    assert not in_cut_token(view, 0)
    assert not in_cut_token(view, text.index(']') + 2)
    assert not in_cut_token(view, text.index('cd'))


def test_an_offset_right_after_a_placeholder_counts_as_cut() -> None:
    text = '[redacted token 1]"name" "[redacted token 2]'
    view = TextView(text)

    assert in_cut_token(view, text.index('"'))
    assert not in_cut_token(view, text.index('name'))
    assert not in_cut_token(view, text.index(' "'))
