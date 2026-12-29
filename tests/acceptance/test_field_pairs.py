"""A caller's own pair of field names, added to the naming words, is read by every stage the way the built-in pairs are.

A deployment whose settings are written as `variable` and `default` fields adds `variable = ['default']`
to a `[fields]` table, merges it with the built-in words and passes the result to the rule stages and
to the allowlist. Every value is made up and built at run time.
"""

import random
import string
from pathlib import Path

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import Allowlist
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules

_RNG = random.Random(20261231)
PW = 'Qw7!' + 'mZp4' + '#kTx'
RND = 'aZ3+' + 'kP9/' + 'xQ7m' + 'Wr2L' + 't8Yb' + '5Nc4' + 'Hv6J' + 'd1Fg' + '0Se'
L40 = ''.join(_RNG.choice(string.ascii_letters + string.digits) for _ in range(40))


@pytest.fixture
def words(tmp_path: Path) -> NamingWords:
    path = tmp_path / 'fields.toml'
    path.write_text("[fields]\nvariable = ['default']\n", encoding='utf-8')
    return NamingWords.builtin().merged(NamingWords.from_toml(path))


def marked(allowlist: Allowlist, text: str, kind: str) -> list[str]:
    return [text[span.start : span.end] for span in allowlist.detect(text) if str(span.kind) == kind]


def test_a_password_under_a_secret_first_value_is_replaced_with_the_caller_s_table(words: NamingWords) -> None:
    text = f'- variable: DB_PASSWORD\n  default: {PW}'

    assert Redactor(default_rules(naming_words=words)).redact(text) == text.replace(PW, '[redacted password 1]')
    assert Redactor(default_rules()).redact(text) == text


def test_a_random_value_is_scored_alone_with_the_caller_s_table(words: NamingWords) -> None:
    text = f'variable=BuildId,default={RND}'

    assert Redactor(default_rules(naming_words=words)).redact(text) == 'variable=BuildId,default=[redacted secret 1]'
    assert Redactor(default_rules()).redact(text) == 'variable=[redacted secret 1]'


def test_a_page_cursor_is_left_and_marked_with_the_caller_s_table(words: NamingWords) -> None:
    text = f'- variable: nextToken\n  default: {L40}'

    assert Redactor(default_rules(naming_words=words)).redact(text) == text
    assert marked(Allowlist(naming_words=words), text, 'page cursor') == [L40]
    assert Redactor(default_rules()).redact(text) != text
    assert marked(Allowlist(), text, 'page cursor') == []


def test_a_count_of_model_tokens_is_marked_with_the_caller_s_table(words: NamingWords) -> None:
    text = '- variable: MAX_TOKENS\n  default: 4096'

    assert marked(Allowlist(naming_words=words), text, 'token count') == ['4096']
    assert marked(Allowlist(), text, 'token count') == []


def test_a_setting_name_after_key_is_marked() -> None:
    assert marked(Allowlist(), '<add key="Password1" value="" />', 'setting name') == ['Password1']
