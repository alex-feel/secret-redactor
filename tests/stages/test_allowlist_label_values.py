"""Tests of what the allowlist marks in a quoted value right after a label word, such as `login`.

The allowlist keeps unmarked the value `Keywords` reads after a naming word. A quoted value right
after a label word is no such value, so a harmless shape inside it is marked as anywhere else, while
the value the search reads past it stays unmarked.
"""

from tests.stages.allowlist_marks import marked

HEX_ID = '0123456789abcdef' * 2
"""A made-up hex id of 32 digits."""


def test_a_hex_id_right_after_a_label_word_is_marked() -> None:
    assert marked(f'token for login `{HEX_ID}`') == [(HEX_ID, 'hex id')]


def test_the_value_read_past_a_label_value_stays_unmarked() -> None:
    assert marked(f'password for login `svc_north7` is `{HEX_ID}`') == []
