"""Tests of a value assigned to a public-key name as one run of base64 characters, and of the bounds of that reading.

Under a setting name whose last components are `public key`, a value that is one run of the characters
of the two base64 alphabets and the pad is a plain value: the rule stages leave it and the allowlist
marks it `public key`. Every value is made up and drawn at run time.
"""

import functools
import gc
import random
import string
import time
from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules
from secret_redactor.stages.entropy import Entropy
from tests.helpers import FakeStage

ROOT = Path(__file__).resolve().parents[2]
ENGLISH_WORDS = ROOT / 'src' / 'secret_redactor' / 'data' / 'naming_words' / 'en.toml'

_RNG = random.Random(20261229)
ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + '+/'
B64URL = ALNUM + '-_'


def draw(alphabet: str, length: int) -> str:
    return ''.join(_RNG.choice(alphabet) for _ in range(length))


B44 = draw(ALNUM, 34) + '+u/Lq8Rw4='
"""43 base64 characters and one `=`, the shape of a peer key in a WireGuard configuration."""
B44B = draw(ALNUM, 34) + '/k+Wp3Zs7='
B392 = draw(B64, 390) + '=='
U87 = draw(B64URL, 84) + '-_A'
L34 = draw(ALNUM, 34)
L20, L21, L24 = L34[:20], L34[:21], L34[:24]
L8 = draw(ALNUM, 8)
R32 = draw(ALNUM, 32)
H64 = draw('0123456789abcdef', 64)
H130 = '04' + draw('0123456789abcdef', 128)
HEX16 = draw('0123456789abcdef', 16)
UUID = '-'.join(draw('0123456789abcdef', length) for length in (8, 4, 4, 4, 12))
AGE = 'age1' + draw('qpzry9x8gf2tvdw0s3jn54khce6mua7l', 58)
MIXED = f'{L20}+{L20[:10]}_{L20[10:]}'
DOTTED = draw(ALNUM, 20) + '.' + draw(ALNUM, 20)
TILDE = draw(ALNUM, 20) + '~' + draw(ALNUM, 20)
B64_LINE, B64_LINE2 = draw(B64, 64), draw(B64, 64)
PK = 'pk' + '_live_' + draw(ALNUM, 24)
SK = 'sk' + '_live_' + draw(ALNUM, 24)
GH = 'gh' + 'p_' + draw(ALNUM, 36)
BLOB = 'AAAAC3NzaC1lZDI1NTE5AAAAI' + draw(ALNUM, 43)
SECRET = '[redacted secret 1]'

LEFT_MARKED = [
    (f'PublicKey = {B44}', B44), (f'public_key: {B44}', B44), (f'"publicKey": "{B44}",', B44),
    (f'PUBLIC_KEY={B392}', B392), (f'public_key = "{B44}" # peer', B44), (f'server_public_key = {B44}', B44),
    (f'AUTH_PUBLIC_KEY={B44}', B44), (f'TOKEN_PUBLIC_KEY={L20}', L20), (f'export JWT_AUTH_PUBLIC_KEY="{B44}"', B44),
    (f'VAPID_PUBLIC_KEY={U87}', U87), (f'--public-key={B44}', B44), (f'public-key: {B44}', B44),
    (f'PublicKey = {B44} extra', B44), (f'public_key: {L34}', L34), (f'Server=db.example.com;PublicKey={L34}', L34),
    (f'tool --from-literal=public_key={L34}', L34), (f'<add key="PublicKey" value="{L34}" />', L34),
    (f'public_key: {B44}.', B44), (f"{{'publicKey': '{B44}'}}", B44), (f'public_key: {MIXED}', MIXED),
    (f'public_key: {H130}', H130), (f'STRIPE_PUBLIC_KEY={PK}', PK),
    (f'{{"publicKey":"{B44}"}}', B44), (f'"public_key":"{B44}",', B44), (f'"public_key" : "{B44}"', B44),
    (f"PUBLIC_KEY='{B44}'", B44), (f'$publicKey = "{B44}"', B44), (f'publicKey := "{B44}"', B44),
    (f"const publicKey = '{B44}';", B44), (f'public_key = {B44};', B44), (f'public_key: {B44},', B44),
    (f'(public_key={B44})', B44), (f'[public_key={B44}]', B44), (f'- PUBLIC_KEY={B44}', B44),
    (f'docker run -e PUBLIC_KEY={B44} app', B44), (f'public_key: `{B44}`', B44),
    (f'verify(public_key="{B44}")', B44), (f'public_key: {AGE}', AGE),
    (f'GET /api/items?public_key={L34}', L34), (f'GET /api/items?x=1&public_key={L34}', L34),
    (f'auth-public-key: {B44}', B44), (f'--auth-public-key={B44}', B44), (f'-Dauth.public.key={B44}', B44),
    (f'public.key={B44}', B44), (f'PUBLIC-KEY: {B44}', B44), (f'my-public-key: {B44}', B44),
    (f'user=bob&public_key={L34}', L34), (f'[Peer]\nPublicKey = {B44}\nAllowedIPs = 10.0.0.2/32', B44),
    (f'publicKey: 0x{H130}', f'0x{H130}'), (f'public_key: {H64}', H64), (f'publicKey: {UUID}', UUID),
    (f'public_key: {L8}', L8), ('public_key: null', 'null'), ('public_key: -----BEGIN PUBLIC KEY-----', '-----BEGIN'),
]  # fmt: skip
"""Each line the rule stages leave as written, with the value the allowlist marks `public key`."""

WITH_MODEL = [line for line, _ in LEFT_MARKED[22:40]] + [LEFT_MARKED[47][0]]
"""The lines a stand-in model step that reports the value leaves as written behind the allowlist's veto."""

BESIDE_ANOTHER = [
    (f'PublicKey = {B44}\nPrivateKey = {B44B}', 'secret'), (f'PublicKey = {B44}\nPresharedKey = {B44B}', 'secret'),
    (f'public_key={B44} private_key={B44B}', 'secret'), (f'public_key: {B44}\n{B44B}', 'secret'),
]  # fmt: skip
"""Lines whose public key is left and marked while the second value is replaced."""

SHARED_COMPONENT = [f'GET items?public_key={U87}', f'client.verify(public_key={L34})', f'run --set config=publicKey={B44} now']
"""Lines whose value shares its token component with its name: left by the rule stages, and unmarked."""

URLS = [
    (f'https://example.com/cb?public_key={L34}', L34), (f'https://example.com/cb?public_key={U87}', U87),
    (f'https://example.com/cb#public_key={L34}', L34), (f'https://example.com/cb?x=1&public_key={L34}&y=2', L34),
]  # fmt: skip

REPLACED = [
    (f'public_key = "{B44} {L20}"', {'secret'}, f'public_key = "{SECRET} {L20}"'),
    (f'public_key: {DOTTED}', {'secret'}, f'public_key: {SECRET}'),
    (f'public_key: {TILDE}', {'secret'}, f'public_key: {SECRET}'),
    (f'public key: {B44}', {'secret'}, f'public key: {SECRET}'),
    (f'the public key is {B44}', {'secret'}, f'the public key is {SECRET}'),
    (f'peer public key: {B44}', {'secret'}, f'peer public key: {SECRET}'),
    (f'my public key {B44}', {'secret'}, f'my public key {SECRET}'),
    (f'STRIPE_PUBLIC_KEY={SK}', {'token'}, 'STRIPE_PUBLIC_KEY=[redacted token 1]'),
    (f'public_key: {GH}', {'token'}, 'public_key: [redacted token 1]'),
    (f'PrivateKey = {B44}', {'secret'}, f'PrivateKey = {SECRET}'),
    (f'private_key: {B44}', {'secret'}, f'private_key: {SECRET}'),
    (f'public_key_password = {L34}', {'password'}, 'public_key_password = [redacted password 1]'),
    (f'public_token = {L34}', {'token'}, 'public_token = [redacted token 1]'),
    (f'public_key_id = {L34}', {'secret'}, f'public_key_id = {SECRET}'),
    (f'PARTITION_KEY={L34}', {'secret'}, f'PARTITION_KEY={SECRET}'),
    (f'api_key: {B44}', {'api key'}, 'api_key: [redacted api key 1]'),
    (f'GET /api/items?public_key={L34}&x=1', {'secret'}, None),
    (f'public_key={L34}&user=bob', {'secret'}, None),
    (f'curl -d "user=bob&public_key={L34}&scope=read"', {'secret'}, None),
    (f'<!-- public_key: {B44} -->', None, None), (f'password: public_key={B44}', None, None),
    (f'token: public_key={B44}', None, None), (f'Authorization: Bearer public_key = {B44}', None, None),
    (f'key=public_key: {B44}', None, None), (f'{R32};public_key = {B44}', None, None),
    (f'kubectl create secret generic db --from-literal=public_key={B44}', None, None),
    (f'run --set secret=publicKey={B44} now', None, None),
    (f'{SK};PublicKey={B44}', None, '[redacted token 1]'),
    (f'token-public-key: {B44}', {'token'}, 'token-public-key: [redacted token 1]'),
    (f'--token-public-key={B44}', {'token'}, '--token-public-key=[redacted token 1]'),
    (f'jwt.token.public-key: {B44}', {'token'}, 'jwt.token.public-key: [redacted token 1]'),
    (f'app.secret.public_key={B44}', {'secret'}, f'app.secret.public_key={SECRET}'),
    (f'password.public.key={B44}', {'password'}, 'password.public.key=[redacted password 1]'),
    (f'token public key: {B44}', {'token'}, 'token public key: [redacted token 1]'),
    (f'public_key:{B44}', {'secret'}, None), (f'public_key:{L21}', {'secret'}, None),
    (f'publicKey:"{B44}"', {'secret'}, None), (f"public_key => '{B44}',", {'secret'}, None),
    (f'<PublicKey>{B44}</PublicKey>', {'secret'}, None), (f'public_key {B44}', {'secret'}, None),
    (f'| public_key | {B44} |', {'secret'}, None), (f'public_key: <{B44}>', {'secret'}, None),
    (f'public_key = load("{B44}")', {'secret'}, None),
    (f'public_key_base64: {B44}', {'secret'}, f'public_key_base64: {SECRET}'),
    (f'publicKeyPem: {B44}', {'secret'}, f'publicKeyPem: {SECRET}'),
    (f'PUBLIC_KEY_B64={B44}', {'secret'}, f'PUBLIC_KEY_B64={SECRET}'),
    (f'pubkey: {B44}', {'secret'}, f'pubkey: {SECRET}'), (f'publickey = {B44}', {'secret'}, f'publickey = {SECRET}'),
    (f'PublicKeys = {B44}', {'secret'}, f'PublicKeys = {SECRET}'),
    (f'public_key: {B44}:{B44B}', None, None), (f'public_key: {B44},{B44B}', None, None),
    (f'public_key: {L34}\\n', None, None),
    (f'PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\\n{B64_LINE}\\n-----END PUBLIC KEY-----"', None, None),
    (f'public_key: |\n  {B64_LINE}\n  {B64_LINE2}', None, None),
    (f'Key=PublicKey,Value={B44}', None, None), (f'- name: JWT_PUBLIC_KEY\n  value: {B44}', None, None),
]  # fmt: skip
"""Each line a stage still replaces, with the kinds of its findings and its output where they are fixed."""

NAME_VISIBLE = [
    (f'Server=db.example.com;PartitionKey={L34}', L34), (f'Server=db.example.com;PartitionKey={L34};Port=5432', L34),
    (f'tool --from-literal=row_key={L34}', L34), (f'tool --sort-key={L34}', L34),
    (f'<add key="PartitionKey" value="{L34}" />', L34), (f'export RANGE_KEY={L24}', L24), (f'sort_key: {B44}', B44),
    (f'AUTH_PARTITION_KEY={B44}', B44), (f'TOKEN_SORT_KEY={L20}', L20),
]  # fmt: skip
"""Lines under the other words of the key table, whose value alone is replaced while the name stays visible."""

COPIES = [
    (f'PublicKey = {B44} {B44}', f'PublicKey = {SECRET} {SECRET}'),
    (f'password={L34} and public_key={L34}', 'password=[redacted password 1] and public_key=[redacted password 1]'),
    (f'public_key={L34} and password={L34}', 'public_key=[redacted password 1] and password=[redacted password 1]'),
    (f'peer {B44} connected\nPublicKey = {B44}', f'peer {SECRET} connected\nPublicKey = {SECRET}'),
    (f'PrivateKey = {B44}\nPublicKey = {B44}', f'PrivateKey = {SECRET}\nPublicKey = {SECRET}'),
    (f'public_key: {B44} # {B44}', f'public_key: {SECRET} # {SECRET}'),
]
"""Lines whose value under the public-key name is replaced as the copy of a value reported elsewhere."""

RULES = Redactor(default_rules())
ALLOWLIST = Allowlist()


def redacted(text: str) -> tuple[str, set[str]]:
    """Redact a text with the rule stages and assert that a second call changes nothing.

    Returns:
        The redacted text and the kinds of its findings.
    """
    redaction = RULES.redact_with_findings(text)
    assert RULES.redact(redaction.text) == redaction.text
    return redaction.text, {str(finding.kind) for finding in redaction.findings}


def marked(text: str, kind: str = 'public key', allowlist: Allowlist = ALLOWLIST) -> list[str]:
    return [text[span.start : span.end] for span in allowlist.detect(text) if str(span.kind) == kind]


def stand_in(*values: str) -> Redactor:
    """Return the rules behind a stand-in model that reports exactly the values given, vetoed by the allowlist."""
    model = FakeStage('model', values=dict.fromkeys(values, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


# The rule stages and the allowlist


@pytest.mark.parametrize(('text', 'value'), LEFT_MARKED)
def test_a_base64_run_under_a_public_key_name_is_left_and_marked(text: str, value: str) -> None:
    assert redacted(text) == (text, set())
    assert marked(text) == [value]


@pytest.mark.parametrize('text', WITH_MODEL)
def test_a_model_finding_on_a_base64_run_under_a_public_key_name_is_cut(text: str) -> None:
    value = next(value for line, value in LEFT_MARKED if line == text)
    redactor = stand_in(value)

    assert redactor.redact(text) == text


@pytest.mark.parametrize(('text', 'kind'), BESIDE_ANOTHER)
def test_the_public_key_is_left_beside_another_value_that_stays_replaced(text: str, kind: str) -> None:
    output, kinds = redacted(text)

    assert output == text.replace(B44B, SECRET)
    assert kinds == {kind}
    assert marked(text) == [B44]


@pytest.mark.parametrize('text', SHARED_COMPONENT)
def test_a_value_that_shares_its_component_with_its_name_is_left_unmarked(text: str) -> None:
    assert redacted(text) == (text, set())
    assert marked(text) == []


@pytest.mark.parametrize('text', SHARED_COMPONENT[:2])
def test_a_model_finding_on_a_value_that_shares_its_component_with_its_name_replaces_it_whole(text: str) -> None:
    value = text.split('public_key=')[1].rstrip(')')
    output = stand_in(value).redact(text)

    assert value not in output
    assert 'public_key' not in output


@pytest.mark.parametrize(('text', 'value'), URLS)
def test_a_url_parameter_value_under_a_public_key_name_stays_unmarked(text: str, value: str) -> None:
    start = text.index(value)
    url_parts = [(span.start, span.end) for span in ALLOWLIST.detect(text) if str(span.kind) == 'url part']

    assert redacted(text) == (text, set())
    assert marked(text) == []
    assert all(end <= start or begin >= start + len(value) for begin, end in url_parts)
    assert any(end == start for _, end in url_parts)
    assert value not in stand_in(value).redact(text)


@pytest.mark.parametrize(('text', 'kinds', 'output'), REPLACED)
def test_every_other_value_form_and_name_keeps_its_finding(text: str, kinds: set[str] | None, output: str | None) -> None:
    redacted_text, found = redacted(text)

    assert redacted_text != text
    if kinds is not None:
        assert found == kinds
    if output is not None:
        assert redacted_text == output
    assert marked(text) == []


@pytest.mark.parametrize(('text', 'value'), NAME_VISIBLE)
def test_a_value_under_another_key_word_is_replaced_with_the_name_visible(text: str, value: str) -> None:
    assert redacted(text) == (text.replace(value, SECRET), {'secret'})
    assert marked(text) == []


@pytest.mark.parametrize(('text', 'output'), COPIES)
def test_a_copy_under_a_public_key_name_is_replaced_and_keeps_its_mark(text: str, output: str) -> None:
    value = B44 if B44 in text else L34

    assert redacted(text)[0] == output
    assert marked(text) == [value]


def test_a_key_line_with_a_blank_keeps_its_blob_replaced_and_marks_the_algorithm_name() -> None:
    text = f'public_key: ssh-ed25519 {BLOB} dev@example'

    assert redacted(text) == (f'public_key: ssh-ed25519 {SECRET} dev@example', {'secret'})
    assert marked(text) == ['ssh-ed25519']


def test_a_public_key_token_and_a_page_cursor_keep_their_marks() -> None:
    token = f'PublicKeyToken={HEX16}'
    page = f'"nextPageToken": "{L34}"'

    assert redacted(token) == (token, set())
    assert redacted(page) == (page, set())
    assert marked(token, 'public key token') == [HEX16]
    assert marked(page, 'page cursor') == [L34]
    assert marked(token) == marked(page) == []


def test_a_pair_whose_field_names_a_public_key_gives_the_reading_of_a_value_after_a_naming_word() -> None:
    assert redacted(f'Key=PublicKey,Value={B44}')[0] == f'Key={SECRET}'


# The name data


def test_the_built_in_plain_endings_hold_public_key() -> None:
    assert 'public key' in NamingWords.builtin().plain


def words_file(tmp_path: Path, *, with_entry: bool) -> NamingWords:
    content = ENGLISH_WORDS.read_text(encoding='utf-8')
    if not with_entry:
        assert "  'public key',\n" in content
        content = content.replace("  'public key',\n", '')
    path = tmp_path / 'words.toml'
    path.write_text(content, encoding='utf-8')
    return NamingWords.from_toml(path)


def test_a_set_of_its_own_without_the_entry_reports_the_value_again(tmp_path: Path) -> None:
    words = words_file(tmp_path, with_entry=False)
    text = f'public_key: {B44}'

    assert 'public' in words.keys
    assert 'public key' not in words.plain
    assert Entropy(naming_words=words).detect(text) != []
    assert marked(text, allowlist=Allowlist(naming_words=words)) == []


def test_a_set_of_its_own_with_the_entry_leaves_the_value_and_marks_it_public_key(tmp_path: Path) -> None:
    words = words_file(tmp_path, with_entry=True)
    text = f'public_key: {B44}'

    assert Entropy(naming_words=words).detect(text) == []
    assert marked(text, allowlist=Allowlist(naming_words=words)) == [B44]


def test_an_ending_a_caller_adds_is_read_and_marked_page_cursor() -> None:
    words = NamingWords.builtin().merged(NamingWords(plain=['verify key']))
    text = f'verify_key = {B44}'

    assert Entropy(naming_words=words).detect(text) == []
    assert marked(text, 'page cursor', Allowlist(naming_words=words)) == [B44]
    assert Entropy().detect(text) != []


# Time

SLOWDOWN = 5
"""How many times longer a stage may take on a megabyte of public-key lines than on the same lines under `nextItem`."""

MEGABYTE_LINES = 20_000


def megabyte(name: str) -> str:
    rng = random.Random(17)
    return '\n'.join(f'{name} = {"".join(rng.choice(ALNUM) for _ in range(34))}+u/Lq8Rw4=' for _ in range(MEGABYTE_LINES))


def seconds_to_detect(stage: Entropy | Allowlist, text: str) -> float:
    """Return the fewest seconds of three readings of a text, each right after a collection, so a pause does not count."""
    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        stage.detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


@functools.cache
def plain_word_seconds(stage_name: str) -> float:
    stage = Entropy() if stage_name == 'Entropy' else Allowlist()
    return seconds_to_detect(stage, megabyte('nextItem'))


@pytest.mark.parametrize('stage', [Entropy, Allowlist])
def test_a_megabyte_of_public_key_lines_is_read_about_as_fast_as_under_a_plain_word(stage: type) -> None:
    text = megabyte('PublicKey')

    assert len(text) > 900_000
    assert seconds_to_detect(stage(), text) < SLOWDOWN * plain_word_seconds(stage.__name__)
