"""Tests of the .NET member path with a compiler-generated name, which the entropy rule leaves as a whole value.

The path is two or more names joined by single dots, at least one of them a name the C# compiler generates (`<`,
a source name, `.ctor`, `.cctor` or nothing, `>`, a kind character and an optional `__` part), optionally followed
by `(` and the type of the first parameter. Every namespace, type and method here is made up.
"""

import random
import string

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules
from secret_redactor.stages._harmless import is_harmless
from tests.stages.allowlist_marks import marked

NS = 'Library.Catalog.ShelfSync'
"""A made-up namespace and class."""
RNG = random.Random(20261222)
R24 = synth.random_string(RNG, synth.ALNUM, 24)
"""A random value of 24 letters and digits."""


def capitals_and_digits() -> str:
    """Draw a name that fails the word test whatever is drawn.

    Returns:
        A capital and 31 capitals and digits, none of them lowercase.
    """
    return synth.random_string(RNG, synth.UPPER, 1) + synth.random_string(RNG, synth.UPPER + synth.DIGITS, 31)


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def harmless(value: str) -> bool:
    return is_harmless(value, 0, len(value))


def frame_line(value: str) -> str:
    return f'   at {value} in /src/Shelf.cs:line 143'


LEFT = [
    f'{NS}.<PushShelf>b__12_0(Exception',
    f'{NS}.<PushShelf>b__12_0()',
    f'{NS}.<>c__DisplayClass9_0.<StartAsync>b__2(Object',
    f'{NS}.<>c.<Register>b__4_1(HttpContext',
    f'{NS}.<DrainAsync>d__7.MoveNext()',
    f'{NS}.<Main>g__Configure|0_1(String',
    f'{NS}.<PushShelf>b__12_0#2(Exception',
    f'{NS}.<.ctor>b__7_1(Object',
    f'{NS}.<.cctor>b__3_0(Object',
    'Program.<<Main>$>g__Run|0_0(String[]',
    f'{NS}.<get_Shelf_Items2>b__5_0(Item',
    f'{NS}.<Library-Catalog-Push>d__3.MoveNext()',
    f'{NS}.<>9__4_0.Invoke(Object',
    f'{NS}.<PushShelf>b__12_0(Item[]',
    f'{NS}.<PushShelf>b__12_0(Item&',
    f'{NS}.<PushShelf>b__12_0(Byte*',
    f'{NS}.<PushShelf>b__12_0(System.Exception',
    f'{NS}.<DrawRows>b__17_2(IntPtr',
    f'{NS}.<PushShelf>b__12_0(Object)',
    f'{NS}.<PushShelf>b__12_0(Item[]&',
    f'{NS}.<PushShelf>b__12_0(DBItem',
    f'{NS}.<PushShelf>b__12_0(Cartv1ItemAdd',
    f'{NS}.<PushShelf>b__12_0(Cartv1beta2Item',
    f'{NS}.<LoadDB>b__1_0(Object',
    f'{NS}.<Shelf.IReader.Read>b__1_0(Object',
    f'{NS}.<Main>g__LoadDB|0_1(String',
]
"""Member paths with a generated name that the rule leaves: lambdas, display classes, state machines, local
functions, constructors, the entry point of top-level statements, a lambda cache field, each parameter form, a
type of exactly half lowercase letters, a version in a type, before a capital or a lowercase letter, a method name
of exactly half lowercase letters and dots inside a method name."""


@pytest.mark.parametrize('value', LEFT)
def test_a_member_path_with_a_generated_name_is_left(value: str) -> None:
    assert found(frame_line(value)) == []
    assert found(f'   at `{value}` in /src/Shelf.cs:line 143') == []
    assert harmless(value)


@pytest.mark.parametrize('value', [f'{NS}.<Count>k__BackingField', f'{NS}.<PushShelf>b__'])
def test_a_generated_name_without_an_ordinal_is_the_shape(value: str) -> None:
    assert harmless(value)


@pytest.mark.parametrize(
    'text',
    [
        f'see ({NS}.<DrainAsync>d__7.MoveNext()). next',
        f'failed in {NS}.<PushShelf>b__12_0(Exception, then stopped',
    ],
)
def test_a_member_path_with_the_punctuation_of_a_sentence_around_it_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'value',
    [
        f'{NS}.<Run2fa>b__1_0(Object',
        f'{NS}.<PushShelf>b__12_0({R24}',
        f'{NS}.<Привет>b__1_0(Object',
        f'{NS}.<Main>g__Run2fa|0_1(String',
        f'{NS}.<PushShelf>b__12_0(Pay3dsChallenge',
    ],
)
def test_a_value_outside_the_shape_is_still_reported(value: str) -> None:
    assert found(frame_line(value)) == [value]
    assert not harmless(value)


@pytest.mark.parametrize(
    'value',
    [
        f'{NS}+<>c__DisplayClass9_0.<StartAsync>b__2(Object',
        f'{NS}.PushShelf2(Exception',
        f'{NS}.<PushShelf>!__12_0(Exception',
        f'{NS}.<PushShelf>bb__12_0(Exception',
        f'{NS}.<HTTPGet>b__1_0(Object',
        f'{NS}.<Run..X>b__1_0(Object',
        f'{NS}.<<PushShelf>b__12_0>d.MoveNext()',
        f'{NS}.<LoadDBX>b__1_0(Object',
        f'{NS}.<M>b__1_0(Object',
        f'{NS}.<Run.>b__1_0(Object',
        f'{NS}.<Run$1>b__1_0(Object',
        f'{NS}.<Main>g__HTTPGet|0_1(String',
        f'{NS}.<PushShelf>b__12_(Exception',
        f'{NS}.<PushShelf>b__12_0(DBItemX',
        f'{NS}.<PushShelf>b__12_0(exception',
        f'{NS}.<PushShelf>b__12_0(Item[][]',
        f'{NS}.<>c.<Register>b__4_1()+MoveNext()',
        f'{NS}.<DrainAsync>d__7.MoveNext()' + r'\n',
        'Library.Catalog..ShelfSync.<PushShelf>b__12_0(Exception',
        '<PushShelfToTheCatalogAsync>b__12_0(InvalidOperationException',
        '1.<PushShelfAsync>b__12_0(InvalidOperationException',
        f'{NS}.<DrawRows>b__17_2(Int32',
        f'{NS}.<DrawRows>b__17_2(T',
        f'{NS}.<Count>k__BackingField.Get(Int32',
    ],
)
def test_a_value_outside_the_shape_glued_from_plain_parts_is_left(value: str) -> None:
    assert found(frame_line(value)) == []
    assert not harmless(value)


def test_a_generic_method_whose_piece_before_the_link_mark_is_glued_from_plain_parts_is_scored_whole() -> None:
    value = f'{NS}.<Map>b__3_0[T](T'

    assert found(frame_line(value)) == [value]
    assert not harmless(value)


@pytest.mark.parametrize('value', ['Program.<Main>$(String[]', '<PushShelf>b__12_0(Exception'])
def test_an_edge_of_the_grammar_is_neither_reported_nor_the_shape(value: str) -> None:
    assert found(frame_line(value)) == []
    assert not harmless(value)


@pytest.mark.parametrize(
    'value',
    [
        f'Contoso.Keys.Vault.<{capitals_and_digits()}>b__1_0(Object',
        f'{NS}.<Main>g__{capitals_and_digits()}|0_1(String',
    ],
)
def test_a_random_value_inside_the_angle_brackets_is_still_reported(value: str) -> None:
    assert found(frame_line(value)) == [value]
    assert not harmless(value)


@pytest.mark.parametrize(
    'value',
    [
        'A.<Run>b__0_0(S'
        + synth.random_string(RNG, string.ascii_lowercase, 20)
        + synth.random_string(RNG, synth.UPPER + synth.DIGITS, 12),
        'Contoso.Keys.Vault.<'
        + synth.random_string(RNG, synth.UPPER, 1)
        + synth.random_string(RNG, string.ascii_lowercase, 31)
        + '>b__1_0(Object',
    ],
)
def test_a_generated_value_of_exactly_the_shape_is_left(value: str) -> None:
    assert found(frame_line(value)) == []
    assert harmless(value)


@pytest.mark.parametrize(
    ('text', 'value', 'stage'),
    [
        (f'SESSION_SECRET={NS}.<PushShelf>b__12_0', f'{NS}.<PushShelf>b__12_0', 'key-values'),
        (f'token {NS}.<PushShelf>b__12_82', f'{NS}.<PushShelf>b__12_82', 'keywords'),
        (f'https://user:{NS}.<Push>b__1_0@example.com/', f'{NS}.<Push>b__1_0', 'url-credentials'),
    ],
)
def test_a_member_path_under_a_secret_name_or_in_a_credential_position_is_replaced(text: str, value: str, stage: str) -> None:
    results = [(text[span.start : span.end], span.stages) for span in Redactor(default_rules()).find(text)]

    assert [found_value for found_value, _ in results] == [value]
    assert stage in results[0][1]
    assert 'entropy' not in results[0][1]


def test_the_allowlist_marks_nothing_of_a_member_path() -> None:
    text = f'   at {NS}.<PushShelf>b__12_0(Exception ex) see https://example.com/docs/a.html'

    assert [value for value, _ in marked(text)] == ['https://example.com/docs/a.html']
