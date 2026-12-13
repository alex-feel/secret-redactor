"""The transformers stage reports a model's labels as the kinds the caller maps them to.

Each model is a tiny BERT token classifier built in a temporary directory. The first test runs one
with seeded random weights, so its tags are arbitrary: whatever it tags, the labels the mapping names
come back as their kinds, the labels it leaves out never come back, and every span is a run of whole
tokens of the original text. The second runs one that tags chosen words with chosen tags, so a
secret it tags becomes a placeholder of the kind its label maps to.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from tests.transformers_model import write_random_model
from tests.transformers_model import write_tagging_model

pytestmark = pytest.mark.transformers

WORDS = ('the', 'staging', 'password', 'is', 'rotate', 'it', 'Ann', 'Lee', 'Kq', '##8v', '##Lp', 'пароль', 'для', 'базы')
TEXTS = (
    'the staging password is Kq8vLp , rotate it',
    'Ann Lee : пароль для базы Kq8v',
    'пароль Kq8vLp the staging password is Kq',
    'rotate it Ann , the password is KqLp8v and базы',
)
LABELS = {'SECRET': Kind.PASSWORD, 'PERSON': 'person'}
TAGS = ('B-SECRET', 'I-SECRET', 'B-PERSON', 'I-PERSON')
"""The random model's tags; with no `O` tag it tags every token, so both labels show up in the texts."""


def token_edges(text: str, model_dir: Path) -> tuple[set[int], set[int]]:
    from tokenizers import Tokenizer

    encoding = Tokenizer.from_file(str(model_dir / 'tokenizer.json')).encode(text, add_special_tokens=False)
    return {start for start, _ in encoding.offsets}, {end for _, end in encoding.offsets}


def test_transformers_stage_maps_labels(tmp_path: Path) -> None:
    from secret_redactor.stages.transformers import TransformersTokenClassifier

    model_dir = write_random_model(tmp_path, WORDS, seed=11, tags=TAGS)
    everything = TransformersTokenClassifier(model_dir, LABELS)
    secrets_only = TransformersTokenClassifier(model_dir, {'SECRET': Kind.PASSWORD})

    found = {text: everything.detect(text) for text in TEXTS}

    assert {span.kind for spans in found.values() for span in spans} == {Kind.PASSWORD, 'person'}
    for text, spans in found.items():
        starts, ends = token_edges(text, model_dir)
        for span in spans:
            assert span.start in starts
            assert span.end in ends
            assert text[span.start : span.end] == text[span.start : span.end].strip()
        assert secrets_only.detect(text) == [span for span in spans if span.kind == Kind.PASSWORD]


def test_a_mapped_label_becomes_a_placeholder_of_its_kind(tmp_path: Path) -> None:
    from secret_redactor.stages.transformers import TransformersTokenClassifier

    model_dir = write_tagging_model(tmp_path, {'Kq': 'B-SECRET', '##8v': 'I-SECRET', 'Ann': 'B-PERSON'}, words=WORDS)
    text = 'Ann : the staging password is Kq8v , rotate it'

    with TransformersTokenClassifier(model_dir, {'SECRET': Kind.PASSWORD}) as stage:
        assert stage.detect(text) == [Span(30, 34, Kind.PASSWORD)]
        assert Redactor([stage]).redact(text) == 'Ann : the staging password is [redacted password 1] , rotate it'
