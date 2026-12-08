"""Builds tiny BERT and RoBERTa token classifiers in a directory, for the tests of the transformers stage.

Nothing is downloaded: each model is built from a small vocabulary and saved the way transformers
saves a model, with a fast tokenizer. The packages of the `transformers` extra are imported inside the
functions only, so the core test run, which installs no extra, can still import this module.

A model built by `write_tagging_model` tags each word of its vocabulary with a tag chosen in advance:
its word embeddings are one-hot vectors over the tags, it has no encoder layer, and its classifier is
the identity, so the tag with the highest score is the word's own. A model built by
`write_random_model` keeps the random weights it starts with. A model built by
`write_roberta_model` is a RoBERTa token classifier with random weights, whose position ids start
after its padding index, and whose tokenizer names no length limit unless one is given.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from transformers import BertForTokenClassification

SPECIALS = ('[PAD]', '[UNK]', '[CLS]', '[SEP]', '[MASK]')
TAGS = ('O', 'B-SECRET', 'I-SECRET', 'B-PERSON', 'I-PERSON')


def vocabulary(words: Sequence[str]) -> dict[str, int]:
    """Return the token ids of a vocabulary: the special tokens first, then words in order.

    Returns:
        Each token mapped to its id.
    """
    return {token: index for index, token in enumerate(dict.fromkeys((*SPECIALS, *words)))}


def _save(
    directory: Path, words: Sequence[str], tags: Sequence[str], positions: int, model_max_length: int | None
) -> tuple[BertForTokenClassification, dict[str, int]]:
    from transformers import BertConfig
    from transformers import BertForTokenClassification
    from transformers import BertTokenizer

    vocab = vocabulary(words)
    tokenizer = BertTokenizer(vocab=vocab, do_lower_case=False)
    if model_max_length is not None:
        tokenizer.model_max_length = model_max_length
    tokenizer.save_pretrained(directory)
    config = BertConfig(
        vocab_size=len(vocab),
        hidden_size=len(tags),
        num_hidden_layers=0,
        num_attention_heads=1,
        intermediate_size=4,
        max_position_embeddings=positions,
        id2label=dict(enumerate(tags)),
    )
    return BertForTokenClassification(config), vocab


def write_tagging_model(
    directory: Path,
    tag_by_word: Mapping[str, str],
    *,
    words: Sequence[str] = (),
    tags: Sequence[str] = TAGS,
    positions: int = 64,
    model_max_length: int | None = None,
    bfloat16: bool = False,
) -> Path:
    """Save a model that tags each word of tag_by_word with its tag and every other token with `O`.

    Args:
        directory: Where to save the model.
        tag_by_word: The tag of each tagged word, which joins the vocabulary.
        words: Further words of the vocabulary, tagged `O`.
        tags: The model's tags by output index; `O` must be among them.
        positions: The configuration's `max_position_embeddings`.
        model_max_length: The tokenizer's `model_max_length`, or None to leave it unset.
        bfloat16: Save the weights as 16-bit brain floats, which numpy has no type for, instead of
            32-bit floats.

    Returns:
        The directory.
    """
    import torch

    model, vocab = _save(directory, (*words, *tag_by_word), tags, positions, model_max_length)
    embeddings = model.get_submodule('bert.embeddings')
    classifier = model.get_submodule('classifier')
    with torch.no_grad():
        for parameter in (*embeddings.parameters(), *classifier.parameters()):
            parameter.zero_()
        word_embeddings = embeddings.get_parameter('word_embeddings.weight')
        for token, index in vocab.items():
            word_embeddings[index, tags.index(tag_by_word.get(token, 'O'))] = 1.0
        embeddings.get_parameter('LayerNorm.weight').fill_(1.0)
        classifier.get_parameter('weight').copy_(torch.eye(len(tags)))
    if bfloat16:
        model.bfloat16()
    model.save_pretrained(directory)
    return directory


def write_random_model(directory: Path, words: Sequence[str], *, seed: int, tags: Sequence[str] = TAGS) -> Path:
    """Save a model with seeded random weights over a vocabulary of words.

    Returns:
        The directory.
    """
    import torch

    torch.manual_seed(seed)
    model, _ = _save(directory, words, tags, 64, None)
    model.save_pretrained(directory)
    return directory


def write_roberta_model(
    directory: Path, words: Sequence[str], *, positions: int, model_max_length: int | None = None, tags: Sequence[str] = TAGS
) -> Path:
    """Save a RoBERTa token classifier with seeded random weights and a byte-level BPE tokenizer.

    The tokenizer is the kind RoBERTa's own tokenizer class reads, so the directory still loads when
    its `tokenizer_config.json` is deleted and transformers picks the tokenizer class from the model's
    configuration. The padding token has id 1, as in RoBERTa's own vocabulary, so the model numbers
    the positions of a window's tokens from 2 and can address `positions - 2` tokens at once.

    Args:
        directory: Where to save the model.
        words: The words the tokenizer reads as one token each, at the start of a text and after a space.
        positions: The configuration's `max_position_embeddings`.
        model_max_length: The tokenizer's `model_max_length`, or None to leave it out of the saved
            tokenizer configuration, so that the tokenizer names no length limit.
        tags: The model's tags by output index.

    Returns:
        The directory.
    """
    import torch
    from tokenizers import Tokenizer
    from tokenizers.models import BPE
    from tokenizers.pre_tokenizers import ByteLevel
    from tokenizers.trainers import BpeTrainer
    from transformers import RobertaConfig
    from transformers import RobertaForTokenClassification

    tokenizer = Tokenizer(BPE(unk_token='<unk>'))
    tokenizer.pre_tokenizer = ByteLevel(add_prefix_space=False)
    # Training merges every pair it sees, so each word ends as one token in both of its forms: bare
    # at the start of a text, and with the leading-space mark after a space.
    trainer = BpeTrainer(special_tokens=['<s>', '<pad>', '</s>', '<unk>', '<mask>'], show_progress=False)
    tokenizer.train_from_iterator([f'{word} {word}' for word in words], trainer)
    vocab = tokenizer.get_vocab()
    directory.mkdir(parents=True, exist_ok=True)
    tokenizer.save(str(directory / 'tokenizer.json'))
    settings: dict[str, object] = {
        'bos_token': '<s>',
        'cls_token': '<s>',
        'eos_token': '</s>',
        'sep_token': '</s>',
        'pad_token': '<pad>',
        'unk_token': '<unk>',
    }
    if model_max_length is not None:
        settings['model_max_length'] = model_max_length
    (directory / 'tokenizer_config.json').write_text(json.dumps(settings), encoding='utf-8')
    torch.manual_seed(0)
    config = RobertaConfig(
        vocab_size=len(vocab),
        hidden_size=len(tags),
        num_hidden_layers=0,
        num_attention_heads=1,
        intermediate_size=4,
        max_position_embeddings=positions,
        pad_token_id=vocab['<pad>'],
        bos_token_id=vocab['<s>'],
        eos_token_id=vocab['</s>'],
        id2label=dict(enumerate(tags)),
    )
    RobertaForTokenClassification(config).save_pretrained(directory)
    return directory
