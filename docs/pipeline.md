# The pipeline

A `Redactor` runs a list of steps over a text and replaces what they find. This page explains how the steps combine: their order, union, the three combinators `veto`, `confirm` and `widen`, how a region gets its kind, and what happens to a value that occurs more than once.

## Steps

A step is a stage, or a step wrapped in one of the combinators. You pass the steps to `Redactor` as a list:

```python
from secret_redactor import Redactor, confirm, veto, widen

redactor = Redactor(
    [
        custom_keys,  # a stage of your own
        veto(widen(model), by=allowlist),  # the model's findings, grown to whole tokens, minus harmless shapes
        confirm(second_model, by=model),  # the second model counts only where the first agrees
        *rules,
    ]
)
```

Listing steps means union: a character is replaced when any top-level step finds it. The list order decides two things: the kind of a region when two steps name different specific kinds (see below), and the order in which the stages run and appear in each finding's `stages`.

Each distinct stage object runs once per call, however many times it appears in the tree, whether as a step or as the `by=` of a combinator. Stages run in the order they are first used, depth first and left to right.

Building a redactor raises `ConfigurationError` when:

- the list is empty, because an empty pipeline would hand the input back as if it were redacted;
- an item is neither a stage nor a combined step, or a `by=` is not a stage;
- two different stage objects share one `name` (the same object in several places is fine);
- one stage object both finds secrets and serves as the `by=` of a `veto`;
- a stage that sets `veto_only = True` is used as a finding step;
- a stage with a `placeholder` attribute recognizes a different placeholder form than the redactor writes;
- `min_repeat_length` is below 1.

## Why every stage sees the original text

Every stage receives the exact text the caller passed, never text another stage changed. Stages therefore stay independent: adding, removing or reordering one never changes what another reports, and the offsets every stage returns point into the same string. Replacement happens once, after every stage has returned.

## Placeholders already in the text

Before any step is evaluated, the redactor finds the placeholders of its own form already in the text. Their characters are protected. Every span a stage returns as a finding is cut against them, and a piece the cut leaves over that holds no letter and no digit is dropped. A span a stage returned that touches no placeholder is kept whole, whatever it holds. The same cut runs once more on the united findings of all steps. So no finding ever covers part of a placeholder, whatever a stage returns. The spans of a `by` stage only mark characters, so a veto and a confirmation use them as the stage returned them.

## `veto(step, by=stage)`

The characters of every span `by` returns are removed from each finding of `step`. A piece left over by the cut that holds no letter and no digit is dropped. The kinds of `by`'s spans are ignored: `by` only marks characters.

A veto changes only the findings of the step it wraps. When another top-level step finds the same characters, that finding survives, because the steps are united after the veto. Two vetoed steps never protect each other's findings either.

A stage built only to veto, such as an allowlist of harmless shapes, sets `veto_only = True`, and the redactor refuses it as a finding step.

A veto cuts only the step it wraps, so what keeps a vetoed model from losing a secret of a known shape is what the `by` stage marks. The built-in `Allowlist` never marks a credential position (a URL password as the shared URL reading reads it, a credential-named query value, a connection-string password, a `curl -u` password, the token of a `/bot<id>:<token>` path, a credential header value), a token-shape match, the value the keyword rule with its default settings reads after a naming word, or the value side of an assignment outside a URL. Under a name that names no secret, two kinds of value are the exception, and no rule stage reports either: a URL value is judged part by part as a URL elsewhere is, and a prefixed digest such as `sha256:...` is marked. The allowlist finds all of these with the same recognizers and the same value end the rule stages use, also in a token that a placeholder borders, where the rule stages report nothing, so the guarantee holds even in a pipeline with no rule stage. A rule stage set to report more than its defaults is a step of its own, so the veto leaves its findings whole. The precedence runs from positive rule evidence to the allowlist to the model. [Rules](rules.md#allowlist) lists what the allowlist marks.

## `confirm(step, by=stage)`

A finding of `step` is kept when at least one span of `by` shares a character with it. Touching is not enough. The kept finding keeps its own extent and kind. The spans of `by` become findings only where `by` is also a step of its own.

## `widen(step)`

Each finding of `step` grows to the token components it touches. A token is a maximal run of characters other than whitespace, backticks and quotes; all other punctuation stays inside the token, because generated passwords contain it. Structured tokens are split before widening, and growth stops at the component:

- a URL splits into scheme, user, password, host, port, each path segment, each query or fragment name and value;
- Markdown link syntax `[label](target)` splits into label and target;
- an assignment such as `NAME=VALUE`, `NAME: VALUE`, `NAME := VALUE` or `export NAME=VALUE` splits into name and value, and a `;` or `&` that starts the next `name=value` parameter ends the value;
- the `user:PASS` argument of `curl -u` splits into user and password.

A value is split at no further `=`, so a finding on part of a value that holds one grows to all of it. A finding that covers a whole URL comes back unchanged, so `widen` never trims a finding. A placeholder ends every token, so growth never reaches into one.

`widen` closes the one-to-four-character gaps a model tends to leave at punctuation inside or at the edge of a password.

Combinators nest: `veto(confirm(second, by=base), by=allowlist)` is a valid step.

## Merging and kinds

After the steps are united and cut against the placeholders, findings that overlap or touch merge into one region. A region's `stages` lists the stages that found part of it, in the order the stages run.

A value is the exact text of a region. All regions with the same value get one kind, chosen over every finding of every occurrence of that value:

1. any kind other than `secret` beats `secret`;
2. among those, the finding from the earliest top-level step wins;
3. within one step, the longest finding wins, then the leftmost.

So the list order decides between two specific kinds, and you control it. The result never depends on the order in which a stage returns its spans.

## Repeated values

When a value found somewhere occurs again elsewhere in the text, the other occurrences are replaced with the same placeholder, even where no stage flagged them. Such a copy region reports empty `stages`. A copy is taken only when it does not overlap a placeholder or another region, when no letter or digit touches it on either side, and when the value has at least `min_repeat_length` characters. Values are processed longest first, so a copy of a longer value is never cut by a copy of a shorter one. [Placeholders](placeholders.md) explains the setting and its default.
