"""A pipeline under full control: a custom rule, a second model, an order, a veto and a confirmation."""

import re
import sys

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import StandIn
from secret_redactor import confirm
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import NewmeanStage
from secret_redactor.stages import default_rules
from secret_redactor.stages.transformers import TransformersTokenClassifier


class AcmeKeys:
    """Finds keys of a made-up internal format: acme_live_ followed by 32 hex digits."""

    name = 'acme-keys'
    _pattern = re.compile(r'(?<![A-Za-z0-9_])acme_live_[0-9a-f]{32}(?![A-Za-z0-9_])', re.ASCII)

    def detect(self, text: str) -> list[Span]:
        """Find the keys in text.

        Returns:
            One span per key.
        """
        return [Span(m.start(), m.end(), Kind.API_KEY) for m in self._pattern.finditer(text)]


def redact_with_two_models(text: str, base_dir: str, second_dir: str) -> str:
    """Redact text with the default model, a second model it must confirm, a custom rule and the built-in rules.

    Args:
        text: The text to redact.
        base_dir: The directory that holds the default model's files.
        second_dir: The directory that holds a token-classification model saved by transformers.

    Returns:
        The text with every secret replaced by its placeholder.
    """
    labels = {'PASSWORD': Kind.PASSWORD, 'AUTH_TOKEN': Kind.TOKEN, 'SECRET_KEY': Kind.API_KEY}
    with NewmeanStage(base_dir) as base, TransformersTokenClassifier(second_dir, labels=labels) as second:
        model = StandIn(base)  # the model reads a stand-in word where a placeholder stands
        redactor = Redactor(
            [
                AcmeKeys(),  # first: its kind wins ties between specific kinds
                veto(widen(model), by=Allowlist()),  # harmless shapes are cut out of the model's findings
                confirm(second, by=model),  # the second model counts only where the first agrees
                *default_rules(),
            ]
        )
        return redactor.redact(text)


if __name__ == '__main__':
    # Read and write UTF-8 bytes, so the stream encoding of the locale never changes the text.
    text = sys.stdin.buffer.read().decode('utf-8')
    sys.stdout.buffer.write(redact_with_two_models(text, 'models/pii-large', 'models/second-model').encode('utf-8'))
