"""The default steps: a model stage that the allowlist cuts down, followed by the built-in rule stages."""

from secret_redactor._combine import Step
from secret_redactor._combine import veto
from secret_redactor._combine import widen
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import Stage
from secret_redactor.stages._default_rules import default_rules
from secret_redactor.stages.allowlist import Allowlist

__all__ = ['default_steps']


def default_steps(model: Stage, *, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> list[Step]:
    """Build the default steps around a model stage.

    The first step is the model, widened to whole tokens and vetoed by the `Allowlist`, so the model
    never masks a harmless shape such as a link target, a commit id or the host of a URL. The built-in
    rule stages of `default_rules()` follow in their default order. The opt-in `PasswordShapes` stage
    is not among them.

    The caller keeps the model: the steps never close it.

    Args:
        model: The model stage, such as a `NewmeanStage`.
        placeholder: The placeholder form every built stage recognizes; it must be the redactor's.

    Returns:
        A new list of steps with new rule and allowlist stages.
    """
    return [
        veto(widen(model), by=Allowlist(placeholder=placeholder)),
        *default_rules(placeholder=placeholder),
    ]
