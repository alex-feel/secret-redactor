"""The pinned files of the default model, newmean-ai/pii-large.

The files are pinned to one commit of the model repository rather than to a tag, so a moved tag cannot
change the bytes. Each file carries its size and SHA-256, which `fetch_model` checks when it writes the
file. The two files the newmean-pii package loads carry the same pins the package compiles into its
native core; a test keeps the two in step.
"""

from typing import NamedTuple


class ModelFile(NamedTuple):
    """One pinned file of the model.

    Attributes:
        path: The path of the file inside the model directory, with forward slashes.
        size: The size of the file in bytes.
        sha256: The SHA-256 digest of the file, as lowercase hex.
    """

    path: str
    size: int
    sha256: str


REPO = 'newmean-ai/pii-large'
"""The Hugging Face repository that publishes the model."""

REVISION = '864e5cbe1ac5a19dff961dd91d26d8e2a30653a9'
"""The commit of the repository that the model version's tag names."""

VERSION = '1.1.0'
"""The model version that the pinned newmean-pii package loads."""

FILES: tuple[ModelFile, ...] = (
    ModelFile('onnx/model_q4e.onnx', 15_492_704, '576a030d803517d21423a2dc97d7a83fcb68563eec768ee7fbb0d95da91def40'),
    ModelFile('tokenizer.web.json', 810_589, '11838f41d00124e43170c8f4e6d025ac5ea301ffee40bc0508b1a412c4fbf11d'),
    ModelFile('tokenizer.json', 2_554_906, '547c77a3f8f9ef1373006affb044bc8d487868a11e3cd199e72e6ba2266969fa'),
    ModelFile('config.json', 1_251, 'bad7b048fa9ff467cd99e3e0fe12fa490d266ff28d0f02458febcec3a11642ff'),
    ModelFile('LICENSE', 11_358, 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30'),
    ModelFile('NOTICE', 4_013, '53b56986ca2a82e84b5a389df228e942d5c0dee1c6b30dee82c51988a9b99e19'),
)
"""Every file `fetch_model` writes, with its size and SHA-256.

The ONNX weights and `tokenizer.web.json` are what newmean-pii loads; `tokenizer.json` and
`config.json` serve the ONNX Runtime route to the same weights; `LICENSE` and `NOTICE` carry the
model's Apache-2.0 terms beside the weights.
"""
