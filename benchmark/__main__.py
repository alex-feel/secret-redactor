"""The benchmark's command line: `python -m benchmark run`, `external` and `render-comparison`, with `--help` for each."""

import sys

from benchmark.run import main

if __name__ == '__main__':
    sys.exit(main())
