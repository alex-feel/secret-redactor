"""The benchmark's command line: `python -m benchmark run --config NAME [options]` and `python -m benchmark external`."""

import sys

from benchmark.run import main

if __name__ == '__main__':
    sys.exit(main())
