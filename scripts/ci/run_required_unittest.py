"""Run a required offline unittest suite without allowing incomplete results."""

import argparse
import unittest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pattern", help="test filename pattern under tests/")
    parser.add_argument("--name", help="fully qualified test name to select")
    args = parser.parse_args()

    loader = unittest.TestLoader()
    if args.name:
        loader.testNamePatterns = [args.name]
    suite = loader.discover("tests", pattern=args.pattern)
    if not suite.countTestCases():
        raise SystemExit("No required tests were discovered.")

    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or not result.testsRun or result.skipped or result.expectedFailures:
        raise SystemExit("Every required test must run and pass.")


if __name__ == "__main__":
    main()
