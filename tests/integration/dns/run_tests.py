#!/usr/bin/env python3
"""Run the lab tests. Exits 1 when one failed or was skipped, unless the skip names its platform.

    python tests/integration/dns/run_tests.py

A skipped end-to-end test is a missing result, so a skip without "platform:" in its reason fails
the run. Pass UNBOUND_SBIN when Unbound is not on PATH or in its usual directory.
"""

import os
import sys
import unittest

start = os.path.dirname(os.path.abspath(__file__))
result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.discover(start, pattern="test_*.py"))
for test, reason in result.skipped:
    print("SKIPPED %s: %s" % (test.id(), reason))
unexplained = [test.id() for test, reason in result.skipped if not reason.startswith("platform:")]
if unexplained:
    print("%d test(s) skipped without naming a platform" % len(unexplained))
sys.exit(0 if result.wasSuccessful() and not unexplained else 1)
