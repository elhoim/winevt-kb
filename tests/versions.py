#!/usr/bin/env python3
"""Tests for the Windows versions."""

import unittest

from winevtrc import versions

from tests import test_lib


class WindowsVersionsTest(test_lib.BaseTestCase):
    """Tests for the Windows versions."""

    def testKeyFunction(self):
        """Tests the KeyFunction function."""
        sort_key = versions.WindowsVersions.KeyFunction("Windows Vista")
        self.assertEqual(sort_key, (2007, "Windows Vista"))

        sort_key = versions.WindowsVersions.KeyFunction("bogus")
        self.assertEqual(sort_key, (9999, "bogus"))


if __name__ == "__main__":
    unittest.main()
