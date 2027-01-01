#!/usr/bin/env python3
"""Tests for the function decorators."""

import unittest

from winevtrc import decorators

from tests import test_lib


class DecoratorsTest(test_lib.BaseTestCase):
    """Tests for the function decorators."""

    def testDeprecated(self):
        """Tests the deprecated function."""

        def Add(first, second=0):
            """Adds two numbers."""
            return first + second

        Add.custom_attribute = "value"

        decorated_function = decorators.deprecated(Add)

        self.assertEqual(decorated_function.__name__, "Add")
        self.assertEqual(decorated_function.__doc__, "Adds two numbers.")
        self.assertEqual(getattr(decorated_function, "custom_attribute"), "value")

        # Note that assertWarnsRegex restores the warning filters, which are
        # changed by the decorated function.
        with self.assertWarnsRegex(
            DeprecationWarning, r"Call to deprecated function: Add\."
        ):
            result = decorated_function(1, second=2)

        self.assertEqual(result, 3)


if __name__ == "__main__":
    unittest.main()
