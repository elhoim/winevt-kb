#!/usr/bin/env python3
"""Tests for the script to query a winevt-kb SQLite database."""

import os
import sqlite3
import unittest

from winevtrc.scripts import query

from tests import test_lib


class QueryScriptTest(test_lib.BaseTestCase):
    """Tests for the query script."""

    def testScript(self):
        """Tests running the module as a script."""
        exit_code, output = test_lib.RunScript(query)

        self.assertEqual(exit_code, 1)
        self.assertTrue(output.startswith("Database value is missing.\n"))
        self.assertIn("MESSAGE_IDENTIFIER", output)

    def _RunQuery(self, arguments):
        """Runs the query script on a test database.

        Args:
          arguments (list[str]): command line arguments after the database.

        Returns:
          tuple[int, str]: exit code and output written to stdout.
        """
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.db")
            connection = sqlite3.connect(path)
            connection.executescript(
                "CREATE TABLE event_log_providers ("
                "event_log_provider_key INTEGER, log_source TEXT, "
                "provider_guid TEXT);"
                "INSERT INTO event_log_providers VALUES (1, 'Source', NULL);"
                "CREATE TABLE message_files (message_file_key INTEGER, path TEXT);"
                "CREATE TABLE message_file_per_event_log_provider ("
                "message_file_key INTEGER, message_file_type TEXT, "
                "event_log_provider_key INTEGER);"
                "INSERT INTO message_file_per_event_log_provider "
                "VALUES (1, 'event', 1);"
                "CREATE TABLE message_table_1_0x00000409 ("
                "message_identifier TEXT, message_string TEXT);"
                "INSERT INTO message_table_1_0x00000409 "
                "VALUES ('0x0000000a', 'ten');"
                "CREATE TABLE message_table_1_0x00000407 ("
                "message_identifier TEXT, message_string TEXT);"
                "INSERT INTO message_table_1_0x00000407 "
                "VALUES ('0x0000000a', 'zehn');"
            )
            connection.commit()
            connection.close()

            return test_lib.RunMain(query.Main, [path] + arguments)

    def testMainEventLogProviders(self):
        """Tests the Main function listing the Event Log providers."""
        exit_code, output = self._RunQuery([])

        self.assertEqual(exit_code, 0)
        self.assertEqual(output, "Event Log providers:\nSource\n")

    def testMainMessageStrings(self):
        """Tests the Main function listing the message strings."""
        exit_code, output = self._RunQuery(["Source"])

        self.assertEqual(exit_code, 0)
        self.assertEqual(output, "Message strings:\n0x0000000a:\tten\n")

        exit_code, output = self._RunQuery(["Source", "--lcid", "1031"])

        self.assertEqual(exit_code, 0)
        self.assertEqual(output, "Message strings:\n0x0000000a:\tzehn\n")

    def testMainMessageString(self):
        """Tests the Main function with a message identifier."""
        # The message identifier can be decimal or hexadecimal.
        for message_identifier in ("10", "0xa", "a"):
            exit_code, output = self._RunQuery(["Source", message_identifier])

            self.assertEqual(exit_code, 0)
            self.assertEqual(output, "Message string:\n0x0000000a:\tten\n")

        exit_code, output = self._RunQuery(["Source", "11"])

        self.assertEqual(exit_code, 0)
        self.assertEqual(output, "Message string:\n")

    def testMainUnsupportedMessageIdentifier(self):
        """Tests the Main function with an unsupported message identifier."""
        exit_code, output = self._RunQuery(["Source", "bogus"])

        self.assertEqual(exit_code, 1)
        self.assertEqual(output, "Unsupported message identifier: bogus\n")


if __name__ == "__main__":
    unittest.main()
