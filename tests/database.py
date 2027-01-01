#!/usr/bin/env python3
"""Tests to read from and write SQLite databases."""

import contextlib
import os
import sqlite3
import unittest

from winevtrc import database
from winevtrc import errors

from tests import test_lib


class _TestConnection:
    """SQLite connection of which the cursor cannot be used."""

    def __init__(self, cursor_error):
        """Initializes a connection.

        Args:
          cursor_error (Exception): error raised when a cursor is requested or
              None to return no cursor.
        """
        super().__init__()
        self._cursor_error = cursor_error

    def cursor(self):  # pylint: disable=invalid-name
        """Retrieves a cursor, which is None if there is no cursor error.

        Raises:
          Exception: if a cursor error is set.
        """
        if self._cursor_error:
            raise self._cursor_error


class _TestSQLite3Module:
    """Replacement of the sqlite3 module that returns a fixed connection."""

    OperationalError = sqlite3.OperationalError

    def __init__(self, connection):
        """Initializes a module.

        Args:
          connection (object): connection returned by connect.
        """
        super().__init__()
        self._connection = connection

    def connect(self, unused_filename):  # pylint: disable=invalid-name
        """Opens a connection.

        Returns:
          object: connection.
        """
        return self._connection


class _TestFailingCursor:
    """SQLite cursor that fails to execute queries."""

    def execute(self, unused_query):  # pylint: disable=invalid-name
        """Executes a query.

        Raises:
          OperationalError: always.
        """
        raise sqlite3.OperationalError("query failure")


class _TestReaderWithoutMessageFileKeys(database.ResourcesSQLite3DatabaseReader):
    """Resources database reader without message file keys."""

    def _GetEventLogProviderKey(self, log_source):
        """Retrieves the Event Log provider key.

        Args:
          log_source (str): Event Log source.

        Returns:
          int: Event Log provider key.
        """
        return 1

    def _GetMessageFileKeys(self, event_log_provider_key):
        """Retrieves the message file keys.

        Args:
          event_log_provider_key (int): the Event Log provider key.

        Returns:
          None: there are no message file keys.
        """
        return None


class SQLite3DatabaseFileTest(test_lib.BaseTestCase):
    """Tests for the SQLite database file."""

    def testOpenClose(self):
        """Tests the Open and Close functions."""
        test_file_path = self._GetTestFilePath(["winevt-rc.db"])
        self._SkipIfPathNotExists(test_file_path)

        database_file = database.SQLite3DatabaseFile()
        database_file.Open(test_file_path, read_only=True)

        with self.assertRaises(OSError):
            database_file.Open(test_file_path, read_only=True)

        database_file.Close()

        # Test close after close.
        with self.assertRaises(OSError):
            database_file.Close()

    def testCreateTable(self):
        """Tests the CreateTable function."""
        database_file = database.SQLite3DatabaseFile()
        table_name = "event_log_providers"
        column_names = ["log_source", "log_type", "provider_guid"]

        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "winevt-rc.db")
            database_file.Open(test_file_path)

            database_file.CreateTable(table_name, column_names)

            database_file.Close()

        with self.assertRaises(OSError):
            database_file.CreateTable(table_name, column_names)

    def testCreateTableReadOnly(self):
        """Tests the CreateTable function read-only mode."""
        database_file = database.SQLite3DatabaseFile()
        table_name = "event_log_providers"
        column_names = ["log_source", "log_type", "provider_guid"]

        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "winevt-rc.db")
            database_file.Open(test_file_path, read_only=True)

            with self.assertRaises(OSError):
                database_file.CreateTable(table_name, column_names)

            database_file.Close()

    def testGetValues(self):
        """Tests the GetValues function."""
        test_file_path = self._GetTestFilePath(["winevt-rc.db"])
        self._SkipIfPathNotExists(test_file_path)

        database_file = database.SQLite3DatabaseFile()
        database_file.Open(test_file_path, read_only=True)

        generator = database_file.GetValues(["metadata"], ["name", "value"], "")
        values_dict = next(generator)
        self.assertIsNotNone(values_dict)

        generator = database_file.GetValues(["bogus"], ["name", "value"], "")

        with self.assertRaises(errors.BackendError):
            next(generator)

        database_file.Close()

        with self.assertRaises(OSError):
            database_file.GetValues(["metadata"], ["name", "value"], "")

    def testHasTable(self):
        """Tests the HasTable function."""
        test_file_path = self._GetTestFilePath(["winevt-rc.db"])
        self._SkipIfPathNotExists(test_file_path)

        database_file = database.SQLite3DatabaseFile()
        database_file.Open(test_file_path, read_only=True)

        result = database_file.HasTable("metadata")
        self.assertTrue(result)

        result = database_file.HasTable("bogus")
        self.assertFalse(result)

        database_file.Close()

        with self.assertRaises(OSError):
            database_file.HasTable("metadata")

    def testInsertValues(self):
        """Tests the InsertValues function."""
        database_file = database.SQLite3DatabaseFile()
        table_name = "event_log_providers"
        column_names = ["log_source", "log_type", "provider_guid"]
        values = [
            "LocationNotifications",
            "Application",
            "{5b93cdfa-5f51-45e0-9fde-296983129e6c}",
        ]

        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "winevt-rc.db")
            database_file.Open(test_file_path)

            database_file.CreateTable(table_name, column_names)

            database_file.InsertValues(table_name, column_names, values)

            database_file.InsertValues(table_name, column_names, [1, 1.0, None])

            database_file.InsertValues(table_name, column_names, [])

            with self.assertRaises(OSError):
                database_file.InsertValues(
                    table_name, column_names, [database_file, "", ""]
                )

            database_file.Close()

        with self.assertRaises(OSError):
            database_file.InsertValues(table_name, column_names, values)

    def testInsertValuesReadOnly(self):
        """Tests the CreInsertValues function read-only mode."""
        database_file = database.SQLite3DatabaseFile()
        table_name = "event_log_providers"
        column_names = ["log_source", "log_type", "provider_guid"]
        values = [
            "LocationNotifications",
            "Application",
            "{5b93cdfa-5f51-45e0-9fde-296983129e6c}",
        ]

        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "winevt-rc.db")
            database_file.Open(test_file_path, read_only=True)

            with self.assertRaises(OSError):
                database_file.InsertValues(table_name, column_names, values)

            database_file.Close()

    def testBackendError(self):
        """Tests the handling of errors of the database back-end."""
        database_file = database.SQLite3DatabaseFile()

        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "test.db")
            database_file.Open(test_file_path)
            database_file.CreateTable("table1", ["column1"])

            with self.assertRaises(errors.BackendError):
                database_file.CreateTable("table1", ["column1"])

            with self.assertRaises(errors.BackendError):
                database_file.InsertValues("bogus", ["column1"], ["value"])

            with test_lib.ReplaceAttribute(
                database_file, "_cursor", _TestFailingCursor()
            ):
                with self.assertRaisesRegex(errors.BackendError, "query failure"):
                    database_file.HasTable("table1")

            self.assertTrue(database_file.HasTable("table1"))

            self.assertEqual(
                list(database_file.GetValues(["table1"], ["column1"], "")), []
            )

            database_file.Close()

        self.assertIsNone(database_file.filename)
        self.assertIsNone(database_file.read_only)

    def _OpenWithConnection(self, connection):
        """Opens a database file with a replaced SQLite connection.

        Args:
          connection (object): connection.

        Returns:
          bool: result of the Open function.
        """
        sqlite3_module = _TestSQLite3Module(connection)
        with test_lib.ReplaceAttribute(database, "sqlite3", sqlite3_module):
            return database.SQLite3DatabaseFile().Open("test.db")

    def testOpenFailure(self):
        """Tests the Open function with a failing database back-end."""
        result = self._OpenWithConnection(None)
        self.assertFalse(result)

        result = self._OpenWithConnection(_TestConnection(None))
        self.assertFalse(result)

        error = sqlite3.OperationalError("cursor failure")
        with self.assertRaisesRegex(errors.BackendError, "cursor failure"):
            self._OpenWithConnection(_TestConnection(error))

    def testInsertAndGetValues(self):
        """Tests the InsertValues and GetValues functions."""
        database_file = database.SQLite3DatabaseFile()
        column_names = ["column1", "column2"]

        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "test.db")
            result = database_file.Open(test_file_path)
            self.assertTrue(result)
            self.assertEqual(database_file.filename, test_file_path)
            self.assertFalse(database_file.read_only)

            database_file.CreateTable("table1", column_names)
            database_file.InsertValues("table1", column_names, ['say "hi"', 5])
            database_file.InsertValues("table1", column_names, [1.5, None])
            database_file.Close()

            # Check that the values are stored after the database is closed.
            database_file.Open(test_file_path, read_only=True)
            values = list(database_file.GetValues(["table1"], column_names, ""))
            self.assertEqual(
                values,
                [
                    {"column1": 'say "hi"', "column2": 5},
                    {"column1": 1.5, "column2": None},
                ],
            )

            values = list(
                database_file.GetValues(["table1"], column_names, "column2 == 5")
            )
            self.assertEqual(values, [{"column1": 'say "hi"', "column2": 5}])

            database_file.Close()


class ResourcesSQLite3DatabaseReaderTest(test_lib.BaseTestCase):
    """Tests for the resources SQLite database reader."""

    # pylint: disable=protected-access

    def testGetEventLogProviderKey(self):
        """Tests the _GetEventLogProviderKey function."""
        test_file_path = self._GetTestFilePath(["winevt-rc.db"])
        self._SkipIfPathNotExists(test_file_path)

        database_reader = database.ResourcesSQLite3DatabaseReader()
        database_reader.Open(test_file_path)

        database_reader._GetEventLogProviderKey("Security")

        database_reader.Close()

    # TODO: add test for _GetMessage
    # TODO: add test for _GetMessageFileKeys
    # TODO: add test for _GetMessageFilenames
    # TODO: add test for _GetMessages

    def testGetEventLogProviders(self):
        """Tests the GetEventLogProviders function."""
        test_file_path = self._GetTestFilePath(["winevt-rc.db"])
        self._SkipIfPathNotExists(test_file_path)

        database_reader = database.ResourcesSQLite3DatabaseReader()
        database_reader.Open(test_file_path)

        database_reader.GetEventLogProviders()

        database_reader.Close()

    # TODO: add test for GetMessage

    def testGetMessages(self):
        """Tests the GetMessages function."""
        test_file_path = self._GetTestFilePath(["winevt-rc.db"])
        self._SkipIfPathNotExists(test_file_path)

        database_reader = database.ResourcesSQLite3DatabaseReader()
        database_reader.Open(test_file_path)

        database_reader.GetMessages("bogus", 0x00000409)

        database_reader.Close()

    def testGetMetadataAttribute(self):
        """Tests the GetMetadataAttribute function."""
        test_file_path = self._GetTestFilePath(["winevt-rc.db"])
        self._SkipIfPathNotExists(test_file_path)

        database_reader = database.ResourcesSQLite3DatabaseReader()
        database_reader.Open(test_file_path)

        database_reader.GetMetadataAttribute("bogus")

        database_reader.Close()

    def _CreateTestDatabase(self, path):
        """Creates a resources database for testing.

        Args:
          path (str): path of the database file.
        """
        connection = sqlite3.connect(path)
        connection.executescript(
            "CREATE TABLE metadata (name TEXT, value TEXT);"
            "INSERT INTO metadata VALUES ('version', '1');"
            "INSERT INTO metadata VALUES ('twice', '1');"
            "INSERT INTO metadata VALUES ('twice', '2');"
            "CREATE TABLE event_log_providers ("
            "event_log_provider_key INTEGER, log_source TEXT, provider_guid TEXT);"
            "INSERT INTO event_log_providers VALUES (1, 'Source', '{guid}');"
            "INSERT INTO event_log_providers VALUES (2, 'Twice', NULL);"
            "INSERT INTO event_log_providers VALUES (3, 'Twice', NULL);"
            "CREATE TABLE message_files (message_file_key INTEGER, path TEXT);"
            "INSERT INTO message_files VALUES (1, 'event1.dll');"
            "INSERT INTO message_files VALUES (2, 'event2.dll');"
            "INSERT INTO message_files VALUES (3, 'category.dll');"
            "INSERT INTO message_files VALUES (4, 'parameter.dll');"
            "CREATE TABLE message_file_per_event_log_provider ("
            "message_file_key INTEGER, message_file_type TEXT, "
            "event_log_provider_key INTEGER);"
            "INSERT INTO message_file_per_event_log_provider "
            "VALUES (1, 'event', 1);"
            "INSERT INTO message_file_per_event_log_provider "
            "VALUES (2, 'event', 1);"
            "INSERT INTO message_file_per_event_log_provider "
            "VALUES (3, 'category', 1);"
            "INSERT INTO message_file_per_event_log_provider "
            "VALUES (4, 'parameter', 1);"
            "CREATE TABLE message_table_1_0x00000409 ("
            "message_identifier TEXT, message_string TEXT);"
            "INSERT INTO message_table_1_0x00000409 "
            "VALUES ('0x00000001', 'one');"
            "INSERT INTO message_table_1_0x00000409 "
            "VALUES ('0x00000003', 'three');"
            "INSERT INTO message_table_1_0x00000409 "
            "VALUES ('0x00000003', 'three again');"
            "CREATE TABLE message_table_2_0x00000409 ("
            "message_identifier TEXT, message_string TEXT);"
            "INSERT INTO message_table_2_0x00000409 "
            "VALUES ('0x00000002', 'two');"
        )
        connection.commit()
        connection.close()

    @contextlib.contextmanager
    def _OpenTestDatabaseReader(self):
        """Opens a database reader of a test database.

        Yields:
          ResourcesSQLite3DatabaseReader: database reader.
        """
        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "test.db")
            self._CreateTestDatabase(test_file_path)

            database_reader = database.ResourcesSQLite3DatabaseReader()
            database_reader.Open(test_file_path)
            try:
                yield database_reader
            finally:
                database_reader.Close()

    def testGetEventLogProviderKeyValues(self):
        """Tests the _GetEventLogProviderKey function results."""
        with self._OpenTestDatabaseReader() as database_reader:
            key = database_reader._GetEventLogProviderKey("Source")
            self.assertEqual(key, 1)

            key = database_reader._GetEventLogProviderKey("bogus")
            self.assertIsNone(key)

            with self.assertRaises(OSError):
                database_reader._GetEventLogProviderKey("Twice")

    def testGetEventLogProvidersValues(self):
        """Tests the GetEventLogProviders function results."""
        with self._OpenTestDatabaseReader() as database_reader:
            providers = list(database_reader.GetEventLogProviders())

        self.assertEqual(
            [(provider.log_source, provider.identifier) for provider in providers],
            [("Source", "{guid}"), ("Twice", None), ("Twice", None)],
        )
        self.assertEqual(providers[0].event_message_files, {"event1.dll", "event2.dll"})
        self.assertEqual(providers[0].category_message_files, {"category.dll"})
        self.assertEqual(providers[0].parameter_message_files, {"parameter.dll"})
        self.assertEqual(providers[1].event_message_files, set())

    def testGetMessage(self):
        """Tests the GetMessage function."""
        with self._OpenTestDatabaseReader() as database_reader:
            message_string = database_reader.GetMessage("Source", 0x0409, 1)
            self.assertEqual(message_string, "one")

            # Stored in the message table of the second message file.
            message_string = database_reader.GetMessage("Source", 0x0409, 2)
            self.assertEqual(message_string, "two")

            message_string = database_reader.GetMessage("Source", 0x0409, 4)
            self.assertIsNone(message_string)

            # There are no message tables for this LCID.
            message_string = database_reader.GetMessage("Source", 0x0407, 1)
            self.assertIsNone(message_string)

            message_string = database_reader.GetMessage("bogus", 0x0409, 1)
            self.assertIsNone(message_string)

            with self.assertRaises(OSError):
                database_reader.GetMessage("Source", 0x0409, 3)

    def testGetMessageWithoutMessageFileKeys(self):
        """Tests the GetMessage function without message file keys."""
        database_reader = _TestReaderWithoutMessageFileKeys()

        message_string = database_reader.GetMessage("Source", 0x0409, 1)
        self.assertIsNone(message_string)

    def testGetMessagesValues(self):
        """Tests the GetMessages function results."""
        with self._OpenTestDatabaseReader() as database_reader:
            messages = list(database_reader.GetMessages("Source", 0x0409))
            self.assertEqual(
                messages,
                [
                    ("0x00000001", "one"),
                    ("0x00000003", "three"),
                    ("0x00000003", "three again"),
                    ("0x00000002", "two"),
                ],
            )

            messages = list(database_reader.GetMessages("Source", 0x0407))
            self.assertEqual(messages, [])

            messages = list(database_reader.GetMessages("bogus", 0x0409))
            self.assertEqual(messages, [])

    def testGetMetadataAttributeValues(self):
        """Tests the GetMetadataAttribute function results."""
        with self._OpenTestDatabaseReader() as database_reader:
            value = database_reader.GetMetadataAttribute("version")
            self.assertEqual(value, "1")

            value = database_reader.GetMetadataAttribute("bogus")
            self.assertIsNone(value)

            with self.assertRaises(OSError):
                database_reader.GetMetadataAttribute("twice")

    def testGetMetadataAttributeWithoutMetadataTable(self):
        """Tests the GetMetadataAttribute function without a metadata table."""
        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "test.db")

            database_reader = database.ResourcesSQLite3DatabaseReader()
            database_reader.Open(test_file_path)
            value = database_reader.GetMetadataAttribute("version")
            database_reader.Close()

        self.assertIsNone(value)


if __name__ == "__main__":
    unittest.main()
