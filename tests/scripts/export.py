#!/usr/bin/env python3
"""Tests for the script to export extracted strings."""

import contextlib
import io
import os
import sqlite3
import unittest

from acstore import sqlite_store

from winevtrc import exporter
from winevtrc import resources
from winevtrc.scripts import export

from tests import test_lib


def _CreateEventLogProvider(name, log_types=None, log_sources=None):
    """Creates an Event Log provider.

    Args:
      name (str): name.
      log_types (Optional[list[str]]): log types.
      log_sources (Optional[list[str]]): log sources.

    Returns:
      WinevtResourcesEventLogProvider: Event Log provider.
    """
    event_log_provider = resources.WinevtResourcesEventLogProvider()
    event_log_provider.name = name
    event_log_provider.log_types = list(log_types or [])
    event_log_provider.log_sources = list(log_sources or [])
    event_log_provider.windows_version = "Windows 7"
    event_log_provider.category_message_files = []
    event_log_provider.event_message_files = []
    event_log_provider.parameter_message_files = []
    return event_log_provider


def _CreateMessageFileDatabase(path, messages):
    """Creates a message file database with a message string mapping.

    Args:
      path (str): path of the message file database.
      messages (dict[int, str]): message strings per identifier.
    """
    test_lib.CreateMessageFileDatabase(path, "1.0.0.0", messages)

    store = sqlite_store.SQLiteAttributeContainerStore()
    store.Open(path=path, read_only=False)
    store.AddAttributeContainer(
        resources.WinevtResourcesMessageStringMapping(
            event_identifier=5, message_identifier=1, provider_identifier="{guid}"
        )
    )
    store.Close()


def _CreateSourceDirectory(path, with_message_file=True):
    """Creates a directory with Event Log resource databases.

    Args:
      path (str): path of the directory.
      with_message_file (Optional[bool]): True if a message file database should
          be created.
    """
    store = sqlite_store.SQLiteAttributeContainerStore()
    store.Open(path=os.path.join(path, "winevt-kb.db"), read_only=False)
    store.AddAttributeContainer(
        _CreateEventLogProvider(
            "Provider", log_types=["System"], log_sources=["Source"]
        )
    )
    if with_message_file:
        _CreateMessageFileDatabase(
            os.path.join(path, "test.dll.db"), {1: "User %1\r\n", 2: "two"}
        )
        store.AddAttributeContainer(
            resources.WinevtResourcesMessageFileDatabase(
                database_filename="test.dll.db", windows_path="C:\\test.dll"
            )
        )

    store.Close()


def _ReadContainers(path, container_type):
    """Reads the attribute containers of a message resource database.

    Args:
      path (str): path of the database.
      container_type (str): container type.

    Returns:
      list[AttributeContainer]: attribute containers.
    """
    store = export.MessageResourceAttributeContainerStore()
    return test_lib.ReadAttributeContainers(path, container_type, store=store)


class _TestMessageFile:
    """Message file with message tables for testing.

    Attributes:
      name (str): name of the message file.
      windows_path (str): Windows path of the message file.
    """

    def __init__(self):
        """Initializes a message file."""
        super().__init__()
        self.name = "my test.dll"
        self.windows_path = "C:\\my test.dll"

    def GetMessageTables(self):
        """Retrieves the message tables.

        Returns:
          list[MessageTable]: message tables.
        """
        message_table = resources.MessageTable(0x0409)
        message_table.file_versions = ["1.0.0.0"]
        message_table.message_strings = {1: "one"}
        return [message_table]


class _TestStdoutOutputWriter(export.StdoutOutputWriter):
    """Stdout output writer that records the message tables.

    Attributes:
      message_tables (list[MessageTable]): written message tables.
    """

    def __init__(self):
        """Initializes an output writer."""
        super().__init__()
        self.message_tables = []

    def _WriteMessageTable(self, message_table):
        """Records a message table.

        Args:
          message_table (MessageTable): message table.
        """
        self.message_tables.append(message_table)


class MessageResourceAttributeContainerStoreTest(test_lib.BaseTestCase):
    """Tests for the message resource attribute container store."""

    # pylint: disable=protected-access

    def testStringFormat(self):
        """Tests that the string format is stored in the database."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.db")

            store = export.MessageResourceAttributeContainerStore(
                string_format="pep3101"
            )
            store.Open(path=path, read_only=False)
            store.Close()

            store = export.MessageResourceAttributeContainerStore()
            store.Open(path=path, read_only=True)
            self.assertEqual(store._string_format, "pep3101")
            self.assertEqual(store.format_version, 20240929)
            self.assertEqual(store.serialization_format, "json")
            store.Close()

            connection = sqlite3.connect(path)
            connection.execute("DELETE FROM metadata WHERE key = 'string_format'")
            connection.commit()
            connection.close()

            store = export.MessageResourceAttributeContainerStore()
            with self.assertRaisesRegex(OSError, "Missing string format."):
                store.Open(path=path, read_only=True)


class DatabaseOutputWriterTest(test_lib.BaseTestCase):
    """Tests for the database output writer."""

    def testOpenClose(self):
        """Tests the Open and Close functions."""
        with test_lib.TempDirectory() as temporary_directory:
            output_writer = export.DatabaseOutputWriter(temporary_directory)
            self.assertFalse(output_writer.Open())
            output_writer.Close()

            path = os.path.join(temporary_directory, "test.db")
            output_writer = export.DatabaseOutputWriter(path)
            self.assertTrue(output_writer.Open())
            output_writer.Close()
            # Closing a second time has no effect.
            output_writer.Close()

            self.assertTrue(os.path.isfile(path))

    def testWriteEventLogProvider(self):
        """Tests the WriteEventLogProvider function."""
        export_event_log_provider = exporter.ExportEventLogProvider("Provider")
        export_event_log_provider.providers_with_versions = [
            (_CreateEventLogProvider("Provider", log_sources=["First"]), ["v1"]),
            (_CreateEventLogProvider("Provider", log_sources=["Second"]), ["v2"]),
        ]

        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.db")
            output_writer = export.DatabaseOutputWriter(path)
            output_writer.Open()

            with self.assertLogs(level="WARNING") as log_context:
                output_writer.WriteEventLogProvider(export_event_log_provider)

            output_writer.Close()

            providers = _ReadContainers(
                path, resources.WinevtResourcesEventLogProvider.CONTAINER_TYPE
            )

        self.assertEqual(
            log_context.output,
            [
                "WARNING:root:More than one definitions for event provider: "
                "Provider defaulting to first."
            ],
        )
        self.assertEqual([provider.log_sources for provider in providers], [["First"]])

    def testWriteMessageFile(self):
        """Tests the WriteMessageFile function."""
        for string_format, expected_string in (
            ("wrc", "User %1\r\n"),
            ("pep3101", "User {0:s}"),
        ):
            with test_lib.TempDirectory() as temporary_directory:
                source_path = os.path.join(temporary_directory, "test.dll.db")
                _CreateMessageFileDatabase(source_path, {1: "User %1\r\n"})

                attribute_container = resources.WinevtResourcesMessageFileDatabase(
                    database_filename="test.dll.db", windows_path="C:\\test.dll"
                )
                message_file = exporter.MessageFileAttributeContainerStore(
                    attribute_container
                )
                message_file.Open(source_path)

                path = os.path.join(temporary_directory, "test.db")
                output_writer = export.DatabaseOutputWriter(
                    path, string_format=string_format
                )
                output_writer.Open()
                output_writer.WriteMessageFile(message_file)
                output_writer.Close()
                message_file.Close()

                message_files = _ReadContainers(
                    path, resources.WinevtResourcesMessageFile.CONTAINER_TYPE
                )
                message_tables = _ReadContainers(
                    path, resources.MessageTableDescriptor.CONTAINER_TYPE
                )
                message_strings = _ReadContainers(
                    path, resources.WinevtResourcesMessageString.CONTAINER_TYPE
                )
                mappings = _ReadContainers(
                    path,
                    resources.WinevtResourcesMessageStringMapping.CONTAINER_TYPE,
                )

            self.assertEqual(
                [message_file.windows_path for message_file in message_files],
                ["C:\\test.dll"],
            )
            self.assertEqual(
                [message_table.language_identifier for message_table in message_tables],
                [0x0409],
            )
            self.assertEqual(
                [
                    (message_string.message_identifier, message_string.text)
                    for message_string in message_strings
                ],
                [(1, expected_string)],
            )
            self.assertEqual(
                message_strings[0].GetMessageTableIdentifier().CopyToString(),
                message_tables[0].GetIdentifier().CopyToString(),
            )
            self.assertEqual([mapping.event_identifier for mapping in mappings], [5])
            self.assertEqual(
                mappings[0].GetMessageFileIdentifier().CopyToString(),
                message_files[0].GetIdentifier().CopyToString(),
            )


class DocumentationFilesOutputWriterTest(test_lib.BaseTestCase):
    """Tests for the documentation files output writer."""

    def testOpenClose(self):
        """Tests the Open and Close functions on a missing directory."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "bogus")
            output_writer = export.DocumentationFilesOutputWriter(path)
            self.assertFalse(output_writer.Open())
            output_writer.Close()

            self.assertFalse(os.path.exists(path))

    def testWrite(self):
        """Tests the WriteEventLogProvider and WriteMessageFile functions."""
        export_event_log_provider = exporter.ExportEventLogProvider("My Provider/Log")
        export_event_log_provider.providers_with_versions = [
            (_CreateEventLogProvider("My Provider/Log"), ["Windows 7"])
        ]

        with test_lib.TempDirectory() as temporary_directory:
            output_writer = export.DocumentationFilesOutputWriter(temporary_directory)
            self.assertTrue(output_writer.Open())
            output_writer.WriteEventLogProvider(export_event_log_provider)
            output_writer.WriteMessageFile(_TestMessageFile())
            output_writer.Close()

            sources_path = os.path.join(temporary_directory, "docs", "sources")
            providers_path = os.path.join(sources_path, "eventlog-providers")
            message_files_path = os.path.join(sources_path, "message-files")

            provider_text = test_lib.ReadTextFile(
                os.path.join(providers_path, "Provider-My-Provider-Log.md")
            )
            providers_index = test_lib.ReadTextFile(
                os.path.join(providers_path, "index.rst")
            )
            message_file_text = test_lib.ReadTextFile(
                os.path.join(message_files_path, "MessageFile-my-test.dll.md")
            )
            message_files_index = test_lib.ReadTextFile(
                os.path.join(message_files_path, "index.rst")
            )

        self.assertIn("* Windows 7\n", provider_text)
        self.assertIn("<td>My Provider/Log</td>", provider_text)
        self.assertIn(
            "   My Provider/Log <Provider-My-Provider-Log>\n", providers_index
        )
        self.assertIn("0x00000001 | one\n", message_file_text)
        self.assertIn("   my test.dll <MessageFile-my-test.dll>\n", message_files_index)

    def testWriteMessageFileFailure(self):
        """Tests the WriteMessageFile function if the message file is not readable."""

        class _TestFailingMessageFile(_TestMessageFile):
            """Message file of which the message tables cannot be read."""

            def GetMessageTables(self):
                """Retrieves the message tables.

                Raises:
                  OSError: always.
                """
                raise OSError("read failure")

        with test_lib.TempDirectory() as temporary_directory:
            output_writer = export.DocumentationFilesOutputWriter(temporary_directory)
            output_writer.Open()

            with self.assertRaisesRegex(OSError, "read failure"):
                output_writer.WriteMessageFile(_TestFailingMessageFile())

            output_writer.Close()

            path = os.path.join(
                temporary_directory, "docs", "sources", "message-files", "index.rst"
            )
            message_files_index = test_lib.ReadTextFile(path)

        # A message file that failed to be written is not added to the index.
        self.assertNotIn("my test.dll", message_files_index)


class StdoutOutputWriterTest(test_lib.BaseTestCase):
    """Tests for the stdout output writer."""

    # pylint: disable=protected-access

    def testOpenClose(self):
        """Tests the Open and Close functions."""
        output_writer = export.StdoutOutputWriter()
        self.assertTrue(output_writer.Open())
        output_writer.Close()

    def testWriteMessageTable(self):
        """Tests the _WriteMessageTable function."""
        # Note that the function requires the LCID as a hexadecimal string.
        message_table = resources.MessageTable("0x00000409")
        message_table.message_strings = {1: "a\r\n", 0x1000: "b\tc"}

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            export.StdoutOutputWriter()._WriteMessageTable(message_table)

        self.assertEqual(
            output.getvalue(),
            (
                "en-US (LCID: 0x00000409)\n"
                "\n"
                "Message identifier\tMessage string\n"
                "0x00000001\ta\\r\\n\n"
                "0x00001000\tb\\tc\n"
                "\n"
            ),
        )

    def testWriteMessageTableUnknownLanguage(self):
        """Tests the _WriteMessageTable function with an unknown LCID."""
        message_table = resources.MessageTable("0x0000ffff")

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            export.StdoutOutputWriter()._WriteMessageTable(message_table)

        self.assertEqual(
            output.getvalue(),
            " (LCID: 0x0000ffff)\n\nMessage identifier\tMessage string\n\n",
        )

    def testWriteEventLogProvider(self):
        """Tests the WriteEventLogProvider function."""
        event_log_provider = _CreateEventLogProvider(
            "Provider",
            log_types=["Application", "System"],
            log_sources=["First", "Second"],
        )
        event_log_provider.identifier = "{guid}"

        export_event_log_provider = exporter.ExportEventLogProvider("Provider")
        export_event_log_provider.providers_with_versions = [
            (event_log_provider, ["v1"]),
            (_CreateEventLogProvider(None), ["v2"]),
        ]

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            export.StdoutOutputWriter().WriteEventLogProvider(export_event_log_provider)

        self.assertEqual(
            output.getvalue(),
            (
                "Name\t: Provider\n"
                "Identifier\t: {guid}\n"
                "Log type(s)\t: Application\n"
                "\t\t: System\n"
                "Log source(s)\t: First\n"
                "\t\t: Second\n"
            ),
        )

    def testWriteMessageFile(self):
        """Tests the WriteMessageFile function."""
        with test_lib.TempDirectory() as temporary_directory:
            source_path = os.path.join(temporary_directory, "test.dll.db")
            _CreateMessageFileDatabase(source_path, {1: "one"})

            message_file = exporter.MessageFileAttributeContainerStore(
                resources.WinevtResourcesMessageFileDatabase(
                    database_filename="test.dll.db", windows_path="C:\\test.dll"
                )
            )
            message_file.Open(source_path)

            output_writer = _TestStdoutOutputWriter()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                output_writer.WriteMessageFile(message_file)

            message_file.Close()

        self.assertEqual(output.getvalue().split("\n")[0], "test.dll")
        self.assertEqual(
            [table.message_strings for table in output_writer.message_tables],
            [{1: "one"}],
        )


class ExportScriptTest(test_lib.BaseTestCase):
    """Tests for the Main function of the export script."""

    def testScript(self):
        """Tests running the module as a script."""
        exit_code, output = test_lib.RunScript(export)

        self.assertEqual(exit_code, 1)
        self.assertTrue(output.startswith("Source value is missing.\n"))

    def testMainErrors(self):
        """Tests the Main function with invalid arguments."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "bogus")

            exit_code, output = test_lib.RunMain(export.Main, [path])
            self.assertEqual(exit_code, 1)
            self.assertEqual(output, "Invalid source.\n\n")

            for option in ("--database", "--wiki"):
                output_path = path
                if option == "--database":
                    output_path = temporary_directory

                exit_code, output = test_lib.RunMain(
                    export.Main, [option, output_path, temporary_directory]
                )
                self.assertEqual(exit_code, 1)
                self.assertEqual(output, "Unable to open output writer.\n\n")

    def testMainExportFailure(self):
        """Tests the Main function if the source cannot be exported."""
        with test_lib.TempDirectory() as temporary_directory:
            # There is no winevt-kb.db in the source directory.
            with self.assertRaises(OSError):
                test_lib.RunMain(
                    export.Main, ["--wiki", temporary_directory, temporary_directory]
                )

            path = os.path.join(
                temporary_directory, "docs", "sources", "message-files", "index.rst"
            )
            # The output writer is closed, hence the index has been written.
            message_files_index = test_lib.ReadTextFile(path)

        self.assertTrue(message_files_index.startswith("#############\n"))

    def testMainDatabase(self):
        """Tests the Main function with database output."""
        with test_lib.TempDirectory() as temporary_directory:
            _CreateSourceDirectory(temporary_directory)
            path = os.path.join(temporary_directory, "winevt-rc.db")

            with self.assertLogs(level="INFO"):
                exit_code, _ = test_lib.RunMain(
                    export.Main,
                    ["--db", path, "--string-format", "pep3101", temporary_directory],
                )

            providers = _ReadContainers(
                path, resources.WinevtResourcesEventLogProvider.CONTAINER_TYPE
            )
            message_strings = _ReadContainers(
                path, resources.WinevtResourcesMessageString.CONTAINER_TYPE
            )

        self.assertEqual(exit_code, 0)
        self.assertEqual([provider.name for provider in providers], ["Provider"])
        self.assertEqual(
            [message_string.text for message_string in message_strings],
            ["User {0:s}", "two"],
        )

    def testMainWiki(self):
        """Tests the Main function with documentation output."""
        with test_lib.TempDirectory() as temporary_directory:
            _CreateSourceDirectory(temporary_directory, with_message_file=False)

            exit_code, _ = test_lib.RunMain(
                export.Main, ["--wiki", temporary_directory, temporary_directory]
            )

            path = os.path.join(
                temporary_directory,
                "docs",
                "sources",
                "eventlog-providers",
                "Provider-Provider.md",
            )
            text = test_lib.ReadTextFile(path)

        self.assertEqual(exit_code, 0)
        self.assertTrue(text.startswith("## Provider\n"))
        self.assertIn("* Windows 7\n", text)

    def testMainStdout(self):
        """Tests the Main function with output to stdout."""
        with test_lib.TempDirectory() as temporary_directory:
            _CreateSourceDirectory(temporary_directory, with_message_file=False)

            exit_code, output = test_lib.RunMain(export.Main, [temporary_directory])

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            output,
            "Name\t: Provider\nLog type(s)\t: System\nLog source(s)\t: Source\n",
        )


if __name__ == "__main__":
    unittest.main()
