#!/usr/bin/env python3
"""Tests for the Windows Event Log message resource exporter."""

import contextlib
import io
import os
import unittest

from acstore import sqlite_store

from winevtrc import exporter
from winevtrc import resources

from tests import test_lib

_GREEN = "\x1b[0;32m"
_RED = "\x1b[0;31m"
_END = "\x1b[0m"


# pylint: disable=abstract-method
class _TestOutputWriter(exporter.ExporterOutputWriter):
    """Output writer that records what is written.

    Attributes:
      event_log_providers (list[ExportEventLogProvider]): written Event Log
          providers.
      message_files (list[tuple[str, str, list]]): name, Windows path and
          message tables of the written message files.
    """

    def __init__(self):
        """Initializes an output writer."""
        super().__init__()
        self.event_log_providers = []
        self.message_files = []

    def WriteEventLogProvider(self, export_event_log_provider):
        """Writes an Event Log provider.

        Args:
          export_event_log_provider (ExportEventLogProvider): Event Log provider.
        """
        self.event_log_providers.append(export_event_log_provider)

    def WriteMessageFile(self, message_file):
        """Writes a message file.

        Args:
          message_file (MessageFileAttributeContainerStore): message file.
        """
        message_tables = [
            (
                message_table.language_identifier,
                message_table.file_versions,
                message_table.message_strings,
            )
            for message_table in self.GetMessageTables(message_file)
        ]
        self.message_files.append(
            (message_file.name, message_file.windows_path, message_tables)
        )


class _TestFailingOutputWriter(_TestOutputWriter):
    """Output writer that fails to write message files.

    Attributes:
      message_file (MessageFileAttributeContainerStore): last message file.
    """

    def __init__(self):
        """Initializes an output writer."""
        super().__init__()
        self.message_file = None

    def WriteMessageFile(self, message_file):
        """Writes a message file.

        Args:
          message_file (MessageFileAttributeContainerStore): message file.

        Raises:
          RuntimeError: always.
        """
        self.message_file = message_file
        raise RuntimeError("failed")


class _TestDatabaseReader:
    """Database reader of Event Log providers."""

    def __init__(self, event_log_providers):
        """Initializes a database reader.

        Args:
          event_log_providers (list[EventLogProvider]): Event Log providers.
        """
        super().__init__()
        self._event_log_providers = event_log_providers

    def GetAttributeContainers(self, unused_container_type):
        """Retrieves the attribute containers.

        Returns:
          list[EventLogProvider]: Event Log providers.
        """
        return self._event_log_providers


def _CreateEventLogProvider(
    name=None, identifier=None, windows_version=None, event_message_files=None
):
    """Creates an Event Log provider.

    Args:
      name (Optional[str]): name.
      identifier (Optional[str]): identifier.
      windows_version (Optional[str]): Windows version.
      event_message_files (Optional[list[str]]): event message files.

    Returns:
      WinevtResourcesEventLogProvider: Event Log provider.
    """
    event_log_provider = resources.WinevtResourcesEventLogProvider()
    event_log_provider.name = name
    event_log_provider.identifier = identifier
    event_log_provider.windows_version = windows_version
    event_log_provider.event_message_files = list(event_message_files or [])
    return event_log_provider


class ExporterOutputWriterTest(test_lib.BaseTestCase):
    """Tests for the exporter output writer."""

    # pylint: disable=protected-access

    def _DiffMessageString(self, message_string, other_message_string):
        """Determines the output of the difference of 2 message strings.

        Args:
          message_string (list[str]): message string.
          other_message_string (list[str]): other message string.

        Returns:
          list[str]: lines written to stdout.
        """
        output_writer = exporter.ExporterOutputWriter()

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertLogs(level="WARNING") as log_context:
                output_writer._DiffMessageString(
                    "1.0.0.0", 0x0409, 7, message_string, other_message_string
                )

        self.assertEqual(
            log_context.output,
            [
                "WARNING:root:Found duplicate alternating message string: "
                "0x00000007 in LCID: 0x00000409 and version: 1.0.0.0."
            ],
        )
        return output.getvalue().split("\n")

    def testDiffMessageStringInsertedLine(self):
        """Tests the _DiffMessageString function with an inserted line."""
        lines = self._DiffMessageString(["same"], ["same", "added"])
        self.assertEqual(lines, [f"{_GREEN:s}+ added{_END:s}", ""])

    def testDiffMessageStringDeletedLine(self):
        """Tests the _DiffMessageString function with a deleted line."""
        lines = self._DiffMessageString(["same", "removed"], ["same"])
        self.assertEqual(lines, [f"{_RED:s}- removed{_END:s}", ""])

    def testDiffMessageStringReplacedCharacters(self):
        """Tests the _DiffMessageString function with replaced characters."""
        lines = self._DiffMessageString(["abXcd"], ["abYcd"])
        self.assertEqual(
            lines,
            [
                f"+ ab{_GREEN:s}Y{_END:s}cd",
                f"- ab{_RED:s}X{_END:s}cd",
                "",
            ],
        )

    def testGetMessageTables(self):
        """Tests the GetMessageTables function."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.dll.db")
            # The file versions are not in numeric order.
            test_lib.CreateMessageFileDatabase(
                path, "10.0.0.0", {1: "new text", 2: "b", 4: "d"}
            )
            test_lib.CreateMessageFileDatabase(
                path, "2.0.0.0", {1: "text", 2: "b", 3: "c"}
            )
            test_lib.CreateMessageFileDatabase(
                path, "9.0.0.0", {1: "text", 2: "b", 3: "c"}
            )

            message_file = sqlite_store.SQLiteAttributeContainerStore()
            message_file.Open(path=path, read_only=True)

            output_writer = exporter.ExporterOutputWriter()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                with self.assertLogs(level="WARNING") as log_context:
                    message_tables = list(output_writer.GetMessageTables(message_file))

            message_file.Close()

        self.assertEqual(
            [table.file_versions for table in message_tables],
            [["2.0.0.0", "9.0.0.0"], ["10.0.0.0"]],
        )
        self.assertEqual(
            [table.language_identifier for table in message_tables], [0x0409, 0x0409]
        )
        self.assertEqual(message_tables[0].message_strings, {1: "text", 2: "b", 3: "c"})
        self.assertEqual(
            message_tables[1].message_strings, {1: "new text", 2: "b", 4: "d"}
        )

        log_output = "\n".join(log_context.output)
        self.assertEqual(len(log_context.output), 3)
        self.assertIn(
            "Found duplicate alternating message string: 0x00000001", log_output
        )
        self.assertIn(
            "Message string: 0x00000003 was removed in LCID: 0x00000409 and "
            "version: 10.0.0.0.",
            log_output,
        )
        self.assertIn(
            "Message string: 0x00000004 was added in LCID: 0x00000409 and "
            "version: 10.0.0.0.",
            log_output,
        )
        self.assertEqual(
            output.getvalue(), f"+ {_GREEN:s}new {_END:s}text\n- {_RED:s}{_END:s}text\n"
        )


class ExporterTest(test_lib.BaseTestCase):
    """Tests for the Windows Event Log message resource exporter."""

    # pylint: disable=protected-access

    def testCompareEventLogProviders(self):
        """Tests the _CompareEventLogProviders function."""
        exporter_object = exporter.Exporter()

        first = _CreateEventLogProvider(identifier="{a}")
        second = _CreateEventLogProvider(identifier="{b}")
        self.assertFalse(exporter_object._CompareEventLogProviders(first, second))

        for attribute_name in (
            "category_message_files",
            "event_message_files",
            "parameter_message_files",
        ):
            first = _CreateEventLogProvider()
            second = _CreateEventLogProvider()
            setattr(first, attribute_name, ["A.dll"])

            setattr(second, attribute_name, ["a.DLL"])
            result = exporter_object._CompareEventLogProviders(first, second)
            self.assertTrue(result, attribute_name)

            setattr(second, attribute_name, ["b.dll"])
            result = exporter_object._CompareEventLogProviders(first, second)
            self.assertFalse(result, attribute_name)

            # Values that are not set in the first provider are not compared.
            result = exporter_object._CompareEventLogProviders(
                _CreateEventLogProvider(), second
            )
            self.assertTrue(result, attribute_name)

    def testExportEventLogProviders(self):
        """Tests the _ExportEventLogProviders function."""
        providers = [
            _CreateEventLogProvider(
                name="b", windows_version="v1", event_message_files=["x.dll"]
            ),
            _CreateEventLogProvider(
                name="b", windows_version="v2", event_message_files=["x.dll"]
            ),
            _CreateEventLogProvider(
                name="b", windows_version="v3", event_message_files=["y.dll"]
            ),
        ]
        provider_without_name = _CreateEventLogProvider(windows_version="v1")
        provider_without_name.log_sources = ["c", "a"]
        providers.append(provider_without_name)

        output_writer = _TestOutputWriter()
        exporter_object = exporter.Exporter()
        exporter_object._ExportEventLogProviders(
            _TestDatabaseReader(providers), output_writer
        )

        self.assertEqual(
            [provider.name for provider in output_writer.event_log_providers],
            ["a", "b"],
        )
        self.assertEqual(
            output_writer.event_log_providers[1].providers_with_versions,
            [(providers[0], ["v1", "v2"]), (providers[2], ["v3"])],
        )

    def _CreateSourceDirectory(self, path):
        """Creates a directory with Event Log resource databases.

        Args:
          path (str): path of the directory.
        """
        test_lib.CreateMessageFileDatabase(
            os.path.join(path, "test.dll.db"), "1.0.0.0", {1: "one"}
        )

        store = sqlite_store.SQLiteAttributeContainerStore()
        store.Open(path=os.path.join(path, "winevt-kb.db"), read_only=False)
        store.AddAttributeContainer(_CreateEventLogProvider(name="Provider"))

        for filename in ("missing.dll.db", "test.dll.db"):
            store.AddAttributeContainer(
                resources.WinevtResourcesMessageFileDatabase(
                    database_filename=filename, windows_path="C:\\test.dll"
                )
            )
        store.Close()

    def testExport(self):
        """Tests the Export function."""
        output_writer = _TestOutputWriter()

        with test_lib.TempDirectory() as temporary_directory:
            self._CreateSourceDirectory(temporary_directory)

            exporter_object = exporter.Exporter()
            with self.assertLogs(level="INFO") as log_context:
                exporter_object.Export(temporary_directory, output_writer)

        self.assertEqual(
            [provider.name for provider in output_writer.event_log_providers],
            ["Provider"],
        )
        self.assertEqual(
            output_writer.message_files,
            [("test.dll", "C:\\test.dll", [(0x0409, ["1.0.0.0"], {1: "one"})])],
        )
        self.assertEqual(
            log_context.output,
            [
                "WARNING:root:Missing message file database: missing.dll.db.",
                "INFO:root:Processing: test.dll.db",
            ],
        )

    def testExportWithFailingOutputWriter(self):
        """Tests the Export function with an output writer that fails."""
        output_writer = _TestFailingOutputWriter()

        with test_lib.TempDirectory() as temporary_directory:
            self._CreateSourceDirectory(temporary_directory)

            exporter_object = exporter.Exporter()
            with self.assertRaisesRegex(RuntimeError, "failed"):
                exporter_object.Export(temporary_directory, output_writer)

            # The message file database is closed after the failure.
            with self.assertRaises(OSError):
                output_writer.message_file.Close()


if __name__ == "__main__":
    unittest.main()
