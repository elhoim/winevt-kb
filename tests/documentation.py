#!/usr/bin/env python3
"""Tests for the documentation writers."""

import os
import unittest

from winevtrc import documentation
from winevtrc import resources

from tests import test_lib


def _CreateRows(title, *values):
    """Creates the expected HTML table rows of an attribute.

    Args:
      title (str): title of the attribute.
      values (list[str]): values of the attribute.

    Returns:
      list[str]: expected lines.
    """
    lines = []
    for index, value in enumerate(values):
        if index == 0:
            cell = f"<b>{title:s}:</b>"
        else:
            cell = "&nbsp;"

        lines.extend(
            [
                "    <tr>",
                f"      <td>{cell:s}</td>",
                f"      <td>{value:s}</td>",
                "    </tr>",
            ]
        )
    return lines


_TABLE_HEADER = ['<table border="1" class="docutils">', "  <tbody>"]

_TABLE_FOOTER = ["  </tbody>", "</table>", "", "&nbsp;", "", ""]


class _TestMessageFile:
    """Message file with message tables for testing.

    Attributes:
      name (str): name of the message file.
      windows_path (str): Windows path of the message file.
    """

    def __init__(self, name, windows_path, message_tables):
        """Initializes a message file.

        Args:
          name (str): name of the message file.
          windows_path (str): Windows path of the message file.
          message_tables (list[MessageTable]): message tables.
        """
        super().__init__()
        self._message_tables = message_tables
        self.name = name
        self.windows_path = windows_path

    def GetMessageTables(self):
        """Retrieves the message tables.

        Returns:
          list[MessageTable]: message tables.
        """
        return self._message_tables


class EventLogProviderMarkdownWriterTest(test_lib.BaseTestCase):
    """Tests for the Event Log provider Markdown file writer."""

    def testWriteEventLogProvider(self):
        """Tests the WriteEventLogProvider function."""
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        event_log_provider.name = "Provider"
        event_log_provider.identifier = "{guid}"
        event_log_provider.additional_identifier = "{other-guid}"
        event_log_provider.log_types = ["Application", "System"]
        event_log_provider.log_sources = ["Source2", "Source1"]
        event_log_provider.category_message_files = {"b.dll", "a.dll"}
        event_log_provider.event_message_files = {"d.dll", "c.dll"}
        event_log_provider.parameter_message_files = {"f.dll", "e.dll"}

        windows_versions = [
            "Windows 11 (22H2)",
            "Windows XP 32-bit",
            "Windows 10 (1809)",
            "Windows 10 (1507)",
            "Windows 2000",
        ]

        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "provider.md")
            with documentation.EventLogProviderMarkdownWriter(path) as writer:
                writer.WriteEventLogProvider(event_log_provider, windows_versions)

            text = test_lib.ReadTextFile(path)

        expected_lines = [
            "## Provider",
            "",
            "Seen on:",
            "* Windows 2000",
            "* Windows XP 32-bit",
            "* Windows 10 (1507, 1809)",
            "* Windows 11 (22H2)",
            "",
        ]
        expected_lines.extend(_TABLE_HEADER)
        expected_lines.extend(_CreateRows("Name", "Provider"))
        expected_lines.extend(_CreateRows("Identifier", "{guid}"))
        expected_lines.extend(_CreateRows("Additional identifier", "{other-guid}"))
        expected_lines.extend(_CreateRows("Log type(s)", "Application", "System"))
        expected_lines.extend(_CreateRows("Log source(s)", "Source2", "Source1"))
        expected_lines.extend(_CreateRows("Category message file(s)", "a.dll", "b.dll"))
        expected_lines.extend(_CreateRows("Event message file(s)", "c.dll", "d.dll"))
        expected_lines.extend(
            _CreateRows("Parameter message file(s)", "e.dll", "f.dll")
        )
        expected_lines.extend(_TABLE_FOOTER)

        self.assertEqual(text, "\n".join(expected_lines))

    def testWriteEventLogProviderWithoutName(self):
        """Tests the WriteEventLogProvider function without a provider name."""
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        event_log_provider.log_sources = ["Source2", "Source1"]

        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "provider.md")
            with documentation.EventLogProviderMarkdownWriter(path) as writer:
                writer.WriteEventLogProvider(event_log_provider, [])
                writer.WriteEventLogProvider(event_log_provider, [])

            text = test_lib.ReadTextFile(path)

        table_lines = list(_TABLE_HEADER)
        table_lines.extend(_CreateRows("Log source(s)", "Source2", "Source1"))
        table_lines.extend(_TABLE_FOOTER)
        table = "\n".join(table_lines)

        # Only the first provider is preceded by the title of the page.
        self.assertEqual(text, f"## Source1\n\n{table:s}{table:s}")


class EventLogProvidersIndexRstWriterTest(test_lib.BaseTestCase):
    """Tests for the Event Log providers index.rst file writer."""

    def testWriteEventLogProvider(self):
        """Tests the WriteEventLogProvider function."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "index.rst")
            with documentation.EventLogProvidersIndexRstWriter(path) as writer:
                writer.WriteEventLogProvider("My Provider/Log")

            text = test_lib.ReadTextFile(path)

        self.assertEqual(
            text,
            (
                "###################\n"
                "Event Log providers\n"
                "###################\n"
                "\n"
                ".. toctree::\n"
                "   :maxdepth: 1\n"
                "\n"
                "   My Provider/Log <Provider-My-Provider-Log>\n"
            ),
        )


class MessageFileMarkdownWriterTest(test_lib.BaseTestCase):
    """Tests for the message file Markdown file writer."""

    def testWriteMessageFile(self):
        """Tests the WriteMessageFile function."""
        message_table = resources.MessageTable(0x0409)
        message_table.file_versions = ["1.0.0.0", "1.0.0.1"]
        message_table.message_strings = {1: "first\r\n", 0x1000: "a\tb"}

        message_file = _TestMessageFile(
            "test.dll", "C:\\Windows\\test.dll", [message_table]
        )

        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "message-file.md")
            with documentation.MessageFileMarkdownWriter(path) as writer:
                writer.WriteMessageFile(message_file)

            text = test_lib.ReadTextFile(path)

        self.assertEqual(
            text,
            (
                "## test.dll\n"
                "\n"
                "Path: C:\\Windows\\test.dll\n"
                "\n"
                "### 1.0.0.0, 1.0.0.1\n"
                "\n"
                "Message identifier | Message string\n"
                "--- | ---\n"
                "0x00000001 | first\\r\\n\n"
                "0x00001000 | a\\tb\n"
            ),
        )


class MessageFilesIndexRstWriterTest(test_lib.BaseTestCase):
    """Tests for the message files index.rst file writer."""

    def testWriteMessageFile(self):
        """Tests the WriteMessageFile function."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "index.rst")
            with documentation.MessageFilesIndexRstWriter(path) as writer:
                writer.WriteMessageFile("my file/a.dll")

            text = test_lib.ReadTextFile(path)

        self.assertEqual(
            text,
            (
                "#############\n"
                "Message files\n"
                "#############\n"
                "\n"
                ".. toctree::\n"
                "   :maxdepth: 1\n"
                "\n"
                "   my file/a.dll <MessageFile-my-file-a.dll>\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
