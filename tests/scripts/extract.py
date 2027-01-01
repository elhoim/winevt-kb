#!/usr/bin/env python3
"""Tests for the script to extract strings from message resource files."""

import contextlib
import io
import os
import unittest
import yaml

from winevtrc import extractor
from winevtrc import resource_file
from winevtrc import resources
from winevtrc.scripts import extract

from tests import test_lib

_GUID = bytes(range(16))
_GUID_STRING = "{03020100-0504-0706-0809-0a0b0c0d0e0f}"


def _CreateTemplateData():
    """Creates the data of a WEVT_TEMPLATE resource.

    Returns:
      bytes: WEVT_TEMPLATE resource data with an event with and one without
          a message.
    """
    return test_lib.CreateWEVTTemplateResourceData(
        [
            {
                "identifier": _GUID,
                "events": [(100, 1, 0x1000, False), (101, 0, 0xFFFFFFFF, False)],
            }
        ]
    )


def _CreateResourceFile(resource_definitions, windows_path="C:\\Test.dll.mui"):
    """Creates a Windows Resource file.

    Args:
      resource_definitions (list[tuple[int|str, int|str, int, bytes]]): resources.
      windows_path (Optional[str]): Windows path.

    Returns:
      WindowsResourceFile: Windows Resource file.
    """
    windows_resource_file = resource_file.WindowsResourceFile(windows_path)
    windows_resource_file.OpenFileObject(
        io.BytesIO(test_lib.CreatePEFile(resource_definitions))
    )
    return windows_resource_file


def _MessageTable(messages, name=1, language=0x0409):
    """Creates a message table resource definition.

    Args:
      messages (dict[int, str]): message strings per identifier.
      name (Optional[int]): name of the resource.
      language (Optional[int]): language identifier.

    Returns:
      tuple[int, int, int, bytes]: resource definition.
    """
    data = test_lib.CreateMessageTableResourceData(messages)
    return (11, name, language, data)


def _VersionInformation():
    """Creates a version information resource definition.

    Returns:
      tuple[int, int, int, bytes]: resource definition.
    """
    data = test_lib.CreateVersionInformationResourceData((1, 2, 3, 4))
    return (16, 1, 0x0409, data)


class SQLite3OutputWriterTest(test_lib.BaseTestCase):
    """Tests for the SQLite3 output writer."""

    def testOpenErrors(self):
        """Tests the Open function on errors."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "bogus")
            output_writer = extract.SQLite3OutputWriter(path)
            with self.assertLogs(level="WARNING"):
                self.assertFalse(output_writer.Open())

            path = os.path.join(temporary_directory, "winevt-kb.db")
            test_lib.CreateFile(path, b"data")

            output_writer = extract.SQLite3OutputWriter(temporary_directory)
            with self.assertLogs(level="WARNING") as log_context:
                self.assertFalse(output_writer.Open())

            self.assertIn("already exists.", log_context.output[0])
            self.assertEqual(os.path.getsize(path), 4)

    def testWriteMessageResourceFile(self):
        """Tests the WriteMessageResourceFile function."""
        windows_resource_file = _CreateResourceFile(
            [
                _MessageTable({1: "one", 2: "two"}),
                _MessageTable({1: "eins"}, language=0x0407),
                _MessageTable({3: "three"}, name=2),
                _VersionInformation(),
            ]
        )

        with test_lib.TempDirectory() as temporary_directory:
            output_writer = extract.SQLite3OutputWriter(temporary_directory)
            self.assertTrue(output_writer.Open())

            with self.assertLogs(level="WARNING") as log_context:
                output_writer.WriteMessageResourceFile(
                    "Windows 10", windows_resource_file
                )

            output_writer.Close()
            windows_resource_file.Close()

            database_path = os.path.join(temporary_directory, "test.dll.db")
            message_files = test_lib.ReadAttributeContainers(
                database_path, resources.WinevtResourcesMessageFile.CONTAINER_TYPE
            )
            message_tables = test_lib.ReadAttributeContainers(
                database_path, resources.MessageTableDescriptor.CONTAINER_TYPE
            )
            message_strings = test_lib.ReadAttributeContainers(
                database_path, resources.WinevtResourcesMessageString.CONTAINER_TYPE
            )
            database_descriptors = test_lib.ReadAttributeContainers(
                os.path.join(temporary_directory, "winevt-kb.db"),
                resources.WinevtResourcesMessageFileDatabase.CONTAINER_TYPE,
            )

        self.assertIn("More than 1 message table resource item", log_context.output[0])
        self.assertEqual(
            [
                (
                    message_file.file_version,
                    message_file.product_version,
                    message_file.windows_version,
                )
                for message_file in message_files
            ],
            [("1.2.3.4", "1.2.3.4", "Windows 10")],
        )
        # Only the first resource item is extracted.
        self.assertEqual(
            [message_table.language_identifier for message_table in message_tables],
            [0x0407, 0x0409],
        )
        self.assertEqual(
            [
                (message_string.message_identifier, message_string.text)
                for message_string in message_strings
            ],
            [(1, "eins"), (1, "one"), (2, "two")],
        )
        self.assertEqual(
            [
                (descriptor.database_filename, descriptor.windows_path)
                for descriptor in database_descriptors
            ],
            [("test.dll.db", "C:\\Test.dll.mui")],
        )

    def testWriteMessageResourceFileWithoutMessageTable(self):
        """Tests the WriteMessageResourceFile function without a message table."""
        windows_resource_file = _CreateResourceFile([_VersionInformation()])

        with test_lib.TempDirectory() as temporary_directory:
            output_writer = extract.SQLite3OutputWriter(temporary_directory)
            output_writer.Open()
            output_writer.WriteMessageResourceFile("v1", windows_resource_file)
            output_writer.Close()
            windows_resource_file.Close()

            message_tables = test_lib.ReadAttributeContainers(
                os.path.join(temporary_directory, "test.dll.db"),
                resources.MessageTableDescriptor.CONTAINER_TYPE,
            )

        self.assertEqual(message_tables, [])

    def testWriteMessageResourceFileFailure(self):
        """Tests the WriteMessageResourceFile function on a read failure."""

        class _TestFailingResourceFile:
            """Resource file of which the message table cannot be read."""

            file_version = "1.0.0.0"
            product_version = "1.0.0.0"
            windows_path = "C:\\test.dll"

            def GetMessageTableResource(self):
                """Retrieves the message table resource.

                Raises:
                  OSError: always.
                """
                raise OSError("read failure")

        with test_lib.TempDirectory() as temporary_directory:
            output_writer = extract.SQLite3OutputWriter(temporary_directory)
            output_writer.Open()

            with self.assertRaisesRegex(OSError, "read failure"):
                output_writer.WriteMessageResourceFile("v1", _TestFailingResourceFile())

            output_writer.Close()

            database_descriptors = test_lib.ReadAttributeContainers(
                os.path.join(temporary_directory, "winevt-kb.db"),
                resources.WinevtResourcesMessageFileDatabase.CONTAINER_TYPE,
            )

        # The incomplete message file database is not referenced.
        self.assertEqual(database_descriptors, [])

    def testWriteMessageIdentifierMappings(self):
        """Tests the WriteMessageIdentifierMappings function."""
        data = _CreateTemplateData()
        windows_resource_file = _CreateResourceFile(
            [("WEVT_TEMPLATE", 1, 0x0409, data), ("WEVT_TEMPLATE", 2, 0x0409, data)]
        )
        other_resource_file = _CreateResourceFile(
            [_VersionInformation()], windows_path="C:\\other.dll"
        )

        with test_lib.TempDirectory() as temporary_directory:
            output_writer = extract.SQLite3OutputWriter(temporary_directory)
            with self.assertLogs(level="WARNING") as log_context:
                output_writer.WriteMessageIdentifierMappings(windows_resource_file)

            output_writer.WriteMessageIdentifierMappings(other_resource_file)
            windows_resource_file.Close()
            other_resource_file.Close()

            mappings = test_lib.ReadAttributeContainers(
                os.path.join(temporary_directory, "test.dll.db"),
                resources.WinevtResourcesMessageStringMapping.CONTAINER_TYPE,
            )
            other_mappings = test_lib.ReadAttributeContainers(
                os.path.join(temporary_directory, "other.dll.db"),
                resources.WinevtResourcesMessageStringMapping.CONTAINER_TYPE,
            )

        self.assertIn("More than 1 WEVT_TEMPLATE resource item", log_context.output[0])
        self.assertEqual(
            [
                (
                    mapping.event_identifier,
                    mapping.event_version,
                    mapping.message_identifier,
                    mapping.provider_identifier,
                )
                for mapping in mappings
            ],
            [(100, 1, 0x1000, _GUID_STRING)],
        )
        self.assertEqual(other_mappings, [])


class StdoutOutputWriterTest(test_lib.BaseTestCase):
    """Tests for the stdout output writer."""

    def testWriteEventLogProvider(self):
        """Tests the WriteEventLogProvider function."""
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        event_log_provider.log_sources = ["Source"]
        event_log_provider.log_types = ["System"]
        event_log_provider.category_message_files = ["c.dll"]
        event_log_provider.event_message_files = ["e1.dll", "e2.dll"]
        event_log_provider.parameter_message_files = ["p.dll"]

        output_writer = extract.StdoutOutputWriter()
        self.assertTrue(output_writer.Open())

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            output_writer.WriteEventLogProvider(event_log_provider)

        output_writer.Close()

        self.assertEqual(
            output.getvalue(),
            (
                "Source\t\t: Source\n"
                "Event Log type\t: System\n"
                "Categories\t: c.dll\n"
                "Messages\t: e1.dll;e2.dll\n"
                "Parameters\t: p.dll\n"
                "\n"
            ),
        )

    def _WriteMessageResourceFile(self, resource_definitions):
        """Writes a message resource file to stdout.

        Args:
          resource_definitions (list[tuple[int|str, int|str, int, bytes]]):
              resources.

        Returns:
          str: output written to stdout.
        """
        windows_resource_file = _CreateResourceFile(resource_definitions)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            extract.StdoutOutputWriter().WriteMessageResourceFile(
                "v1", windows_resource_file
            )

        windows_resource_file.Close()
        return output.getvalue()

    def testWriteMessageResourceFile(self):
        """Tests the WriteMessageResourceFile function."""
        header = (
            "Message file:\n"
            "Path\t\t: C:\\Test.dll.mui\n"
            "File version\t: 1.2.3.4\n"
            "Product version\t: 1.2.3.4\n"
        )

        output = self._WriteMessageResourceFile([_VersionInformation()])
        self.assertEqual(output, header)

        # An empty message table is not written.
        output = self._WriteMessageResourceFile(
            [_MessageTable({}), _VersionInformation()]
        )
        self.assertEqual(output, header)

        with self.assertLogs(level="WARNING") as log_context:
            output = self._WriteMessageResourceFile(
                [
                    _MessageTable({1: "one", 2: "two"}),
                    _MessageTable({3: "three"}, name=2),
                    _VersionInformation(),
                ]
            )

        self.assertIn("More than 1 message table resource item", log_context.output[0])
        self.assertEqual(
            output,
            (
                f"{header:s}"
                "Message table:\n"
                "LCID\t\t: 0x00000409\n"
                "0x00000001\t: one\n"
                "0x00000002\t: two\n"
                "\n"
            ),
        )


class ExtractScriptTest(test_lib.BaseTestCase):
    """Tests for the Main function of the extract script."""

    # The Windows directory contains an Event Log source with an event, category
    # and parameter message file. The event message file also has a template.
    _FILES = {
        "System32/event.dll": test_lib.CreatePEFile(
            [
                _MessageTable({1: "event"}),
                _VersionInformation(),
                ("WEVT_TEMPLATE", 1, 0x0409, _CreateTemplateData()),
            ]
        ),
        "System32/category.dll": test_lib.CreatePEFile(
            [_MessageTable({2: "category"}), _VersionInformation()]
        ),
        "System32/parameter.dll": test_lib.CreatePEFile(
            [_MessageTable({3: "parameter"}), _VersionInformation()]
        ),
        "System32/empty.dll": test_lib.CreatePEFile([_VersionInformation()]),
        "System32/ntoskrnl.exe": test_lib.CreatePEFile([_VersionInformation()]),
    }

    _SYSTEM = {
        "ControlSet001": {
            "Services": {
                "EventLog": {
                    "System": {
                        "Source": {
                            "EventMessageFile": "event.dll;empty.dll",
                            "CategoryMessageFile": "category.dll;empty.dll",
                            "ParameterMessageFile": "parameter.dll;empty.dll",
                        }
                    }
                }
            }
        },
    }

    def testScript(self):
        """Tests running the module as a script."""
        exit_code, output = test_lib.RunScript(extract)

        self.assertEqual(exit_code, 1)
        self.assertTrue(output.startswith("Source value is missing.\n"))

    def _CreateVolume(self, path, with_kernel=True, with_template=True):
        """Creates a volume with a Windows directory.

        Args:
          path (str): path of the volume.
          with_kernel (Optional[bool]): True if the volume should contain a
              kernel executable, from which the Windows version is determined.
          with_template (Optional[bool]): True if the event message file should
              have a WEVT_TEMPLATE resource.

        Returns:
          str: path of the volume.
        """
        files = dict(self._FILES)
        if not with_kernel:
            del files["System32/ntoskrnl.exe"]

        if not with_template:
            files["System32/event.dll"] = test_lib.CreatePEFile(
                [_MessageTable({1: "event"}), _VersionInformation()]
            )

        test_lib.CreateWindowsDirectory(path, system=self._SYSTEM, files=files)
        return path

    def _CreateSourceDefinitions(self, path, source_definitions):
        """Creates a source definitions file.

        Args:
          path (str): path of the directory of the file.
          source_definitions (list[tuple[str, str]]): source path and Windows
              version.

        Returns:
          str: path of the source definitions file.
        """
        definitions = [
            {"source": source, "windows_version": windows_version}
            for source, windows_version in source_definitions
        ]
        file_path = os.path.join(path, "sources.yaml")
        test_lib.CreateFile(file_path, yaml.safe_dump_all(definitions).encode("utf-8"))
        return file_path

    def _RunMain(self, arguments):
        """Runs the Main function while capturing the log messages.

        Args:
          arguments (list[str]): command line arguments.

        Returns:
          tuple[int, str]: exit code and output written to stdout.
        """
        with self.assertLogs(level="INFO"):
            return test_lib.RunMain(extract.Main, arguments)

    def testMainStdout(self):
        """Tests the Main function with output to stdout."""
        with test_lib.TempDirectory() as temporary_directory:
            volume_path = self._CreateVolume(
                os.path.join(temporary_directory, "volume"), with_template=False
            )
            path = self._CreateSourceDefinitions(
                temporary_directory, [(volume_path, None)]
            )

            exit_code, output = self._RunMain([path])

        self.assertEqual(exit_code, 0)
        for message_string in ("event", "category", "parameter"):
            self.assertIn(f"\t: {message_string:s}\n", output)

        self.assertIn("Source\t\t: Source\n", output)
        self.assertEqual(output.count("Message file:\n"), 3)
        self.assertTrue(
            output.endswith(
                "\nMessage resource files without a message table resource:\n"
                "%SystemRoot%\\System32\\empty.dll\n\n"
            )
        )
        self.assertNotIn("not found", output)

    def testMainMissingMessageFiles(self):
        """Tests the Main function if message files cannot be read."""
        with test_lib.TempDirectory() as temporary_directory:
            volume_path = self._CreateVolume(
                os.path.join(temporary_directory, "volume"), with_template=False
            )
            path = self._CreateSourceDefinitions(
                temporary_directory, [(volume_path, None)]
            )

            # Without database output no Windows version is required.
            with test_lib.ReplaceAttribute(
                extractor, "dfvfs_resolver", test_lib.FailingResolver
            ):
                exit_code, output = self._RunMain([path])

        self.assertEqual(exit_code, 0)
        self.assertIn("Unable to determine Windows version.\n", output)
        self.assertIn(
            "\nMessage resource files not found or without resource section:\n",
            output,
        )
        self.assertIn("%SystemRoot%\\System32\\event.dll\n", output)

    def testMainDatabase(self):
        """Tests the Main function with database output."""
        with test_lib.TempDirectory() as temporary_directory:
            volume_path = self._CreateVolume(
                os.path.join(temporary_directory, "volume")
            )
            other_volume_path = self._CreateVolume(
                os.path.join(temporary_directory, "other"), with_kernel=False
            )
            path = self._CreateSourceDefinitions(
                temporary_directory,
                [(volume_path, None), (other_volume_path, "Windows 7")],
            )
            database_path = os.path.join(temporary_directory, "database")

            exit_code, output = self._RunMain(["--db", database_path, path])

            self.assertEqual(exit_code, 0)
            # The summary is only written for a single source.
            self.assertNotIn("Message resource files", output)

            filenames = sorted(os.listdir(database_path))
            self.assertEqual(
                filenames,
                ["category.dll.db", "event.dll.db", "parameter.dll.db", "winevt-kb.db"],
            )

            providers = test_lib.ReadAttributeContainers(
                os.path.join(database_path, "winevt-kb.db"),
                resources.WinevtResourcesEventLogProvider.CONTAINER_TYPE,
            )
            self.assertEqual(
                [
                    (provider.log_sources, provider.windows_version)
                    for provider in providers
                ],
                [(["Source"], "1.2.3.4"), (["Source"], "Windows 7")],
            )

            event_database_path = os.path.join(database_path, "event.dll.db")
            mappings = test_lib.ReadAttributeContainers(
                event_database_path,
                resources.WinevtResourcesMessageStringMapping.CONTAINER_TYPE,
            )
            self.assertEqual(
                [mapping.event_identifier for mapping in mappings], [100, 100]
            )

            # The databases cannot be written to a second time.
            with self.assertLogs(level="WARNING"):
                exit_code, output = test_lib.RunMain(
                    extract.Main, ["--db", database_path, path]
                )

        self.assertEqual(exit_code, 1)
        self.assertEqual(output, "Unable to open output writer.\n\n")

    def testMainWindowsVersionOverride(self):
        """Tests the Main function with a Windows version that overrides."""
        with test_lib.TempDirectory() as temporary_directory:
            volume_path = self._CreateVolume(
                os.path.join(temporary_directory, "volume")
            )
            path = self._CreateSourceDefinitions(
                temporary_directory, [(volume_path, "Windows 11")]
            )
            database_path = os.path.join(temporary_directory, "database")

            exit_code, _ = self._RunMain(["--db", database_path, path])

            providers = test_lib.ReadAttributeContainers(
                os.path.join(database_path, "winevt-kb.db"),
                resources.WinevtResourcesEventLogProvider.CONTAINER_TYPE,
            )

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            [provider.windows_version for provider in providers], ["Windows 11"]
        )

    def testMainErrors(self):
        """Tests the Main function on errors."""
        with test_lib.TempDirectory() as temporary_directory:
            database_path = os.path.join(temporary_directory, "database")

            # A file that is not UTF-8 encoded is not a source definitions file,
            # but is also not a storage media image with a Windows directory.
            image_path = os.path.join(temporary_directory, "image.raw")
            test_lib.CreateFile(image_path, b"\xff" * 4096)

            exit_code, output = self._RunMain([image_path])
            self.assertEqual(exit_code, 1)
            self.assertEqual(
                output,
                "Unable to retrieve the volume with the Windows directory from: "
                f"{image_path:s}.\n\n",
            )

            # A source that does not exist.
            source_path = os.path.join(temporary_directory, "bogus")
            path = self._CreateSourceDefinitions(
                temporary_directory, [(source_path, None)]
            )
            exit_code, output = self._RunMain([path])
            self.assertEqual(exit_code, 1)
            self.assertIn(f"from: {source_path:s}.\n", output)

            exit_code, output = test_lib.RunMain(
                extract.Main, ["--db", image_path, path]
            )
            self.assertEqual(exit_code, 1)
            self.assertEqual(output, f"{image_path:s} must be a directory\n\n")

            # Database output requires a Windows version.
            volume_path = self._CreateVolume(
                os.path.join(temporary_directory, "volume"), with_kernel=False
            )
            path = self._CreateSourceDefinitions(
                temporary_directory, [(volume_path, None)]
            )
            exit_code, output = self._RunMain(["--db", database_path, path])
            self.assertEqual(exit_code, 1)
            self.assertIn("Database output requires a Windows version", output)


if __name__ == "__main__":
    unittest.main()
