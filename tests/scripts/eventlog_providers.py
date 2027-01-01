#!/usr/bin/env python3
"""Tests for the script to extract Windows Event Log providers."""

import os
import unittest
import yaml

from winevtrc import resources
from winevtrc.scripts import eventlog_providers

from tests import test_lib


def _CreateServices(services):
    """Creates the root key of a SYSTEM Registry file with Event Log sources.

    Args:
      services (dict[str, dict[str, str]]): values per Event Log source.

    Returns:
      dict[str, object]: root key.
    """
    return {
        "ControlSet001": {"Services": {"EventLog": {"System": services}}},
    }


def _CreatePublishers(publishers):
    """Creates the root key of a SOFTWARE Registry file with publishers.

    Args:
      publishers (dict[str, dict[str, str]]): values per publisher identifier.

    Returns:
      dict[str, object]: root key.
    """
    return {
        "Microsoft": {
            "Windows": {"CurrentVersion": {"WINEVT": {"Publishers": publishers}}}
        }
    }


def _CreateKernelFile():
    """Creates a kernel executable, from which the Windows version is determined.

    Returns:
      bytes: PE/COFF file data with the file version 10.0.1.2.
    """
    data = test_lib.CreateVersionInformationResourceData((10, 0, 1, 2))
    return test_lib.CreatePEFile([(16, 1, 0x0409, data)])


class EventLogProvidersScriptTest(test_lib.BaseTestCase):
    """Tests for the Event Log providers script."""

    _OUTPUT_PATH = os.path.join("docs", "sources", "eventlog-providers")

    def testScript(self):
        """Tests running the module as a script."""
        exit_code, output = test_lib.RunScript(eventlog_providers)

        self.assertEqual(exit_code, 1)
        self.assertTrue(output.startswith("Source value is missing.\n"))

    def testCompareEventLogProviders(self):
        """Tests the CompareEventLogProviders function."""
        first = resources.WinevtResourcesEventLogProvider()
        second = resources.WinevtResourcesEventLogProvider()
        self.assertTrue(eventlog_providers.CompareEventLogProviders(first, second))

        for attribute_name, value in (
            ("identifier", "{guid}"),
            ("category_message_files", {"a.dll"}),
            ("event_message_files", {"a.dll"}),
            ("parameter_message_files", {"a.dll"}),
        ):
            second = resources.WinevtResourcesEventLogProvider()
            setattr(second, attribute_name, value)

            result = eventlog_providers.CompareEventLogProviders(first, second)
            self.assertFalse(result, attribute_name)

    def _RunMain(self, path, sources):
        """Runs the Main function on volumes with Windows directories.

        Args:
          path (str): path of the working directory.
          sources (list[tuple[dict[str, object], str]]): keyword arguments of
              test_lib.CreateWindowsDirectory or None for a missing volume, and
              the Windows version of the source definition.

        Returns:
          tuple[int, str]: exit code and output written to stdout.
        """
        definitions = []
        for index, (volume, windows_version) in enumerate(sources):
            source_path = os.path.join(path, f"volume{index:d}")
            if volume is not None:
                test_lib.CreateWindowsDirectory(source_path, **volume)

            definitions.append(
                {"source": source_path, "windows_version": windows_version}
            )

        definitions_path = os.path.join(path, "sources.yaml")
        test_lib.CreateFile(
            definitions_path, yaml.safe_dump_all(definitions).encode("utf-8")
        )
        with test_lib.ChangeWorkingDirectory(path):
            with self.assertLogs(level="INFO"):
                return test_lib.RunMain(eventlog_providers.Main, [definitions_path])

    def testMain(self):
        """Tests the Main function with multiple Windows versions."""
        first_volume = {
            "files": {"System32/ntoskrnl.exe": _CreateKernelFile()},
            "software": _CreatePublishers({"{AAAA}": {"": "My/Publisher Name"}}),
            "system": _CreateServices(
                {
                    "Source": {
                        "CategoryMessageFile": "C.dll",
                        "EventMessageFile": "E.dll",
                        "ParameterMessageFile": "P.dll",
                    },
                    "Changed": {"EventMessageFile": "old.dll"},
                }
            ),
        }
        second_volume = {
            "system": _CreateServices(
                {
                    # Paths only differ in case.
                    "Source": {
                        "CategoryMessageFile": "c.dll",
                        "EventMessageFile": "e.dll",
                        "ParameterMessageFile": "p.dll",
                    },
                    "Changed": {"EventMessageFile": "new.dll"},
                }
            )
        }

        with test_lib.TempDirectory() as temporary_directory:
            exit_code, output = self._RunMain(
                temporary_directory,
                [
                    (first_volume, None),
                    (second_volume, "Windows 7"),
                    ({}, "Windows 8.1"),
                ],
            )

            output_path = os.path.join(temporary_directory, self._OUTPUT_PATH)
            filenames = sorted(os.listdir(output_path))
            index_text = test_lib.ReadTextFile(os.path.join(output_path, "index.rst"))
            source_text = test_lib.ReadTextFile(
                os.path.join(output_path, "Provider-Source.md")
            )
            changed_text = test_lib.ReadTextFile(
                os.path.join(output_path, "Provider-Changed.md")
            )

        self.assertEqual(exit_code, 0)
        self.assertEqual(output, "Unable to determine Windows version.\n" * 2)
        self.assertEqual(
            filenames,
            [
                "Provider-Changed.md",
                "Provider-My-Publisher-Name.md",
                "Provider-Source.md",
                "index.rst",
            ],
        )
        self.assertIn("   My/Publisher Name <Provider-My-Publisher-Name>\n", index_text)

        # Equivalent providers are combined.
        self.assertEqual(source_text.count("<table"), 1)
        self.assertIn("Seen on:\n* Windows 7\n* 10.0.1.2\n\n", source_text)
        self.assertIn("<td>%systemroot%\\system32\\e.dll</td>", source_text)

        self.assertEqual(changed_text.count("<table"), 2)
        self.assertIn("old.dll", changed_text)
        self.assertIn("new.dll", changed_text)

    def testMainWindowsVersionOverride(self):
        """Tests the Main function with a Windows version that overrides."""
        volume = {
            "files": {"System32/ntoskrnl.exe": _CreateKernelFile()},
            "system": _CreateServices({"Source": {}}),
        }

        with test_lib.TempDirectory() as temporary_directory:
            exit_code, _ = self._RunMain(temporary_directory, [(volume, "Windows 11")])
            text = test_lib.ReadTextFile(
                os.path.join(
                    temporary_directory, self._OUTPUT_PATH, "Provider-Source.md"
                )
            )

        self.assertEqual(exit_code, 0)
        self.assertIn("* Windows 11", text)
        self.assertNotIn("10.0.1.2", text)

    def testMainWithoutProviders(self):
        """Tests the Main function without Event Log providers."""
        with test_lib.TempDirectory() as temporary_directory:
            exit_code, output = self._RunMain(temporary_directory, [({}, "Windows 7")])
            filenames = os.listdir(os.path.join(temporary_directory, self._OUTPUT_PATH))

        self.assertEqual(exit_code, 0)
        self.assertTrue(output.endswith("No Windows Event Log providers found.\n"))
        self.assertEqual(filenames, ["index.rst"])

    def testMainErrors(self):
        """Tests the Main function on errors."""
        with test_lib.TempDirectory() as temporary_directory:
            # A source that does not exist.
            exit_code, output = self._RunMain(temporary_directory, [(None, None)])
            self.assertEqual(exit_code, 1)
            self.assertIn(
                "Unable to retrieve the volume with the Windows directory", output
            )

            # A file that is not UTF-8 encoded is not a source definitions file,
            # but is also not a storage media image with a Windows directory.
            image_path = os.path.join(temporary_directory, "image.raw")
            test_lib.CreateFile(image_path, b"\xff" * 4096)

            with self.assertLogs(level="INFO"):
                exit_code, output = test_lib.RunMain(
                    eventlog_providers.Main, [image_path]
                )

            self.assertEqual(exit_code, 1)
            self.assertIn(f"from: {image_path:s}.\n", output)

            exit_code, output = self._RunMain(temporary_directory, [({}, None)])
            self.assertEqual(exit_code, 1)
            self.assertIn(
                "Windows version required, specify one with --windows-version.", output
            )

            self.assertFalse(os.path.exists(os.path.join(temporary_directory, "docs")))


if __name__ == "__main__":
    unittest.main()
