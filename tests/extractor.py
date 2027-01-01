#!/usr/bin/env python3
"""Tests for the Windows Event Log message resource extractor class."""

import contextlib
import os
import unittest

from dfimagetools import windows_registry

from dfvfs.helpers import fake_file_system_builder
from dfvfs.helpers import windows_path_resolver
from dfvfs.lib import definitions as dfvfs_definitions
from dfvfs.lib import errors as dfvfs_errors
from dfvfs.path import factory as path_spec_factory

from dfwinreg import registry as dfwinreg_registry

from winevtrc import extractor
from winevtrc import resources

from tests import test_lib


def _CreateMessageFile(messages=None, mui_language=None, version=None):
    """Creates a message resource file for testing.

    Args:
      messages (Optional[dict[int, str]]): message strings per identifier.
      mui_language (Optional[str]): language tag of the MUI resource.
      version (Optional[tuple[int, int, int, int]]): file version.

    Returns:
      bytes: message resource file data.
    """
    resource_definitions = []
    if messages:
        data = test_lib.CreateMessageTableResourceData(messages)
        resource_definitions.append((11, 1, 0x0409, data))

    if mui_language:
        data = test_lib.CreateMUIResourceData(mui_language)
        resource_definitions.append(("MUI", 1, 0x0409, data))

    if version:
        data = test_lib.CreateVersionInformationResourceData(version)
        resource_definitions.append((16, 1, 0x0409, data))

    return test_lib.CreatePEFile(resource_definitions)


_TEMPLATE_FILE = test_lib.CreatePEFile([("WEVT_TEMPLATE", 1, 0x0409, b"data")])


class _TestPathResolver:
    """Path resolver that cannot determine Windows paths."""

    def GetWindowsPath(self, unused_path_spec):
        """Retrieves the Windows path, which cannot be determined."""
        return None


class _TestRelativePathResolver:
    """Path resolver that resolves relative paths from the root of the volume.

    The dfVFS Windows path resolver does not resolve relative paths.
    """

    def __init__(self, path_resolver):
        """Initializes a path resolver.

        Args:
          path_resolver (dfvfs.WindowsPathResolver): Windows path resolver.
        """
        super().__init__()
        self._path_resolver = path_resolver

    def GetWindowsPath(self, path_spec):
        """Retrieves the Windows path of a path specification.

        Args:
          path_spec (dfvfs.PathSpec): path specification.

        Returns:
          str: Windows path.
        """
        return self._path_resolver.GetWindowsPath(path_spec)

    def ResolvePath(self, path):
        """Resolves a Windows path.

        Args:
          path (str): Windows path.

        Returns:
          dfvfs.PathSpec: path specification or None if not available.
        """
        if not path.startswith(("%", "\\")):
            path = f"\\{path:s}"

        return self._path_resolver.ResolvePath(path)


class EventMessageStringExtractorTest(test_lib.BaseTestCase):
    """Tests for the Windows Event Log message resource extractor."""

    # pylint: disable=protected-access

    def _CreateTestEventMessageStringExtractor(self):
        """Creates an event message string extractor for testing.

        Returns:
          EventMessageStringExtractor: an event message string extractor.
        """
        file_system_builder = fake_file_system_builder.FakeFileSystemBuilder()

        test_file_path = self._GetTestFilePath(["SOFTWARE"])
        self._SkipIfPathNotExists(test_file_path)
        file_system_builder.AddFileReadData(
            "/Windows/System32/config/SOFTWARE", test_file_path
        )

        test_file_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_file_path)
        file_system_builder.AddFileReadData(
            "/Windows/System32/config/SYSTEM", test_file_path
        )

        mount_point = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_FAKE, location="/"
        )

        extractor_object = extractor.EventMessageStringExtractor()

        extractor_object._file_system = file_system_builder.file_system
        extractor_object._windows_directory = "C:\\Windows"

        extractor_object._path_resolver = windows_path_resolver.WindowsPathResolver(
            file_system_builder.file_system, mount_point
        )
        extractor_object._path_resolver.SetEnvironmentVariable(
            "SystemRoot", extractor_object._windows_directory
        )
        extractor_object._path_resolver.SetEnvironmentVariable(
            "WinDir", extractor_object._windows_directory
        )

        registry_file_reader = (
            windows_registry.StorageMediaImageWindowsRegistryFileReader(
                file_system_builder.file_system, extractor_object._path_resolver
            )
        )
        extractor_object._registry = dfwinreg_registry.WinRegistry(
            registry_file_reader=registry_file_reader
        )

        return extractor_object

    def testWindowsVersionProperty(self):
        """Tests the windows_version property."""
        extractor_object = self._CreateTestEventMessageStringExtractor()

        windows_version = extractor_object.windows_version
        # TODO: improve test.
        self.assertIsNone(windows_version)

    def testGetNormalizedPath(self):
        """Tests the _GetNormalizedPath function."""
        extractor_object = self._CreateTestEventMessageStringExtractor()

        normalized_path = extractor_object._GetNormalizedPath(
            "%SystemDrive%\\Windows\\System32\\IoLogMsg.dll"
        )
        self.assertEqual(normalized_path, "%SystemRoot%\\System32\\IoLogMsg.dll")

    def testGetSystemRoot(self):
        """Tests the _GetSystemRoot function."""
        extractor_object = self._CreateTestEventMessageStringExtractor()

        system_root = extractor_object._GetSystemRoot()
        self.assertEqual(system_root, "C:\\Windows")

    def testGetWindowsVersion(self):
        """Tests the _GetWindowsVersion function."""
        extractor_object = self._CreateTestEventMessageStringExtractor()

        windows_version = extractor_object._GetWindowsVersion()
        # TODO: improve test.
        self.assertIsNone(windows_version)

    def testOpenWindowsResourceFile(self):
        """Tests the _OpenWindowsResourceFile function."""
        extractor_object = self._CreateTestEventMessageStringExtractor()

        # TODO: improve test.

        message_resource_file = extractor_object._OpenWindowsResourceFile(
            "C:\\Windows\\System32\\wrc_test.dll"
        )
        self.assertIsNone(message_resource_file)

    def testCollectEventLogProviders(self):
        """Tests the CollectEventLogProviders function."""
        extractor_object = self._CreateTestEventMessageStringExtractor()

        event_log_providers = list(extractor_object.CollectEventLogProviders())

        self.assertEqual(len(event_log_providers), 974)

    def testGetMessageResourceFile(self):
        """Tests the GetMessageResourceFile function."""
        extractor_object = self._CreateTestEventMessageStringExtractor()

        # TODO: improve test.
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        event_log_provider.identifier = "provider_guid"
        event_log_provider.log_sources.append("log_source")
        event_log_provider.log_types = ["log_type"]

        message_filename = "bogus"
        message_resource_file = extractor_object.GetMessageResourceFile(
            event_log_provider, message_filename
        )

        self.assertIsNone(message_resource_file)

    def testGetNormalizedResourceFilePath(self):
        """Tests the GetNormalizedResourceFilePath function."""
        extractor_object = self._CreateTestEventMessageStringExtractor()

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "%SystemRoot%\\System32\\IoLogMsg.dll"
        )
        self.assertEqual(normalized_path, "%SystemRoot%\\System32\\IoLogMsg.dll")

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "%windir%\\System32\\lsasrv.dll"
        )
        self.assertEqual(normalized_path, "%SystemRoot%\\System32\\lsasrv.dll")

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "C:\\Windows\\System32\\mscoree.dll"
        )
        self.assertEqual(normalized_path, "%SystemRoot%\\System32\\mscoree.dll")

        normalized_path = extractor_object.GetNormalizedResourceFilePath("werfault.exe")
        self.assertEqual(normalized_path, "%SystemRoot%\\System32\\werfault.exe")

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "system32\\drivers\\WdFilter.sys"
        )
        self.assertEqual(
            normalized_path, ("%SystemRoot%\\System32\\drivers\\WdFilter.sys")
        )

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "C:\\Program Files\\Windows Defender\\MpClient.dll"
        )
        self.assertEqual(
            normalized_path, ("%ProgramFiles%\\Windows Defender\\MpClient.dll")
        )

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "%PROGRAMFILES%\\Windows Defender\\MpClient.dll"
        )
        self.assertEqual(
            normalized_path, ("%ProgramFiles%\\Windows Defender\\MpClient.dll")
        )

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\84.0.522.52\\"
            "eventlog_provider.dll"
        )
        self.assertEqual(
            normalized_path,
            (
                "%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\84.0.522.52\\"
                "eventlog_provider.dll"
            ),
        )

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "%PROGRAMFILES(X86)%\\Microsoft\\Edge\\Application\\84.0.522.52\\"
            "eventlog_provider.dll"
        )
        self.assertEqual(
            normalized_path,
            (
                "%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\84.0.522.52\\"
                "eventlog_provider.dll"
            ),
        )

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "%programdata%\\Microsoft\\Windows Defender\\Definition Updates\\"
            "Default\\MpEngine.dll"
        )
        self.assertEqual(
            normalized_path,
            (
                "%programdata%\\Microsoft\\Windows Defender\\Definition Updates\\"
                "Default\\MpEngine.dll"
            ),
        )

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "$(runtime.system32)\\WinML.dll"
        )
        self.assertEqual(normalized_path, "%SystemRoot%\\System32\\WinML.dll")

        normalized_path = extractor_object.GetNormalizedResourceFilePath(
            "$(runtime.windows)\\immersivecontrolpanel\\systemsettings.exe"
        )
        self.assertEqual(
            normalized_path, ("%SystemRoot%\\immersivecontrolpanel\\systemsettings.exe")
        )

    @contextlib.contextmanager
    def _OpenTestVolume(self, files=None, software=None, system=None):
        """Creates a volume with a Windows directory and an extractor for it.

        Args:
          files (Optional[dict[str, bytes]]): data of the files per path relative
              to the Windows directory.
          software (Optional[dict[str, object]]): root key of the SOFTWARE
              Registry file.
          system (Optional[dict[str, object]]): root key of the SYSTEM Registry
              file.

        Yields:
          EventMessageStringExtractor: an event message string extractor.
        """
        with test_lib.TempDirectory() as temporary_directory:
            test_lib.CreateWindowsDirectory(
                temporary_directory, software=software, system=system, files=files
            )
            extractor_object = extractor.EventMessageStringExtractor()
            result = extractor_object.ScanForWindowsVolume(temporary_directory)
            self.assertTrue(result)

            yield extractor_object

    def _CreateEventLogProvider(self, *log_sources):
        """Creates an Event Log provider.

        Args:
          log_sources (list[str]): log sources.

        Returns:
          WinevtResourcesEventLogProvider: Event Log provider.
        """
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        event_log_provider.log_sources = list(log_sources)
        return event_log_provider

    def testScanForWindowsVolume(self):
        """Tests the ScanForWindowsVolume function."""
        with test_lib.TempDirectory() as temporary_directory:
            extractor_object = extractor.EventMessageStringExtractor()
            result = extractor_object.ScanForWindowsVolume(temporary_directory)
            self.assertFalse(result)

            path = os.path.join(temporary_directory, "bogus")
            with self.assertRaises(dfvfs_errors.ScannerError):
                extractor_object.ScanForWindowsVolume(path)

    def testWindowsVersionFromKernelFile(self):
        """Tests the windows_version property with a kernel executable."""
        software = {
            "Microsoft": {
                "Windows NT": {"CurrentVersion": {"SystemRoot": "C:\\Windows"}}
            }
        }
        files = {"System32/ntoskrnl.exe": _CreateMessageFile(version=(10, 0, 1, 2))}

        with self._OpenTestVolume(files=files, software=software) as extractor_object:
            self.assertEqual(extractor_object.windows_version, "10.0.1.2")
            # The Windows version is determined only once.
            extractor_object._registry = None
            self.assertEqual(extractor_object.windows_version, "10.0.1.2")

        # Windows 9x variants.
        files = {"System32/kernel32.dll": _CreateMessageFile(version=(4, 10, 0, 1))}
        with self._OpenTestVolume(files=files) as extractor_object:
            self.assertEqual(extractor_object._GetWindowsVersion(), "4.10.0.1")

    def testGetSystemRootFromRegistry(self):
        """Tests the _GetSystemRoot function with a SystemRoot value."""
        software = {
            "Microsoft": {"Windows NT": {"CurrentVersion": {"SystemRoot": "C:\\WINNT"}}}
        }
        with self._OpenTestVolume(software=software) as extractor_object:
            self.assertEqual(extractor_object._GetSystemRoot(), "C:\\WINNT")

    def testGetNormalizedPathVariants(self):
        """Tests the _GetNormalizedPath function with other paths."""
        extractor_object = extractor.EventMessageStringExtractor()

        test_paths = [
            ("C:\\Windows\\System32", "%SystemRoot%\\System32"),
            ("C:\\Program Files", "\\Program Files"),
            ("C:", "\\"),
            ("%ProgramData%\\x", "%ProgramData%\\x"),
            ("\\windows", "%SystemRoot%"),
        ]
        for path, expected_path in test_paths:
            normalized_path = extractor_object._GetNormalizedPath(path)
            self.assertEqual(normalized_path, expected_path, path)

    def testGetNormalizedResourceFilePathVariants(self):
        """Tests the GetNormalizedResourceFilePath function with other paths."""
        extractor_object = extractor.EventMessageStringExtractor()

        test_paths = [
            ("%SystemDrive%\\Program Files\\a.dll", "%ProgramFiles%\\a.dll"),
            ("\\SystemRoot\\System32\\a.sys", "%SystemRoot%\\System32\\a.sys"),
            ("C:\\WinNT\\a.dll", "%SystemRoot%\\a.dll"),
            ("D:\\Other\\a.dll", "\\Other\\a.dll"),
            ("Other\\a.dll", "Other\\a.dll"),
        ]
        for path, expected_path in test_paths:
            normalized_path = extractor_object.GetNormalizedResourceFilePath(path)
            self.assertEqual(normalized_path, expected_path, path)

    def testGetNormalizedMessageFilePath(self):
        """Tests the GetNormalizedMessageFilePath function."""
        extractor_object = extractor.EventMessageStringExtractor()

        with self.assertWarns(DeprecationWarning):
            normalized_path = extractor_object.GetNormalizedMessageFilePath("a.dll")

        self.assertEqual(normalized_path, "%SystemRoot%\\System32\\a.dll")

    def testCollectEventLogProvidersNormalized(self):
        """Tests the CollectEventLogProviders function normalizes paths."""
        system = {
            "ControlSet001": {
                "Services": {
                    "EventLog": {
                        "System": {
                            "Source": {
                                "CategoryMessageFile": "c.dll",
                                "EventMessageFile": "%windir%\\e.dll",
                                "ParameterMessageFile": "C:\\Windows\\p.dll",
                            }
                        }
                    }
                }
            },
        }
        with self._OpenTestVolume(system=system) as extractor_object:
            providers = list(extractor_object.CollectEventLogProviders())

        self.assertEqual(len(providers), 1)
        self.assertEqual(
            providers[0].category_message_files,
            ["%SystemRoot%\\System32\\c.dll"],
        )
        self.assertEqual(providers[0].event_message_files, ["%SystemRoot%\\e.dll"])
        self.assertEqual(providers[0].parameter_message_files, ["%SystemRoot%\\p.dll"])

    def testCollectSystemEnvironmentVariables(self):
        """Tests the CollectSystemEnvironmentVariables function."""
        software = {
            "Microsoft": {
                "Windows": {
                    "CurrentVersion": {"ProgramFilesDir": "C:\\Windows\\Programs"}
                }
            }
        }
        system = {
            "ControlSet001": {
                "Control": {
                    "Session Manager": {
                        "Environment": {"OTHER": "C:\\Windows\\Programs"}
                    }
                }
            },
        }
        files = {"Programs/a.dll": b"data"}

        with self._OpenTestVolume(
            files=files, software=software, system=system
        ) as extractor_object:
            path_resolver = extractor_object._path_resolver
            self.assertIsNone(path_resolver.ResolvePath("%ProgramFiles%\\a.dll"))

            extractor_object.CollectSystemEnvironmentVariables()

            self.assertIsNotNone(path_resolver.ResolvePath("%ProgramFiles%\\a.dll"))
            # Only the environment variables that are used in paths are set.
            self.assertIsNone(path_resolver.ResolvePath("%OTHER%\\a.dll"))

    def testGetMessageResourceFileWithMessageTable(self):
        """Tests the GetMessageResourceFile function with a message table."""
        files = {"System32/messages.dll": _CreateMessageFile(messages={1: "one"})}

        with self._OpenTestVolume(files=files) as extractor_object:
            event_log_provider = self._CreateEventLogProvider("Source")

            resource_file = extractor_object.GetMessageResourceFile(
                event_log_provider, "messages.dll"
            )
            self.assertEqual(
                resource_file.windows_path, "%SystemRoot%\\System32\\messages.dll"
            )
            self.assertTrue(resource_file.HasMessageTableResource())
            resource_file.Close()

            # A message file is processed only once.
            resource_file = extractor_object.GetMessageResourceFile(
                event_log_provider, "MESSAGES.DLL"
            )
            self.assertIsNone(resource_file)

    def testGetMessageResourceFileWithMUIFile(self):
        """Tests the GetMessageResourceFile function with MUI resource files."""
        files = {
            "System32/a.dll": _CreateMessageFile(mui_language="en-US"),
            "System32/en-US/a.dll.mui": _CreateMessageFile(messages={1: "one"}),
            "System32/b.dll": _CreateMessageFile(mui_language="en-US"),
            "System32/b.dll.mui": _CreateMessageFile(messages={2: "two"}),
        }
        with self._OpenTestVolume(files=files) as extractor_object:
            for name, mui_path in (
                ("a.dll", "System32\\en-US\\a.dll.mui"),
                ("b.dll", "System32\\b.dll.mui"),
            ):
                with self.assertLogs(level="INFO") as log_context:
                    resource_file = extractor_object.GetMessageResourceFile(
                        self._CreateEventLogProvider("Source"), name
                    )

                # The Windows path is that of the language neutral file.
                self.assertEqual(
                    resource_file.windows_path,
                    f"%SystemRoot%\\System32\\{name:s}",
                )
                self.assertTrue(resource_file.HasMessageTableResource())
                resource_file.Close()

                self.assertIn(
                    f"references MUI resource file: %SystemRoot%\\{mui_path:s}",
                    "\n".join(log_context.output),
                )

            self.assertEqual(extractor_object.missing_resources_message_filenames, [])

    def testGetMessageResourceFileWithoutMessageTable(self):
        """Tests the GetMessageResourceFile function without a message table."""
        files = {
            "System32/plain.dll": _CreateMessageFile(version=(1, 0, 0, 0)),
            "System32/nomui.dll": _CreateMessageFile(mui_language="en-US"),
            "System32/empty.dll": _CreateMessageFile(mui_language="en-US"),
            "System32/en-US/empty.dll.mui": _CreateMessageFile(version=(1, 0, 0, 0)),
        }
        names = ["plain.dll", "nomui.dll", "empty.dll"]

        with self._OpenTestVolume(files=files) as extractor_object:
            for name in names + names:
                with self.assertLogs(level="WARNING") as log_context:
                    resource_file = extractor_object.GetMessageResourceFile(
                        self._CreateEventLogProvider("Source"), name
                    )

                self.assertIsNone(resource_file)
                self.assertIn(
                    f"Message table resource missing from resource file: {name:s}",
                    log_context.output[-1],
                )

            self.assertEqual(
                extractor_object.missing_resources_message_filenames, names
            )
            self.assertEqual(extractor_object.missing_message_filenames, [])

    def testGetMessageResourceFileInDirectory(self):
        """Tests the GetMessageResourceFile function with a directory."""
        files = {"System32/Directory/Source2": _CreateMessageFile(messages={1: "a"})}

        with self._OpenTestVolume(files=files) as extractor_object:
            message_filename = "%SystemRoot%\\System32\\Directory"

            event_log_provider = self._CreateEventLogProvider("Source1")
            resource_file = extractor_object.GetMessageResourceFile(
                event_log_provider, message_filename
            )
            self.assertIsNone(resource_file)

            event_log_provider = self._CreateEventLogProvider("Source1", "Source2")
            with self.assertLogs(level="INFO") as log_context:
                resource_file = extractor_object.GetMessageResourceFile(
                    event_log_provider, message_filename
                )

            self.assertTrue(resource_file.HasMessageTableResource())
            resource_file.Close()

            self.assertEqual(
                log_context.output[0],
                f"INFO:root:Message file: {message_filename:s} refers to directory",
            )

    def testGetMessageResourceFileOpenFailure(self):
        """Tests the GetMessageResourceFile function if the file cannot be read."""
        files = {"System32/a.dll": _CreateMessageFile(messages={1: "one"})}

        with self._OpenTestVolume(files=files) as extractor_object:
            for _ in range(2):
                with test_lib.ReplaceAttribute(
                    extractor, "dfvfs_resolver", test_lib.FailingResolver
                ):
                    with self.assertLogs(level="WARNING") as log_context:
                        resource_file = extractor_object.GetMessageResourceFile(
                            self._CreateEventLogProvider("Source"), "a.dll"
                        )

                self.assertIsNone(resource_file)
                self.assertIn("with error: read failure", log_context.output[0])
                self.assertEqual(
                    log_context.output[1], "WARNING:root:Missing message file: a.dll"
                )

            self.assertEqual(extractor_object.missing_message_filenames, ["a.dll"])

    def testOpenWindowsResourceFileByPathSpec(self):
        """Tests the _OpenWindowsResourceFileByPathSpec function."""
        files = {"System32/a.dll": _CreateMessageFile(version=(1, 2, 3, 4))}

        with self._OpenTestVolume(files=files) as extractor_object:
            extractor_object.ascii_codepage = "cp1251"
            path_spec = extractor_object._path_resolver.ResolvePath(
                "C:\\Windows\\System32\\a.dll"
            )

            resource_file = extractor_object._OpenWindowsResourceFileByPathSpec(
                path_spec
            )
            self.assertEqual(resource_file.windows_path, "C:\\Windows\\System32\\a.dll")
            self.assertEqual(resource_file._ascii_codepage, "cp1251")
            resource_file.Close()

            extractor_object._path_resolver = _TestPathResolver()
            with self.assertLogs(level="WARNING") as log_context:
                resource_file = extractor_object._OpenWindowsResourceFileByPathSpec(
                    path_spec
                )

            self.assertIsNone(resource_file.windows_path)
            self.assertEqual(resource_file.file_version, "1.2.3.4")
            resource_file.Close()

            self.assertEqual(
                log_context.output, ["WARNING:root:Unable to retrieve Windows path."]
            )

    def testGetTemplateResourceFileAlternate(self):
        """Tests the GetTemplateResourceFile function with a .mun file."""
        files = {
            "System32/a.dll": _CreateMessageFile(version=(1, 0, 0, 0)),
            "SystemResources/a.dll.mun": _TEMPLATE_FILE,
            "System32/b.dll": _CreateMessageFile(version=(1, 0, 0, 0)),
            "SystemResources/b.dll.mun": _CreateMessageFile(version=(1, 0, 0, 0)),
        }
        with self._OpenTestVolume(files=files) as extractor_object:
            extractor_object._path_resolver = _TestRelativePathResolver(
                extractor_object._path_resolver
            )

            with self.assertLogs(level="WARNING") as log_context:
                resource_file = extractor_object.GetTemplateResourceFile("a.dll")

            self.assertEqual(
                log_context.output,
                [
                    "WARNING:root:Using alternate template file: "
                    "Windows\\SystemResources\\a.dll.mun"
                ],
            )
            # The Windows path is that of the original file.
            self.assertEqual(
                resource_file.windows_path, "%SystemRoot%\\System32\\a.dll"
            )
            self.assertTrue(resource_file.HasWEVTTemplateResource())
            resource_file.Close()

            # The .mun file has no template resource either.
            with self.assertLogs(level="WARNING"):
                resource_file = extractor_object.GetTemplateResourceFile("b.dll")

            self.assertIsNone(resource_file)

    def testGetTemplateResourceFile(self):
        """Tests the GetTemplateResourceFile function."""
        files = {
            "System32/template.dll": _TEMPLATE_FILE,
            "System32/plain.dll": _CreateMessageFile(version=(1, 0, 0, 0)),
            "System32/locked.dll": _TEMPLATE_FILE,
        }
        with self._OpenTestVolume(files=files) as extractor_object:
            resource_file = extractor_object.GetTemplateResourceFile("template.dll")
            self.assertEqual(
                resource_file.windows_path, "%SystemRoot%\\System32\\template.dll"
            )
            self.assertTrue(resource_file.HasWEVTTemplateResource())
            resource_file.Close()

            for name in ("TEMPLATE.DLL", "bogus.dll", "plain.dll"):
                resource_file = extractor_object.GetTemplateResourceFile(name)
                self.assertIsNone(resource_file, name)

            with test_lib.ReplaceAttribute(
                extractor, "dfvfs_resolver", test_lib.FailingResolver
            ):
                with self.assertLogs(level="WARNING"):
                    resource_file = extractor_object.GetTemplateResourceFile(
                        "locked.dll"
                    )

            self.assertIsNone(resource_file)

            # A file that could not be opened is not marked as processed.
            resource_file = extractor_object.GetTemplateResourceFile("locked.dll")
            self.assertIsNotNone(resource_file)
            resource_file.Close()


if __name__ == "__main__":
    unittest.main()
