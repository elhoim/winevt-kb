"""Tests for the dfVFS helpers."""

import argparse
import contextlib
import pathlib
import os
import sys
import unittest

from dfvfs.lib import definitions as dfvfs_definitions
from dfvfs.path import factory as path_spec_factory

from winevtrc import dfvfs_helpers

from tests import test_lib

_BACK_END_NAMES = [
    "PREFERRED_APM_BACK_END",
    "PREFERRED_EXT_BACK_END",
    "PREFERRED_FAT_BACK_END",
    "PREFERRED_GPT_BACK_END",
    "PREFERRED_HFS_BACK_END",
    "PREFERRED_NTFS_BACK_END",
]


@contextlib.contextmanager
def _PreservedDFVFSBackEnds():
    """Restores the preferred dfVFS back-ends when the context is left.

    The preferred back-ends are set to None within the context.

    Yields:
      None: nothing.
    """
    back_ends = {name: getattr(dfvfs_definitions, name) for name in _BACK_END_NAMES}
    for name in _BACK_END_NAMES:
        setattr(dfvfs_definitions, name, None)

    try:
        yield
    finally:
        for name, value in back_ends.items():
            setattr(dfvfs_definitions, name, value)


class DFVFSFileSystemHelperTest(test_lib.BaseTestCase):
    """dfVFS file system helper tests."""

    def testBasenamePath(self):
        """Tests the BasenamePath function."""
        test_file_path = self._GetTestFilePath(["wrc_test.dll"])
        self._SkipIfPathNotExists(test_file_path)

        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        path_spec = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_OS, location=test_file_path
        )
        test_helper.OpenFileSystem(path_spec)

        basename = test_helper.BasenamePath(test_file_path)
        self.assertEqual(basename, "wrc_test.dll")

    def testCheckFileExistsByPath(self):
        """Tests the CheckFileExistsByPath function."""
        test_file_path = self._GetTestFilePath(["wrc_test.dll"])
        self._SkipIfPathNotExists(test_file_path)

        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        path_spec = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_OS, location=test_file_path
        )
        test_helper.OpenFileSystem(path_spec)

        result = test_helper.CheckFileExistsByPath(test_file_path)
        self.assertTrue(result)

    def testDirnamePath(self):
        """Tests the DirnamePath function."""
        test_file_path = self._GetTestFilePath(["wrc_test.dll"])
        self._SkipIfPathNotExists(test_file_path)

        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        path_spec = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_OS, location=test_file_path
        )
        test_helper.OpenFileSystem(path_spec)

        dirname = test_helper.DirnamePath(test_file_path)
        self.assertEqual(dirname, test_lib.TEST_DATA_PATH)

    def testGetFileSizeByPath(self):
        """Tests the GetFileSizeByPath function."""
        test_file_path = self._GetTestFilePath(["wrc_test.dll"])
        self._SkipIfPathNotExists(test_file_path)

        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        path_spec = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_OS, location=test_file_path
        )
        test_helper.OpenFileSystem(path_spec)

        file_size = test_helper.GetFileSizeByPath(test_file_path)
        self.assertEqual(file_size, 9728)

    def testJoinPath(self):
        """Tests the JoinPath function."""
        test_file_path = self._GetTestFilePath(["wrc_test.dll"])
        self._SkipIfPathNotExists(test_file_path)

        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        path_spec = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_OS, location=test_file_path
        )
        test_helper.OpenFileSystem(path_spec)

        # Make sure path segments is a list, since os.path.split() can return a
        # tuple.
        path_segments = list(os.path.split(test_file_path))

        path = test_helper.JoinPath(path_segments)
        self.assertEqual(path, test_file_path)

    def testListDirectory(self):
        """Tests the ListDirectory function."""
        test_file_path = self._GetTestFilePath([""])
        self._SkipIfPathNotExists(test_file_path)

        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        path_spec = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_OS, location=test_file_path
        )
        test_helper.OpenFileSystem(path_spec)

        expected_directory_entries = [
            "SOFTWARE",
            "SYSTEM",
            "defragsvc.dll.db",
            "message_file.db",
            "nowrc_test.dll",
            "winevt-kb.db",
            "winevt-rc.db",
            "wrc_test.dll",
            "wrc_test.mui.dll",
        ]

        directory_entries = sorted(test_helper.ListDirectory(test_file_path))
        self.assertEqual(directory_entries, expected_directory_entries)

    def testOpenFileByPath(self):
        """Tests the OpenFileByPath function."""
        test_file_path = self._GetTestFilePath(["wrc_test.dll"])
        self._SkipIfPathNotExists(test_file_path)

        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        path_spec = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_OS, location=test_file_path
        )
        test_helper.OpenFileSystem(path_spec)

        file_object = test_helper.OpenFileByPath(test_file_path)
        self.assertIsNotNone(file_object)

        file_object.close()

    def testSplitPath(self):
        """Tests the SplitPath function."""
        test_file_path = self._GetTestFilePath(["wrc_test.dll"])
        self._SkipIfPathNotExists(test_file_path)

        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        path_spec = path_spec_factory.Factory.NewPathSpec(
            dfvfs_definitions.TYPE_INDICATOR_OS, location=test_file_path
        )
        test_helper.OpenFileSystem(path_spec)

        expected_path_segments = list(pathlib.Path(test_file_path).parts)
        expected_path_segments.pop(0)

        path_segments = test_helper.SplitPath(test_file_path)
        if sys.platform.startswith("win"):
            # Remove drive letter for comparison.
            path_segments.pop(0)

        self.assertEqual(path_segments, expected_path_segments)

    def testNonExistingPath(self):
        """Tests the functions with a path that does not exist."""
        test_helper = dfvfs_helpers.DFVFSFileSystemHelper(None)

        with test_lib.TempDirectory() as temporary_directory:
            path_spec = path_spec_factory.Factory.NewPathSpec(
                dfvfs_definitions.TYPE_INDICATOR_OS, location=temporary_directory
            )
            test_helper.OpenFileSystem(path_spec)

            test_file_path = os.path.join(temporary_directory, "bogus")

            file_size = test_helper.GetFileSizeByPath(test_file_path)
            self.assertIsNone(file_size)

            directory_entries = list(test_helper.ListDirectory(test_file_path))
            self.assertEqual(directory_entries, [])

            result = test_helper.CheckFileExistsByPath(test_file_path)
            self.assertFalse(result)


class DFVFSFunctionsTest(test_lib.BaseTestCase):
    """dfVFS helper functions tests."""

    def testSetDFVFSBackEnd(self):
        """Tests the SetDFVFSBackEnd function."""
        for back_end in ("APM", "EXT", "FAT", "GPT", "HFS", "NTFS"):
            with _PreservedDFVFSBackEnds():
                dfvfs_helpers.SetDFVFSBackEnd(back_end)

                expected_value = getattr(
                    dfvfs_definitions, f"TYPE_INDICATOR_{back_end:s}"
                )
                values = {
                    name: getattr(dfvfs_definitions, name) for name in _BACK_END_NAMES
                }

            expected_values = dict.fromkeys(_BACK_END_NAMES)
            expected_values[f"PREFERRED_{back_end:s}_BACK_END"] = expected_value
            self.assertEqual(values, expected_values)

        with _PreservedDFVFSBackEnds():
            dfvfs_helpers.SetDFVFSBackEnd("TSK")
            values = [getattr(dfvfs_definitions, name) for name in _BACK_END_NAMES]

        tsk = dfvfs_definitions.TYPE_INDICATOR_TSK
        tsk_partition = dfvfs_definitions.TYPE_INDICATOR_TSK_PARTITION
        self.assertEqual(values, [tsk, tsk, tsk, tsk_partition, tsk, tsk])

        with _PreservedDFVFSBackEnds():
            dfvfs_helpers.SetDFVFSBackEnd(None)
            values = [getattr(dfvfs_definitions, name) for name in _BACK_END_NAMES]

        self.assertEqual(values, [None] * len(_BACK_END_NAMES))

    def testAddDFVFSCLIArguments(self):
        """Tests the AddDFVFSCLIArguments function."""
        argument_parser = argparse.ArgumentParser()
        dfvfs_helpers.AddDFVFSCLIArguments(argument_parser)

        options = argument_parser.parse_args([])
        self.assertEqual(
            vars(options),
            {
                "back_end": None,
                "image": None,
                "partitions": None,
                "snapshots": None,
                "volumes": None,
            },
        )

        options = argument_parser.parse_args(
            [
                "--back-end",
                "TSK",
                "--image",
                "image.raw",
                "--partition",
                "1",
                "--snapshot",
                "2",
                "--volume",
                "3",
            ]
        )
        self.assertEqual(
            vars(options),
            {
                "back_end": "TSK",
                "image": "image.raw",
                "partitions": "1",
                "snapshots": "2",
                "volumes": "3",
            },
        )

    def _CreateOptions(self, image, **kwargs):
        """Creates command line options.

        Args:
          image (str): path of the storage media image.
          kwargs (dict[str, str]): other options.

        Returns:
          argparse.Namespace: command line options.
        """
        options = {
            "back_end": None,
            "image": image,
            "partitions": None,
            "snapshots": None,
            "volumes": None,
        }
        options.update(kwargs)
        return argparse.Namespace(**options)

    def testParseDFVFSCLIArguments(self):
        """Tests the ParseDFVFSCLIArguments function."""
        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "file")
            test_lib.CreateFile(test_file_path, b"data")

            for snapshots in (None, "none", "1"):
                options = self._CreateOptions(temporary_directory, snapshots=snapshots)
                with _PreservedDFVFSBackEnds():
                    helper = dfvfs_helpers.ParseDFVFSCLIArguments(options)

                self.assertIsInstance(helper, dfvfs_helpers.DFVFSFileSystemHelper)
                self.assertEqual(helper.GetFileSizeByPath(test_file_path), 4)

            for name in ("partitions", "snapshots", "volumes"):
                options = self._CreateOptions(temporary_directory, **{name: "x"})
                with self.assertRaises(ValueError):
                    dfvfs_helpers.ParseDFVFSCLIArguments(options)

    def testParseDFVFSCLIArgumentsWithoutFileSystem(self):
        """Tests the ParseDFVFSCLIArguments function without a file system."""
        with test_lib.TempDirectory() as temporary_directory:
            test_file_path = os.path.join(temporary_directory, "image.raw")
            test_lib.CreateImageFileWithoutFileSystem(test_file_path)

            options = self._CreateOptions(
                test_file_path, partitions="all", volumes="all", snapshots="none"
            )
            with _PreservedDFVFSBackEnds():
                helper = dfvfs_helpers.ParseDFVFSCLIArguments(options)

        self.assertIsNone(helper)


if __name__ == "__main__":
    unittest.main()
