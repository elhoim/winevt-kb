#!/usr/bin/env python3
"""Tests for the script to parse WEVT_TEMPLATE from resource files."""

import os
import unittest

from winevtrc.scripts import wevt_template

from tests import test_lib

_PROVIDER_GUID = '"{03020100-0504-0706-0809-0A0B0C0D0E0F}"'

_EMPTY_GUID = '"{00000000-0000-0000-0000-000000000000}"'


def _CreateTemplateData():
    """Creates the data of a WEVT_TEMPLATE resource.

    Returns:
      bytes: WEVT_TEMPLATE resource data.
    """
    return test_lib.CreateWEVTTemplateResourceData(
        [
            {
                "identifier": bytes(range(16)),
                "events": [(100, 2, 0x1000, True), (101, 0, 0x1001, False)],
                "channels": [(16, "Test/Operational")],
                "keywords": [(1, "keyword")],
                "templates": [
                    (
                        bytes(range(16, 32)),
                        [("Name", 0x01, 0x01, 0, 0), ("Data", 0x0E, 0x0F, 2, 8)],
                    )
                ],
            },
            # A provider without any elements.
            {"identifier": bytes(16)},
        ]
    )


class WEVTTemplateScriptTest(test_lib.BaseTestCase):
    """Tests for the Main function of the WEVT_TEMPLATE script."""

    def testScript(self):
        """Tests running the module as a script."""
        exit_code, output = test_lib.RunScript(wevt_template)

        self.assertEqual(exit_code, 1)
        self.assertTrue(output.startswith("Source file missing.\n"))

    def _RunMain(self, resources, image=False):
        """Runs the Main function on a resource file.

        Args:
          resources (list[tuple[int|str, int|str, int, bytes]]): resources or None
              for a file without a resource section.
          image (Optional[bool]): True if the directory of the file should be
              passed as a storage media image.

        Returns:
          tuple[int, str]: exit code and output written to stdout.
        """
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.dll")
            test_lib.CreateFile(path, test_lib.CreatePEFile(resources))

            arguments = [path]
            if image:
                arguments = ["--image", temporary_directory, path]

            return test_lib.RunMain(wevt_template.Main, arguments)

    def testMainWithoutFileSystem(self):
        """Tests the Main function with an image without a file system."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "image.raw")
            test_lib.CreateImageFileWithoutFileSystem(path)

            exit_code, output = test_lib.RunMain(
                wevt_template.Main, ["--image", path, "test.dll"]
            )

        self.assertEqual(exit_code, 1)
        self.assertEqual(
            output, "No supported file system found in storage media image.\n\n"
        )

    def testMainWithoutTemplate(self):
        """Tests the Main function without a WEVT_TEMPLATE resource."""
        for resources in (None, [(11, 1, 0x0409, b"data")]):
            exit_code, output = self._RunMain(resources)
            self.assertEqual(exit_code, 0)
            self.assertEqual(output, "")

    def testMain(self):
        """Tests the Main function."""
        message_table = test_lib.CreateMessageTableResourceData(
            {0x1000: "First message\r\n"}
        )
        resources = [
            ("WEVT_TEMPLATE", 1, 0x0409, _CreateTemplateData()),
            (11, 1, 0x0409, message_table),
            # Message tables in other languages are ignored.
            (11, 1, 0x0407, message_table),
        ]

        exit_code, output = self._RunMain(resources)

        self.assertEqual(exit_code, 0)
        self.assertTrue(output.startswith('<?xml version="1.0" encoding="UTF-8"?>\n'))
        self.assertTrue(output.endswith("</instrumentationManifest>\n"))

        expected_blocks = [
            [
                "            <provider",
                f"                guid={_PROVIDER_GUID:s}>",
                "                <events>",
                "                    <event",
                '                        value="100"',
                '                        version="2"',
                (
                    "                        template="
                    '"{13121110-1514-1716-1819-1A1B1C1D1E1F}"'
                ),
                (
                    "                        message="
                    '"$(string.MessageTable.0x00001000)">'
                ),
                "                    </event>",
                "                    <event",
                '                        value="101"',
                '                        version="0"',
                (
                    "                        message="
                    '"$(string.MessageTable.0x00001001)">'
                ),
                "                    </event>",
                "                </events>",
                "                <channels>",
                "                    <channel",
                '                        name="Test/Operational"',
                '                        chid="16">',
                "                    </channel>",
                "                </channels>",
                "                <keywords>",
                "                </keywords>",
                "                <templates>",
                (
                    "                    <template tid="
                    '"{13121110-1514-1716-1819-1A1B1C1D1E1F}">'
                ),
                "                        <data",
                '                            name="Name"',
                '                            inType="win:UnicodeString"',
                '                            outType="xs:string">',
                "                        </data>",
                "                        <data",
                '                            name="Data"',
                '                            inType="win:Binary"',
                '                            count="2"',
                '                            length="8"',
                '                            outType="xs:hexBinary">',
                "                        </data>",
            ],
            [
                "            </provider>",
                "            <provider",
                f"                guid={_EMPTY_GUID:s}>",
                "            </provider>",
                "        </events>",
                "    </instrumentation>",
                "    <localization>",
                '        <resources culture="en-US">',
                "            <stringTable>",
                "                <string",
                '                    id="MessageTable.0x00001000"',
                '                    value="First message">',
                "                </string>",
                "            </stringTable>",
                "        </resources>",
                "    </localization>",
            ],
        ]
        for lines in expected_blocks:
            self.assertIn("\n".join(lines), output)

        self.assertEqual(output.count("<resources "), 1)

    def testMainWithoutMessageTable(self):
        """Tests the Main function without a message table resource."""
        resources = [("WEVT_TEMPLATE", 1, 0x0409, _CreateTemplateData())]

        exit_code, output = self._RunMain(resources, image=True)

        self.assertEqual(exit_code, 0)
        self.assertIn('message="$(mc.0x00001000)">\n', output)
        self.assertIn('message="$(mc.0x00001001)">\n', output)
        self.assertNotIn("<localization>", output)
        self.assertTrue(output.endswith("</instrumentationManifest>\n"))


if __name__ == "__main__":
    unittest.main()
