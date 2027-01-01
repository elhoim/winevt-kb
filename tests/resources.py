#!/usr/bin/env python3
"""Tests for the Windows Event Log resources."""

import unittest

from winevtrc import resources

from tests import test_lib


class WinevtResourcesEventLogProviderTest(test_lib.BaseTestCase):
    """Tests for the Windows Event Log provider."""

    def testLogSource(self):
        """Tests the log_source property."""
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        self.assertIsNone(event_log_provider.log_source)

        event_log_provider.log_sources = ["first", "second"]
        self.assertEqual(event_log_provider.log_source, "first")

    def testSetCategoryMessageFilenames(self):
        """Tests the SetCategoryMessageFilenames function."""
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        event_log_provider.identifier = "provider_guid"
        event_log_provider.log_sources.append("log_source")
        event_log_provider.log_types = ["log_type"]

        expected_category_message_files = set(["test1", "test2", "test3"])

        event_log_provider.SetCategoryMessageFilenames(expected_category_message_files)
        self.assertEqual(
            event_log_provider.category_message_files, expected_category_message_files
        )

        event_log_provider.SetCategoryMessageFilenames("test1;test2;test3")
        self.assertEqual(
            event_log_provider.category_message_files, expected_category_message_files
        )

    def testSetEventMessageFilenames(self):
        """Tests the SetEventMessageFilenames function."""
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        event_log_provider.identifier = "provider_guid"
        event_log_provider.log_sources.append("log_source")
        event_log_provider.log_types = ["log_type"]

        expected_event_message_files = set(["test1", "test2", "test3"])

        event_log_provider.SetEventMessageFilenames(expected_event_message_files)
        self.assertEqual(
            event_log_provider.event_message_files, expected_event_message_files
        )

        event_log_provider.SetEventMessageFilenames("test1;test2;test3")
        self.assertEqual(
            event_log_provider.event_message_files, expected_event_message_files
        )

    def testSetParameterMessageFilenames(self):
        """Tests the SetParameterMessageFilenames function."""
        event_log_provider = resources.WinevtResourcesEventLogProvider()
        event_log_provider.identifier = "provider_guid"
        event_log_provider.log_sources.append("log_source")
        event_log_provider.log_types = ["log_type"]

        expected_parameter_message_files = set(["test1", "test2", "test3"])

        event_log_provider.SetParameterMessageFilenames(
            expected_parameter_message_files
        )
        self.assertEqual(
            event_log_provider.parameter_message_files, expected_parameter_message_files
        )

        event_log_provider.SetParameterMessageFilenames("test1;test2;test3")
        self.assertEqual(
            event_log_provider.parameter_message_files, expected_parameter_message_files
        )


class EnvironmentVariableTest(test_lib.BaseTestCase):
    """Tests for the environment variable."""

    def testInitialize(self):
        """Tests the __init__ function."""
        environment_variable = resources.EnvironmentVariable("name", "value")
        self.assertEqual(environment_variable.name, "name")
        self.assertEqual(environment_variable.value, "value")


class WinevtResourcesMessageStringTest(test_lib.BaseTestCase):
    """Tests for the Windows Event Log message string."""

    def testGetSetMessageTableIdentifier(self):
        """Tests the Get and SetMessageTableIdentifier functions."""
        message_string = resources.WinevtResourcesMessageString(
            message_identifier=1, text="text"
        )
        self.assertIsNone(message_string.GetMessageTableIdentifier())

        message_string.SetMessageTableIdentifier("identifier")
        self.assertEqual(message_string.GetMessageTableIdentifier(), "identifier")


class WinevtResourcesMessageStringMappingTest(test_lib.BaseTestCase):
    """Tests for the Windows Event Log message string mapping."""

    def testGetSetMessageFileIdentifier(self):
        """Tests the Get and SetMessageFileIdentifier functions."""
        mapping = resources.WinevtResourcesMessageStringMapping(event_identifier=1)
        self.assertIsNone(mapping.GetMessageFileIdentifier())

        mapping.SetMessageFileIdentifier("identifier")
        self.assertEqual(mapping.GetMessageFileIdentifier(), "identifier")


class MessageTableTest(test_lib.BaseTestCase):
    """Tests for the message table."""

    def testLCID(self):
        """Tests the lcid property."""
        message_table = resources.MessageTable(0x0409)
        self.assertEqual(message_table.lcid, 0x0409)


class MessageTableDescriptorTest(test_lib.BaseTestCase):
    """Tests for the Windows Event Log message table descriptor."""

    def testGetSetMessageFileIdentifier(self):
        """Tests the Get and SetMessageFileIdentifier functions."""
        descriptor = resources.MessageTableDescriptor(language_identifier=0x0409)
        self.assertIsNone(descriptor.GetMessageFileIdentifier())

        descriptor.SetMessageFileIdentifier("identifier")
        self.assertEqual(descriptor.GetMessageFileIdentifier(), "identifier")


if __name__ == "__main__":
    unittest.main()
