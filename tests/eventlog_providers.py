#!/usr/bin/env python3
"""Tests for the Windows Event Log providers collector."""

import unittest

from dfwinreg import definitions as dfwinreg_definitions
from dfwinreg import fake as dfwinreg_fake
from dfwinreg import regf as dfwinreg_regf
from dfwinreg import registry as dfwinreg_registry

from winevtrc import eventlog_providers
from winevtrc import resources

from tests import test_lib


class _TestRegistryKey:
    """Windows Registry key with a fixed list of sub keys."""

    def __init__(self, sub_keys):
        """Initializes a Windows Registry key.

        Args:
          sub_keys (list[dfwinreg.WinRegistryKey]): sub keys.
        """
        super().__init__()
        self._sub_keys = sub_keys

    def GetSubkeys(self):
        """Retrieves the sub keys.

        Returns:
          list[dfwinreg.WinRegistryKey]: sub keys.
        """
        return self._sub_keys


class EventLogProvidersCollectorTest(test_lib.BaseTestCase):
    """Tests for the Windows Event Log providers collector."""

    # pylint: disable=protected-access

    def _CreateKey(self, name, values=None, sub_keys=None):
        """Creates a fake Windows Registry key.

        Args:
          name (str): name of the key.
          values (Optional[dict[str, str]]): string values per name.
          sub_keys (Optional[list[FakeWinRegistryKey]]): sub keys.

        Returns:
          FakeWinRegistryKey: Windows Registry key.
        """
        registry_key = dfwinreg_fake.FakeWinRegistryKey(name)

        for value_name, value in (values or {}).items():
            value_data = value.encode("utf-16-le")
            registry_value = dfwinreg_fake.FakeWinRegistryValue(
                value_name, data=value_data, data_type=dfwinreg_definitions.REG_SZ
            )
            registry_key.AddValue(registry_value)

        for sub_key in sub_keys or []:
            registry_key.AddSubkey(sub_key.name, sub_key)

        return registry_key

    def testCollectEventLogProviders(self):
        """Tests the _CollectEventLogProviders function."""
        publishers_key = _TestRegistryKey(
            [
                self._CreateKey("{AAAA}", {"": "Named", "MessageFileName": "a.dll"}),
                # Same identifier as the first publisher, merged into it.
                self._CreateKey("{aaaa}", {"MessageFileName": "b.dll; ;A.DLL;"}),
                self._CreateKey("{bbbb}", {"": "ByName"}),
                self._CreateKey("{cccc}"),
            ]
        )
        services_key = self._CreateKey(
            "EventLog",
            sub_keys=[
                self._CreateKey(
                    "Application",
                    sub_keys=[
                        # Merged by identifier.
                        self._CreateKey("source1", {"ProviderGuid": "{BBBB}"}),
                        # Merged by name, with another identifier.
                        self._CreateKey("Named", {"ProviderGuid": "{dddd}"}),
                        self._CreateKey(
                            "Other",
                            {
                                "CategoryMessageFile": "c.dll",
                                "ParameterMessageFile": "p.dll",
                            },
                        ),
                    ],
                ),
                self._CreateKey("System", sub_keys=[self._CreateKey("Named")]),
            ],
        )

        collector_object = eventlog_providers.EventLogProvidersCollector()
        providers = list(
            collector_object._CollectEventLogProviders(services_key, publishers_key)
        )

        # Sorted by first log source, or name if there is no log source.
        self.assertEqual(
            [(provider.identifier, provider.log_sources) for provider in providers],
            [
                ("{cccc}", []),
                ("{aaaa}", ["Named"]),
                (None, ["Other"]),
                ("{bbbb}", ["source1"]),
            ],
        )

        named_provider = providers[1]
        self.assertEqual(named_provider.additional_identifier, "{dddd}")
        self.assertEqual(named_provider.log_types, ["Application", "System"])
        self.assertEqual(
            {path.lower() for path in named_provider.event_message_files},
            {"a.dll", "b.dll"},
        )
        self.assertEqual(len(named_provider.event_message_files), 2)

        other_provider = providers[2]
        self.assertEqual(other_provider.category_message_files, {"c.dll"})
        self.assertEqual(other_provider.parameter_message_files, {"p.dll"})

        self.assertIsNone(providers[3].additional_identifier)

    def testGetEventLogProviderSortedKey(self):
        """Tests the _GetEventLogProviderSortedKey function."""
        collector_object = eventlog_providers.EventLogProvidersCollector()
        event_log_provider = resources.WinevtResourcesEventLogProvider()

        sort_key = collector_object._GetEventLogProviderSortedKey(event_log_provider)
        self.assertEqual(sort_key, "")

        event_log_provider.name = "name"
        sort_key = collector_object._GetEventLogProviderSortedKey(event_log_provider)
        self.assertEqual(sort_key, "name")

        event_log_provider.log_sources = ["source"]
        sort_key = collector_object._GetEventLogProviderSortedKey(event_log_provider)
        self.assertEqual(sort_key, "source")

    def testGetValueFromKey(self):
        """Tests the _GetValueFromKey function."""
        collector_object = eventlog_providers.EventLogProvidersCollector()
        registry_key = self._CreateKey("key", {"name": "value"})

        value = collector_object._GetValueFromKey(registry_key, "name")
        self.assertEqual(value, "value")

        value = collector_object._GetValueFromKey(registry_key, "bogus", "default")
        self.assertEqual(value, "default")

        value = collector_object._GetValueFromKey(None, "name", "default")
        self.assertEqual(value, "default")

    def testCollect(self):
        """Tests the Collect function."""
        software_test_path = self._GetTestFilePath(["SOFTWARE"])
        self._SkipIfPathNotExists(software_test_path)

        system_test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(system_test_path)

        registry = dfwinreg_registry.WinRegistry()

        with open(software_test_path, "rb") as software_file_object:
            with open(system_test_path, "rb") as system_file_object:
                registry_file = dfwinreg_regf.REGFWinRegistryFile(
                    ascii_codepage="cp1252"
                )
                registry_file.Open(software_file_object)

                key_path_prefix = registry.GetRegistryFileMapping(registry_file)
                registry_file.SetKeyPathPrefix(key_path_prefix)
                registry.MapFile(key_path_prefix, registry_file)

                registry_file = dfwinreg_regf.REGFWinRegistryFile(
                    ascii_codepage="cp1252"
                )
                registry_file.Open(system_file_object)

                key_path_prefix = registry.GetRegistryFileMapping(registry_file)
                registry_file.SetKeyPathPrefix(key_path_prefix)
                registry.MapFile(key_path_prefix, registry_file)

                collector_object = eventlog_providers.EventLogProvidersCollector()

                test_results = list(collector_object.Collect(registry))

        self.assertEqual(len(test_results), 974)

        eventlog_provider = test_results[0]
        self.assertIsNone(eventlog_provider.identifier)
        self.assertEqual(eventlog_provider.log_sources, [".NET Runtime"])
        self.assertEqual(eventlog_provider.log_types, ["Application"])
        self.assertEqual(eventlog_provider.category_message_files, set())
        self.assertEqual(
            eventlog_provider.event_message_files,
            set(["C:\\Windows\\System32\\mscoree.dll"]),
        )
        self.assertEqual(eventlog_provider.parameter_message_files, set())

    def testCollectEmpty(self):
        """Tests the Collect function on an empty Registry."""
        registry = dfwinreg_registry.WinRegistry()

        collector_object = eventlog_providers.EventLogProvidersCollector()

        test_results = list(collector_object.Collect(registry))
        self.assertEqual(len(test_results), 0)


if __name__ == "__main__":
    unittest.main()
