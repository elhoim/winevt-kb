#!/usr/bin/env python3
"""Tests for the script to represent process events as a process tree."""

import contextlib
import io
import os
import struct
import unittest
import zlib

from winevtrc.scripts import process_tree

from tests import test_lib

# 2020-01-01 00:00:00 as a FILETIME.
_FILETIME = 132223104000000000


def _CreateEVTFile(event_identifiers):
    """Creates a Windows Event Log (EVT) file.

    Args:
      event_identifiers (list[int]): event identifier of every record.

    Returns:
      bytes: EVT file data.
    """
    records = []
    for record_number, event_identifier in enumerate(event_identifiers, 1):
        names = "Source\x00Computer\x00".encode("utf-16-le")
        size = 56 + len(names) + 4
        size += -size % 4
        record = struct.pack(
            "<I4sIIIIHHHHIIIIII",
            size,
            b"LfLe",
            record_number,
            1577836800,
            1577836800,
            event_identifier,
            4,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        record = (record + names).ljust(size - 4, b"\x00")
        records.append(record + struct.pack("<I", size))

    records_data = b"".join(records)
    end_offset = 48 + len(records_data)
    next_record_number = len(records) + 1

    header = struct.pack(
        "<I4sIIIIIIIIII",
        48,
        b"LfLe",
        1,
        1,
        48,
        end_offset,
        next_record_number,
        1,
        65536,
        0,
        0,
        48,
    )
    end_of_file_record = struct.pack(
        "<IIIIIIIIII",
        40,
        0x11111111,
        0x22222222,
        0x33333333,
        0x44444444,
        48,
        end_offset,
        next_record_number,
        1,
        40,
    )
    return header + records_data + end_of_file_record


class _BinaryXMLWriter:
    """Writer of binary XML as used in XML EventLog (EVTX) files."""

    def __init__(self, offset):
        """Initializes a binary XML writer.

        Args:
          offset (int): offset of the binary XML relative to the start of the
              chunk, since element names and templates are referenced by offset.
        """
        super().__init__()
        self._offset = offset
        self.data = bytearray([0x0F, 0x01, 0x01, 0x00])

    def WriteTemplateInstance(self, event_identifier, strings):
        """Writes a template instance of an event.

        Args:
          event_identifier (int): event identifier.
          strings (list[str]): strings of the event data.
        """
        self.data.extend(struct.pack("<BBI", 0x0C, 0x01, 1))
        definition_offset = self._offset + len(self.data) + 4
        self.data.extend(struct.pack("<I", definition_offset))

        # Next template offset, template identifier and data size.
        self.data.extend(struct.pack("<I16sI", 0, bytes(range(16)), 0))
        start_offset = len(self.data)
        self.data.extend([0x0F, 0x01, 0x01, 0x00])
        self.WriteElement(
            "Event",
            [
                ("System", [("EventID", f"{event_identifier:d}")]),
                ("EventData", [("Data", index) for index in range(len(strings))]),
            ],
        )
        self.data.append(0x00)
        data_size = len(self.data) - start_offset
        self.data[start_offset - 4 : start_offset] = struct.pack("<I", data_size)

        values = [string.encode("utf-16-le") for string in strings]
        self.data.extend(struct.pack("<I", len(values)))
        for value in values:
            self.data.extend(struct.pack("<HBB", len(value), 0x01, 0))

        self.data.extend(b"".join(values))

    def WriteElement(self, name, value):
        """Writes an element.

        Args:
          name (str): name of the element.
          value (object): text (str) of the element, index (int) of the template
              value that substitutes the text or a list of the name and value of
              every sub element.
        """
        start_offset = len(self.data)
        self.data.extend(struct.pack("<BHII", 0x01, 0xFFFF, 0, 0))
        name_offset = self._offset + len(self.data)
        self.data[start_offset + 7 : start_offset + 11] = struct.pack("<I", name_offset)

        name_data = name.encode("utf-16-le")
        self.data.extend(struct.pack("<IHH", 0, 0, len(name)))
        self.data.extend(name_data + bytes(2))
        # Close start element tag.
        self.data.append(0x02)

        if isinstance(value, str):
            self.data.extend(struct.pack("<BBH", 0x05, 0x01, len(value)))
            self.data.extend(value.encode("utf-16-le"))
        elif isinstance(value, int):
            # Normal substitution of a UTF-16 string.
            self.data.extend(struct.pack("<BHB", 0x0D, value, 0x01))
        else:
            for sub_name, sub_value in value:
                self.WriteElement(sub_name, sub_value)

        # End element tag.
        self.data.append(0x04)

        data_size = len(self.data) - start_offset - 7
        self.data[start_offset + 3 : start_offset + 7] = struct.pack("<I", data_size)


def _CreateEVTXFile(events):
    """Creates a Windows XML Event Log (EVTX) file with a single chunk.

    Args:
      events (list[tuple[int, list[str]]]): event identifier and strings of every
          record.

    Returns:
      bytes: EVTX file data.
    """
    records = bytearray()
    last_record_offset = 512
    for record_number, (event_identifier, strings) in enumerate(events, 1):
        last_record_offset = 512 + len(records)

        writer = _BinaryXMLWriter(last_record_offset + 24)
        writer.WriteTemplateInstance(event_identifier, strings)
        binary_xml = bytes(writer.data) + b"\x00"

        size = 24 + len(binary_xml) + 4
        padding_size = -size % 8
        size += padding_size

        records.extend(struct.pack("<4sIQQ", b"**", size, record_number, _FILETIME))
        records.extend(binary_xml + bytes(padding_size))
        records.extend(struct.pack("<I", size))

    chunk_header = bytearray(
        struct.pack(
            "<8sQQQQIIII",
            b"ElfChnk",
            1,
            len(events),
            1,
            len(events),
            128,
            last_record_offset,
            512 + len(records),
            zlib.crc32(records),
        ).ljust(512, b"\x00")
    )
    checksum = zlib.crc32(bytes(chunk_header[:120] + chunk_header[128:512]))
    chunk_header[124:128] = struct.pack("<I", checksum)

    file_header = bytearray(
        struct.pack(
            "<8sQQQIHHHH",
            b"ElfFile",
            0,
            0,
            len(events) + 1,
            128,
            1,
            3,
            4096,
            1,
        ).ljust(4096, b"\x00")
    )
    file_header[124:128] = struct.pack("<I", zlib.crc32(bytes(file_header[:120])))

    chunk = bytes(chunk_header + records).ljust(65536, b"\x00")
    return bytes(file_header) + chunk


def _CreateXMLLine(event_identifier, strings):
    """Creates a line of an XML export of an event.

    Args:
      event_identifier (str): event identifier.
      strings (list[str]): strings of the event data.

    Returns:
      str: line.
    """
    data = "".join(f"<Data>{string:s}</Data>" for string in strings)
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        f"<System><EventID>{event_identifier:s}</EventID></System>"
        f"<EventData>{data:s}</EventData></Event>\n"
    )


# Subject SID, user name, domain, logon identifier, new process identifier,
# new process name, token elevation type, process identifier and command line.
_START_STRINGS = [
    "S-1-5-18",
    "user",
    "domain",
    "0x3e7",
    "0x1f",
    "C:\\new.exe",
    "%%1936",
    "0x10",
    "new.exe -a",
]

# Subject SID, user name, domain, logon identifier, status, process identifier
# and process name.
_STOP_STRINGS = [
    "S-1-5-19",
    "other",
    "group",
    "0x3e4",
    "0x0",
    "0x1f",
    "C:\\old.exe",
]


class _TestProcessTree(process_tree.ProcessTree):
    """Process tree with fixed events that records which reader is used.

    Attributes:
      calls (list[tuple[str, str]]): name of the reader and source.
    """

    def __init__(self):
        """Initializes a process tree."""
        super().__init__()
        self.calls = []

    def _ReadEVT(self, source):
        """Records a call to read an EventLog file.

        Args:
          source (str): source.

        Returns:
          list[object]: events.
        """
        self.calls.append(("EVT", source))
        return []

    def _ReadEVTX(self, source):
        """Records a call to read a XML EventLog file.

        Args:
          source (str): source.

        Returns:
          list[object]: events.
        """
        self.calls.append(("EVTX", source))

        start_event = process_tree.ProcessStartEvent()
        start_event.new_process_id = 31
        start_event.process_id = 16
        start_event.new_process_name = "new.exe"
        start_event.command_line = "new.exe -a"

        stop_event = process_tree.ProcessStopEvent()
        stop_event.process_id = 31
        stop_event.process_name = "new.exe"

        return [start_event, stop_event]

    def _ReadXML(self, source):
        """Records a call to read an XML export.

        Args:
          source (str): source.

        Returns:
          list[object]: events.
        """
        self.calls.append(("XML", source))
        return []


class EventLogRecordTest(test_lib.BaseTestCase):
    """Tests for the EventLog record."""

    def testGetStringValue(self):
        """Tests the GetStringValue function."""
        event_log_record = process_tree.EventLogRecord()
        event_log_record.strings = ["first", "second"]

        self.assertEqual(event_log_record.GetStringValue(1), "second")

        with self.assertRaises(IndexError):
            event_log_record.GetStringValue(2)


class ProcessTest(test_lib.BaseTestCase):
    """Tests for the process."""

    def testInitialize(self):
        """Tests the __init__ function."""
        process = process_tree.Process()

        self.assertIsNone(process.process_identifier)
        self.assertIsNone(process.process_name)
        self.assertIsNone(process.start_time)
        self.assertIsNone(process.stop_time)


class ProcessTreeTest(test_lib.BaseTestCase):
    """Tests for the process tree."""

    # pylint: disable=protected-access

    def testReadEVT(self):
        """Tests the _ReadEVT function."""
        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.evt")
            test_lib.CreateFile(path, _CreateEVTFile([592, 593]))

            test_process_tree = process_tree.ProcessTree()
            event_identifiers = [
                record.event_identifier for record in test_process_tree._ReadEVT(path)
            ]

        self.assertEqual(event_identifiers, [592, 593])

    def testReadEVTX(self):
        """Tests the _ReadEVTX function."""
        events = [
            (4688, _START_STRINGS),
            (4624, ["ignored"]),
            (4689, _STOP_STRINGS),
        ]

        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.evtx")
            test_lib.CreateFile(path, _CreateEVTXFile(events))

            test_process_tree = process_tree.ProcessTree()
            process_events = list(test_process_tree._ReadEVTX(path))

        self.assertEqual(len(process_events), 2)

        start_event = process_events[0]
        self.assertIsInstance(start_event, process_tree.ProcessStartEvent)
        self.assertEqual(start_event.subject_user_sid, "S-1-5-18")
        self.assertEqual(start_event.subject_user_name, "user")
        self.assertEqual(start_event.subject_domain_name, "domain")
        self.assertEqual(start_event.subject_logon_id, "0x3e7")
        self.assertEqual(start_event.new_process_id, 31)
        self.assertEqual(start_event.new_process_name, "C:\\new.exe")
        self.assertEqual(start_event.token_elevation_type, "%%1936")
        self.assertEqual(start_event.process_id, 16)
        self.assertEqual(start_event.command_line, "new.exe -a")
        self.assertEqual(start_event.written_time.year, 2020)

        stop_event = process_events[1]
        self.assertIsInstance(stop_event, process_tree.ProcessStopEvent)
        self.assertEqual(stop_event.subject_user_sid, "S-1-5-19")
        self.assertEqual(stop_event.subject_user_name, "other")
        self.assertEqual(stop_event.subject_domain_name, "group")
        self.assertEqual(stop_event.subject_logon_id, "0x3e4")
        self.assertEqual(stop_event.status, "0x0")
        self.assertEqual(stop_event.process_id, 31)
        self.assertEqual(stop_event.process_name, "C:\\old.exe")
        self.assertEqual(stop_event.written_time.year, 2020)

    def testReadXML(self):
        """Tests the _ReadXML function."""
        lines = [
            _CreateXMLLine("592", ["first", "second"]),
            "bogus\n",
            _CreateXMLLine("x", []),
            _CreateXMLLine("593", []),
        ]

        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.xml")
            test_lib.CreateFile(path, "".join(lines).encode("utf-8"))

            test_process_tree = process_tree.ProcessTree()
            with self.assertLogs(level="ERROR") as log_context:
                records = list(test_process_tree._ReadXML(path))

        self.assertEqual(
            [(record.event_identifier, record.strings) for record in records],
            [(592, ["first", "second"]), (593, [])],
        )
        self.assertEqual(
            log_context.output, ['ERROR:root:Unable to parse line: 1 "bogus"']
        )

    def testGenerate(self):
        """Tests the Generate function."""
        files = [
            ("EVT", _CreateEVTFile([592])),
            ("EVTX", _CreateEVTXFile([(4688, _START_STRINGS)])),
            ("XML", _CreateXMLLine("592", []).encode("utf-8")),
        ]

        with test_lib.TempDirectory() as temporary_directory:
            for format_name, data in files:
                path = os.path.join(temporary_directory, format_name)
                test_lib.CreateFile(path, data)

                test_process_tree = _TestProcessTree()
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    test_process_tree.Generate(path)

                self.assertEqual(test_process_tree.calls, [(format_name, path)])

                expected_output = ""
                if format_name == "EVTX":
                    expected_output = (
                        "Process started: (PID: 31, PPID: 16) new.exe new.exe -a\n"
                        "Process stopped: (PID: 31) new.exe\n"
                    )

                self.assertEqual(output.getvalue(), expected_output)


class StdoutOutputWriterTest(test_lib.BaseTestCase):
    """Tests for the stdout output writer."""

    def testOpenClose(self):
        """Tests the Open and Close functions."""
        output_writer = process_tree.StdoutOutputWriter()
        self.assertTrue(output_writer.Open())
        output_writer.Close()


class ProcessTreeScriptTest(test_lib.BaseTestCase):
    """Tests for the Main function of the process tree script."""

    def testScript(self):
        """Tests running the module as a script."""
        exit_code, output = test_lib.RunScript(process_tree)

        self.assertEqual(exit_code, 1)
        self.assertTrue(output.startswith("Source value is missing.\n"))

    def testMainInvalidSource(self):
        """Tests the Main function with a source that is not a file."""
        with test_lib.TempDirectory() as temporary_directory:
            exit_code, output = test_lib.RunMain(
                process_tree.Main, [temporary_directory]
            )

        self.assertEqual(exit_code, 1)
        self.assertEqual(output, "Invalid source.\n\n")

    def testMainOutputWriterOpenFailure(self):
        """Tests the Main function if the output writer cannot be opened."""

        class _TestFailingOutputWriter(process_tree.StdoutOutputWriter):
            """Output writer that cannot be opened."""

            def Open(self):
                """Opens the file.

                Returns:
                  bool: False.
                """
                return False

        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.evtx")
            test_lib.CreateFile(path, _CreateEVTXFile([(4688, _START_STRINGS)]))

            with test_lib.ReplaceAttribute(
                process_tree, "StdoutOutputWriter", _TestFailingOutputWriter
            ):
                exit_code, output = test_lib.RunMain(process_tree.Main, [path])

        self.assertEqual(exit_code, 1)
        # The event log file is not processed.
        self.assertEqual(output, "Unable to open output writer.\n\n")

    def testMain(self):
        """Tests the Main function."""
        events = [(4688, _START_STRINGS), (4689, _STOP_STRINGS)]

        with test_lib.TempDirectory() as temporary_directory:
            path = os.path.join(temporary_directory, "test.evtx")
            test_lib.CreateFile(path, _CreateEVTXFile(events))

            exit_code, output = test_lib.RunMain(process_tree.Main, [path])

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            output,
            (
                "Process started: (PID: 31, PPID: 16) C:\\new.exe new.exe -a\n"
                "Process stopped: (PID: 31) C:\\old.exe\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
