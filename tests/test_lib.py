"""Shared test case."""

import contextlib
import copy
import io
import logging
import os
import runpy
import shutil
import struct
import sys
import tempfile
import unittest

from acstore import sqlite_store

from winevtrc import resources

# The path to top of the winevt-kb source tree.
PROJECT_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# The paths below are all derived from the project path directory.
# They are enumerated explicitly here so that they can be overwritten for
# compatibility with different build systems.
TEST_DATA_PATH = os.path.join(PROJECT_PATH, "test_data")


def _Align(data, alignment):
    """Pads data with 0-byte values up to a multiple of the alignment.

    Args:
      data (bytes): data.
      alignment (int): alignment.

    Returns:
      bytes: padded data.
    """
    return data + bytes(-len(data) % alignment)


def CreateMessageTableResourceData(messages):
    """Creates the data of a message table resource.

    Args:
      messages (dict[int, str]): message strings per identifier, where every
          message is stored in its own message block.

    Returns:
      bytes: message table resource data.
    """
    entries_offset = 4 + (12 * len(messages))
    descriptors = []
    entries = []
    for identifier, string in sorted(messages.items()):
        string_data = _Align(f"{string:s}\x00".encode("utf-16-le"), 4)
        entry = struct.pack("<HH", 4 + len(string_data), 1) + string_data

        descriptors.append(struct.pack("<III", identifier, identifier, entries_offset))
        entries.append(entry)
        entries_offset += len(entry)

    return b"".join([struct.pack("<I", len(messages))] + descriptors + entries)


def CreateVersionInformationResourceData(file_version, product_version=None):
    """Creates the data of a version information resource.

    Args:
      file_version (tuple[int, int, int, int]): file version.
      product_version (Optional[tuple[int, int, int, int]]): product version,
          where None represents the same value as the file version.

    Returns:
      bytes: version information resource data.
    """
    product_version = product_version or file_version
    fixed_file_information = struct.pack(
        "<IIHHHHHHHHIIIIIII",
        0xFEEF04BD,
        0x00010000,
        file_version[1],
        file_version[0],
        file_version[3],
        file_version[2],
        product_version[1],
        product_version[0],
        product_version[3],
        product_version[2],
        0x3F,
        0,
        4,
        2,
        0,
        0,
        0,
    )
    # An empty string table block in an empty string file information block.
    string_table = _CreateVersionBlock("040904b0", b"", 0)
    string_file_information = _CreateVersionBlock("StringFileInfo", string_table, 0)

    translation = _CreateVersionBlock("Translation", bytes([9, 4, 0xE4, 4]), 4)
    variable_file_information = _CreateVersionBlock("VarFileInfo", translation, 0)

    return _CreateVersionBlock(
        "VS_VERSION_INFO",
        fixed_file_information
        + _Align(string_file_information, 4)
        + variable_file_information,
        len(fixed_file_information),
    )


def _CreateVersionBlock(key, data, value_size):
    """Creates a block of a version information resource.

    Args:
      key (str): key of the block.
      data (bytes): value and child blocks.
      value_size (int): size of the value.

    Returns:
      bytes: version information block.
    """
    key_data = f"{key:s}\x00".encode("utf-16-le")
    key_data = _Align(bytes(6) + key_data, 4)[6:]
    header = struct.pack("<HHH", 6 + len(key_data) + len(data), value_size, 0)

    return header + key_data + data


def CreateMUIResourceData(language):
    """Creates the data of a MUI resource.

    Args:
      language (str): language tag, such as "en-US".

    Returns:
      bytes: MUI resource data.
    """
    language_data = f"{language:s}\x00".encode("utf-16-le")
    header_size = 136
    size = header_size + len(language_data)

    header = b"".join(
        [
            struct.pack("<IIIIIII", 0xFECDFECD, size, 0x00010000, 0, 0x11, 0, 2),
            bytes(96),
            # The offset and size of the language tag.
            struct.pack("<II", header_size, len(language_data)),
            bytes(4),
        ]
    )
    return header + language_data


def CreateWEVTTemplateResourceData(providers):
    """Creates the data of a WEVT_TEMPLATE resource.

    Args:
      providers (list[dict[str, object]]): Event Log providers, with the keys:
          "identifier" (bytes) the 16 bytes of the GUID, and optionally
          "events" (list[tuple[int, int, int, bool]]) identifier, version,
          message identifier and True if the event refers to the first
          template, "channels" (list[tuple[int, str]]) identifier and name,
          "keywords" (list[tuple[int, str]]) bit mask and name and
          "templates" (list[tuple[bytes, list[tuple]]]) the 16 bytes of the
          GUID and items, where an item is: name, input data type, output
          data type, number of values and value data size.

    Returns:
      bytes: WEVT_TEMPLATE resource data.
    """
    manifest_header_size = 16 + (20 * len(providers))

    descriptors = []
    providers_data = []
    offset = manifest_header_size
    for provider in providers:
        provider_data = _CreateWEVTProvider(provider, offset)
        descriptors.append(provider["identifier"] + struct.pack("<I", offset))
        providers_data.append(provider_data)
        offset += len(provider_data)

    header = struct.pack("<4sIHHI", b"CRIM", offset, 5, 1, len(providers))

    return b"".join([header] + descriptors + providers_data)


def _CreateWEVTName(name):
    """Creates the data of a name of a WEVT_TEMPLATE element.

    Args:
      name (str): name.

    Returns:
      bytes: size and UTF-16 little-endian string of the name.
    """
    name_data = f"{name:s}\x00".encode("utf-16-le")
    return _Align(struct.pack("<I", 4 + len(name_data)) + name_data, 4)


def _CreateWEVTProvider(provider, provider_offset):
    """Creates the data of a WEVT_TEMPLATE provider.

    Args:
      provider (dict[str, object]): Event Log provider.
      provider_offset (int): offset of the provider relative to the start of
          the manifest.

    Returns:
      bytes: provider data.
    """
    channels = provider.get("channels", [])
    events = provider.get("events", [])
    keywords = provider.get("keywords", [])
    templates = provider.get("templates", [])

    number_of_elements = sum(map(bool, [channels, events, templates, keywords]))
    offset = provider_offset + 20 + (8 * number_of_elements)

    elements = []
    element_offsets = []
    template_offset = 0

    if channels:
        names = []
        name_offset = offset + 12 + (16 * len(channels))
        entries = [struct.pack("<4sII", b"CHAN", 0, len(channels))]
        for identifier, name in channels:
            name_data = _CreateWEVTName(name)
            entries.append(struct.pack("<IIII", identifier, name_offset, 0, 0xFFFFFFFF))
            names.append(name_data)
            name_offset += len(name_data)

        elements.append(_SetWEVTElementSize(b"".join(entries + names)))
        element_offsets.append(offset)
        offset += len(elements[-1])

    if templates:
        templates_data = []
        template_offset = offset + 12
        next_offset = template_offset
        for identifier, items in templates:
            templates_data.append(_CreateWEVTTemplate(identifier, items, next_offset))
            next_offset += len(templates_data[-1])

        header = struct.pack("<4sII", b"TTBL", 0, len(templates))
        elements.append(_SetWEVTElementSize(b"".join([header] + templates_data)))
        element_offsets.append(offset)
        offset += len(elements[-1])

    if events:
        entries = [struct.pack("<4sIII", b"EVNT", 0, len(events), 0)]
        for identifier, version, message_identifier, has_template in events:
            entries.append(
                struct.pack(
                    "<HBBBBHQIIIIIIII",
                    identifier,
                    version,
                    0,
                    0,
                    0,
                    0,
                    0,
                    message_identifier,
                    template_offset if has_template else 0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                )
            )

        elements.append(_SetWEVTElementSize(b"".join(entries)))
        element_offsets.append(offset)
        offset += len(elements[-1])

    if keywords:
        names = []
        name_offset = offset + 12 + (16 * len(keywords))
        entries = [struct.pack("<4sII", b"KEYW", 0, len(keywords))]
        for bit_mask, name in keywords:
            name_data = _CreateWEVTName(name)
            entries.append(struct.pack("<QII", bit_mask, 0xFFFFFFFF, name_offset))
            names.append(name_data)
            name_offset += len(name_data)

        elements.append(_SetWEVTElementSize(b"".join(entries + names)))
        element_offsets.append(offset)
        offset += len(elements[-1])

    header = struct.pack(
        "<4sIIII",
        b"WEVT",
        offset - provider_offset,
        0xFFFFFFFF,
        len(elements),
        0,
    )
    descriptors = [
        struct.pack("<II", element_offset, 0) for element_offset in element_offsets
    ]
    return b"".join([header] + descriptors + elements)


def _CreateWEVTTemplate(identifier, items, template_offset):
    """Creates the data of a WEVT_TEMPLATE template.

    Args:
      identifier (bytes): 16 bytes of the GUID of the template.
      items (list[tuple[str, int, int, int, int]]): template items.
      template_offset (int): offset of the template relative to the start of
          the manifest.

    Returns:
      bytes: template data.
    """
    # Binary XML fragment header followed by the end of file token.
    binary_xml = bytes([0x0F, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00])

    items_offset = template_offset + 40 + len(binary_xml)
    name_offset = items_offset + (20 * len(items))

    descriptors = []
    names = []
    for name, input_type, output_type, number_of_values, value_data_size in items:
        name_data = _CreateWEVTName(name)
        descriptors.append(
            struct.pack(
                "<IBBHIHHI",
                0,
                input_type,
                output_type,
                0,
                0,
                number_of_values,
                value_data_size,
                name_offset,
            )
        )
        names.append(name_data)
        name_offset += len(name_data)

    header = struct.pack(
        "<4sIIIII16s",
        b"TEMP",
        0,
        len(items),
        len(items),
        items_offset,
        1,
        identifier,
    )
    return _SetWEVTElementSize(b"".join([header, binary_xml] + descriptors + names))


def _SetWEVTElementSize(data):
    """Sets the size value of a WEVT_TEMPLATE element.

    Args:
      data (bytes): element data.

    Returns:
      bytes: element data with the size set.
    """
    return data[:4] + struct.pack("<I", len(data)) + data[8:]


def CreatePEFile(resource_definitions=None):
    """Creates a minimal PE/COFF (DLL) file.

    Args:
      resource_definitions (Optional[list[tuple[int|str, int|str, int, bytes]]]):
          resources as type, name, language identifier and data, where None
          represents a file without a resource section.

    Returns:
      bytes: PE/COFF file data.
    """
    section_name = b".text" if resource_definitions is None else b".rsrc"
    section_virtual_address = 0x1000

    section_data = bytes(16)
    if resource_definitions is not None:
        tree = {}
        for resource_type, name, language, data in resource_definitions:
            names = tree.setdefault(resource_type, {})
            names.setdefault(name, {})[language] = data

        section_data = _CreateResourceSectionData(tree, section_virtual_address)

    raw_size = len(_Align(section_data, 0x200))

    # The relocation table offset of 0x40 indicates a file with an extended header
    # at the offset stored at 0x3c.
    mz_header = b"".join(
        [
            b"MZ".ljust(0x18, b"\x00"),
            struct.pack("<H", 0x40).ljust(0x24, b"\x00"),
            struct.pack("<I", 0x40),
        ]
    )
    coff_header = struct.pack("<4sHHIIIHH", b"PE", 0x014C, 1, 0, 0, 0, 224, 0x2102)

    data_directories = [bytes(8)] * 16
    if resource_definitions is not None:
        data_directories[2] = struct.pack(
            "<II", section_virtual_address, len(section_data)
        )

    optional_header = b"".join(
        [
            struct.pack("<HBBIIIIII", 0x010B, 14, 0, 0, raw_size, 0, 0, 0, 0),
            struct.pack("<IIIHHHHHH", 0x10000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0),
            struct.pack("<IIIIHH", 0, 0x100000, 0x200, 0, 2, 0),
            struct.pack("<IIIIII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16),
        ]
        + data_directories
    )
    section_header = struct.pack(
        "<8sIIIIIIHHI",
        section_name,
        len(section_data),
        section_virtual_address,
        raw_size,
        0x200,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    headers = b"".join([mz_header, coff_header, optional_header, section_header])

    return _Align(headers, 0x200) + _Align(section_data, 0x200)


def _CreateResourceSectionData(tree, virtual_address):
    """Creates the data of a resource section.

    Args:
      tree (dict[object, object]): resources per type, name and language.
      virtual_address (int): virtual address of the section.

    Returns:
      bytes: resource section data.
    """
    directories = []
    leaves = []

    def AddDirectory(node):
        """Adds a directory node and its sub nodes."""
        named_keys = sorted(key for key in node if isinstance(key, str))
        numbered_keys = sorted(key for key in node if isinstance(key, int))
        entries = []
        directories.append((len(named_keys), len(numbered_keys), entries))

        for key in named_keys + numbered_keys:
            value = node[key]
            if isinstance(value, dict):
                entries.append((key, True, len(directories)))
                AddDirectory(value)
            else:
                entries.append((key, False, len(leaves)))
                leaves.append(value)

    AddDirectory(tree)

    offset = 0
    directory_offsets = []
    for _, _, entries in directories:
        directory_offsets.append(offset)
        offset += 16 + (8 * len(entries))

    name_offsets = {}
    names_data = []
    for _, _, entries in directories:
        for key, _, _ in entries:
            if isinstance(key, str) and key not in name_offsets:
                name_data = struct.pack("<H", len(key)) + key.encode("utf-16-le")
                name_offsets[key] = offset
                names_data.append(name_data)
                offset += len(name_data)

    padding = -offset % 4
    offset += padding
    data_entries_offset = offset
    offset += 16 * len(leaves)

    data_entries = []
    resource_data = []
    for data in leaves:
        data_entries.append(
            struct.pack("<IIII", virtual_address + offset, len(data), 0, 0)
        )
        data = _Align(data, 8)
        resource_data.append(data)
        offset += len(data)

    directories_data = []
    for number_of_named, number_of_numbered, entries in directories:
        directories_data.append(
            struct.pack("<IIHHHH", 0, 0, 0, 0, number_of_named, number_of_numbered)
        )
        for key, is_directory, index in entries:
            name = key
            if isinstance(key, str):
                name = 0x80000000 | name_offsets[key]

            if is_directory:
                entry_offset = 0x80000000 | directory_offsets[index]
            else:
                entry_offset = data_entries_offset + (16 * index)

            directories_data.append(struct.pack("<II", name, entry_offset))

    return b"".join(
        directories_data + names_data + [bytes(padding)] + data_entries + resource_data
    )


def CreateREGFFile(root_key):
    """Creates a minimal Windows NT Registry (REGF) file.

    Args:
      root_key (dict[str, object]): root key, where a dict value represents
          a sub key and a str or int value a value (REG_SZ or REG_DWORD).

    Returns:
      bytes: Windows Registry file data.
    """
    cells = []
    # The first cell is stored after the 32 bytes of the hive bin header.
    offsets = [32]

    def AddCell(data):
        """Adds an allocated cell and returns its offset."""
        cell_offset = offsets[-1]
        cell_data = _Align(bytes(4) + data, 8)
        cells.append(struct.pack("<i", -len(cell_data)) + cell_data[4:])
        offsets.append(cell_offset + len(cell_data))
        return cell_offset

    def AddValue(name, value):
        """Adds a value key and returns its offset."""
        if isinstance(value, int):
            data_type = 4
            data = struct.pack("<I", value)
        else:
            data_type = 1
            data = f"{value:s}\x00".encode("utf-16-le")

        data_size = len(data)
        if data_size <= 4:
            data_size |= 0x80000000
            data_offset = struct.unpack("<I", data.ljust(4, b"\x00"))[0]
        else:
            data_offset = AddCell(data)

        name_data = name.encode("ascii")
        value_key = struct.pack(
            "<2sHIIIHH", b"vk", len(name_data), data_size, data_offset, data_type, 1, 0
        )
        return AddCell(value_key + name_data)

    def AddKey(name, key, flags):
        """Adds a named key and returns its offset."""
        sub_keys = []
        value_offsets = []
        for sub_name, value in key.items():
            if isinstance(value, dict):
                sub_keys.append((sub_name, AddKey(sub_name, value, 0x20)))
            else:
                value_offsets.append(AddValue(sub_name, value))

        sub_keys_list_offset = 0xFFFFFFFF
        if sub_keys:
            sub_keys_list = [struct.pack("<2sH", b"lf", len(sub_keys))]
            for sub_name, offset in sorted(sub_keys, key=lambda item: item[0].upper()):
                name_hint = sub_name.encode("ascii")[:4].ljust(4, b"\x00")
                sub_keys_list.append(struct.pack("<I4s", offset, name_hint))

            sub_keys_list_offset = AddCell(b"".join(sub_keys_list))

        values_list_offset = 0xFFFFFFFF
        if value_offsets:
            values_list_offset = AddCell(
                struct.pack(f"<{len(value_offsets):d}I", *value_offsets)
            )

        name_data = name.encode("ascii")
        named_key = struct.pack(
            "<2sHQIIIIIIIIIIIIIIIHH",
            b"nk",
            flags,
            0,
            0,
            0,
            len(sub_keys),
            0,
            sub_keys_list_offset,
            0xFFFFFFFF,
            len(value_offsets),
            values_list_offset,
            0xFFFFFFFF,
            0xFFFFFFFF,
            512,
            0,
            512,
            4096,
            0,
            len(name_data),
            0,
        )
        return AddCell(named_key + name_data)

    root_key_offset = AddKey("ROOT", root_key, 0x2C)

    hive_bin_size = (offsets[-1] + 4095) // 4096 * 4096
    free_size = hive_bin_size - offsets[-1]
    if free_size:
        cells.append(struct.pack("<i", free_size).ljust(free_size, b"\x00"))

    hive_bin = b"".join([struct.pack("<4sII20x", b"hbin", 0, hive_bin_size)] + cells)
    header = struct.pack(
        "<4sIIQIIIIIII",
        b"regf",
        1,
        1,
        0,
        1,
        3,
        0,
        1,
        root_key_offset,
        hive_bin_size,
        1,
    ).ljust(508, b"\x00")

    checksum = 0
    for value in struct.unpack("<127I", header):
        checksum ^= value

    return _Align(header + struct.pack("<I", checksum), 4096) + hive_bin


def CreateFile(path, data):
    """Creates a file and its parent directories.

    Args:
      path (str): path of the file.
      data (bytes): data of the file.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as file_object:
        file_object.write(data)


def ReadTextFile(path):
    """Reads a text file.

    Args:
      path (str): path of the file.

    Returns:
      str: content of the file.
    """
    with open(path, "r", encoding="utf-8") as file_object:
        return file_object.read()


def CreateImageFileWithoutFileSystem(path):
    """Creates a storage media image with a partition without a file system.

    Args:
      path (str): path of the image file.
    """
    image_data = bytearray(1024 * 1024)
    # A master boot record with a single Linux partition of 1024 sectors, that
    # starts at sector 1.
    image_data[446:462] = struct.pack(
        "<B3sB3sII", 0, b"\x00\x02\x00", 0x83, b"", 1, 1024
    )
    image_data[510:512] = b"\x55\xaa"

    CreateFile(path, bytes(image_data))


def CreateMessageFileDatabase(path, file_version, messages):
    """Creates a message file database or adds a message file to an existing one.

    Args:
      path (str): path of the message file database.
      file_version (str): file version of the message file.
      messages (dict[int, str]): message strings per identifier.
    """
    store = sqlite_store.SQLiteAttributeContainerStore()
    store.Open(path=path, read_only=False)

    message_file = resources.WinevtResourcesMessageFile(
        file_version=file_version, windows_path="C:\\test.dll"
    )
    store.AddAttributeContainer(message_file)

    message_table = resources.MessageTableDescriptor(language_identifier=0x0409)
    message_table.SetMessageFileIdentifier(message_file.GetIdentifier())
    store.AddAttributeContainer(message_table)

    for identifier, text in messages.items():
        message_string = resources.WinevtResourcesMessageString(
            message_identifier=identifier, text=text
        )
        message_string.SetMessageTableIdentifier(message_table.GetIdentifier())
        store.AddAttributeContainer(message_string)

    store.Close()


def ReadAttributeContainers(path, container_type, store=None):
    """Reads the attribute containers of a database.

    Args:
      path (str): path of the database.
      container_type (str): container type.
      store (Optional[SQLiteAttributeContainerStore]): store to read the database
          with, where None represents the store of acstore.

    Returns:
      list[AttributeContainer]: attribute containers.
    """
    store = store or sqlite_store.SQLiteAttributeContainerStore()
    store.Open(path=path, read_only=True)
    try:
        return list(store.GetAttributeContainers(container_type))
    finally:
        store.Close()


def CreateWindowsDirectory(path, software=None, system=None, files=None):
    """Creates a minimal volume with a Windows directory.

    Args:
      path (str): path of the directory that represents the root of the volume.
      software (Optional[dict[str, object]]): root key of the SOFTWARE Registry
          file.
      system (Optional[dict[str, object]]): root key of the SYSTEM Registry
          file.
      files (Optional[dict[str, bytes]]): data of the files per path, relative
          to the Windows directory and with "/" as path separator.
    """
    # Add the keys that are needed to identify the type of Registry file.
    software = copy.deepcopy(software or {})
    current_version_key = software
    for name in ("Microsoft", "Windows", "CurrentVersion"):
        current_version_key = current_version_key.setdefault(name, {})
    current_version_key.setdefault("App Paths", {})

    system = copy.deepcopy(system or {})
    system.setdefault("Select", {"Current": 1})
    system.setdefault("ControlSet001", {})
    system.setdefault("MountedDevices", {})
    system.setdefault("Setup", {})

    all_files = dict(files or {})
    all_files["System32/config/SOFTWARE"] = CreateREGFFile(software)
    all_files["System32/config/SYSTEM"] = CreateREGFFile(system)

    for relative_path, data in all_files.items():
        CreateFile(os.path.join(path, "Windows", *relative_path.split("/")), data)


def RunMain(main_function, arguments):
    """Runs the entry point of a console script.

    Args:
      main_function (function): entry point of the console script.
      arguments (list[str]): command line arguments.

    Returns:
      tuple[int, str]: exit code and output written to stdout.
    """
    root_logger = logging.getLogger()
    handlers = list(root_logger.handlers)
    level = root_logger.level
    argv = sys.argv

    output = io.StringIO()
    try:
        sys.argv = ["script"] + arguments
        with contextlib.redirect_stdout(output):
            exit_code = main_function()

    finally:
        sys.argv = argv
        # Remove the handlers that the script added with logging.basicConfig().
        root_logger.handlers = handlers
        root_logger.setLevel(level)

    return exit_code, output.getvalue()


def RunScript(module):
    """Runs a module as a script without command line arguments.

    Args:
      module (module): module of the script.

    Returns:
      tuple[object, str]: exit code of the SystemExit exception and output
          written to stdout.
    """

    def Main():
        """Runs the script."""
        try:
            runpy.run_path(module.__file__, run_name="__main__")
        except SystemExit as exception:
            return exception.code

        return None

    return RunMain(Main, [])


@contextlib.contextmanager
def ChangeWorkingDirectory(path):
    """Changes the current working directory for the duration of the context.

    Args:
      path (str): path of the directory.

    Yields:
      str: path of the directory.
    """
    current_working_directory = os.getcwd()
    os.chdir(path)
    try:
        yield path
    finally:
        os.chdir(current_working_directory)


@contextlib.contextmanager
def ReplaceAttribute(target, name, value):
    """Replaces an attribute for the duration of the context.

    Args:
      target (object): module or object that has the attribute.
      name (str): name of the attribute.
      value (object): replacement value.

    Yields:
      object: replacement value.
    """
    original_value = getattr(target, name)
    setattr(target, name, value)
    try:
        yield value
    finally:
        setattr(target, name, original_value)


class FailingResolver:
    """Replacement of the dfVFS resolver module that fails to open files."""

    class Resolver:
        """Resolver that fails to open file objects."""

        @classmethod
        def OpenFileObject(cls, unused_path_spec):
            """Opens a file object.

            Raises:
              OSError: always.
            """
            raise OSError("read failure")


class BaseTestCase(unittest.TestCase):
    """The base test case."""

    # Show full diff results, part of TestCase so does not follow our naming
    # conventions.
    maxDiff = None

    def _GetTestFilePath(self, path_segments):
        """Retrieves the path of a test file in the test data directory.

        Args:
          path_segments (list[str]): path segments inside the test data directory.

        Returns:
          str: path of the test file.
        """
        # Note that we need to pass the individual path segments to os.path.join
        # and not a list.
        return os.path.join(TEST_DATA_PATH, *path_segments)

    def _SkipIfPathNotExists(self, path):
        """Skips the test if the path does not exist.

        Args:
          path (str): path of a test file.

        Raises:
          SkipTest: if the path does not exist and the test should be skipped.
        """
        if not os.path.exists(path):
            filename = os.path.basename(path)
            raise unittest.SkipTest(f"missing test file: {filename:s}")


class TempDirectory:
    """Class that implements a temporary directory."""

    def __init__(self):
        """Initializes a temporary directory."""
        super().__init__()
        self.name = ""

    def __enter__(self):
        """Make this work with the 'with' statement."""
        self.name = tempfile.mkdtemp()
        return self.name

    def __exit__(self, unused_type, unused_value, unused_traceback):
        """Make this work with the 'with' statement."""
        shutil.rmtree(self.name, True)
