from __future__ import annotations

import sys

import pytest

from devbridge.windows_native_api import (
    FileAttributeTagInfo,
    FileIdInfo,
    FileStandardInfo,
    IoStatusBlock,
    ObjectAttributes,
    UnicodeString,
    WindowsNativeFilesystemError,
    validate_abi_layout,
    validate_component,
    windows_api,
)


@pytest.mark.parametrize("component", ["file.txt", "folder name", "نمونه.txt"])
def test_validate_component_accepts_unambiguous_names(component):
    assert validate_component(component) == component


@pytest.mark.parametrize(
    "component",
    [
        "",
        ".",
        "..",
        "nested/name",
        "nested\\name",
        "file:stream",
        "name.",
        "name ",
        "CON",
        "CON.txt",
        "nul.log",
        "LPT1",
    ],
)
def test_validate_component_rejects_unsafe_names(component):
    with pytest.raises(ValueError):
        validate_component(component)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ABI layout integration test.")
def test_native_structure_sizes_match_supported_windows_abi():
    validate_abi_layout()


def test_native_structures_have_expected_fields():
    assert [name for name, _ in UnicodeString._fields_] == ["Length", "MaximumLength", "Buffer"]
    assert [name for name, _ in ObjectAttributes._fields_] == [
        "Length", "RootDirectory", "ObjectName", "Attributes",
        "SecurityDescriptor", "SecurityQualityOfService",
    ]
    assert [name for name, _ in IoStatusBlock._fields_] == ["Status", "Information"]
    assert [name for name, _ in FileAttributeTagInfo._fields_] == ["FileAttributes", "ReparseTag"]
    assert [name for name, _ in FileStandardInfo._fields_] == [
        "AllocationSize", "EndOfFile", "NumberOfLinks", "DeletePending", "Directory",
    ]
    assert [name for name, _ in FileIdInfo._fields_] == ["VolumeSerialNumber", "FileId"]


@pytest.mark.skipif(sys.platform == "win32", reason="Non-Windows guard test.")
def test_native_api_fails_closed_off_windows():
    with pytest.raises(OSError, match="only on Windows"):
        windows_api()
