"""Private Windows state directory with a protected, handle-verified DACL.

The production default is %LOCALAPPDATA%\\DevBridgeMCP. The directory is
created relative to a held LocalAppData HANDLE with an explicit protected DACL
for the current user and LocalSystem only. Existing directories are verified;
they are never silently repaired. The returned directory HANDLE denies delete
sharing and must remain alive while SQLite uses files beneath the directory.
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import sys
from typing import Final

from devbridge.windows_native_api import (
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_LIST_DIRECTORY,
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    FILE_SYNCHRONOUS_IO_NONALERT,
    SYNCHRONIZE,
    FileAttributeTagInfo,
    IoStatusBlock,
    ObjectAttributes,
    UnicodeString,
    WindowsNativeFilesystemError,
    query_handle_info,
    validate_component,
    windows_api,
)
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_native_fs_spike import WindowsDirectoryHandle


# Win32 / NT constants kept local to this isolated state-directory adapter.
TOKEN_QUERY: Final = 0x0008
TOKEN_USER_CLASS: Final = 1
TOKEN_OWNER_CLASS: Final = 4
SE_FILE_OBJECT: Final = 1
OWNER_SECURITY_INFORMATION: Final = 0x00000001
DACL_SECURITY_INFORMATION: Final = 0x00000004
SE_DACL_PROTECTED: Final = 0x1000
FILE_ALL_ACCESS: Final = 0x001F01FF
READ_CONTROL: Final = 0x00020000
FILE_DIRECTORY_FILE: Final = 0x00000001
FILE_CREATE: Final = 0x00000002
FILE_ATTRIBUTE_DIRECTORY: Final = 0x00000010
OBJ_CASE_INSENSITIVE: Final = 0x00000040
FILE_NON_DIRECTORY_FILE: Final = 0x00000040
ACL_SIZE_INFORMATION_CLASS: Final = 2
ACCESS_ALLOWED_ACE_TYPE: Final = 0
OBJECT_INHERIT_ACE: Final = 0x01
CONTAINER_INHERIT_ACE: Final = 0x02
INHERITED_ACE: Final = 0x10
STATUS_OBJECT_NAME_COLLISION: Final = ctypes.c_long(0xC0000035).value
STATUS_OBJECT_NAME_NOT_FOUND: Final = ctypes.c_long(0xC0000034).value
STATUS_OBJECT_PATH_NOT_FOUND: Final = ctypes.c_long(0xC000003A).value
STATE_DIRECTORY_NAME: Final = "DevBridgeMCP"
DEFAULT_DATABASE_NAME: Final = "create.sqlite3"


class WindowsPrivateStateDirectoryError(RuntimeError):
    """Private Windows application-state storage could not be established safely."""


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_ulong)]


class _TokenUser(ctypes.Structure):
    _fields_ = [("User", _SidAndAttributes)]


class _TokenOwner(ctypes.Structure):
    _fields_ = [("Owner", ctypes.c_void_p)]


class _AceHeader(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", ctypes.c_ushort),
    ]


class _AccessAllowedAce(ctypes.Structure):
    _fields_ = [
        ("Header", _AceHeader),
        ("Mask", ctypes.c_ulong),
        ("SidStart", ctypes.c_ulong),
    ]


class _AclSizeInformation(ctypes.Structure):
    _fields_ = [
        ("AceCount", ctypes.c_ulong),
        ("AclBytesInUse", ctypes.c_ulong),
        ("AclBytesFree", ctypes.c_ulong),
    ]


def _security_api():
    if sys.platform != "win32":
        raise OSError("Private Windows state directories are available only on Windows.")
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32, ntdll = windows_api()
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p

    advapi.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.OpenProcessToken.restype = ctypes.c_int
    advapi.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
    ]
    advapi.GetTokenInformation.restype = ctypes.c_int
    advapi.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.ConvertSidToStringSidW.restype = ctypes.c_int
    advapi.ConvertStringSidToSidW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.ConvertStringSidToSidW.restype = ctypes.c_int
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_ulong),
    ]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
    advapi.GetSecurityInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.GetSecurityInfo.restype = ctypes.c_ulong
    advapi.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ushort),
        ctypes.POINTER(ctypes.c_ulong),
    ]
    advapi.GetSecurityDescriptorControl.restype = ctypes.c_int
    advapi.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_int),
    ]
    advapi.GetSecurityDescriptorDacl.restype = ctypes.c_int
    advapi.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_int,
    ]
    advapi.GetAclInformation.restype = ctypes.c_int
    advapi.GetAce.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.GetAce.restype = ctypes.c_int
    advapi.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi.EqualSid.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return kernel32, ntdll, advapi


def _current_user_sid_string() -> str:
    kernel32, _ntdll, advapi = _security_api()
    token = ctypes.c_void_p()
    if not advapi.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        TOKEN_QUERY,
        ctypes.byref(token),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        required = ctypes.c_ulong()
        advapi.GetTokenInformation(token, TOKEN_USER_CLASS, None, 0, ctypes.byref(required))
        if required.value <= 0 or required.value > 64 * 1024:
            raise WindowsPrivateStateDirectoryError("Could not size the current-user token information.")
        buffer = ctypes.create_string_buffer(required.value)
        if not advapi.GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buffer,
            required.value,
            ctypes.byref(required),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        token_user = _TokenUser.from_buffer(buffer)
        sid_string = ctypes.c_void_p()
        if not advapi.ConvertSidToStringSidW(
            token_user.User.Sid,
            ctypes.byref(sid_string),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            value = ctypes.wstring_at(sid_string.value)
        finally:
            kernel32.LocalFree(sid_string)
        if not value.startswith("S-1-"):
            raise WindowsPrivateStateDirectoryError("The current-user SID is invalid.")
        return value
    finally:
        kernel32.CloseHandle(token)


def _sid_from_string(value: str) -> ctypes.c_void_p:
    _kernel32, _ntdll, advapi = _security_api()
    sid = ctypes.c_void_p()
    if not advapi.ConvertStringSidToSidW(value, ctypes.byref(sid)):
        raise ctypes.WinError(ctypes.get_last_error())
    return sid


def _current_token_owner_sid_string() -> str:
    """Return TokenOwner, which may differ from TokenUser in an elevated process."""
    kernel32, _ntdll, advapi = _security_api()
    token = ctypes.c_void_p()
    if not advapi.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        TOKEN_QUERY,
        ctypes.byref(token),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        required = ctypes.c_ulong()
        advapi.GetTokenInformation(token, TOKEN_OWNER_CLASS, None, 0, ctypes.byref(required))
        if required.value <= 0 or required.value > 64 * 1024:
            raise WindowsPrivateStateDirectoryError("Could not size the token-owner information.")
        buffer = ctypes.create_string_buffer(required.value)
        if not advapi.GetTokenInformation(
            token,
            TOKEN_OWNER_CLASS,
            buffer,
            required.value,
            ctypes.byref(required),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        owner_sid = _TokenOwner.from_buffer(buffer).Owner
        sid_string = ctypes.c_void_p()
        if not advapi.ConvertSidToStringSidW(owner_sid, ctypes.byref(sid_string)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            value = ctypes.wstring_at(sid_string.value)
        finally:
            kernel32.LocalFree(sid_string)
        if not value.startswith("S-1-"):
            raise WindowsPrivateStateDirectoryError("The token-owner SID is invalid.")
        return value
    finally:
        kernel32.CloseHandle(token)


def _security_descriptor_for_user(user_sid: str, owner_sid: str) -> ctypes.c_void_p:
    kernel32, _ntdll, advapi = _security_api()
    sddl = f"O:{owner_sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user_sid})"
    descriptor = ctypes.c_void_p()
    size = ctypes.c_ulong()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl,
        1,  # SDDL_REVISION_1
        ctypes.byref(descriptor),
        ctypes.byref(size),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return descriptor


def _verify_private_acl(
    handle: int,
    user_sid_string: str,
    owner_sid_string: str,
    *,
    inherited_file: bool,
) -> None:
    kernel32, _ntdll, advapi = _security_api()
    user_sid = _sid_from_string(user_sid_string)
    owner_sid = _sid_from_string(owner_sid_string)
    system_sid = None
    security_descriptor = ctypes.c_void_p()
    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    try:
        system_sid = _sid_from_string("S-1-5-18")
        result = advapi.GetSecurityInfo(
            ctypes.c_void_p(handle),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(security_descriptor),
        )
        if result != 0:
            raise OSError(result, "GetSecurityInfo failed for the private state object.")
        if not owner.value or not advapi.EqualSid(owner, owner_sid):
            raise WindowsPrivateStateDirectoryError("Private state object owner does not match the process token owner.")

        control = ctypes.c_ushort()
        revision = ctypes.c_ulong()
        if not advapi.GetSecurityDescriptorControl(
            security_descriptor,
            ctypes.byref(control),
            ctypes.byref(revision),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if not inherited_file and not (control.value & SE_DACL_PROTECTED):
            raise WindowsPrivateStateDirectoryError("State directory DACL is not protected from inheritance.")

        dacl_present = ctypes.c_int()
        dacl_defaulted = ctypes.c_int()
        checked_dacl = ctypes.c_void_p()
        if not advapi.GetSecurityDescriptorDacl(
            security_descriptor,
            ctypes.byref(dacl_present),
            ctypes.byref(checked_dacl),
            ctypes.byref(dacl_defaulted),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if not dacl_present.value or not checked_dacl.value or dacl.value != checked_dacl.value:
            raise WindowsPrivateStateDirectoryError("State object has a missing or NULL DACL.")

        acl_info = _AclSizeInformation()
        if not advapi.GetAclInformation(
            dacl,
            ctypes.byref(acl_info),
            ctypes.sizeof(acl_info),
            ACL_SIZE_INFORMATION_CLASS,
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if acl_info.AceCount != 2:
            raise WindowsPrivateStateDirectoryError("State object DACL contains unexpected ACE entries.")

        found_user = False
        found_system = False
        for index in range(acl_info.AceCount):
            ace_pointer = ctypes.c_void_p()
            if not advapi.GetAce(dacl, index, ctypes.byref(ace_pointer)):
                raise ctypes.WinError(ctypes.get_last_error())
            header = _AceHeader.from_address(ace_pointer.value)
            ace = _AccessAllowedAce.from_address(ace_pointer.value)
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE or ace.Mask != FILE_ALL_ACCESS:
                raise WindowsPrivateStateDirectoryError("State object DACL contains a non-exact access ACE.")
            sid_pointer = ctypes.c_void_p(ace_pointer.value + _AccessAllowedAce.SidStart.offset)
            if inherited_file:
                if not (header.AceFlags & INHERITED_ACE) or (header.AceFlags & ~(0x03 | INHERITED_ACE)):
                    raise WindowsPrivateStateDirectoryError("State file ACE is not a simple inherited ACE.")
            elif header.AceFlags != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE):
                raise WindowsPrivateStateDirectoryError("State directory ACE inheritance flags are unexpected.")
            if advapi.EqualSid(sid_pointer, user_sid):
                found_user = True
            elif advapi.EqualSid(sid_pointer, system_sid):
                found_system = True
            else:
                raise WindowsPrivateStateDirectoryError("State object DACL grants access to an unexpected SID.")
        if not (found_user and found_system):
            raise WindowsPrivateStateDirectoryError("State object DACL must grant only the current user and SYSTEM.")
    finally:
        if security_descriptor.value:
            kernel32.LocalFree(security_descriptor)
        if user_sid.value:
            kernel32.LocalFree(user_sid)
        if owner_sid.value:
            kernel32.LocalFree(owner_sid)
        if system_sid is not None and system_sid.value:
            kernel32.LocalFree(system_sid)


def _relative_name_attributes(parent_handle: int, component: str, security_descriptor=None):
    name_buffer = ctypes.create_unicode_buffer(component)
    encoded = component.encode("utf-16-le", errors="strict")
    name = UnicodeString(
        len(encoded),
        len(encoded) + 2,
        ctypes.cast(name_buffer, ctypes.c_void_p).value,
    )
    attributes = ObjectAttributes(
        ctypes.sizeof(ObjectAttributes),
        parent_handle,
        ctypes.pointer(name),
        OBJ_CASE_INSENSITIVE,
        security_descriptor,
        None,
    )
    return name_buffer, name, attributes


def _open_state_directory(parent_handle: int, component: str, descriptor=None) -> WindowsDirectoryHandle:
    _kernel32, ntdll = windows_api()
    _buffer, _name, attributes = _relative_name_attributes(parent_handle, component, descriptor)
    io_status = IoStatusBlock()
    handle = ctypes.c_void_p()
    desired_access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE
    share_access = FILE_SHARE_READ | FILE_SHARE_WRITE  # deliberately omit FILE_SHARE_DELETE
    options = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT

    if descriptor is not None:
        disposition = FILE_CREATE
        file_attributes = FILE_ATTRIBUTE_DIRECTORY
    else:
        disposition = FILE_OPEN
        file_attributes = 0

    _kernel32, ntdll = windows_api()
    status = ntdll.NtCreateFile(
        ctypes.byref(handle),
        desired_access,
        ctypes.byref(attributes),
        ctypes.byref(io_status),
        None,
        file_attributes,
        share_access,
        disposition,
        options,
        None,
        0,
    )
    if status == STATUS_OBJECT_NAME_COLLISION and descriptor is not None:
        return _open_state_directory(parent_handle, component, None)
    if status < 0:
        raise WindowsNativeFilesystemError(
            f"Private state directory open failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
        )
    if not handle.value:
        raise WindowsNativeFilesystemError("Private state directory open returned an empty HANDLE.")
    # WindowsDirectoryHandle closes the raw HANDLE itself if constructor validation fails.
    return WindowsDirectoryHandle(int(handle.value))


class WindowsPrivateStateDirectory:
    """Owns a protected state-directory HANDLE for the lifetime of SQLite use."""

    def __init__(
        self,
        path: Path,
        directory_handle: WindowsDirectoryHandle,
        user_sid: str,
        owner_sid: str,
    ) -> None:
        self.path = path
        self._directory_handle = directory_handle
        self._user_sid = user_sid
        self._owner_sid = owner_sid
        self._closed = False

    @classmethod
    def open_default(cls) -> "WindowsPrivateStateDirectory":
        """Open %LOCALAPPDATA%\\DevBridgeMCP; fail closed if LOCALAPPDATA is unavailable."""
        root = os.environ.get("LOCALAPPDATA")
        if not root:
            raise WindowsPrivateStateDirectoryError("LOCALAPPDATA is not configured.")
        return cls.open_under(root)

    @classmethod
    def open_under(cls, local_app_data_root: str | os.PathLike[str]) -> "WindowsPrivateStateDirectory":
        """Open/create one private child beneath a trusted local-app-data root.

        open_under is also used by Windows integration tests with a temporary
        fixed-NTFS directory. Production callers should use open_default().
        """
        if sys.platform != "win32":
            raise OSError("Private Windows state directories are available only on Windows.")
        root = Path(local_app_data_root)
        if not root.is_absolute():
            raise ValueError("Local application data root must be an absolute path.")
        user_sid = _current_user_sid_string()
        owner_sid = _current_token_owner_sid_string()
        descriptor = _security_descriptor_for_user(user_sid, owner_sid)
        parent_chain = None
        directory_handle = None
        kernel32, _ntdll, _advapi = _security_api()
        try:
            parent_chain = WindowsDirectoryChain.open_workspace_root(
                root,
                deny_delete_share=False,
            )
            try:
                directory_handle = _open_state_directory(
                    parent_chain._handles[-1]._handle,
                    STATE_DIRECTORY_NAME,
                    descriptor,
                )
            finally:
                kernel32.LocalFree(descriptor)
                descriptor = ctypes.c_void_p()

            expected_volume = parent_chain.identity.volume_serial
            if directory_handle.identity.volume_serial != expected_volume:
                raise WindowsPrivateStateDirectoryError("State directory crossed onto another volume.")
            _verify_private_acl(
                directory_handle._handle,
                user_sid,
                owner_sid,
                inherited_file=False,
            )
            path = root / STATE_DIRECTORY_NAME
            result = cls(path, directory_handle, user_sid, owner_sid)
            directory_handle = None
            return result
        except BaseException:
            if directory_handle is not None:
                try:
                    directory_handle.close()
                except OSError:
                    pass
            raise
        finally:
            if descriptor.value:
                kernel32.LocalFree(descriptor)
            if parent_chain is not None:
                parent_chain.close()

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def database_path(self) -> Path:
        self._ensure_open()
        return self.path / DEFAULT_DATABASE_NAME

    def path_for(self, filename: str = DEFAULT_DATABASE_NAME) -> Path:
        self._ensure_open()
        validate_component(filename)
        return self.path / filename

    def verify_child_file(self, filename: str = DEFAULT_DATABASE_NAME) -> None:
        """Verify a regular, no-follow child file inherited the private user/SYSTEM DACL."""
        self._ensure_open()
        validate_component(filename)
        _kernel32, ntdll, _advapi = _security_api()
        _buffer, _name, attributes = _relative_name_attributes(
            self._directory_handle._handle,
            filename,
        )
        io_status = IoStatusBlock()
        handle = ctypes.c_void_p()
        status = ntdll.NtCreateFile(
            ctypes.byref(handle),
            FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
        if status in (STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND):
            raise FileNotFoundError(filename)
        if status < 0 or not handle.value:
            raise WindowsNativeFilesystemError(
                f"Private state file verification failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        try:
            info = query_handle_info(
                int(handle.value),
                FILE_INFO_CLASS_ATTRIBUTE_TAG,
                FileAttributeTagInfo,
            )
            if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
                raise WindowsPrivateStateDirectoryError("State database file must not be a reparse point.")
            _verify_private_acl(
                int(handle.value),
                self._user_sid,
                self._owner_sid,
                inherited_file=True,
            )
        finally:
            kernel32, _ = windows_api()
            kernel32.CloseHandle(handle)

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsPrivateStateDirectoryError("Private state directory handle is closed.")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._directory_handle.close()

    def __enter__(self) -> "WindowsPrivateStateDirectory":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
