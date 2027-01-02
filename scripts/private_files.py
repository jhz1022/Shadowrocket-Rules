"""Atomic writes for local subscription data, diagnostics and reports."""
import os
import tempfile

if os.name == 'nt':
    from uuid import uuid4

    import ntsecuritycon
    import pywintypes
    import win32api
    import win32con
    import win32file
    import win32security as security

    def _user_sid():
        token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            return security.GetTokenInformation(token, security.TokenUser)[0]
        finally:
            token.Close()

    def _attributes(sid, flags):
        acl = security.ACL()
        acl.AddAccessAllowedAceEx(security.ACL_REVISION, flags, ntsecuritycon.FILE_ALL_ACCESS, sid)
        attrs = security.SECURITY_ATTRIBUTES()
        attrs.bInheritHandle = False
        sd = attrs.SECURITY_DESCRIPTOR
        sd.SetSecurityDescriptorOwner(sid, False)
        sd.SetSecurityDescriptorDacl(True, acl, False)
        sd.SetSecurityDescriptorControl(security.SE_DACL_PROTECTED, security.SE_DACL_PROTECTED)
        return attrs

    def _verify(sd, sid, flags):
        acl = sd.GetSecurityDescriptorDacl()
        expected = ((security.ACCESS_ALLOWED_ACE_TYPE, flags), ntsecuritycon.FILE_ALL_ACCESS, sid)
        if (sd.GetSecurityDescriptorOwner() != sid or
                not sd.GetSecurityDescriptorControl()[0] & security.SE_DACL_PROTECTED or
                acl is None or acl.GetAceCount() != 1 or acl.GetAce(0) != expected):
            raise PermissionError('Expected a private Windows ACL. Use a new local work directory.')

    def _windows_write(path, data):
        sid = _user_sid()
        temp = path.with_name('.' + uuid4().hex + '.tmp')
        info = security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION
        # Supply the DACL at creation. Verify it before writing any private bytes.
        handle = win32file.CreateFile(str(temp), win32con.GENERIC_WRITE | win32con.READ_CONTROL,
                                      0, _attributes(sid, 0), win32con.CREATE_NEW,
                                      win32con.FILE_ATTRIBUTE_NORMAL, None)
        try:
            try:
                _verify(security.GetSecurityInfo(handle, security.SE_FILE_OBJECT, info), sid, 0)
                _, count = win32file.WriteFile(handle, data)
                if count != len(data):
                    raise OSError('Incomplete private file write')
                win32file.FlushFileBuffers(handle)
            finally:
                handle.Close()
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def ensure_private_directory(path):
    if os.name != 'nt':
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.is_symlink() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
            raise PermissionError('Use a private, owner-only work directory')
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    sid = _user_sid()
    flags = security.OBJECT_INHERIT_ACE | security.CONTAINER_INHERIT_ACE
    try:
        if not path.exists():
            win32file.CreateDirectory(str(path), _attributes(sid, flags))
        # Never replace the ACL of an existing user-supplied directory.
        if not path.is_dir() or path.is_symlink() or path.is_junction():
            raise PermissionError('Expected a local private directory')
        info = security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION
        _verify(security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, info), sid, flags)
    except pywintypes.error as exc:
        raise PermissionError('Cannot secure the private directory') from exc


def atomic_private_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == 'nt':
        try:
            _windows_write(path, data)
        except pywintypes.error as exc:
            raise PermissionError('Cannot secure or write the private file') from exc
        return
    fd, temp = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(fd, 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
