"""Inspect persisted permissions independently of the writer."""
import os
import stat


def assert_private(test, path):
    if os.name != 'nt':
        test.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600)
        return

    import ntsecuritycon
    import win32api
    import win32con
    import win32security as security

    token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        user = security.GetTokenInformation(token, security.TokenUser)[0]
    finally:
        token.Close()
    info = security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION
    sd = security.GetFileSecurity(str(path), info)
    test.assertEqual(sd.GetSecurityDescriptorOwner(), user)
    test.assertTrue(sd.GetSecurityDescriptorControl()[0] & security.SE_DACL_PROTECTED)
    acl = sd.GetSecurityDescriptorDacl()
    test.assertIsNotNone(acl)
    test.assertEqual(acl.GetAceCount(), 1)
    (kind, flags), mask, trustee = acl.GetAce(0)
    test.assertEqual(trustee, user)
    test.assertEqual(kind, security.ACCESS_ALLOWED_ACE_TYPE)
    test.assertEqual(mask, ntsecuritycon.FILE_ALL_ACCESS)
    test.assertEqual(flags, (security.OBJECT_INHERIT_ACE | security.CONTAINER_INHERIT_ACE)
                     if path.is_dir() else 0)
