"""Per-user files, serialized startup and atomic private writes."""
from contextlib import contextmanager
import os, stat, tempfile
from pathlib import Path


def plain(path):
    s = Path(path).lstat()
    if (stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400 or
        not (stat.S_ISDIR(s.st_mode) or (stat.S_ISREG(s.st_mode) and s.st_nlink==1))):
        raise ValueError('Private storage must use regular files and folders.')
    return s


def _principals():
    import win32api, win32security as sec, win32con
    token=sec.OpenProcessToken(win32api.GetCurrentProcess(),win32con.TOKEN_QUERY)
    try:
        user=sec.GetTokenInformation(token,sec.TokenUser)[0]
    finally:
        token.Close()
    return user,sec.ConvertStringSidToSid('S-1-5-18'),sec.ConvertStringSidToSid('S-1-5-32-544')


def _check_windows_descriptor(sd, principals, sid_text):
    """Return a non-identifying decision. Never make changes to the object."""
    user, system, admins = (sid_text(sid) for sid in principals)
    owner = sid_text(sd.GetSecurityDescriptorOwner())
    allowed = {user, system, admins}
    if not user or not owner or owner not in allowed:
        return 'UNEXPECTED_OWNER'
    acl = sd.GetSecurityDescriptorDacl()
    if acl is None:
        return 'NULL_DACL'
    writable = False
    for i in range(acl.GetAceCount()):
        (kind, flags), mask, sid = acl.GetAce(i)
        if kind != 0:
            return 'UNEXPECTED_ACE_TYPE'
        target = sid_text(sid)
        # CPython mkdir(0700) grants OWNER RIGHTS. A child, including a file
        # inheriting this entry, has its own owner. Read it on every check.
        if target == 'S-1-3-4':
            if owner != user:
                return 'OWNER_RIGHTS_NOT_CURRENT_USER'
            target = user
        if target not in allowed:
            return 'UNEXPECTED_TRUSTEE'
        # An inherit-only grant applies to descendants, not this object.
        if target == user and not (flags & 0x08) and (mask & 0x03) == 0x03:
            writable = True
    return 'PRIVATE' if writable else 'NO_USER_READ_WRITE'


def _privacy_status(path):
    try:
        s = plain(path)
        if os.name != 'nt':
            return 'POSIX_SHARED' if s.st_mode & 0o077 else 'PRIVATE'
        import win32security as sec
        flags = sec.DACL_SECURITY_INFORMATION | sec.OWNER_SECURITY_INFORMATION
        sd = sec.GetNamedSecurityInfo(str(path), 1, flags)
        return _check_windows_descriptor(sd, _principals(), sec.ConvertSidToStringSid)
    except Exception as exc:
        # No paths, account names or Windows SIDs in diagnostic output.
        return 'UNVERIFIED_' + type(exc).__name__ + '_' + str(getattr(exc, 'winerror', 0))


def restricted(path):
    return _privacy_status(path) == 'PRIVATE'


def _set_protected_dacl(path, acl):
    """Set the protected DACL and confirm that Windows disabled inheritance."""
    from ctypes import c_int32
    import win32security as sec
    # PyWin32 312 parses SECURITY_INFORMATION as a signed Windows long.
    # Keep both DWORD flags intact (DACL | PROTECTED_DACL = 0x80000004).
    info=c_int32(sec.DACL_SECURITY_INFORMATION | 0x80000000).value
    sec.SetNamedSecurityInfo(str(path),1,info,None,None,acl,None)
    descriptor=sec.GetNamedSecurityInfo(str(path),1,sec.DACL_SECURITY_INFORMATION)
    control,_=descriptor.GetSecurityDescriptorControl()
    if not control & 0x1000:  # SE_DACL_PROTECTED
        raise PermissionError('Windows did not protect the private access list.')


def secure_dir(path):
    p=Path(path)
    plain(p.parent)
    try: p.mkdir(mode=0o700)
    except FileExistsError: pass
    else:
        if os.name=='nt':
            import win32security as sec
            acl=sec.ACL()
            for sid in _principals():
                acl.AddAccessAllowedAceEx(sec.ACL_REVISION,3,0x1f01ff,sid)
            _set_protected_dacl(p,acl)
    if not restricted(p) or not p.is_dir(): raise PermissionError('Private folder permissions required.')
    return p


@contextmanager
def exclusive(parent):
    path=parent/'session.lock'
    if path.exists() or path.is_symlink(): plain(path)
    fd=os.open(path,os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        if os.name=='nt':
            import msvcrt
            msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)
