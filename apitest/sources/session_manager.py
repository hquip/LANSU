"""Local workflow session storage; no network authentication checks.

APITEST_SESSION_DIR overrides the project-local .runtime/apitest-sessions path.
Session files contain credentials in plain JSON: POSIX directories/files use
0700/0600; Windows uses a protected current-user/SYSTEM-only directory ACL.
An existing Windows storage directory must already have that private ACL;
permissions on existing directories are never silently rewritten.

An exact, nonempty target string identifies a session (including URL paths,
ports and case). Callers must choose distinct targets for distinct identities.
save_session patches top-level fields; cookie/token setters replace only their
own dictionary. An empty dictionary therefore clears that credential field.
"""

from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time


class SessionStoreError(RuntimeError):
    """Storage/validation error whose message contains no credential values."""


_COOKIE_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def _ensure_windows_private_dir(root, existing_files=()):
    """Create with a private ACL atomically, or verify an existing directory.

    Native APIs avoid a shell, dependency, or an interval with credentials in
    an inherited, broadly readable directory. Only the session directory gets
    this ACL. Existing ACLs are inspected, never changed.
    """
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    security = ctypes.WinDLL('advapi32', use_last_error=True)
    pointer = ctypes.c_void_p

    def api(library, name, returns, arguments):
        function = getattr(library, name)
        function.restype, function.argtypes = returns, arguments
        return function

    close = api(kernel, 'CloseHandle', wintypes.BOOL, [wintypes.HANDLE])
    free = api(kernel, 'LocalFree', pointer, [pointer])
    current_process = api(kernel, 'GetCurrentProcess', wintypes.HANDLE, [])
    open_token = api(security, 'OpenProcessToken', wintypes.BOOL, [wintypes.HANDLE, wintypes.DWORD, pointer])
    get_token = api(security, 'GetTokenInformation', wintypes.BOOL, [wintypes.HANDLE, ctypes.c_int, pointer, wintypes.DWORD, pointer])
    sid_to_string = api(security, 'ConvertSidToStringSidW', wintypes.BOOL, [pointer, pointer])
    parse_security = api(security, 'ConvertStringSecurityDescriptorToSecurityDescriptorW', wintypes.BOOL, [wintypes.LPCWSTR, wintypes.DWORD, pointer, pointer])
    create_directory = api(kernel, 'CreateDirectoryW', wintypes.BOOL, [wintypes.LPCWSTR, pointer])
    get_security = api(security, 'GetNamedSecurityInfoW', wintypes.DWORD, [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, pointer, pointer, pointer, pointer, pointer])
    get_control = api(security, 'GetSecurityDescriptorControl', wintypes.BOOL, [pointer, pointer, pointer])
    get_acl_info = api(security, 'GetAclInformation', wintypes.BOOL, [pointer, pointer, wintypes.DWORD, ctypes.c_int])
    get_ace = api(security, 'GetAce', wintypes.BOOL, [pointer, wintypes.DWORD, pointer])

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [('length', wintypes.DWORD), ('descriptor', pointer), ('inherit', wintypes.BOOL)]

    class TokenUser(ctypes.Structure):
        _fields_ = [('sid', pointer), ('attributes', wintypes.DWORD)]

    class AclSize(ctypes.Structure):
        _fields_ = [('count', wintypes.DWORD), ('used', wintypes.DWORD), ('free', wintypes.DWORD)]

    class AllowedAce(ctypes.Structure):
        _fields_ = [('kind', wintypes.BYTE), ('flags', wintypes.BYTE), ('size', wintypes.WORD), ('mask', wintypes.DWORD)]

    def fail():
        raise SessionStoreError('Windows session directory must have a private current-user/SYSTEM ACL; use a new dedicated APITEST_SESSION_DIR')

    def sid_text(sid):
        text = wintypes.LPWSTR()
        if not sid_to_string(sid, ctypes.byref(text)):
            fail()
        try:
            return text.value
        finally:
            free(ctypes.cast(text, pointer))

    token = wintypes.HANDLE()
    if not open_token(current_process(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        fail()
    try:
        needed = wintypes.DWORD()
        get_token(token, 1, None, 0, ctypes.byref(needed))  # TokenUser
        if not needed.value:
            fail()
        buffer = ctypes.create_string_buffer(needed.value)
        if not get_token(token, 1, buffer, needed.value, ctypes.byref(needed)):
            fail()
        user_sid = sid_text(ctypes.cast(buffer, ctypes.POINTER(TokenUser)).contents.sid)
    finally:
        close(token)

    # Parent creation uses ordinary permissions; it contains no session files.
    root.parent.mkdir(parents=True, exist_ok=True)
    descriptor = pointer()
    sddl = 'D:P(A;OICI;FA;;;' + user_sid + ')(A;OICI;FA;;;SY)'
    if not parse_security(sddl, 1, ctypes.byref(descriptor), None):
        fail()
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        if not create_directory(str(root), ctypes.byref(attributes)):
            if ctypes.get_last_error() != 183:  # ERROR_ALREADY_EXISTS
                fail()
    finally:
        free(descriptor)
    if not root.is_dir():
        fail()

    def verify_acl(path, directory):
        acl, descriptor = pointer(), pointer()
        if get_security(str(path), 1, 4, None, None, ctypes.byref(acl), None, ctypes.byref(descriptor)):
            fail()
        try:
            control, revision = wintypes.WORD(), wintypes.DWORD()
            if not get_control(descriptor, ctypes.byref(control), ctypes.byref(revision)):
                fail()
            if not acl or (directory and not control.value & 0x1000):  # SE_DACL_PROTECTED
                fail()
            info = AclSize()
            if not get_acl_info(acl, ctypes.byref(info), ctypes.sizeof(info), 2):
                fail()
            allowed = {user_sid, 'S-1-5-18'}
            found = set()
            for index in range(info.count):
                ace_pointer = pointer()
                if not get_ace(acl, index, ctypes.byref(ace_pointer)):
                    fail()
                ace = ctypes.cast(ace_pointer, ctypes.POINTER(AllowedAce)).contents
                # Directories must pass inheritable private permissions on to
                # new files; existing files may inherit or set the same ACL.
                permitted_flags = (3,) if directory else (0, 16)
                if ace.kind != 0 or ace.flags not in permitted_flags or ace.mask != 0x1F01FF:
                    fail()
                trustee = sid_text(ace_pointer.value + ctypes.sizeof(AllowedAce))
                if trustee not in allowed:
                    fail()
                found.add(trustee)
            if found != allowed:
                fail()
        finally:
            free(descriptor)

    verify_acl(root, True)
    for path in existing_files:
        if path.exists():
            verify_acl(path, False)
    return verify_acl


def _check_posix_private_paths(paths):
    for path in paths:
        if path.exists():
            info = path.stat()
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise SessionStoreError('session storage must be private to the current user; use a new dedicated APITEST_SESSION_DIR')


def _plain_mapping(value, label):
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise SessionStoreError(label + ' must be an object with string keys')


def _header_text(value):
    return isinstance(value, str) and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def _finite_number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _credentials(value, label):
    _plain_mapping(value, label)
    for key, item in value.items():
        if not _header_text(key) or not key or not _header_text(item):
            raise SessionStoreError(label + ' must contain string values without control characters')
        if label == 'cookies' and (not _COOKIE_NAME.fullmatch(key) or ';' in item):
            raise SessionStoreError('cookies contain an invalid cookie name or value')


def _copy_data(data):
    _plain_mapping(data, 'session data')
    for name in ('cookies', 'tokens'):
        if name in data:
            _credentials(data[name], name)
    try:
        # Detach caller-owned objects and reject NaN/non-JSON data before writing.
        serialized = json.dumps(data, ensure_ascii=False, allow_nan=False)
        serialized.encode('utf-8')
        return json.loads(serialized)
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError):
        raise SessionStoreError('session data must contain finite JSON values and valid Unicode') from None


class SessionManager:
    def __init__(self, target):
        if not isinstance(target, str) or not target.strip() or target != target.strip():
            raise SessionStoreError('target must be an explicit nonempty string without outer whitespace')
        if any(ord(c) < 32 or ord(c) == 127 for c in target):
            raise SessionStoreError('target must not contain control characters')
        try:
            target_bytes = target.encode('utf-8')
        except UnicodeError:
            raise SessionStoreError('target must contain valid Unicode') from None
        self.target = target
        default_root = Path(__file__).resolve().parents[2] / '.runtime' / 'apitest-sessions'
        self.root = Path(os.environ.get('APITEST_SESSION_DIR') or default_root).expanduser().resolve()
        digest = hashlib.sha256(target_bytes).hexdigest()
        self.path = self.root / (digest + '.json')
        self.lock_path = self.root / (digest + '.lock')

    @contextmanager
    def _locked(self):
        """OS locks survive neither crashes nor process exit; no stale PID guessing."""
        lock_file = None
        locked = False
        try:
            if os.name == 'nt':
                verify_file_acl = _ensure_windows_private_dir(self.root, (self.lock_path,))
            else:
                self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
                # Reject a broad existing directory instead of changing the
                # permissions of an arbitrary caller-provided path.
                _check_posix_private_paths((self.root, self.lock_path))
            if self.lock_path.is_symlink():
                raise SessionStoreError('session storage must not use symbolic links')
            flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
            lock_fd = os.open(str(self.lock_path), flags, 0o600)
            lock_file = os.fdopen(lock_fd, 'r+b')
            # Windows can lock a byte beyond EOF. Do not write an initial byte:
            # another process may already hold the byte lock on this empty file.
            deadline = time.monotonic() + 10
            while True:
                lock_file.seek(0)
                try:
                    if os.name == 'nt':
                        import msvcrt
                        msvcrt.locking(lock_fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError as error:
                    if error.errno not in (11, 13, 35, 36):
                        raise
                    if time.monotonic() >= deadline:
                        raise SessionStoreError('session storage lock timed out') from None
                    time.sleep(0.02)
            # ACL/metadata reads of the replaceable record belong under the
            # same lock as reads and writes. On Windows an ACL reader outside
            # this lock can temporarily prevent another process's os.replace.
            if self.path.is_symlink():
                raise SessionStoreError('session storage must not use symbolic links')
            if os.name == 'nt':
                if self.path.exists():
                    verify_file_acl(self.path, False)
            else:
                _check_posix_private_paths((self.path,))
            yield
        except OSError:
            raise SessionStoreError('session storage I/O failed; check directory access and free space') from None
        finally:
            if lock_file is not None:
                try:
                    if locked:
                        lock_file.seek(0)
                        if os.name == 'nt':
                            import msvcrt
                            msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                finally:
                    lock_file.close()

    def _read(self):
        try:
            with self.path.open('r', encoding='utf-8-sig') as stream:
                record = json.load(stream)
        except FileNotFoundError:
            return None
        except (ValueError, UnicodeError, RecursionError):
            raise SessionStoreError('session storage contains invalid JSON') from None
        if (not isinstance(record, dict) or record.get('version') != 1
                or record.get('target') != self.target):
            raise SessionStoreError('session storage schema or target does not match')
        timestamp = record.get('updated_at_ms')
        if not _finite_number(timestamp) or timestamp < 0:
            raise SessionStoreError('session storage timestamp is invalid')
        record['data'] = _copy_data(record.get('data'))
        return record

    def _write(self, record):
        temp_path = None
        try:
            descriptor, temp_path = tempfile.mkstemp(prefix='.session-', suffix='.tmp', dir=self.root)
            with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
                json.dump(record, stream, ensure_ascii=False, allow_nan=False)
                stream.write('\n')
                stream.flush()
                os.fsync(stream.fileno())
            # The temporary file is already 0600 on POSIX, and inherits the
            # storage directory's ACL on Windows. Replace only after flush.
            os.replace(temp_path, self.path)
            temp_path = None
        finally:
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def save_session(self, data):
        patch = _copy_data(data)
        with self._locked():
            old = self._read()
            merged = old['data'] if old else {}
            merged.update(patch)
            timestamp = int(time.time() * 1000)
            self._write({'version': 1, 'target': self.target, 'updated_at_ms': timestamp, 'data': merged})
        return {'saved': True, 'updated_at_ms': timestamp}

    def load_session(self):
        with self._locked():
            record = self._read()
            return record['data'] if record else {}

    def save_cookies(self, cookies):
        return self.save_session({'cookies': cookies})

    def load_cookies(self):
        return self.load_session().get('cookies', {})

    def save_tokens(self, tokens):
        return self.save_session({'tokens': tokens})

    def load_tokens(self):
        return self.load_session().get('tokens', {})

    def build_headers(self, extra=None):
        data = self.load_session()
        cookies = data.get('cookies', {})
        tokens = data.get('tokens', {})
        headers = {}
        if cookies:
            headers['Cookie'] = '; '.join(name + '=' + value for name, value in cookies.items())
        explicit = tokens.get('authorization') or tokens.get('Authorization')
        token = tokens.get('access_token') or tokens.get('accessToken') or tokens.get('token')
        if explicit:
            headers['Authorization'] = explicit
        elif token:
            kind = tokens.get('token_type') or tokens.get('tokenType') or 'Bearer'
            if not _COOKIE_NAME.fullmatch(kind):
                raise SessionStoreError('token type is not a valid authentication scheme')
            headers['Authorization'] = kind + ' ' + token
        if extra is not None:
            _plain_mapping(extra, 'extra headers')
            for name, value in extra.items():
                if not _COOKIE_NAME.fullmatch(name) or not _header_text(value):
                    raise SessionStoreError('extra headers contain an invalid name or value')
                # HTTP header names are case-insensitive; a caller override
                # must not create two competing Authorization/Cookie headers.
                for existing in list(headers):
                    if existing.lower() == name.lower():
                        del headers[existing]
                headers[name] = value
        return headers

    @staticmethod
    def _max_age(max_age_ms):
        if not _finite_number(max_age_ms) or max_age_ms < 0:
            raise SessionStoreError('max_age_ms must be a finite nonnegative number')
        return max_age_ms

    def get_status(self, max_age_ms=3600000):
        max_age_ms = self._max_age(max_age_ms)
        with self._locked():
            record = self._read()
        age = int(time.time() * 1000) - record['updated_at_ms'] if record else None
        data = record['data'] if record else {}
        has_cookies = any(data.get('cookies', {}).values())
        tokens = data.get('tokens', {})
        has_tokens = any(tokens.get(key) for key in ('authorization', 'Authorization', 'access_token', 'accessToken', 'token'))
        fresh = age is not None and 0 <= age < max_age_ms
        return {
            'available': True, 'exists': record is not None,
            'updated_at_ms': record['updated_at_ms'] if record else None,
            'age_ms': age, 'max_age_ms': max_age_ms,
            'has_cookies': has_cookies, 'has_tokens': has_tokens,
            'fresh': fresh, 'valid': bool(fresh and (has_cookies or has_tokens)),
            'server_validated': False,
            'validation_scope': 'Local credential presence and storage age only; server acceptance is unverified.',
        }

    def is_session_valid(self, max_age_ms=3600000):
        """Local freshness/presence only; this never establishes server acceptance."""
        return self.get_status(max_age_ms)['valid']
