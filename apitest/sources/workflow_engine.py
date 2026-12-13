#!/usr/bin/env python3
"""
Python Workflow Engine for executeWorkflow
- Full stdlib access
- Installed packages (hashlib, cryptography, etc.)
- JSON communication via stdin/stdout
"""

import sys
import json
import asyncio
import hashlib
import hmac as _hmac
import base64
import urllib.request
import urllib.parse
import re
import os
import time
import uuid
import random
import json as _json
from contextlib import redirect_stdout
from urllib.error import HTTPError, URLError

# ========== Project Paths ==========
# Dynamically resolve project root and workspace directory
_PROJECT_ROOT = os.environ.get('LANSU_APITEST_TASK_ROOT') or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_WORKSPACE_DIR = os.environ.get('LANSU_APITEST_TASK_ROOT') or os.path.join(_PROJECT_ROOT, 'work-space')

# ========== Helper Functions ==========

def _serialize(obj, visited=None):
    # Only containers on the current recursion path can form a cycle. Repeated
    # primitive values and containers shared by siblings are valid JSON data.
    if obj is None or obj is ...:
        return None
    if isinstance(obj, (bool, int, float, str)):
        return obj

    if visited is None:
        visited = set()
    if isinstance(obj, (list, tuple, dict)):
        obj_id = id(obj)
        if obj_id in visited:
            return f"<circular: {type(obj).__name__}>"
        visited.add(obj_id)
        try:
            if isinstance(obj, (list, tuple)):
                if len(obj) > 100:
                    preview = ', '.join(str(_serialize(x, visited)) for x in obj[:5])
                    return f"[{preview}...] (length: {len(obj)})"
                return [_serialize(x, visited) for x in obj]
            if len(obj) > 50:
                items = {k: _serialize(v, visited) for k, v in list(obj.items())[:10]}
                items['...'] = f"({len(obj)} keys total)"
                return items
            return {k: _serialize(v, visited) for k, v in obj.items()}
        finally:
            visited.remove(obj_id)
    if isinstance(obj, (bytes, bytearray)):
        try:
            return obj.decode('utf-8')[:500]
        except:
            return f"<bytes: {len(obj)} bytes>"
    elif hasattr(obj, '__dict__'):
        return str(obj)[:500]
    else:
        return str(obj)[:500]

class WorkflowContext:
    """Persistent context across calls"""
    def __init__(self):
        self.data = {}

    def set(self, key, value):
        self.data[key] = value
        return value

    def get(self, key, default=None):
        return self.data.get(key, default)

    def ctx(self):
        return dict(self.data)

# Global context
_context = WorkflowContext()

# ========== Built-in Helpers (exposed to user code) ==========

def _read_bounded_http_body(resp, limit=10000, deadline=None):
    """Keep a byte-bounded preview; never read the complete oversized body."""
    import codecs
    import http.client
    data = bytearray()
    read_chunk = getattr(resp, 'read1', resp.read)
    while len(data) <= limit:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError('HTTP response deadline exceeded')
        chunk = read_chunk(min(4096, limit + 1 - len(data)))
        if not chunk:
            # HTTPResponse.read(amt)/read1 can silently return EOF despite an
            # unsatisfied Content-Length. Preserve the old full-read failure.
            remaining = getattr(resp, 'length', None)
            if remaining is None:
                remaining = getattr(getattr(resp, 'fp', None), 'length', None)
            if remaining is not None and remaining > 0:
                raise http.client.IncompleteRead(bytes(data), remaining)
            break
        data.extend(chunk)
        if len(data) > limit:
            break
    received = len(data)
    receive_truncated = received > limit
    truncated = receive_truncated
    decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
    text = decoder.decode(bytes(data[:limit]), final=not truncated)
    encoded = text.encode('utf-8')
    if len(encoded) > limit:
        # Re-encoded text is valid UTF-8; only a final incomplete character is
        # dropped here, not malformed bytes from the original response.
        text = encoded[:limit].decode('utf-8', errors='ignore')
        truncated = True
    result = {'body': text, 'bodyLength': None if receive_truncated else received,
              'bodyBytes': len(text.encode('utf-8')), 'receivedBytes': received,
              'truncated': truncated, 'complete': not truncated}
    if truncated:
        result['note'] = f'Body preview limited to {limit} UTF-8 bytes; response preview is incomplete.'
        if receive_truncated:
            result.update(bodyLengthAtLeast=received)
            result['note'] += ' Full body length is unknown.'
    return result


def _safe_http_error(error):
    """Do not echo request URLs, credentials, headers or raw library errors."""
    import http.client
    reason = getattr(error, 'reason', error)
    code = 'HTTP_REQUEST_FAILED'
    if isinstance(reason, TimeoutError):
        code = 'HTTP_TIMEOUT'
    elif isinstance(reason, http.client.IncompleteRead):
        code = 'HTTP_RESPONSE_INCOMPLETE'
    elif isinstance(reason, ConnectionError):
        code = 'HTTP_CONNECTION_FAILED'
    messages = {'HTTP_TIMEOUT': 'HTTP request timed out.',
                'HTTP_RESPONSE_INCOMPLETE': 'HTTP response could not be completely received.',
                'HTTP_CONNECTION_FAILED': 'HTTP connection failed.',
                'HTTP_REQUEST_FAILED': 'HTTP request failed.'}
    return {'error': messages[code], 'code': code, 'status': 0,
            'body': '', 'complete': False}


async def http(url, method='GET', headers=None, body=None, timeout=10):
    """HTTP request"""
    try:
        parsed_scheme = urllib.parse.urlparse(str(url or '')).scheme.lower()
    except ValueError as e:
        return _safe_http_error(e)
    if parsed_scheme not in ('http', 'https'):
        return {'error': f'Unsupported URL scheme: {parsed_scheme or "empty"} (only http/https allowed).',
                'code': 'HTTP_SCHEME_BLOCKED', 'status': 0, 'body': '', 'complete': False}
    headers = dict(headers or {})
    if isinstance(body, (dict, list, bool, int, float)):
        body = _json.dumps(body, ensure_ascii=False, allow_nan=False)
        headers['Content-Type'] = headers.get('Content-Type', 'application/json')

    try:
        deadline = time.monotonic() + float(timeout) if timeout is not None else None
        request_body = body.encode('utf-8') if isinstance(body, str) else body
        req = urllib.request.Request(url, data=request_body, headers=headers, method=method.upper())
        try:
            resp = urllib.request.urlopen(req, timeout=timeout)
        except HTTPError as response:
            # HTTPError still contains a genuine HTTP response. Keep its
            # status, headers and body so callers can compare denied/error
            # responses with successful requests.
            resp = response
        with resp:
            preview = _read_bounded_http_body(resp, deadline=deadline)
            return {
                'status': resp.status,
                'headers': dict(resp.headers),
                **preview,
            }
    except URLError as e:
        return _safe_http_error(e)
    except Exception as e:
        return _safe_http_error(e)

def sleep(ms):
    """Sleep for ms milliseconds"""
    time.sleep(ms / 1000)
    return None

def delay(ms):
    return sleep(ms)

def random_int(min_val, max_val):
    return random.randint(min_val, max_val)

def random_uuid():
    return str(uuid.uuid4())

def now_timestamp():
    return int(time.time() * 1000)

def now_iso():
    return time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime())

# Crypto
def md5(str_input):
    return hashlib.md5(str(str_input).encode()).hexdigest()

def sha256(str_input):
    return hashlib.sha256(str(str_input).encode()).hexdigest()

def sha1(str_input):
    return hashlib.sha1(str(str_input).encode()).hexdigest()

def hmac_sha256(key, data):
    return _hmac.new(key.encode(), data.encode(), hashlib.sha256).hexdigest()

def hmac_sha1(key, data):
    return _hmac.new(key.encode(), data.encode(), hashlib.sha1).hexdigest()

def base64_encode(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.b64encode(data).decode()

def base64_decode(data):
    return base64.b64decode(data).decode()

# String helpers
def json_parse(s):
    return _json.loads(s)

def json_stringify(obj, indent=0):
    return _json.dumps(obj, ensure_ascii=False, indent=indent if indent else None)

def upper(s):
    return str(s).upper()

def lower(s):
    return str(s).lower()

def trim(s):
    return str(s).strip()

def includes(s, sub):
    return str(sub) in str(s)

def replace(s, old, new):
    return str(s).replace(old, new)

def split(s, delim):
    return str(s).split(delim)

def join(arr, delim):
    return delim.join(str(x) for x in arr)

def template(s, data):
    import re
    return re.sub(r'\{\{(\w+)\}\}', lambda m: str(data.get(m.group(1), '')), s)

# Array helpers
def filter_arr(items, fn):
    """fn may be a callable, a string key name, or None (truthy filter)."""
    if not isinstance(items, (list, tuple)):
        return []
    if callable(fn):
        return [x for x in items if fn(x)]
    if isinstance(fn, str):
        return [x for x in items if isinstance(x, dict) and x.get(fn)]
    return [x for x in items if x]

def map_arr(items, fn):
    """fn may be a callable, a string key name, or None (identity)."""
    if not isinstance(items, (list, tuple)):
        return []
    if callable(fn):
        return [fn(x) for x in items]
    if isinstance(fn, str):
        return [x.get(fn) if isinstance(x, dict) else x for x in items]
    return list(items)

def chunk(arr, size):
    result = []
    for i in range(0, len(arr), size):
        result.append(arr[i:i+size])
    return result

def sum_arr(arr):
    return sum(x for x in arr if isinstance(x, (int, float)))

def avg_arr(arr):
    nums = [x for x in arr if isinstance(x, (int, float))]
    return sum(nums) / len(nums) if nums else 0

def unique_arr(arr):
    seen = set()
    result = []
    for x in arr:
        try:
            key = x if isinstance(x, (str, int, float, bool, type(None))) else _json.dumps(x, sort_keys=True, default=str)
        except Exception:
            key = str(x)
        if key not in seen:
            seen.add(key)
            result.append(x)
    return result

# ========== Encryption Functions ==========

def _get_crypto():
    """Lazy load cryptography library"""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.backends import default_backend
        return True
    except ImportError:
        return False

def encrypt(plaintext, algorithm='AES-256-CBC', key=None, iv=None):
    """
    Encrypt plaintext with given algorithm.
    algorithm: 'AES-256-CBC', 'AES-128-CBC', 'AES-256-ECB', 'AES-128-ECB'
    key: bytes or str (will be hashed to 32 bytes for AES)
    iv: bytes or str (will be used as IV, or random if not provided)
    Returns: Base64 encoded ciphertext
    """
    if isinstance(plaintext, dict):
        plaintext = _json.dumps(plaintext)
    plaintext = str(plaintext)

    # Derive key from password if string
    if isinstance(key, str):
        key = hashlib.sha256(key.encode()).digest()
    elif key is None:
        key = os.urandom(32)

    # Parse IV
    if iv is None:
        iv_bytes = os.urandom(16)
    elif isinstance(iv, str):
        iv_bytes = iv.encode()[:16].ljust(16, b'\0')
    else:
        iv_bytes = iv[:16]

    alg_upper = algorithm.upper()
    if 'AES' in alg_upper:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives import padding
            from cryptography.hazmat.backends import default_backend

            if 'ECB' in alg_upper:
                cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
            else:
                cipher = Cipher(algorithms.AES(key), modes.CBC(iv_bytes), backend=default_backend())

            encryptor = cipher.encryptor()
            padder = padding.PKCS7(128).padder()
            padded_data = padder.update(plaintext.encode()) + padder.finalize()
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()

            if 'ECB' not in alg_upper:
                return base64.b64encode(iv_bytes + ciphertext).decode()
            return base64.b64encode(ciphertext).decode()
        except ImportError:
            # Fallback: simple XOR (for testing only)
            key_bytes = key[:16].ljust(16, b'\0')
            data_bytes = plaintext.encode()
            result = bytes(a ^ b for a, b in zip(data_bytes, (key_bytes * (len(data_bytes)//16+1))[:len(data_bytes)]))
            return base64.b64encode(iv_bytes + result).decode()
    else:
        raise ValueError(f'Unsupported algorithm: {algorithm}')

def decrypt(ciphertext, algorithm='AES-256-CBC', key=None, iv=None):
    """
    Decrypt Base64 encoded ciphertext.
    algorithm: 'AES-256-CBC', 'AES-128-CBC', 'AES-256-ECB', 'AES-128-ECB'
    Returns: plaintext string
    """
    if isinstance(key, str):
        key = hashlib.sha256(key.encode()).digest()
    elif key is None:
        raise ValueError('Key is required for decryption')

    try:
        data = base64.b64decode(ciphertext)
    except:
        return ciphertext  # Return as-is if not base64

    alg_upper = algorithm.upper()
    if 'AES' in alg_upper:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.backends import default_backend

        if 'ECB' in alg_upper:
            iv_bytes = b''
            ciphertext_bytes = data
            cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
        else:
            iv_bytes = data[:16]
            ciphertext_bytes = data[16:]
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv_bytes), backend=default_backend())

        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext_bytes) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return (unpadder.update(padded_data) + unpadder.finalize()).decode('utf-8')
    else:
        raise ValueError(f'Unsupported algorithm: {algorithm}')

def sign(data, secret, algorithm='HMAC-SHA256'):
    """
    Generate signature for data.
    algorithm: 'HMAC-SHA256', 'HMAC-SHA1', 'HMAC-MD5', 'SHA256', 'SHA1', 'MD5'
    Returns: hex digest
    """
    data = str(data)
    secret = str(secret)

    alg_upper = algorithm.upper()
    if 'HMAC' in alg_upper:
        hash_algo = alg_upper.split('-')[1]
        if hash_algo == 'SHA256':
            h = _hmac.new(secret.encode(), data.encode(), hashlib.sha256)
        elif hash_algo == 'SHA1':
            h = _hmac.new(secret.encode(), data.encode(), hashlib.sha1)
        elif hash_algo == 'MD5':
            h = _hmac.new(secret.encode(), data.encode(), hashlib.md5)
        else:
            h = _hmac.new(secret.encode(), data.encode(), hashlib.sha256)
        return h.hexdigest()
    elif alg_upper == 'SHA256':
        return hashlib.sha256((data + secret).encode()).hexdigest()
    elif alg_upper == 'SHA1':
        return hashlib.sha1((data + secret).encode()).hexdigest()
    elif alg_upper == 'MD5':
        return hashlib.md5((data + secret).encode()).hexdigest()
    else:
        return hashlib.sha256((data + secret).encode()).hexdigest()

def hash(data, algorithm='SHA256'):
    """
    Hash data.
    algorithm: 'SHA256', 'SHA1', 'MD5'
    Returns: hex digest
    """
    data = str(data)
    alg_upper = algorithm.upper()
    if alg_upper == 'SHA256':
        return hashlib.sha256(data.encode()).hexdigest()
    elif alg_upper == 'SHA1':
        return hashlib.sha1(data.encode()).hexdigest()
    elif alg_upper == 'MD5':
        return hashlib.md5(data.encode()).hexdigest()
    else:
        return hashlib.sha256(data.encode()).hexdigest()

# Context helpers
def set_ctx(key, value):
    return _context.set(key, value)

def get_ctx(key, default=None):
    return _context.get(key, default)

def ctx():
    return _context.ctx()

# Console
def log(*args):
    output = ' '.join(str(x) for x in args)
    print(f'[executeWorkflow] {output}', file=sys.stderr)
    return output

def print_out(*args):
    return ' '.join(str(x) for x in args)

# File helpers preserve requested paths within the workspace/task storage roots.
# This is a helper contract, not an operating-system sandbox: Python still has
# full stdlib access. An explicit taskRoot is bound to this invocation only.
_active_task_root = None


def _path_text(path):
    try:
        p = os.fspath(path)
    except TypeError as exc:
        raise ValueError('File path must be a nonempty string or path object') from exc
    if not isinstance(p, str) or not p or '\x00' in p:
        raise ValueError('File path must be a nonempty string without NUL')
    if os.name == 'nt':
        import ntpath
        if p.replace('/', '\\').startswith(('\\\\?\\', '\\\\.\\')):
            raise ValueError('Windows device/extended paths are not supported by file helpers')
        drive, tail = ntpath.splitdrive(p)
        if drive.startswith(('\\\\', '//')):
            if len(drive.strip('\\/').replace('/', '\\').split('\\')) != 2:
                raise ValueError('Use a fully qualified UNC share path')
        elif drive and not tail.startswith(('\\', '/')):
            raise ValueError('Use a fully qualified drive file path')
        if not drive and tail.startswith(('\\', '/')):
            raise ValueError('Rooted Windows paths require an explicit drive or UNC share')
        if ':' in tail:
            raise ValueError('Alternate data streams are not supported by file helpers')
        for part in tail.replace('/', '\\').split('\\'):
            if part and part not in ('.', '..') and part.rstrip(' .') != part:
                raise ValueError('Windows path components cannot end in a space or dot')
    else:
        import ntpath
        if ntpath.splitdrive(p)[0] or p.startswith('\\'):
            raise ValueError('Windows file paths require a Windows runtime')
    return p


def _is_absolute_file_path(path):
    # Python 3.10 does not classify a bare UNC share root as absolute.
    return os.path.isabs(path) or (os.name == 'nt' and path.startswith(('\\\\', '//')))


def _bind_file_task_root(context):
    global _active_task_root
    _active_task_root = None
    native_root = os.environ.get('LANSU_APITEST_TASK_ROOT') if os.environ.get('LANSU_APITEST_EMBEDDED') == '1' else None
    if native_root:
        native_root = os.path.normcase(os.path.realpath(native_root))
        if context is not None and not isinstance(context, dict):
            raise ValueError('Workflow context must be an object')
        if context and 'taskRoot' in context and os.path.normcase(os.path.realpath(_path_text(context['taskRoot']))) != native_root:
            raise ValueError('context.taskRoot cannot override the LANSU execution scope')
        _active_task_root = native_root
        return
    if context is None:
        return
    if not isinstance(context, dict):
        raise ValueError('Workflow context must be an object')
    if 'taskRoot' not in context:
        return
    root = _path_text(context['taskRoot'])
    if not _is_absolute_file_path(root):
        raise ValueError('context.taskRoot must be an absolute task directory')
    _active_task_root = os.path.normpath(root)


def _path_is_within(path, root):
    try:
        lexical_path, lexical_root = os.path.normcase(path), os.path.normcase(root)
        if os.path.commonpath([lexical_path, lexical_root]) != lexical_root:
            return False
        resolved_path = os.path.normcase(os.path.realpath(path))
        resolved_root = os.path.normcase(os.path.realpath(root))
        return os.path.commonpath([resolved_path, resolved_root]) == resolved_root
    except (ValueError, OSError):
        return False


def _resolve_safe_path(path):
    """Preserve absolute paths; reject escapes instead of rewriting filenames."""
    p = _path_text(path)
    workspace = os.path.normpath(os.path.abspath(_WORKSPACE_DIR))
    if not _is_absolute_file_path(p):
        # Historical relative spelling remains compatible with work-space/x.
        if p.startswith(('work-space/', 'work-space\\')):
            p = p[len('work-space/'):] or '.'
        safe = os.path.normpath(os.path.join(workspace, p))
        if not _path_is_within(safe, workspace):
            raise ValueError('Relative file path escapes work-space')
        return safe

    safe = os.path.normpath(p)
    roots = [workspace]
    profile = os.environ.get('USERPROFILE')
    if profile and _is_absolute_file_path(profile) and os.environ.get('LANSU_APITEST_EMBEDDED') != '1':
        roots.append(os.path.normpath(os.path.join(profile, 'Desktop')))
    if _active_task_root:
        roots.append(_active_task_root)
    # No UNC connection is attempted unless the current invocation explicitly
    # provides a matching task root; UNC names are never changed to local names.
    if os.name == 'nt' and safe.startswith(('\\\\', '//')):
        roots = [_active_task_root] if _active_task_root else []
    if not any(_path_is_within(safe, root) for root in roots):
        raise ValueError('Absolute file path is outside work-space, USERPROFILE/Desktop and context.taskRoot; supply the explicit task directory as context.taskRoot')
    return safe


def write_file(path, content):
    safe_path = _resolve_safe_path(path)
    os.makedirs(os.path.dirname(safe_path), exist_ok=True)
    content_str = _json.dumps(content, ensure_ascii=False, indent=2) if isinstance(content, (dict, list)) else str(content)
    with open(safe_path, 'w', encoding='utf-8') as f:
        f.write(content_str)
    return {'path': safe_path, 'size': len(content_str)}


def append_file(path, content):
    safe_path = _resolve_safe_path(path)
    os.makedirs(os.path.dirname(safe_path), exist_ok=True)
    content_str = _json.dumps(content, ensure_ascii=False, indent=2) if isinstance(content, (dict, list)) else str(content)
    with open(safe_path, 'a', encoding='utf-8') as f:
        f.write(content_str)
    return {'path': safe_path, 'size': len(content_str)}


def read_file(path):
    safe_path = _resolve_safe_path(path)
    if not os.path.exists(safe_path):
        return None
    with open(safe_path, 'r', encoding='utf-8') as f:
        return f.read()


def file_exists(path):
    return os.path.exists(_resolve_safe_path(path))


def list_dir(path):
    safe_path = _resolve_safe_path(path)
    if not os.path.exists(safe_path):
        return []
    return os.listdir(safe_path)

# ========== Session Management Functions ==========

_session_manager_class = None

def _get_session_manager(target: str):
    """Load this server's own module, including when imported by absolute path."""
    global _session_manager_class
    if _session_manager_class is None:
        import importlib.util
        module_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'session_manager.py')
        spec = importlib.util.spec_from_file_location('_apitest_session_manager', module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _session_manager_class = module.SessionManager
    return _session_manager_class(target)

def save_session(target: str, data: dict) -> dict:
    """Patch session fields; successful writes return metadata without secrets."""
    return _get_session_manager(target).save_session(data)

def load_session(target: str) -> dict:
    """Load session state"""
    return _get_session_manager(target).load_session()

def set_session_cookies(target: str, cookies: dict):
    """Set session cookies"""
    return _get_session_manager(target).save_cookies(cookies)

def get_session_cookies(target: str) -> dict:
    """Get session cookies"""
    return _get_session_manager(target).load_cookies()

def set_session_tokens(target: str, tokens: dict):
    """Set session tokens"""
    return _get_session_manager(target).save_tokens(tokens)

def get_session_tokens(target: str) -> dict:
    """Get session tokens"""
    return _get_session_manager(target).load_tokens()

def build_auth_headers(target: str, extra: dict = None) -> dict:
    """Build request headers with Cookie and Authorization"""
    return _get_session_manager(target).build_headers(extra)

def get_session_status(target: str) -> dict:
    """Get credential-free local status; server acceptance is not checked."""
    return _get_session_manager(target).get_status()

def is_session_valid(target: str, max_age_ms: int = 3600000) -> bool:
    """Check local age/presence only; does not prove server acceptance."""
    return _get_session_manager(target).is_session_valid(max_age_ms)


async def auth_request(profile_id, url, method='GET', headers=None, body=None, *, effect='query', basis='', test_object='', recovery=''):
    """Use the task-owned Go identity broker; never returns Cookie/Token/password.
    No automatic replay. Explicit task/profile scope and verified identity required.
    """
    import subprocess
    executable = os.environ.get('LANSU_APITEST_HOST')
    task = os.environ.get('LANSU_APITEST_TASK_ID')
    if os.environ.get('LANSU_APITEST_EMBEDDED') != '1' or not executable or not task:
        raise ValueError('authRequest requires an owned LANSU task')
    payload = {'profile_id': profile_id, 'url': url, 'method': method,
               'headers': headers or {}, 'body': body, 'effect': effect,
               'basis': basis, 'test_object': test_object, 'recovery': recovery}
    flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
    def run():
        try:
            result = subprocess.run([executable, '-auth-request', '-data='+os.environ['LANSU_APITEST_DATA_DIR']],
                                    input=json.dumps(payload, ensure_ascii=False), text=True,
                                    encoding='utf-8', stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=25000/1000, creationflags=flags, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return {'success': False, 'auth_status': 'unknown', 'outcome': 'unknown',
                    'error': 'Identity request did not complete; do not automatically replay.'}
        if result.returncode:
            return {'success': False, 'auth_status': 'requires_verification_or_review',
                    'outcome': 'unknown', 'error': 'Identity broker refused or could not complete the request. Check auth_list_identities/auth_verify_identity; no replay.'}
        try:
            return json.loads(result.stdout)
        except (ValueError, TypeError):
            return {'success': False, 'outcome': 'unknown', 'error': 'Invalid identity broker response; no replay.'}
    return await asyncio.to_thread(run)

# ========== Main Execution ==========

async def execute_code(code: str, context=None) -> dict:
    """Execute Python code and return result"""
    # Build globals for user code
    user_globals = {
        # HTTP
        'http': http,
        'authRequest': auth_request,

        # Utils
        'sleep': sleep,
        'delay': delay,
        'random': random_int,
        'uuid': random_uuid,
        'now': now_timestamp,
        'timestamp': now_iso,

        # Crypto
        'md5': md5,
        'sha256': sha256,
        'sha1': sha1,
        'hmac': hmac_sha256,

        # Encryption (for encrypted site pentest)
        'encrypt': encrypt,
        'decrypt': decrypt,
        'sign': sign,
        'hash': hash,

        # Session Management (for pentest with encrypted sites)
        'saveSession': save_session,
        'loadSession': load_session,
        'setCookies': set_session_cookies,
        'getCookies': get_session_cookies,
        'setTokens': set_session_tokens,
        'getTokens': get_session_tokens,
        'buildHeaders': build_auth_headers,
        'buildAuthHeaders': build_auth_headers,
        'sessionStatus': get_session_status,
        'getSessionStatus': get_session_status,
        'isSessionValid': is_session_valid,

        # Encoding
        'base64Encode': base64_encode,
        'base64Decode': base64_decode,

        # JSON
        'json': json_parse,
        'jsonStringify': json_stringify,

        # String
        'upper': upper,
        'lower': lower,
        'trim': trim,
        'includes': includes,
        'replace': replace,
        'split': split,
        'join': join,
        'template': template,

        # Array
        'chunk': chunk,
        'sum': sum_arr,
        'avg': avg_arr,
        'unique': unique_arr,

        # Context
        'set': set_ctx,
        'get': get_ctx,
        'ctx': ctx,

        # Console
        'log': log,
        'print': print_out,

        # File
        'writeFile': write_file,
        'appendFile': append_file,
        'readFile': read_file,
        'exists': file_exists,
        'ls': list_dir,

        # Python builtins
        'True': True,
        'False': False,
        'None': None,
        'int': int,
        'str': str,
        'float': float,
        'bool': bool,
        'list': list,
        'dict': dict,
        'tuple': tuple,
        'set_builtin': set,
        'len': len,
        'range': range,
        'enumerate': enumerate,
        'zip': zip,
        'sorted': sorted,
        'reversed': reversed,
        'isinstance': isinstance,
        'hasattr': hasattr,
        'getattr': getattr,
        'setattr': setattr,
        'open': open,
        'Exception': Exception,
    }

    try:
        _bind_file_task_root(context)
        if not isinstance(code, str):
            raise ValueError('code must be a string')
        if context is not None:
            if not isinstance(context, dict):
                raise ValueError('context must be an object')
            # Apply a request's inputs in the same serial kernel operation as
            # its code. An omitted/empty context preserves earlier variables.
            _context.data.update(context)
        # Execute async code or regular code
        if 'await' in code:
            # Full async execution (indent every line into the wrapper, not just the first)
            indented_code = '\n'.join('    ' + line for line in code.split('\n'))
            async_code = f'async def _user_main():\n{indented_code}\n'
            async_globals = {**user_globals}
            exec(async_code, async_globals)
            result = await async_globals['_user_main']()
        else:
            # Regular execution - wrap in function to support return statements
            # Indent each line of user code to place it inside the wrapper function
            indented_code = '\n'.join('    ' + line for line in code.split('\n'))
            wrapped = f'''
def _wrapper():
{indented_code}
_result = _wrapper()
'''
            exec_globals = {**user_globals}
            exec(wrapped, exec_globals)
            result = exec_globals.get('_result')

        return {
            'success': True,
            'result': _serialize(result),
            'context': _serialize(_context.ctx())
        }
    except SyntaxError as e:
        return {
            'success': False,
            'error': str(e),
            'type': 'SyntaxError',
            'line': e.lineno,
            'offset': e.offset
        }
    except Exception as e:
        import traceback
        tb = traceback.format_exc()
        lines = tb.strip().split('\n')
        return {
            'success': False,
            'error': str(e),
            'type': type(e).__name__,
            'stack': '\n'.join(lines[-5:])
        }

async def main():
    """Persistent kernel: read one JSON request per line from stdin, execute it,
    and write one JSON result line to stdout. Loops until stdin closes (EOF), so a
    single process serves many executeWorkflow calls and keeps context across them."""
    loop = asyncio.get_event_loop()
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line:
            break  # stdin closed -> exit cleanly
        line = line.strip()
        if not line:
            continue
        data = None
        try:
            data = _json.loads(line)
            code = data.get('code', '')
            # Third-party libraries may print during imports or HTTP helpers.
            # Their stdout must never become a result or consume another
            # request's response slot.
            with redirect_stdout(sys.stderr):
                result = await execute_code(code, data.get('context'))
            if 'requestId' in data:
                result = {'requestId': data['requestId'], 'output': result}
            output = _json.dumps(result, ensure_ascii=False, allow_nan=False)
        except Exception as e:
            result = {'success': False, 'error': str(e), 'type': 'RuntimeError'}
            if isinstance(data, dict) and 'requestId' in data:
                result = {'requestId': data['requestId'], 'output': result}
            output = _json.dumps(result, ensure_ascii=False, allow_nan=False)
        sys.stdout.write(output + '\n')
        sys.stdout.flush()

if __name__ == '__main__':
    asyncio.run(main())
