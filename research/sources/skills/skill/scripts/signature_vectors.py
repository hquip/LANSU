"""Fixed-input examples, only for the explicitly described signing formats.

Do not select these formats for a target until its exact byte serialization is observed.
"""
import hashlib
import hmac
import json
import sys


def scalar(value):
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, str):
        return value
    if isinstance(value, int) and abs(value) <= 9007199254740991:
        return str(value)
    raise ValueError('example requires observed scalar or safe integer; implement target format separately')


def js_value(value):
    if isinstance(value, list):
        return ','.join('' if item is None else scalar(item) for item in value)
    return scalar(value)


def canonical(params):
    if not isinstance(params, dict) or any(not isinstance(k, str) or not k.isascii() for k in params):
        raise ValueError('example requires an object with ASCII keys')
    return '&'.join(f'{k}={js_value(params[k])}' for k in sorted(params))


def sign_request(params, secret_key):
    input_bytes = canonical(params).encode('utf-8')
    preimage = input_bytes + secret_key.encode('utf-8')
    # The shared vector must not print the secret as reversible hex.
    return {'input_hex': input_bytes.hex(), 'signature': hashlib.md5(preimage).hexdigest()}


def sign_hmac(body_text, app_secret, timestamp, nonce):
    if not all(isinstance(v, str) for v in (body_text, app_secret, timestamp, nonce)):
        raise ValueError('preserve exact observed body text, timestamp, nonce and secret strings')
    preimage = (timestamp + nonce + body_text).encode('utf-8')
    return {'body': body_text, 'timestamp': timestamp, 'nonce': nonce,
            'preimage_hex': preimage.hex(),
            'signature': hmac.new(app_secret.encode('utf-8'), preimage, hashlib.sha256).hexdigest()}


if __name__ == '__main__':
    vector = json.load(sys.stdin)
    if vector['mode'] == 'md5':
        result = sign_request(vector['params'], vector['secret'])
    else:
        result = sign_hmac(vector['body'], vector['secret'], vector['timestamp'], vector['nonce'])
    print(json.dumps(result, ensure_ascii=False))
