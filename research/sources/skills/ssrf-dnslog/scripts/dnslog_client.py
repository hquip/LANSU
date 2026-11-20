"""Scoped DNSLog reads, explicit redirect-link creation and offline markers."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_RESPONSE = 1024 * 1024
CONFIG_FILE = Path(__file__).resolve().parents[1] / '.env'
PRIVATE_FIELDS = {'api_key', 'apikey', 'x-api-key', 'authorization', 'token',
                  'access_token', 'refresh_token', 'password', 'cookie', 'set-cookie'}


class ClientError(Exception):
    def __init__(self, code, status=None):
        self.code, self.status = code, status
        super().__init__(code)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def configuration(filename=CONFIG_FILE, environ=None):
    values = {'DNSLOG_BASE_URL': 'https://codexmercury.com',
              'DNSLOG_PROFILE_URL': 'https://codexmercury.com/profile', 'DNSLOG_API_KEY': ''}
    if Path(filename).exists():
        for line in Path(filename).read_text(encoding='utf-8-sig').splitlines():
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            name, separator, value = line.partition('=')
            if separator and name.strip() in values:
                values[name.strip()] = value.strip()
    env = os.environ if environ is None else environ
    values.update({key: env[key] for key in values if key in env})
    return values


def domain(value):
    value = value.lower().removesuffix('.')
    if (len(value) > 253 or '.' not in value or
            any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                for label in value.split('.'))):
        raise ClientError('subdomain_invalid')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ClientError('subdomain_must_be_a_dns_name')
    if value.endswith(('.localhost', '.local', '.internal', '.invalid', '.test')):
        raise ClientError('subdomain_not_public')
    return value


def query_subdomain(value, *, label_only=False):
    if not isinstance(value, str):
        raise ClientError('subdomain_invalid')
    if re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', value):
        return value.lower()
    if label_only:
        raise ClientError('check_requires_allocated_subdomain_label')
    return domain(value)


def http_target(value):
    if (not isinstance(value, str) or not value or len(value.encode('utf-8')) > 8192
            or re.search(r'[\s\\\x00-\x1f\x7f]', value) or re.search(r'%(?![a-fA-F0-9]{2})', value)):
        raise ClientError('redirect_target_invalid')
    try:
        parsed = urllib.parse.urlsplit(value)
        if (parsed.scheme.lower() not in {'http', 'https'} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None):
            raise ValueError()
        _ = parsed.port
    except ValueError:
        raise ClientError('redirect_target_invalid') from None
    return value


def redirect_check_parameters(value):
    """Accept only the documented relative read route, never an external URL."""
    if not isinstance(value, str) or len(value) > 8192 or re.search(r'[\s\\\x00-\x1f\x7f]', value):
        raise ClientError('redirect_check_path_invalid')
    try:
        parsed = urllib.parse.urlsplit(value)
        if (parsed.scheme or parsed.netloc or parsed.fragment or parsed.path != '/api/v1/dnslog/check'):
            raise ValueError()
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=4)
        params = dict(pairs)
        if (len(params) != len(pairs) or 'subdomain' not in params
                or set(params) - {'subdomain', 'protocol', 'since', 'limit'}):
            raise ValueError()
        name = query_subdomain(params['subdomain'], label_only=True)
        protocol = params.get('protocol', 'http')
        since, limit = int(params.get('since', '300')), int(params.get('limit', '20'))
        if protocol not in {'dns', 'http', 'all'} or since < 0 or not 1 <= limit <= 100:
            raise ValueError()
        return {'subdomain': name, 'protocol': protocol, 'since': since, 'limit': limit}
    except (ValueError, ClientError):
        raise ClientError('redirect_check_path_invalid') from None


def scrub(value, key):
    if isinstance(value, dict):
        header_name = value.get('name')
        private_header = isinstance(header_name, str) and header_name.lower() in PRIVATE_FIELDS
        return {scrub(name, key): '[REDACTED]' if name.lower() in PRIVATE_FIELDS or (private_header and name.lower() == 'value') else scrub(item, key)
                for name, item in value.items()}
    if isinstance(value, list):
        return [scrub(item, key) for item in value]
    if isinstance(value, str):
        safe = value.replace(key, '[REDACTED]') if key else value
        return re.sub(r'(?im)^(Authorization|Cookie|Set-Cookie|X-API-Key):[^\r\n]*', r'\1: [REDACTED]', safe)
    return value


def probe(base_domain, case_id, scheme='http'):
    base = domain(base_domain)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', case_id) or scheme not in {'http', 'https'}:
        raise ClientError('probe_arguments_invalid')
    marker = 'p-' + case_id.lower().replace('_', '-') + '-' + secrets.token_hex(6)
    name = domain(marker + '.' + base)
    return {'mode': 'offline-marker', 'subdomain': name,
            'url': f'{scheme}://{name}/probe/{marker}',
            'created_at': datetime.now(timezone.utc).isoformat(),
            'network_requests_sent': 0, 'allocation_verified': False,
            'note': 'Confirm that this assigned domain supports nested labels before target use.'}


class Client:
    def __init__(self, values, *, opener=None, allow_loopback_http=False):
        self.key = values.get('DNSLOG_API_KEY', '')
        self.base = values['DNSLOG_BASE_URL'].rstrip('/')
        parsed = urllib.parse.urlsplit(self.base)
        loopback = parsed.hostname in {'127.0.0.1', '::1'}
        if (parsed.scheme != 'https' and not (allow_loopback_http and loopback and parsed.scheme == 'http')
                or not parsed.hostname or parsed.username or parsed.password
                or parsed.path or parsed.query or parsed.fragment):
            raise ClientError('api_base_must_be_https_origin')
        self.opener = opener or urllib.request.build_opener(NoRedirect())

    def get(self, operation, **params):
        routes = {'subdomain': '/api/v1/dnslog/subdomain', 'summary': '/api/v1/summary',
                  'check': '/api/v1/dnslog/check', 'dns-logs': '/api/v1/dnslog/logs',
                  'redirect-spec': '/api/v1/redirect/spec'}
        if operation not in routes:
            raise ClientError('operation_not_supported')
        if operation in {'check', 'dns-logs'}:
            params['subdomain'] = query_subdomain(params.get('subdomain', ''), label_only=operation == 'check')
        if operation == 'check':
            if (params.get('protocol') not in {'dns', 'http', 'all'}
                    or type(params.get('since')) is not int or params['since'] < 0
                    or type(params.get('limit')) is not int or not 1 <= params['limit'] <= 100):
                raise ClientError('check_arguments_invalid')
        if operation == 'dns-logs':
            if (type(params.get('page')) is not int or params['page'] < 1
                    or type(params.get('page_size')) is not int or not 1 <= params['page_size'] <= 100):
                raise ClientError('pagination_arguments_invalid')
        allowed = {'subdomain': set(), 'summary': set(), 'redirect-spec': set(),
                   'check': {'subdomain', 'protocol', 'since', 'limit'},
                   'dns-logs': {'subdomain', 'page', 'page_size'}}[operation]
        if set(params) != allowed:
            raise ClientError('unexpected_api_arguments')
        url = routes[operation]
        if params:
            url += '?' + urllib.parse.urlencode(params)
        result = self._request(operation, url)
        if operation in {'check', 'dns-logs'}:
            # The API filters an allocation/window, not necessarily one case marker.
            # Keep the response intact and make that scope explicit to the caller.
            result['query_scope'] = dict(params)
            result['case_correlation'] = 'not_assessed'
        return result

    def redirect(self, url, hops=1, *, subdomain=None, domain_name=None):
        target = http_target(url)
        if type(hops) is not int or hops not in {1, 2, 3}:
            raise ClientError('redirect_hops_invalid')
        payload = {'url': target, 'hops': hops}
        if subdomain is not None:
            payload['subdomain'] = query_subdomain(subdomain, label_only=True)
        if domain_name is not None:
            payload['domain'] = domain(domain_name)
        result = self._request('redirect', '/api/v1/dnslog/redirect', payload)
        data = result['response']
        if not isinstance(data, dict) or not all(isinstance(data.get(name), str) and data[name]
                                               for name in ['redirect_url', 'subdomain', 'check_path']):
            raise ClientError('redirect_response_invalid')
        try:
            http_target(data['redirect_url'])
            check = redirect_check_parameters(data['check_path'])
            if check['subdomain'] != query_subdomain(data['subdomain'], label_only=True):
                raise ClientError('redirect_response_invalid')
        except ClientError:
            raise ClientError('redirect_response_invalid') from None
        if not isinstance(data.get('steps'), list) or len(data['steps']) != hops:
            raise ClientError('redirect_response_invalid')
        result.update({'mode': 'dnslog-redirect-create', 'callback_visited_by_client': False,
                       'allocation_effect': 'may_allocate_24_hour_subdomain', 'retry_automatically': False})
        return result

    def redirect_check(self, check_path):
        return self.get('check', **redirect_check_parameters(check_path))

    def _request(self, operation, route, payload=None):
        if not re.fullmatch(r'[A-Za-z0-9_-]{32,64}', self.key):
            raise ClientError('api_key_missing_or_invalid')
        headers = {'X-API-Key': self.key, 'Accept': 'application/json'}
        body = None
        if payload is not None:
            headers['Content-Type'] = 'application/json'
            body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        request = urllib.request.Request(self.base + route, data=body, headers=headers,
                                         method='POST' if body is not None else 'GET')
        started_at = datetime.now(timezone.utc).isoformat()
        try:
            with self.opener.open(request, timeout=10) as response:
                raw = response.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            raise ClientError('api_http_error', status) from None
        except (OSError, urllib.error.URLError, ValueError, http.client.HTTPException):
            raise ClientError('api_connection_failed') from None
        if len(raw) > MAX_RESPONSE:
            raise ClientError('api_response_too_large')
        try:
            data = json.loads(raw.decode('utf-8-sig'))
        except (ValueError, UnicodeError, RecursionError):
            raise ClientError('api_response_not_json') from None
        # Do not infer success or unwrap an undocumented provider envelope.
        return {'mode': 'dnslog-api-read', 'operation': operation,
                'response': scrub(data, self.key), 'verdict': 'not_assessed',
                'request_started_at': started_at,
                'request_completed_at': datetime.now(timezone.utc).isoformat(),
                'target_request_performed': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ['status', 'subdomain', 'summary', 'redirect-spec']:
        commands.add_parser(name)
    redirect = commands.add_parser('redirect')
    redirect.add_argument('--url', required=True)
    redirect.add_argument('--hops', type=int, choices=[1, 2, 3], default=1)
    redirect.add_argument('--subdomain')
    redirect.add_argument('--domain', dest='domain_name')
    redirect_check = commands.add_parser('redirect-check')
    redirect_check.add_argument('--check-path', required=True)
    make = commands.add_parser('probe')
    make.add_argument('--base-domain', required=True)
    make.add_argument('--case-id', required=True)
    make.add_argument('--scheme', choices=['http', 'https'], default='http')
    check = commands.add_parser('check')
    check.add_argument('--subdomain', required=True)
    check.add_argument('--protocol', choices=['dns', 'http', 'all'], default='all')
    check.add_argument('--since', type=int, default=300)
    check.add_argument('--limit', type=int, default=20)
    logs = commands.add_parser('dns-logs')
    logs.add_argument('--subdomain', required=True)
    logs.add_argument('--page', type=int, default=1)
    logs.add_argument('--page-size', type=int, default=20)
    args = parser.parse_args(argv)
    try:
        values = configuration()
        if args.command == 'status':
            result = {'mode': 'local-config', 'base_url': values['DNSLOG_BASE_URL'],
                      'profile_url': values['DNSLOG_PROFILE_URL'],
                      'api_key_configured': bool(values['DNSLOG_API_KEY']),
                      'api_connectivity': 'not_checked', 'network_requests_sent': 0}
        elif args.command == 'probe':
            result = probe(args.base_domain, args.case_id, args.scheme)
        elif args.command == 'redirect':
            result = Client(values).redirect(args.url, args.hops, subdomain=args.subdomain, domain_name=args.domain_name)
        elif args.command == 'redirect-check':
            result = Client(values).redirect_check(args.check_path)
        else:
            params = vars(args).copy()
            operation = params.pop('command')
            result = Client(values).get(operation, **params)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except ClientError as error:
        print(json.dumps({'status': 'error', 'code': error.code,
                          **({'http_status': error.status} if error.status is not None else {})}))
        return 1
    except (OSError, ValueError, RecursionError):
        print(json.dumps({'status': 'error', 'code': 'local_config_or_response_invalid'}))
        return 1


if __name__ == '__main__':
    sys.exit(main())
