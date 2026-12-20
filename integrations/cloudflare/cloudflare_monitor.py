#!/usr/bin/env python3
"""Cloudflare GET-only telemetry. Never exports API responses, IDs or credentials."""
import datetime as dt
import grp
import ipaddress
import json
import os
import pathlib
import re
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request

ACCOUNT = '4bf1fb24575ba7faea86c068e42b2f6d'
BASE = 'https://api.cloudflare.com/client/v4'
CONFIG = pathlib.Path('/etc/fleet-cloudflare/access')
SECTIONS = ('zones', 'dns_records', 'tunnels', 'warp_devices', 'device_profiles',
            'managed_networks', 'default_split_excludes', 'gateway_rules')
PRIVATE = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12',
                                           '192.168.0.0/16', 'fc00::/7', 'fe80::/10')))
DESTINATIONS = ((pathlib.Path('/var/lib/fleet-ai-telemetry/cloudflare.json'), 'fleet-telemetry'),
                (pathlib.Path('/var/lib/fleet-cloudflare/cloudflare.json'), 'collabmcp'))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class APIError(Exception):
    pass


class Client:
    def __init__(self, token):
        self.token = token
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def get(self, path, params=None):
        # Callers select documented read endpoints; no arbitrary URL, mutation or redirect.
        url = BASE + path + ('?' + urllib.parse.urlencode(params) if params else '')
        req = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + self.token,
            'Accept': 'application/json', 'User-Agent': 'FleetCloudflareMonitor/1'}, method='GET')
        with self.opener.open(req, timeout=8) as response:
            raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise APIError('response limit')
        d = json.loads(raw)
        if not isinstance(d, dict) or d.get('success') is not True or not isinstance(d.get('result'), list):
            raise APIError('unavailable')
        if any(not isinstance(row, dict) for row in d['result']):
            raise APIError('invalid rows')
        return d

    def list(self, path, params=None, paging='auto'):
        query = dict(params or {})
        if paging == 'offset':
            query.update(page=1, per_page=50)
        rows = []
        seen = set()
        for _ in range(20):
            d = self.get(path, query)
            rows.extend(d['result'])
            if len(rows) > 5000:
                raise APIError('item limit')
            info = d.get('result_info') or {}
            if not isinstance(info, dict):
                raise APIError('invalid pagination')
            cursor = info.get('cursor')
            if cursor:
                if not isinstance(cursor, str) or cursor in seen or len(cursor) > 4096:
                    raise APIError('invalid cursor')
                seen.add(cursor)
                query.pop('page', None)
                query['cursor'] = cursor
                continue
            total = info.get('total_count')
            if type(total) is int and total > len(rows):
                page = info.get('page')
                if type(page) is not int or page < 1 or not d['result']:
                    raise APIError('incomplete page')
                query['page'] = page + 1
                continue
            pages = info.get('total_pages')
            page = info.get('page')
            if type(pages) is int and type(page) is int and page < pages:
                query['page'] = page + 1
                continue
            return rows
        raise APIError('page limit')


def row(name, state, count=None, attention=None):
    return {'name': name, 'state': state, 'count': count, 'attention': attention}


def private_exclusion(item):
    a = item.get('address')
    if not isinstance(a, str):
        return False
    try:
        n = ipaddress.ip_network(a, strict=False)
    except ValueError:
        return False
    return any(n.version == p.version and n.overlaps(p) for p in PRIVATE)


def snapshot(client=None):
    result = {'schema_version': 1, 'generated_at': dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),
              'sections': []}
    out = result['sections']
    if client is None:
        out.extend(row(k, 'not_configured') for k in SECTIONS)
        return result
    prefix = '/accounts/' + ACCOUNT
    def fetch(name, fn, attention=None):
        try:
            items = fn()
            value = attention(items) if attention else None
            if len(items) > 5000:
                raise APIError('item limit')
            out.append(row(name, 'ok', len(items), value))
            return items
        except Exception:
            # Error text and payloads can contain sensitive data: never publish or log them.
            out.append(row(name, 'unavailable'))
            return None
    zones = fetch('zones', lambda: client.list('/zones', {'account.id': ACCOUNT}, 'offset'))
    def dns():
        if zones is None or len(zones) > 25:
            raise APIError('zone inventory unavailable or limit')
        records = []
        for zone in zones:
            zid = zone.get('id')
            if not isinstance(zid, str) or not re.fullmatch('[0-9a-f]{32}', zid):
                raise APIError('invalid zone')
            records.extend(client.list('/zones/' + zid + '/dns_records', paging='offset'))
        return records
    fetch('dns_records', dns)
    def tunnel_attention(items):
        statuses = [i.get('status') for i in items]
        if any(s not in ('healthy', 'degraded', 'down', 'inactive') for s in statuses):
            raise APIError('unknown tunnel status')
        return sum(s != 'healthy' for s in statuses)
    fetch('tunnels', lambda: client.list(prefix + '/cfd_tunnel', {'is_deleted':'false'}, 'offset'), tunnel_attention)
    fetch('warp_devices', lambda: client.list(prefix + '/devices/physical-devices', {'active_registrations':'include'}))
    fetch('device_profiles', lambda: client.list(prefix + '/devices/policies'))
    fetch('managed_networks', lambda: client.list(prefix + '/devices/networks'))
    fetch('default_split_excludes', lambda: client.list(prefix + '/devices/policy/exclude'),
          lambda items: sum(private_exclusion(i) for i in items))
    fetch('gateway_rules', lambda: client.list(prefix + '/gateway/rules'))
    return result


def credential():
    try:
        fd = os.open(CONFIG, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'r') as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 512:
                return None
            value = f.read().strip()
        return value if re.fullmatch(r'[A-Za-z0-9_-]{20,256}', value) else None
    except OSError:
        return None


def publish(path, group, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.cloudflare-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, separators=(',', ':'))
            f.flush(); os.fsync(f.fileno())
        os.chown(tmp, 0, grp.getgrnam(group).gr_gid)
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main():
    token = credential()
    data = snapshot(Client(token) if token else None)
    for file, group in DESTINATIONS:
        publish(file, group, data)
    print('Cloudflare read-only summary published (' + ('configured' if token else 'awaiting credential') + ')')


if __name__ == '__main__':
    main()
