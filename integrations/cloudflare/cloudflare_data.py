"""Strict aggregate-only validation used by Fleet AI Defence's existing telemetry."""
import datetime as dt
SECTIONS = ('zones', 'dns_records', 'tunnels', 'warp_devices', 'device_profiles', 'managed_networks', 'default_split_excludes', 'gateway_rules')

def validate(d, now=None):
    if not isinstance(d, dict) or set(d) != {'schema_version','generated_at','sections'} or type(d['schema_version']) is not int or d['schema_version'] != 1:
        raise ValueError('invalid cloudflare feed')
    stamp=dt.datetime.fromisoformat(d['generated_at'])
    if stamp.utcoffset()!=dt.timedelta(0):raise ValueError('invalid timestamp')
    age=((now or dt.datetime.now(dt.timezone.utc))-stamp).total_seconds()
    if not -120<=age<=2700:raise ValueError('stale or future feed')
    rows=d['sections']
    if not isinstance(rows,list) or len(rows)!=len(SECTIONS):raise ValueError('invalid sections')
    for name,r in zip(SECTIONS,rows):
        if not isinstance(r,dict) or set(r)!={'name','state','count','attention'} or r['name']!=name: raise ValueError('invalid row')
        count,attention=r['count'],r['attention']
        if r['state']=='ok':
            if type(count) is not int or not 0<=count<=5000:raise ValueError('invalid count')
            if name in ('tunnels','default_split_excludes'):
                if type(attention) is not int or not 0<=attention<=count:raise ValueError('invalid attention')
            elif attention is not None:raise ValueError('unexpected attention')
        elif r['state'] in ('not_configured','unavailable'):
            if count is not None or attention is not None:raise ValueError('unexpected count')
        else:raise ValueError('invalid state')
    return d

def view(d):
    try:d=validate(d)
    except (ValueError,TypeError,KeyError,AttributeError):return 'Unavailable or stale',[]
    states=[r['state'] for r in d['sections']]
    status='Current' if all(s=='ok' for s in states) else 'Awaiting credential' if all(s=='not_configured' for s in states) else 'Partial / unavailable'
    return status,d['sections']

def panel(w,c):
    import json
    from pathlib import Path
    raw=c.execute("SELECT data FROM hosts WHERE name='2e0lxy'").fetchone()
    try:d=json.loads(raw[0]).get('cloudflare',{}) if raw else {}
    except (TypeError,ValueError):d={}
    state,rows=view(d)
    labels={'zones':'Zones','dns_records':'DNS records','tunnels':'Cloudflare Tunnels','warp_devices':'Registered WARP devices','device_profiles':'Custom device profiles','managed_networks':'Managed networks','default_split_excludes':'Default split-tunnel exclusions','gateway_rules':'Gateway rules'}
    table=[]
    for r in rows:
        extra='—'
        if r['name']=='tunnels' and r['attention'] is not None:extra=str(r['attention'])+' not healthy'
        if r['name']=='default_split_excludes' and r['attention'] is not None:extra=str(r['attention'])+' overlap local ranges'
        table.append([w.esc(labels[r['name']]),w.esc(r['state'].replace('_',' ')),w.esc(r['count'] if r['count'] is not None else '—'),w.esc(extra)])
    body='<p class="sub">Read-only account observations; no network routing changes, automatic enforcement or credential access by agents. Counts do not prove protection or phone isolation. Home and weather station connectivity are untouched.</p>'+w.rawkv([('Feed status',state),('Collected',d.get('generated_at','—') if rows else '—')])+w.tab(['Area','API state','Count','Notes'],table,'No current Cloudflare summary.')
    return w.panel('Cloudflare One',body)
