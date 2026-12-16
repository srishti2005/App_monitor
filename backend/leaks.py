"""Replay allocator events into per-process leak signals. Heuristics, not proof."""
import json
from datetime import datetime, timezone

def analyze(conn, min_age_s=60, repeat=10):
    procs, stops = {}, {}
    now = datetime.now(timezone.utc)
    for r in conn.execute("SELECT * FROM events WHERE source='allocator' OR event='PROCESS_STOP' ORDER BY id"):
        pid, ev = r['pid'], r['event']
        if pid is None: continue
        if ev == 'PROCESS_STOP':
            stops[pid] = r['id']; continue
        x = (json.loads(r['payload']).get('extra') or {})
        aid = x.get('allocation_id')
        if not aid or x.get('status', 'ok') != 'ok': continue
        if ev == 'ALLOC' and aid == 1: procs.pop(pid, None)  # PID reused / app restarted
        p = procs.setdefault(pid, {'live': {}, 'allocs': 0, 'frees': 0, 'bytes': 0, 'timeline': [], 'last_id': 0})
        old = p['live'].get(aid)
        if ev == 'ALLOC':
            p['allocs'] += 1
            p['live'][aid] = {'bytes': x.get('bytes', 0), 'tag': x.get('tag'), 'at': r['received_at']}
        elif ev == 'REALLOC' and old:
            old.update(bytes=x.get('bytes', 0), tag=x.get('tag'))
        elif ev == 'FREE' and old:
            p['frees'] += 1; del p['live'][aid]
        else: continue
        p['last_id'] = r['id']
        p['bytes'] = sum(a['bytes'] for a in p['live'].values())
        p['timeline'] = (p['timeline'] + [{'at': r['received_at'], 'bytes': p['bytes']}])[-60:]

    out = []
    for pid, p in procs.items():
        exited = stops.get(pid, 0) > p['last_id']
        tags = {}
        for a in p['live'].values():
            t = tags.setdefault(a['tag'], {'tag': a['tag'], 'count': 0, 'bytes': 0, 'oldest_s': 0})
            t['count'] += 1; t['bytes'] += a['bytes']
            age = (now - datetime.fromisoformat(a['at'])).total_seconds()
            t['oldest_s'] = max(t['oldest_s'], int(age))
        for t in tags.values():
            # Prefix a tag with "longlived:" to mark an intentional allocation.
            if str(t['tag']).startswith('longlived:'): t['class'] = 'INTENTIONAL'
            elif exited: t['class'] = 'UNFREED_AT_EXIT'
            elif t['count'] >= repeat: t['class'] = 'SUSPECTED_LEAK'
            elif t['oldest_s'] >= min_age_s: t['class'] = 'LONG_LIVED'
            else: t['class'] = 'ACTIVE'
        found = {t['class'] for t in tags.values()}
        severity = 'high' if 'SUSPECTED_LEAK' in found else 'medium' if 'UNFREED_AT_EXIT' in found else 'low' if 'LONG_LIVED' in found else 'none'
        out.append({'pid': pid, 'exited': exited, 'severity': severity, 'allocations': p['allocs'], 'frees': p['frees'],
                    'outstanding_count': len(p['live']), 'outstanding_bytes': p['bytes'],
                    'by_tag': sorted(tags.values(), key=lambda t: -t['bytes'])[:20], 'timeline': p['timeline']})
    return sorted(out, key=lambda p: -p['outstanding_bytes'])
