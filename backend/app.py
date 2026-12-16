import json, os, sqlite3
from datetime import datetime, timezone, timedelta
from typing import Any
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from leaks import analyze
DB=os.getenv('DATABASE_PATH','/data/monitor.db'); OLLAMA=os.getenv('OLLAMA_URL','http://ollama:11434'); MODEL=os.getenv('OLLAMA_MODEL','qwen2.5:3b')
app=FastAPI(title='AI App Monitor API',version='0.1.0')
app.add_middleware(CORSMiddleware, allow_origins=['http://localhost:5173'], allow_credentials=False, allow_methods=['*'], allow_headers=['*'])
def db():
 os.makedirs(os.path.dirname(DB) or '.',exist_ok=True); c=sqlite3.connect(DB);c.row_factory=sqlite3.Row;return c
def init():
 with db() as c:
  c.execute("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,received_at TEXT,source TEXT,event TEXT,pid INTEGER,name TEXT,timestamp_ms INTEGER,working_set_bytes INTEGER,private_bytes INTEGER,cpu_percent REAL,payload TEXT)");c.execute('CREATE INDEX IF NOT EXISTS ix_pid ON events(pid)');c.execute('CREATE INDEX IF NOT EXISTS ix_received ON events(received_at)')
@app.on_event('startup')
def startup(): init()
class Event(BaseModel):
    source: str = 'unknown'
    event: str
    pid: int | None = None
    name: str | None = None
    timestamp_ms: int | None = None
    working_set_bytes: int | None = None
    private_bytes: int | None = None
    cpu_percent: float | None = None
    extra: dict[str, Any] = Field(default_factory=dict)
@app.get('/health')
def health(): return {'status':'ok','service':'ai-app-monitor-api'}
@app.post('/ingest')
def ingest(e:Event):
 d=e.model_dump()
 with db() as c:c.execute('INSERT INTO events(received_at,source,event,pid,name,timestamp_ms,working_set_bytes,private_bytes,cpu_percent,payload) VALUES(?,?,?,?,?,?,?,?,?,?)',(datetime.now(timezone.utc).isoformat(),e.source,e.event,e.pid,e.name,e.timestamp_ms,e.working_set_bytes,e.private_bytes,e.cpu_percent,json.dumps(d)))
 return {'accepted':True}

@app.get('/events')
def events(limit: int = 100, source: str | None = None):
    limit = max(1, min(limit, 1000))

    with db() as c:
        if source:
            rows = c.execute(
                'SELECT * FROM events WHERE source=? ORDER BY id DESC LIMIT ?',
                (source, limit)
            ).fetchall()
        else:
            rows = c.execute(
                'SELECT * FROM events ORDER BY id DESC LIMIT ?',
                (limit,)
            ).fetchall()

    return [dict(x) for x in rows]

@app.get('/allocations')
def allocations():
    active = {}

    with db() as c:
        rows = c.execute(
            """
            SELECT id, payload
            FROM events
            WHERE source = 'allocator'
            ORDER BY id ASC
            """
        ).fetchall()

    for row in rows:
        try:
            data = json.loads(row["payload"])
            extra = data.get("extra") or {}

            event_type = data.get("event")
            pid = data.get("pid")
            allocation_id = extra.get("allocation_id")
            size = extra.get("bytes", 0)
            status = extra.get("status", "ok")
            tag = extra.get("tag")

            if pid is None or allocation_id is None:
                continue

            key = (pid, allocation_id)

            if status != "ok":
                continue

            if event_type == "ALLOC":
                active[key] = {
                    "pid": pid,
                    "allocation_id": allocation_id,
                    "bytes": size,
                    "tag": tag
                }

            elif event_type == "REALLOC":
                if key in active:
                    active[key]["bytes"] = size
                    active[key]["tag"] = tag

            elif event_type == "FREE":
                active.pop(key, None)

            # OUTSTANDING is a snapshot, not a new allocation.

        except (ValueError, TypeError, KeyError):
            continue

    allocations_list = list(active.values())
    total_bytes = sum(x["bytes"] for x in allocations_list)

    by_pid = {}

    for allocation in allocations_list:
        pid = allocation["pid"]

        if pid not in by_pid:
            by_pid[pid] = {
                "pid": pid,
                "allocation_count": 0,
                "outstanding_bytes": 0
            }

        by_pid[pid]["allocation_count"] += 1
        by_pid[pid]["outstanding_bytes"] += allocation["bytes"]

    return {
        "total_outstanding_allocations": len(allocations_list),
        "total_outstanding_bytes": total_bytes,
        "total_outstanding_mb": round(total_bytes / (1024 * 1024), 4),
        "by_pid": list(by_pid.values()),
        "allocations": allocations_list
    }
@app.get('/leaks')
def leaks(min_age_s: int = 60, repeat: int = 10):
    with db() as c:
        return analyze(c, min_age_s, repeat)

@app.get('/processes')
def processes(limit:int=250):
 with db() as c: rows=c.execute("SELECT pid,name,MAX(id) id,received_at last_seen,working_set_bytes,private_bytes,cpu_percent FROM events WHERE event='PROCESS_SAMPLE' GROUP BY pid,name ORDER BY last_seen DESC LIMIT ?",(max(1,min(limit,1000)),)).fetchall()
 return [dict(x) for x in rows]
def evidence(minutes):
 cutoff=(datetime.now(timezone.utc)-timedelta(minutes=minutes)).isoformat()
 with db() as c: rows=c.execute('SELECT * FROM events WHERE received_at>=? ORDER BY id DESC LIMIT 500',(cutoff,)).fetchall()
 ev=[dict(x) for x in rows]; samples=[x for x in ev if x['event']=='PROCESS_SAMPLE']
 with db() as c: heap=[{k:v for k,v in p.items() if k!='timeline'} for p in analyze(c)[:5]]
 return {'allocation_analysis':heap,'window_minutes':minutes,'event_count':len(ev),'process_starts':sum(x['event']=='PROCESS_START' for x in ev),'process_stops':sum(x['event']=='PROCESS_STOP' for x in ev),'sample_count':len(samples),'high_memory_samples':[x for x in samples if (x['working_set_bytes'] or 0)>=500*1024*1024][:20],'high_cpu_samples':[x for x in samples if (x['cpu_percent'] or 0)>=80][:20],'recent_events':[{k:x[k] for k in ('event','pid','name','received_at')} for x in ev[:15]],'caveat':'Working-set/private bytes do not prove a heap leak. Allocation evidence requires instrumented apps.'}
@app.post('/rca')
def rca(lookback_minutes:int=30):
 ev=evidence(max(1,min(lookback_minutes,1440))); prompt='You are a cautious Windows reliability engineer. Use only this evidence. Separate facts from hypotheses, rank possible causes, state confidence and next diagnostic steps. Never claim a heap leak from working-set growth alone. Do not suggest destructive actions. Return Markdown sections Summary, Observations, Likely causes, Severity, Confidence, Next steps.\n'+json.dumps(ev,indent=2)[:16000]
 try:
  r=requests.post(OLLAMA.rstrip('/')+'/api/generate',json={'model':MODEL,'prompt':prompt,'stream':False},timeout=120);r.raise_for_status(); report=r.json().get('response','').strip()
  if not report: raise ValueError('Empty model response')
  return {'engine':'ollama','model':MODEL,'evidence':ev,'report':report}
 except (requests.RequestException,ValueError) as ex:
  report=f"## Summary\nLocal model unavailable.\n\n- Events: {ev['event_count']}\n- High memory samples (500 MiB threshold): {len(ev['high_memory_samples'])}\n- High CPU samples (80% threshold): {len(ev['high_cpu_samples'])}\n\nThese are screening signals, not proof of a defect. Use allocation instrumentation or a diagnostic tool to confirm a leak.\n\nModel status: {type(ex).__name__}: {ex}"
  return {'engine':'fallback','model':None,'evidence':ev,'report':report}
@app.get('/incidents')
def incidents():
 e=evidence(60);return {'high_memory_samples':e['high_memory_samples'],'high_cpu_samples':e['high_cpu_samples'],'note':'Threshold signals; investigate before classifying as incidents.'}
@app.get("/anomalies")
def detect_anomalies(
    lookback_minutes: int = 30,
    min_growth_mb: float = 20,
    min_growth_percent: float = 20
):
    """
    Detect suspicious process memory growth.

    This is a heuristic detector, not proof of a memory leak.
    """

    lookback_minutes = max(1, min(lookback_minutes, 1440))

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(minutes=lookback_minutes)
    ).isoformat()

    with db() as conn:
        rows = conn.execute(
            """
            SELECT pid, name, received_at,
                   working_set_bytes, private_bytes, cpu_percent
            FROM events
            WHERE event = 'PROCESS_SAMPLE'
              AND received_at >= ?
              AND working_set_bytes IS NOT NULL
            ORDER BY pid, received_at ASC
            """,
            (cutoff,)
        ).fetchall()

    grouped = {}

    for row in rows:
        key = (row["pid"], row["name"])
        grouped.setdefault(key, []).append(dict(row))

    anomalies = []

    for (pid, name), samples in grouped.items():

        if len(samples) < 3:
            continue

        first = samples[0]
        last = samples[-1]

        initial_memory = first["working_set_bytes"]
        final_memory = last["working_set_bytes"]

        growth_bytes = final_memory - initial_memory

        growth_mb = growth_bytes / (1024 * 1024)

        growth_percent = (
            (growth_bytes / initial_memory) * 100
            if initial_memory > 0 else 0
        )

        max_memory = max(
            s["working_set_bytes"] for s in samples
        )

        max_cpu = max(
            (s["cpu_percent"] or 0) for s in samples
        )

        reasons = []

        if (
            growth_mb >= min_growth_mb
            and growth_percent >= min_growth_percent
        ):
            reasons.append("SUSTAINED_MEMORY_GROWTH")

        if max_memory >= 500 * 1024 * 1024:
            reasons.append("HIGH_MEMORY_USAGE")

        if max_cpu >= 80:
            reasons.append("HIGH_CPU_USAGE")

        if reasons:
            anomalies.append({
                "pid": pid,
                "process": name,
                "sample_count": len(samples),
                "initial_memory_mb": round(
                    initial_memory / (1024 * 1024), 2
                ),
                "current_memory_mb": round(
                    final_memory / (1024 * 1024), 2
                ),
                "memory_growth_mb": round(growth_mb, 2),
                "memory_growth_percent": round(
                    growth_percent, 2
                ),
                "maximum_cpu_percent": round(max_cpu, 2),
                "maximum_memory_mb": round(
                    max_memory / (1024 * 1024), 2
                ),
                "reasons": reasons,
                "classification": "POTENTIAL_ANOMALY",
                "leak_confirmed": False
            })

    anomalies.sort(
        key=lambda item: item["memory_growth_mb"],
        reverse=True
    )

    return {
        "analysis_window_minutes": lookback_minutes,
        "processes_analyzed": len(grouped),
        "anomalies_detected": len(anomalies),
        "anomalies": anomalies,
        "note": (
            "Memory growth is a screening signal, not proof "
            "of a memory leak. Use allocation instrumentation "
            "or memory diagnostics to confirm."
        )
    }

