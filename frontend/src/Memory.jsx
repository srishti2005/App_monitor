import React,{useEffect,useState}from'react';
const kb=n=>(n/1024).toFixed(1)+' KB';
function Trend({points}){const max=Math.max(1,...points.map(p=>p.bytes));
 const d=points.map((p,i)=>`${i*200/Math.max(1,points.length-1)},${38-p.bytes/max*36}`).join(' ');
 return <svg width="200" height="40" role="img" aria-label="Live heap bytes over recent events"><polyline points={d} fill="none" stroke="#6d8cff" strokeWidth="2"/></svg>}
export default function Memory({api}){const[l,setL]=useState([]),[a,setA]=useState([]);
 useEffect(()=>{const load=()=>Promise.all(['/leaks','/anomalies'].map(u=>fetch(api+u).then(r=>r.json()))).then(([x,y])=>{setL(x);setA(y.anomalies)}).catch(()=>{});load();const t=setInterval(load,5000);return()=>clearInterval(t)},[api]);
 return <><section className="panel"><h2>Memory allocations</h2>{!l.length&&<p>Run an instrumented app with AIMONITOR_LOG set to see allocations.</p>}
 {l.map(p=><div key={p.pid}><h3>PID {p.pid}{p.exited?' (exited)':''}: severity {p.severity}</h3>
 <p>{p.allocations} allocated, {p.frees} freed, {p.outstanding_count} outstanding ({kb(p.outstanding_bytes)})</p><Trend points={p.timeline}/>
 <div className="table"><table><thead><tr><th>Tag</th><th>Count</th><th>Size</th><th>Oldest</th><th>Signal</th></tr></thead><tbody>
 {p.by_tag.map(t=><tr key={t.tag}><td>{t.tag}</td><td>{t.count}</td><td>{kb(t.bytes)}</td><td>{t.oldest_s}s</td><td>{t.class.replaceAll('_',' ').toLowerCase()}</td></tr>)}</tbody></table></div></div>)}</section>
 <section className="panel"><h2>Process anomalies</h2>{!a.length&&<p>No anomalies in the last 30 minutes.</p>}
 {a.slice(0,10).map(x=><p key={x.pid}>{x.process} (PID {x.pid}): {x.memory_growth_mb} MB growth, peak CPU {x.maximum_cpu_percent}%</p>)}</section></>}
