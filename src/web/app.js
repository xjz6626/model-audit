'use strict'
const $ = selector => document.querySelector(selector)
const tabs = ['Overview','Channels','Trends','Alerts','Baselines','Probes','Gallery','Control']
const view = $('#view'), select = $('select')
let token = '', generation = 0
const esc = value => String(value ?? '—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const time = ts => new Date(ts).toLocaleString()
const action = (label, i) => '<button data-index="'+i+'">'+label+'</button>'

async function api(path, data) {
  const headers = {}
  if (token) headers.Authorization = 'Bearer '+token
  if (data) headers['Content-Type'] = 'application/json'
  const res = await fetch('/api/v3/'+path, {method:data?'POST':'GET',headers,body:JSON.stringify(data)})
  if (res.status === 401) {
    $('form').hidden = false
    view.replaceChildren()
    throw Error('Enter a valid bearer token to load audit data.')
  }
  if (!res.ok) throw Error(path+' returned HTTP '+res.status)
  return res.json()
}

function table(title, headings, rows, empty, buttons) {
  const head = headings.map(x=>'<th>'+esc(x)+'</th>').join('')
  const body = rows.map((row,i)=>'<tr>'+row.map(x=>'<td>'+esc(x)+'</td>').join('')+
    (buttons?'<td>'+buttons(i)+'</td>':'')+'</tr>').join('')
  return '<section><h2>'+title+'</h2>'+(rows.length?'<table><thead><tr>'+head+
    (buttons?'<th>Action</th>':'')+'</tr></thead><tbody>'+body+'</tbody></table>':'<p>'+empty+'</p>')+'</section>'
}

function chart(title, data, field, ceiling) {
  const series = data.filter(d=>Number.isFinite(d[field])).reverse()
  const head = '<section><h2>'+title+'</h2>'
  if (!series.length) return head+'<p>Waiting for measured samples.</p></section>'
  const top = ceiling || Math.ceil(Math.max(1,...series.map(d=>d[field])))
  const points = series.map((d,i)=>[66+i*864/Math.max(1,series.length-1),184-d[field]*156/top])
  let svg = '<svg class="chart" viewBox="0 0 980 230" role="img" aria-label="'+title+'">'
  for (let i=0;i<=4;i++) {
    const y = 184-39*i
    svg += '<path stroke="var(--line)" d="M66 '+y+'h864"/><text text-anchor="end" x="55" y="'+(y+4)+'">'+Math.round(top*i/4)+'</text>'
  }
  svg += '<polyline stroke="currentColor" stroke-width="2.5" fill="none" points="'+points.join(' ')+'"/>'
  points.forEach(([x,y],i)=>{svg+='<circle cx="'+x+'" cy="'+y+'" r="3" fill="currentColor"><title>'+
    esc(time(series[i].ts)+' · '+series[i][field])+'</title></circle>'})
  svg += '<text x="66" y="212">'+esc(time(series[0].ts))+'</text><text x="930" text-anchor="end" y="212">'+esc(time(series.at(-1).ts))+'</text>'
  return head+svg+'</svg></section>'
}
const channelTable = channels => table('Channel health',['Channel','Last model','Score','Coverage','Status','Requests'],
  channels.map(c=>[c.slug,c.latest?.model,c.latest?.score,c.latest?c.latest.coverage+'%':'—',c.latest?.status||'No samples',c.requests]))
const bucket = s => {const [channel,...parts]=JSON.parse(s);return [channel||'front',...parts].join(' · ')}

async function refresh() {
  const id = ++generation
  const tab = tabs.find(t=>t===location.hash.slice(1))||tabs[0]
  $('h1').textContent = tab
  $('nav').innerHTML = tabs.map(t=>'<a href="#'+t+'" '+(tab===t?'aria-current="page"':'')+'>'+t+'</a>').join('')
  select.hidden = tab!=='Trends'
  let html='', perform
  if (tab==='Overview') {
    const [metrics,channels,audits]=await Promise.all(['metrics','channels','audits'].map(p=>api(p)))
    html = '<div class="cards">'+[['Audits',metrics.audits],['Open incidents',metrics.openIncidents],['Pending deliveries',metrics.pending],['Dropped audits',metrics.audit_dropped_total]]
      .map(([label,n])=>'<article>'+label+'<b>'+n.toLocaleString()+'</b></article>').join('')+'</div>'+channelTable(channels)
    html += table('Latest requests',['Time','Channel','Requested','Returned','HTTP','TTFT (ms)','Outcome'],
      audits.slice(0,12).map(a=>[time(a.ts),a.channelSlug||a.source,a.requestedModel,a.returnedModel,a.status,a.ttftAnyMs,a.terminationReason]),'No audits yet. Send a model request through the proxy.')
  } else if (tab==='Channels') {
    const channels=await api('channels')
    html=channelTable(channels)+table('Static routes',['Channel','Upstream','Provider','New API ID','Free'],
      channels.map(c=>[c.slug,c.upstream,c.provider||'Auto',c.newApiChannelId,c.free?'Yes':'No']))
  } else if (tab==='Trends') {
    const channels=await api('channels')
    const current=select.value||'front'
    select.replaceChildren(...channels.map(c=>new Option(c.slug,c.slug,false,current===c.slug)))
    const [scores,audits]=await Promise.all([api('channels/'+current+'/scores'),api('audits?channel='+current)])
    html=chart('Health score',scores,'score',100)+chart('Time to first token (ms)',audits,'ttftAnyMs')+chart('Tokens per second',audits,'tps')
    const dims=['identity','reasoning','fidelity','billing','cache','performance']
    html+=table('Dimension scores',['Time',...dims],scores.slice(0,20).map(s=>[time(s.ts),...dims.map(k=>s.dimensions[k])]),'No scores yet.')
  } else if (tab==='Alerts') {
    const incidents=await api('incidents')
    html=table('Incidents',['Last update','Channel','Model','Rule','Severity','Count','State'],incidents.map(a=>[time(a.ts),a.channelSlug||'front',a.model,a.type,a.severity,a.occurrences,a.state]),'No incidents recorded.',
      i=>incidents[i].acked?'Acknowledged':incidents[i].state==='open'?action('Acknowledge',i):'—')
    perform=i=>api('incidents/'+incidents[i].id+'/ack',{})
  } else if (tab==='Baselines') {
    const {live,golden}=await api('baselines')
    html=table('Rolling windows',['Bucket','Samples','Median TPS','Median TTFT (ms)'],live.map(b=>[bucket(b.bucket),b.samples,b.metrics.tps?.toFixed(1),b.metrics.ttft]),'Waiting for completed, clean responses.',i=>action('Freeze',i))
    html+=table('Golden versions',['Bucket','Version','Frozen'],golden.map(g=>[bucket(g.bucket),g.version,time(g.ts)]),'Freeze a rolling window to create the first version.',i=>golden[i].active?'Active':action('Activate',live.length+i))
    perform=i=>i<live.length?api('baselines/freeze',{bucket:live[i].bucket}):api('baselines/'+golden[i-live.length].id+'/activate',{})
  } else {
    html='<section><h2>Phase '+(tab==='Control'?4:3)+'</h2><p>'+tab+' is scheduled for a later milestone.</p></section>'
  }
  if(id!==generation)return
  view.innerHTML=html
  view.onclick=async e=>{
    const i=e.target.dataset.index
    if(i===undefined)return
    e.target.disabled=true
    try {await perform(Number(i));await refresh()}catch(err){fail(err);e.target.disabled=false}
  }
  $('#error').textContent=''
  $('#sync').textContent=new Date().toLocaleTimeString()
  $('form').hidden=true
}
function fail(e){$('#error').textContent=e.message;$('#sync').textContent='Paused'}
const load=()=>refresh().catch(fail)
$('form').onsubmit=e=>{e.preventDefault();token=$('input').value;$('input').value='';load()}
$('#refresh').onclick=select.onchange=window.onhashchange=load
setInterval(()=>{if(!document.hidden && $('form').hidden)load()},15000)
load()
