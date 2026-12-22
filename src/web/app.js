'use strict'
const $ = selector => document.querySelector(selector)
const tabs = ['Overview','Channels','Trends','Alerts','Baselines','Probes','Gallery','Control']
const view = $('#view'), select = $('select')
let token = '', generation = 0, controlResult, controlling = false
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
  view.onclick=null
  if(tab==='Probes'||tab==='Gallery'){
    await activeTab(tab,id)
    return
  }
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
  } else if (tab==='Control') {
    const [status,log]=await Promise.all([api('breakers'),api('control-log')])
    const {channels,newApiEnabled,breakerEnabled,dryRun}=status
    const settings=s=>s ? s.priority+' / '+s.status : '—'
    const mode=!breakerEnabled?'Automatic control off':dryRun?'Dry run · Changes are logged only':'Live control'
    html=newApiEnabled ? '<article class="mode">'+mode+'</article>' : $('#standalone-template').innerHTML
    if(controlResult)html+='<section role="status"><h2>Last control result</h2><pre>'+esc(JSON.stringify(controlResult,null,2))+'</pre></section>'
    html+=table('Circuit breakers',['Channel','State','Dry run','New API ID','Priority / status · Original → Applied','Failures','Next check','Last reason'],
      channels.map(c=>[c.slug,c.state+(c.paused?' · Paused':''),c.dryRun?'Yes':'No',c.newApiChannelId,
        settings(c.original)+' → '+settings(c.applied),c.failures,c.nextHalfOpenAt==null?'—':time(c.nextHalfOpenAt*1000),c.lastReason||'—']),
      'No named channels configured.',i=>!newApiEnabled||!channels[i].newApiChannelId?'—':
        action('Simulate',i)+(channels[i].original?' '+action('Restore',i+channels.length):''))
    html+=table('Control log',['Time','Channel','Action','State','Reason','Uncovered group / model'],
      log.map(a=>[time(a.ts),a.channelSlug,a.action,a.state,a.reason,a.details.uncovered?.map(p=>p.join(' / ')).join(', ')]),'No control actions recorded.')
    perform=async i=>{
      const restore=i>=channels.length,c=channels[i%channels.length]
      const path='breakers/'+c.slug+'/'
      controlling=true
      try {
        if(restore){
          const apply=!dryRun
          if(apply&&!confirm('Restore '+c.slug+' to priority / status '+settings(c.original)+'?'+(c.paused?' This overwrites the current remote settings.':'')))return
          controlResult=await api(path+'restore',{apply})
        }else controlResult=await api(path+'simulate',{})
      }finally{controlling=false}
    }
  }
  if(id!==generation)return
  view.innerHTML=html
  view.onclick=async e=>{
    const i=e.target.dataset.index
    if(i===undefined)return
    e.target.disabled=true
    try {await perform(Number(i));await refresh()}catch(err){fail(err);e.target.disabled=false}
  }
  synced()
}
function synced(){
  $('#error').textContent=''
  $('#sync').textContent=new Date().toLocaleTimeString()
  $('form').hidden=true
}
function fail(e){$('#error').textContent=e.message;$('#sync').textContent='Paused'}
const load=()=>refresh().catch(fail)
$('form').onsubmit=e=>{e.preventDefault();token=$('input').value;$('input').value='';load()}
$('#refresh').onclick=select.onchange=window.onhashchange=load
setInterval(()=>{
  if(document.hidden || controlling || !$('form').hidden)return
  if(location.hash==='#Probes')queue(generation).catch(fail)
  else if(location.hash!=='#Gallery')load()
},15000)
setInterval(()=>{if(!document.hidden&&location.hash==='#Probes'&&$('form').hidden)queue(generation).catch(fail)},2000)

let selectedRun, estimateVersion=0, galleryVersion=0
const input=name=>view.querySelector('[name="'+name+'"]')
const active=r=>['QUEUED','RUNNING','CANCELLING'].includes(r.status)
async function activeTab(tab,id){
  const channels=await api('channels')
  if(id!==generation)return
  view.replaceChildren($('#'+tab.toLowerCase()+'-template').content.cloneNode(true))
  for(const c of channels)input('channel').add(new Option(c.slug,c.slug))
  if(tab==='Probes'){
    const request=()=>{
      const probe=input('probe').value,tier=input('tier').value
      const context=['niah','suite'].includes(probe)&&tier==='quick'
      input('context').parentNode.hidden=!context
      return {probe,tier,channel:input('channel').value,model:input('model').value.trim()||null,
        seed:Number(input('seed').value),context:context&&input('context').value?Number(input('context').value):null}
    }
    const estimate=async()=>{
      const version=++estimateVersion
      const body=request()
      $('#run').disabled=true
      if(!input('seed').checkValidity()||body.context!==null&&!input('context').checkValidity()){
        $('output').textContent='Enter a valid seed and context size.'
        return
      }
      const e=await api('probes/estimate',body)
      if(id!==generation||version!==estimateVersion)return
      $('output').textContent=e.model+' · '+e.protocol+' · '+e.calls+' calls'+(e.externalFpd?' + lmfpd':'')+
        ' · up to '+e.tokens.toLocaleString()+' tokens · $'+e.cost.toFixed(4)+
        (['pelican','suite'].includes(body.probe)?(body.seed?' · seeded SVG':' · canonical SVG'):'')
      $('#run').disabled=false
    }
    $('.controls').oninput=()=>estimate().catch(fail)
    $('#run').onclick=async e=>{
      e.target.disabled=true
      try{
        selectedRun=(await api('probes/run',request())).runId
        await queue(id)
      }catch(err){fail(err)}finally{e.target.disabled=false}
    }
    await Promise.all([estimate(),queue(id)])
  }else{
    $('h1').textContent='Pelican SVG Gallery'
    $('#filter').onclick=()=>gallery(id).catch(fail)
    $('#lock').onchange=()=>gallery(id).catch(fail)
    await gallery(id)
  }
  if(id===generation)synced()
}
async function queue(id){
  if(!$('#queue'))return
  const runs=await api('probes')
  if(id!==generation)return
  $('#queue').innerHTML=table('Queue and recent runs',['Run','Started','Probe','Channel','Model','Seed','Status','Score','Cost'],
    runs.map(r=>[r.runId,time(r.ts),r.probe,r.channel,r.model,r.seedText,r.status,r.score,r.cost==null?'—':'$'+r.cost.toFixed(4)]),
    'No runs yet. Choose a probe and channel above.',i=>action('Inspect',i)+(active(runs[i])?' '+action('Cancel',i+runs.length):''))
  $('#queue').onclick=async e=>{
    const i=Number(e.target.dataset.index)
    if(!Number.isInteger(i))return
    selectedRun=runs[i%runs.length].runId
    try{
      if(i>=runs.length)await api('probes/'+selectedRun+'/cancel',{})
      await inspect(id,selectedRun)
    }catch(err){fail(err)}
  }
  if(selectedRun)await inspect(id,selectedRun)
  if(id===generation)$('#sync').textContent=new Date().toLocaleTimeString()
}
async function inspect(id,run){
  const data=await api('probes/'+run)
  if(id!==generation||run!==selectedRun)return
  $('#result').hidden=false
  $('#result h2').textContent='Run '+run+' · '+data.status
  $('#result pre').textContent=JSON.stringify(data,null,2)
}
async function gallery(id){
  const version=++galleryVersion
  const query=new URLSearchParams()
  const lock=$('#lock').checked
  for(const k of ['channel','model','date','seed'])if(input(k).value)query.set(k,input(k).value)
  let rows=await api('gallery?'+query)
  if(id!==generation||version!==galleryVersion)return
  if(lock&&rows.length&&!query.has('seed')){
    input('seed').value=rows[0].seed
    return gallery(id)
  }
  const caps={validity:15,complete:10,richness:10,wheels:15,frame:10,anatomy:20,composition:10,constraints:10}
  const grid=$('.gallery')
  grid.innerHTML=rows.map(r=>'<article><div class="bar"><strong>'+esc(r.channel)+'</strong><b>'+r.score+'/100</b></div>'+
    esc(r.model)+' · '+esc(time(r.ts))+'<br>Seed '+esc(r.seed)+' · Run '+r.runId+
    '<img loading="lazy" alt="Sanitized pelican SVG">'+Object.entries(caps).map(([name,max])=>
      '<div class="metric">'+name+'<progress max="'+max+'" value="'+r.breakdown[name]+'"></progress>'+r.breakdown[name]+'/'+max+'</div>').join('')+'</article>').join('')||
    '<section><h2>No matching SVGs</h2><p>Run the pelican probe to add a comparison.</p></section>'
  const images=grid.querySelectorAll('img')
  for(const [i,row] of rows.entries()){
    const src='/api/v3/artifacts/'+row.artifactId+'/preview'
    const img=images[i]
    if(!token){img.src=src;continue}
    const res=await fetch(src,{headers:{Authorization:'Bearer '+token}})
    if(!res.ok)throw Error('Preview HTTP '+res.status)
    const blob=await res.blob()
    if(id!==generation||version!==galleryVersion)return
    img.loading='eager'
    const url=URL.createObjectURL(blob)
    img.onload=img.onerror=()=>URL.revokeObjectURL(url)
    img.src=url
  }
  synced()
}
load()
