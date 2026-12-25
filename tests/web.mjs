import {spawn} from 'node:child_process'
import {mkdirSync, mkdtempSync,writeFileSync,rmSync} from 'node:fs'
import {DatabaseSync} from 'node:sqlite'
import {once} from 'node:events'
import {resolve} from 'node:path'
import {setTimeout as sleep} from 'node:timers/promises'
import assert from 'node:assert/strict'
// Run after cargo build --release --locked with Node 24+ and Firefox.
const cwd=mkdtempSync(resolve('target/ui-'))
mkdirSync(cwd+'/profile')
mkdirSync(cwd+'/data')
writeFileSync(cwd+'/data/config.json',JSON.stringify({listenPort:0,admin:{listenPort:0},channels:[{slug:'test', upstream:'http://127.0.0.1:1'}]}))
const app=spawn(resolve('target/release/model-audit'),['serve'],{cwd})
let ff, ws
try {
  const url=(await once(app.stderr,'data'))[0].toString().match(/http:\/\/127.0.0.1:\d+/)[0]
  const db=new DatabaseSync(cwd+'/data/model-audit.sqlite3')
  db.exec(`INSERT INTO incidents(channel_slug,model,rule_id,state,severity,updated_at,occurrences,message) VALUES
  ('test','gpt-6','MODEL_MISMATCH','open','critical','2026-01-01',4,'模型不匹配'),
  (NULL,'other','SIGNATURE_MISSING','recovered','high','2026-01-02',2,'思考签名缺失')`)
  for(const source of ['channel','front']){
    const channelSlug=source==='front'?null:'test'
    db.prepare('INSERT INTO audits(ts,source,channel_slug,model,payload) VALUES(?,?,?,?,?)').run('2026-01-01',source,channelSlug,'gpt-6',JSON.stringify({ts:'2026-01-01',source,channelSlug,requestedModel:'gpt-6',returnedModel:'gpt-5',responseId:'resp_12345678901234567890',status:200,ttftAnyMs:85,terminationReason:'completed'}))
  }
  db.close()
  ff=spawn('firefox',['--headless','--no-remote','--profile',cwd+'/profile','--remote-debugging-port','0','about:blank'],{cwd,env:{...process.env,HOME:cwd,MOZ_HEADLESS:'1'}})
  const endpoint=await new Promise((ok,fail)=>{
    ff.stderr.on('data',s=>{ const m=s.toString().match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);if(m)ok(m[1]) })
    ff.once('exit',fail)
  })
  ws=new WebSocket(endpoint+'/session')
  await once(ws,'open')
  let id=0
  async function request(method,params) {
    ws.send(JSON.stringify({id:++id,method,params}))
    for(;;) {
      const [msg]=await once(ws,'message')
      const r=JSON.parse(msg.data)
      if(r.id!==id)continue
      if(r.type!=='success')throw Error(JSON.stringify(r))
      return r.result
    }
  }
  await request('session.new',{capabilities:{alwaysMatch:{}}})
  const {context}= (await request('browsingContext.getTree',{})).contexts[0]
  const run=async expression=>{
    const r=await request('script.evaluate',{target:{context},expression,awaitPromise:true})
    if(r.type!=='success')throw Error(JSON.stringify(r))
    return r.result.value
  }
  const expect=async (expression,value)=>{
    for(let i=0;i<80;i++){
      if(await run(expression)===value)return
      await sleep(50)
    }
    console.error(await run('document.body.innerText'));assert.equal(await run(expression),value,expression)
  }
  await request('browsingContext.navigate',{context,url,wait:'complete'})
  async function clickReset(form) {
    // Native button activation runs the browser's form reset default action.
    const button = await request('script.evaluate',{
      target:{context},expression:`document.querySelector('#${form} [type=reset]')`,awaitPromise:false
    })
    await run(`document.querySelector('#${form} [type=reset]').scrollIntoView({block:'center'})`)
    const origin={type:'element',element:{sharedId:button.result.sharedId}}
    await request('input.performActions',{context,actions:[{type:'pointer',id:'mouse',actions:[
      {type:'pointerMove',x:0,y:0,origin},{type:'pointerDown',button:0},{type:'pointerUp',button:0}
    ]}]})
  }
  await expect('document.querySelector(".attention b")?.innerText','1')
  await expect('document.querySelectorAll("#audit-results .badge").length',2)
  await expect('document.querySelector("#audit-results code").textContent','resp_12345…567890')
  await run('document.querySelector("[name=dedup]").click()')
  await expect('document.querySelectorAll("#audit-results tbody tr").length',2)
  await run('document.querySelector("[name=layer]").value="front";document.querySelector("#audit-filters").requestSubmit()')
  await expect('document.querySelectorAll("#audit-results tbody tr").length',1)
  await run('document.querySelector("#audit-filters [name=model]").value="absent";document.querySelector("#audit-filters").requestSubmit()')
  await expect('document.querySelectorAll("#audit-results tbody tr").length',0)
  await clickReset('audit-filters')
  await expect('document.querySelectorAll("#audit-results .badge").length',2)
  await run('location.hash="#Alerts"')
  await expect('document.querySelectorAll("#view tbody tr").length',2)
  await run('document.querySelector("[name=state]").value="resolved";document.querySelector("#incident-filters").requestSubmit()')
  await expect('document.querySelectorAll("#view tbody tr").length',1)
  await expect('document.querySelector("#view tbody").innerText.includes("SIGNATURE_MISSING")',true)
  await clickReset('incident-filters')
  await expect('document.querySelectorAll("#view tbody tr").length',2)
  await run('location.hash="#Probes"')
  await expect('document.querySelector("#run")?.disabled',false)
  await run(`document.querySelector("#view [name=model]").value="gpt-test-probe"
    document.querySelector("#view [name=model]").dispatchEvent(new Event("input",{bubbles:true}))`)
  await expect('document.querySelector("#view output").textContent.includes("gpt-test-probe")',true)
  await expect('document.querySelector("#incident-filters").oninput===null',true)
  await run('location.hash="#Alerts"')
  await expect('document.querySelectorAll("#view tbody tr").length',2)
  await run('document.querySelector("#incident-filters [name=model]").dispatchEvent(new Event("input",{bubbles:true}))')
  await expect('document.querySelector("#error").textContent','')
  await request('browsingContext.setViewport',{context,viewport:{width:390,height:820}})
  await expect('document.documentElement.scrollWidth<=innerWidth',true)
  await run(`const stale = document.querySelector('#incident-filters')
    stale.elements.state.value='resolved'
    stale.elements.severity.value='low'
    stale.elements.channel.value='test'
    stale.elements.rule.value='SIGNATURE_MISSING'
    stale.elements.model.value='unused'
    stale.elements.exclude_model.value='gpt'
    stale.elements.sort.value='recent'
    stale.requestSubmit()`)
  await expect('document.querySelectorAll("#view tbody tr").length',0)
  await run('location.hash="#Overview"')
  await expect('document.querySelector(".attention b")?.innerText','1')
  await expect('document.documentElement.scrollWidth<=innerWidth',true)
  await expect('document.querySelector("#error").innerText','')
  await run('document.querySelector(".attention a").click()')
  await expect('location.hash','#Alerts')
  await expect('document.querySelectorAll("#view tbody tr").length',2)
  await expect('document.querySelector("#view tbody tr").innerText.includes("MODEL_MISMATCH")',true)
  await expect('new URLSearchParams(new FormData(document.querySelector("#incident-filters"))).toString()',
    'state=all&severity=&channel=&rule=&model=&exclude_model=&sort=priority')
  console.log('PASS Firefox probe estimates, filter resets, Overview alert link, audit pairing and 390px layout')
  await request('browser.close',{})
} finally {
  ws?.close()
  if(ff && ff.exitCode===null && !ff.signalCode){
    const done=once(ff,'exit')
    ff.kill()
    await done
  }
  app.kill()
  rmSync(cwd,{recursive:true})
}
