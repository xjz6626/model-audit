'use strict'
const $ = selector => document.querySelector(selector)
const tabs = ['Overview','Audits','Channels','NewApi','Trends','Alerts','Baselines','Probes','Gallery','Control']
const tabLabels = {
  Overview:'总览', Audits:'审计明细', Channels:'渠道', NewApi:'New API', Trends:'趋势', Alerts:'告警',
  Baselines:'基线', Probes:'探针', Gallery:'画廊', Control:'熔断控制'
}
const healthZh = {
  HEALTHY:'健康', DEGRADED:'降级', CRITICAL:'严重', INSUFFICIENT_DATA:'数据不足'
}
const severityZh = {
  low:'低危', medium:'中危', high:'高危', critical:'严重', recovery:'已恢复'
}
const stateZh = {
  open:'告警中', recovered:'已恢复'
}
const reasonZh = {
  completed:'正常完成', http_error:'HTTP 错误', upstream_error:'上游错误',
  stream_error:'流式中断', client_disconnect:'客户端断开', parse_cap:'解析截断',
  incomplete:'未完成', invalid_json:'JSON 无效', connection_failure:'连接失败', no_content:'无内容'
}
const ruleZh = {
  MODEL_MISMATCH:'模型不匹配',
  REASONING_DROPPED:'推理内容缺失',
  TPS_ANOMALY_FAST:'生成速度异常偏快',
  TPS_ANOMALY_SLOW:'生成速度异常偏慢',
  HEADER_SHIFT:'响应头指纹变化',
  ID_PREFIX_SHIFT:'响应 ID 前缀变化',
  FPD_DEGRADATION:'行为指纹疑似换模',
  REASONING_SHRINKING:'推理占比大幅下降',
  THINKING_SHRINKING:'思考长度大幅下降',
  SIGNATURE_MISSING:'思考签名缺失',
  SIGNATURE_FORMAT:'思考签名格式异常',
  BILLING_DROP:'可见字节计费比下降',
  CACHE_COLLAPSE:'缓存命中率骤降',
  TTFT_DRIFT:'首字延迟漂移',
  SSE_CADENCE_SHIFT:'流式输出节奏变化',
  ERROR_SCHEMA_SHIFT:'上游错误结构变化',
  AVAILABILITY:'上游可用性异常',
  PROBE_AVAILABILITY:'探针可用性异常',
  PROBE_FPD:'探针：指纹核验异常',
  PROBE_LADDER:'探针：推理阶梯异常',
  PROBE_PELICAN:'探针：鹈鹕绘图异常',
  PROBE_NIAH:'探针：长上下文召回异常',
  PROBE_CACHE:'探针：缓存命中异常',
  PROBE_FIDELITY:'探针：工具保真度异常',
  PROBE_BILLING:'探针：计费用量异常',
  QUOTA_5H_HIGH:'5小时配额告警',
  QUOTA_7D_HIGH:'7天配额告警'
}
const actionZh = {
  OPEN:'熔断开启',
  REOPEN:'熔断重开',
  HALF_OPEN:'半开探测',
  CLOSED:'熔断关闭',
  DRY_RUN:'演练记录',
  BLOCKED_LAST_CHANNEL:'保护拦截（最后渠道）',
  MANUAL_OVERRIDE:'人工修改（已暂停）',
  MANUAL_RESTORE:'手动恢复',
  WRITE_FAILED:'写入校验失败',
  PROBE_BLOCKED:'探测受限',
  ALREADY_DISABLED:'渠道已禁用'
}
const probeStatusZh = {
  QUEUED:'排队中', RUNNING:'运行中', CANCELLING:'取消中', CANCELLED:'已取消',
  PASS:'通过', DEGRADED:'降级', FAIL:'失败', INCONCLUSIVE:'结论不明',
  SKIPPED_COOLDOWN:'冷却中', SKIPPED_BUDGET:'预算超限', ERROR:'执行出错'
}
const breakerStateZh = { Closed:'关闭（正常）', Open:'开启（熔断）', HalfOpen:'半开（探测中）' }
const dimZh = { identity:'身份', reasoning:'推理', fidelity:'保真', billing:'计费', cache:'缓存', performance:'性能' }
const pelicanZh = { validity:'有效性', complete:'完整性', richness:'丰富度', wheels:'车轮', frame:'车架', anatomy:'解剖结构', composition:'构图', constraints:'约束' }
const windowZh = { '5h':'5小时窗口', '7d':'7天窗口' }

const view = $('#view'), select = $('select')
let token = '', generation = 0, controlResult, controlling = false
let newApiRange = '24h', newApiForce = false, newApiStrip = ''
const esc = value => String(value ?? '—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;')
const markup = Symbol('markup')
const raw = html => ({[markup]: html})
const cell = v => v && typeof v === 'object' && markup in v ? v[markup] : esc(v)
const time = ts => ts && Number.isFinite(new Date(ts).getTime()) ? new Date(ts).toLocaleString('zh-CN', {hour12:false}) : '—'
const action = (label, i) => '<button data-index="'+i+'">'+label+'</button>'
const fmtRule = (r,labels=ruleZh) => labels[r] ? labels[r]+' ('+r+')' : (r || '—')
const fmtHealth = s => healthZh[s] || s || '暂无样本'
const fmtChannel = slug => slug === 'front' || !slug ? '主入口 (front)' : slug
const fmtTokens = v => v.toLocaleString('en-US',{notation:'compact',maximumFractionDigits:2})

const controlReasons = {
  'Manual simulation':'手动触发熔断演练', 'Restore preview':'渠道恢复预览',
  'Cooldown elapsed':'冷却结束，开始半开探测', 'New API write or verification failed':'New API 写入或回读校验失败',
  'Remote priority or status changed. Automatic control paused.':'远端优先级或状态已修改，自动控制暂停',
  'Automatic probe blocked by autoPaid or autoDeep':'自动恢复探针受 autoPaid 或 autoDeep 策略限制',
  MANUAL_RESTORE:'已手动恢复渠道原始配置', CLOSED:'恢复探测通过，已自动恢复渠道'
}
function controlReason(reason) {
  if (!reason) return '—'
  if (Object.hasOwn(controlReasons,reason)) return controlReasons[reason]
  if (reason.startsWith('Recovery probe ')) {
    const grade = reason.slice(15)
    return '恢复探测结果：'+(probeStatusZh[grade]||grade)
  }
  return reason.replace(/^Probe FAIL /,'主动探针失败 ').replace(/^Sustained low health /,'健康分持续偏低 ')
    .replace(/^FamilyMismatch /,'模型系列不匹配 ').replace(/^TierMismatch /,'模型档位不匹配 ')
}
const network = e => {throw e instanceof TypeError ? Error('连接失败，请检查网络或服务状态。') : e}
async function api(path, data) {
  const headers = {}
  if (token) headers.Authorization = 'Bearer '+token
  if (data) headers['Content-Type'] = 'application/json'
  const res = await fetch('/api/v3/'+path, {method:data?'POST':'GET',headers,body:JSON.stringify(data)}).catch(network)
  if (res.status === 401) {
    $('form').hidden = false
    view.replaceChildren()
    filters.hidden = $('#recent-audits').hidden = $('#incident-filters').hidden = true
    $('#audit-results').replaceChildren()
    throw Error('请输入有效的管理员令牌以加载审计数据。')
  }
  if(res.status===403)throw Error('当前令牌无此权限，或请求来源与管理页面不一致。')
  if(res.status===429)throw Error('操作过于频繁，请稍后重试。')
  if (!res.ok) throw Error((path==='quotas/check'?'配额检测失败，请检查 Magpie 服务及响应格式':'管理接口请求失败')+'（HTTP '+res.status+'）')
  return res.json().catch(network)
}

function table(title, headings, rows, empty, buttons, headExtra, wrapCols = []) {
  const head = headings.map(x=>'<th>'+esc(x)+'</th>').join('')
  const body = rows.map((row,i)=>'<tr>'+row.map((x,ci)=>'<td'+(wrapCols.includes(ci)?' class="wrap-cell"':'')+'>'+cell(x)+'</td>').join('')+
    (buttons?'<td>'+buttons(i)+'</td>':'')+'</tr>').join('')
  const header = !title ? '' : headExtra ? '<div class="sec-head"><h2>'+esc(title)+'</h2>'+headExtra+'</div>' : '<h2>'+esc(title)+'</h2>'
  return '<section>'+header+(rows.length?'<table><thead><tr>'+head+
    (buttons?'<th>操作</th>':'')+'</tr></thead><tbody>'+body+'</tbody></table>':'<p>'+esc(empty)+'</p>')+'</section>'
}

function chart(title, data, field, ceiling) {
  const series = data.filter(d=>Number.isFinite(d[field])).reverse()
  const head = '<section><h2>'+esc(title)+'</h2>'
  if (!series.length) return head+'<p>等待有效测量样本。</p></section>'
  const top = ceiling || Math.ceil(Math.max(1,...series.map(d=>d[field])))
  const points = series.map((d,i)=>[66+i*864/Math.max(1,series.length-1),184-d[field]*156/top])
  let svg = '<svg class="chart" viewBox="0 0 980 230" role="img" aria-label="'+esc(title)+'">'
  for (let i=0;i<=4;i++) {
    const y = 184-39*i
    svg += '<path stroke="var(--line)" d="M66 '+y+'h864"/><text text-anchor="end" x="55" y="'+(y+4)+'">'+(top<10?+(top*i/4).toFixed(2):top>=1e6?fmtTokens(top*i/4):Math.round(top*i/4))+'</text>'
  }
  svg += '<polyline stroke="currentColor" stroke-width="2.5" fill="none" points="'+points.join(' ')+'"/>'
  points.forEach(([x,y],i)=>{svg+='<circle cx="'+x+'" cy="'+y+'" r="3" fill="currentColor"><title>'+
    esc(time(series[i].ts)+' · '+series[i][field])+'</title></circle>'})
  svg += '<text x="66" y="212">'+esc(time(series[0].ts))+'</text><text x="930" text-anchor="end" y="212">'+esc(time(series.at(-1).ts))+'</text>'
  return head+svg+'</svg></section>'
}

function resetTime(ts) {
  const minutes = Math.ceil((Date.parse(ts)-Date.now())/60000)
  if (!Number.isFinite(minutes)) return '未知'
  const duration = minutes<=0 ? '等待重置更新' : minutes>=1440 ? Math.floor(minutes/1440)+' 天 '+Math.floor(minutes%1440/60)+' 小时后'
    : (minutes>=60 ? Math.floor(minutes/60)+' 小时 ' : '')+minutes%60+' 分钟后'
  return raw(esc(time(ts))+'<br><span class="countdown">'+duration+'</span>')
}
function quotaSection(quotas) {
  if (!quotas) return ''
  const title = quotas.enabled
    ? '5h / 7d 配额监控（≥'+quotas.thresholdPercent+'% 告警，≤'+quotas.recoverPercent+'% 或重置后低于告警线时恢复）'
    : '5h / 7d 配额监控'
  const extra = quotas.enabled && !readOnly ? '<button data-quota-check="1">立即检测</button>' : ''
  const empty = quotas.enabled
    ? '暂未获取到 5h / 7d 配额数据，点击「立即检测」或等待下一次轮询。'
    : '未启用 5h / 7d 配额监控（可在 config.json 中设置 quota.enabled = true 开启）。'
  const rows = (quotas.items || []).map(item => {
    const used = Number(item.usedPercent || 0)
    const rem = Number(item.remainingPercent ?? (100 - used))
    const barCls = item.stale ? 'stale' : item.alerted || used >= quotas.thresholdPercent ? 'danger' : used >= 75 ? 'warn' : ''
    const badge = item.stale ? '<span class="badge badge-warn">数据过期'+(item.alerted?' · 上次已告警':'')+'</span>' : item.alerted
      ? '<span class="badge badge-danger">已告警 · 待恢复</span>'
      : used >= 75
        ? '<span class="badge badge-warn">偏高</span>'
        : '<span class="badge badge-ok">正常</span>'
    return [
      item.providerName + ' (' + item.channelSlug + ')',
      raw(esc(item.account)+'<br><span class="countdown">'+esc(({explicit:'指定配额池',model:'模型前缀映射',provider:'服务商映射'})[item.mapping])+'</span>'),
      windowZh[item.windowKind] || item.windowName,
      raw('<div class="quota-bar"><progress class="'+barCls+'" max="100" value="'+used.toFixed(1)+'"></progress><span>'+used.toFixed(1)+'%</span></div>'),
      rem.toFixed(1)+'%',
      item.stale ? time(item.resetsAt) : resetTime(item.resetsAt),
      raw(badge+(item.silentUntil?'<br>静默至 '+esc(time(item.silentUntil*1000)):'')+
        (readOnly?'':'<br><button data-silence="'+Number(item.id)+'" data-minutes="'+(item.silentUntil?0:60)+'">'+(item.silentUntil?'取消静默':'静默 1 小时')+'</button>')),
      raw(esc(time(item.updatedAt))+'<br><span class="countdown">'+esc(item.ageSeconds)+' 秒前</span>'),
      raw((item.forecast?'预计 '+esc(time(item.forecast.exhaustAt*1000))+' 耗尽（'+(item.forecast.confidence==='medium'?'中':'低')+'置信度）':'暂无可靠预测')+
        (item.alternative?'<br>可考虑 '+esc(item.alternative.channel)+'（健康分 '+esc(item.alternative.score)+'）':''))
    ]
  })
  const poll=quotas.poll
  const info=quotas.enabled?'<p class="poll">'+(poll?'最近成功 '+esc(time(poll.lastSuccess))+' · 连续失败 '+esc(poll.failures)+' 次 · 异常记录 '+esc(poll.badRows)+' 条 · 无匹配窗口 '+esc(poll.unmatched)+' 个账号':'等待首次轮询')+'</p>':''
  return info+table(title, ['服务商 / 渠道','账号','窗口','已用比例','剩余','预计重置（本地时间）','状态','更新时间','用量趋势与建议'], rows, empty, null, extra)
}

const channelTable = channels => table('渠道健康状态',['渠道','最近模型','健康分','覆盖率','状态','请求数'],
  channels.map(c=>[fmtChannel(c.slug),c.latest?.model,c.latest?.score,c.latest?c.latest.coverage+'%':'—',fmtHealth(c.latest?.status),c.requests]),
  '暂无渠道数据。')
const newApiStatus = s => ({
  1:raw('<span class="badge badge-ok">启用</span>'),
  2:raw('<span class="badge badge-warn">手动禁用</span>'),
  3:raw('<span class="badge badge-danger">自动禁用</span>')
})[s] ?? s
function newApiSummary(data) {
  if (!data.enabled || data.error) return ''
  const {summary} = data
  return '<div class="newapi-strip"><span>New API 今日 '+fmtTokens(summary.todayTotalTokens)+' tokens（'+esc(summary.todayRequests)+' 次）· 24h '+fmtTokens(summary.totalTokens)+' tokens'+
    ' · 启用渠道 '+esc(summary.enabledChannels)+'/'+esc(summary.totalChannels)+'</span><a href="#NewApi">查看用量与渠道 →</a></div>'
}
function newApiPage(data) {
  if (!data.enabled) return '<article class="mode newapi-off"><h2>New API 集成未开启</h2><p>在 config.json 中设置 newApi.enabled = true，并通过环境变量 NEW_API_ADMIN_TOKEN 提供管理员令牌，重启后即可查看 Token 用量与渠道状态。</p></article>'
  const ranges = Object.entries({'24h':'24 小时','7d':'7 天','30d':'30 天'}).map(([range,label])=>
    '<button data-newapi-range="'+range+'"'+(range===newApiRange?' class="primary"':'')+'>'+label+'</button>').join('')
  if (data.error) return '<div class="bar newapi-bar">'+ranges+'</div><section class="attention urgent newapi-error"><div class="sec-head"><h2>New API 查询失败</h2><button data-newapi-refresh="1">重试</button></div><p>'+esc(data.error)+'</p></section>'
  const {summary,account} = data
  const cards = [
    ['今日 Token 量',fmtTokens(summary.todayTotalTokens),summary.todayRequests+' 次 · '+summary.todayRpm+' RPM'],
    ['周期 Token 总量',fmtTokens(summary.totalTokens),'常规 '+fmtTokens(summary.tokens)+' · 缓存读 '+fmtTokens(summary.cacheReadTokens)],
    ['周期请求数',summary.requests.toLocaleString()+' 次','累计 '+account.requestCount.toLocaleString()+' 次'],
    ['实时速率',summary.rpm+' RPM',fmtTokens(summary.tpm)+' TPM'],
    ['启用渠道',summary.enabledChannels+' / '+summary.totalChannels]
  ].map(([label,value,note])=>'<article>'+label+'<b>'+esc(value)+'</b>'+(note?'<small>'+esc(note)+'</small>':'')+'</article>').join('')
  return '<div class="bar newapi-bar">'+ranges+'<button data-newapi-refresh="1">立即刷新</button><span>New API '+esc(data.version)+' · 更新于 '+esc(time(data.fetchedAt))+'</span></div>'+
    '<div class="cards newapi-cards">'+cards+'</div>'+
    chart('Token 用量趋势',data.timeline.slice().reverse(),'totalTokens')+
    table('模型 Token 用量',['模型','总 Tokens','占比','请求数','常规 Tokens','缓存读取','缓存写入'],
      data.byModel.map(m=>[m.model,fmtTokens(m.totalTokens),m.sharePercent+'%',m.requests.toLocaleString(),fmtTokens(m.tokens),fmtTokens(m.cacheReadTokens),fmtTokens(m.cacheCreationTokens)]),
      '该周期暂无用量记录。')+
    table('New API 渠道',['ID','名称','审计映射','状态','分组','优先级 / 权重','延迟 (ms)','周期请求','输入 Tokens','输出 Tokens','周期 Tokens','RPM / TPM','模型数'],
      data.byChannel.map(c=>[c.id,c.name,c.mappedSlug,newApiStatus(c.status),c.group,c.priority+' / '+c.weight,c.responseTimeMs||'—',
        c.periodRequests.toLocaleString(),fmtTokens(c.promptTokens),fmtTokens(c.completionTokens),fmtTokens(c.periodTokens),c.rpm+' / '+c.tpm,raw('<span title="'+esc(c.modelsPreview)+'">'+esc(c.modelsCount)+'</span>')]),
      'New API 中暂无渠道。')
}
const bucket = s => {const [channel,...parts]=JSON.parse(s);return [channel||'front',...parts].join(' · ')}

const incidentFilters = $('#incident-filters'), auditFilters = $('#audit-filters')
const recentAudits = $('#recent-audits')
for (const rule of Object.keys(ruleZh)) {
  incidentFilters.elements.rule.add(new Option(fmtRule(rule),rule))
}
function filterQuery(form) {
  const params = new URLSearchParams()
  for (const [key,value] of new FormData(form)) {
    if (value.trim()) params.set(key,value.trim())
  }
  if (form===auditFilters) params.set('dedup',String(form.elements.dedup.checked))
  return params
}
function severityBadge(severity) {
  const color = severity==='critical'?'badge-danger':severity==='high'?'badge-warn':''
  return raw('<span class="badge '+color+'">'+esc(severityZh[severity]||severity)+'</span>')
}
function attention(metrics, incidents) {
  const n = metrics.openCriticalHigh
  const title = '<div class="sec-head"><h2>未恢复的严重 / 高危告警 <b>'+esc(n)+'</b></h2><a href="#Alerts">查看全部告警 →</a></div>'
  const rows = incidents.filter(a=>['critical','high'].includes(a.severity))
  const list = rows.length ? table('', ['级别','渠道','模型 / 账号','告警规则','最近更新'],
    rows.map(a=>[severityBadge(a.severity),fmtChannel(a.channelSlug),a.model,fmtRule(a.type),time(a.ts)])) : ''
  return '<section class="attention '+(n?'urgent':'')+'">'+title+list+'</section>'
}
function auditTable(audits) {
  const layers = {channel:'下游',front:'入口',legacy:'历史',probe:'探针'}
  const badges = a => raw((a.layers||[a.source]).map(layer =>
    '<span class="badge '+(layer==='channel'?'badge-ok':'')+'">'+esc(layers[layer]||layer)+'</span>').join(' '))
  const responseId = id => id ? raw('<code title="'+esc(id)+'">'+esc(id.length>18?id.slice(0,10)+'…'+id.slice(-6):id)+'</code>') : '—'
  return table('', ['时间','层级','渠道','请求模型','返回模型','响应 ID','HTTP','首字延迟 (ms)','结果'],
    audits.slice(0,12).map(a=>[time(a.ts),badges(a),fmtChannel(a.channelSlug||a.source),a.requestedModel,a.returnedModel,
      responseId(a.responseId),a.status,a.ttftAnyMs,reasonZh[a.terminationReason]||a.terminationReason]),
    '暂无符合条件的请求。')
}
const filters=$('#history'), dialog=$('#detail')
let readOnly=false, accessKnown=false, pages=[]
for(const [field,dict] of [['rule',ruleZh],['reason',reasonZh]]){
  for(const [code,name] of Object.entries(dict))filters.elements[field].add(new Option(name,code))
}
function historyPath(){
  const q=new URLSearchParams({limit:'26'})
  for(const [name,value] of new FormData(filters))if(value.trim()){
    const v=value.trim()
    q.set(name,['from','to'].includes(name)?new Date(v).toISOString():v)
  }
  if(pages.length)q.set('before',pages.at(-1))
  return 'audits?'+q
}
function pager(rows){return '<div class="bar pager"><button data-page="prev" '+(pages.length?'':'disabled')+'>上一页</button>第 '+(pages.length+1)+' 页<button data-page="'+Number(rows[24]?.id)+'" '+(rows.length>25?'':'disabled')+'>下一页</button></div>'}
const detailButton=(kind,id)=>'<button data-detail="'+kind+'/'+Number(id)+'">详情</button>'
const progressText=progress=>Object.entries(progress||{}).map(([k,v])=>({tps:'生成速度',ttft:'首字延迟','r/o':'推理占输出','r/v':'推理占可见输出',thinking:'思考长度',reasoningTokens:'推理令牌',billing:'计费',cache:'缓存',gap50:'间隔中位数',gap95:'间隔 P95',size50:'分片中位数',size95:'分片 P95',burst:'突发比例',empty:'空增量'})[k]+' '+v.valid+'/'+v.required+'（'+v.percent+'%）').join(' · ')
async function detail(path){
  const r=await api(path),event=path.startsWith('incidents/')
  const delivery={merging:'合并中',ready:'等待投递',claimed:'已领取',retry:'等待重试',sent:'已投递',failed:'终态失败',cancelled:'已取消'}
  const end={...reasonZh,eof:'正常结束',empty:'空请求',complete:'提取成功',duplicate:'字段重复',invalid:'无效格式',field_limit:'字段过长',depth_limit:'嵌套过深',scan_limit:'超过扫描预算'}
  const rows=[['渠道',fmtChannel(r.channelSlug)],['时间',time(r.ts)],['模型或账号',r.model||r.requestedModel]]
  if(event){
    rows.push(['规则',fmtRule(r.type)],['说明',r.message],['状态',stateZh[r.state]],['次数',r.occurrences])
    for(const d of r.deliveries)rows.push([d.target+' · '+(d.phase==='alert'?'告警':'恢复'),delivery[d.state]+' · 尝试 '+d.attempts+' 次 · '+time((d.sentAt||d.createdAt)*1000)+(d.state==='merging'?' · 合并至 '+time(d.mergeUntil*1000):'')])
    if(!r.deliveries.length)rows.push(['通知','无投递记录'])
  }else{
    rows.push(['返回模型',r.returnedModel],['推理强度',r.requestedEffort],['请求字节数',r.requestBytes],['元数据',end[r.requestMetadata]],['请求截断',yes(r.requestCapped)],['响应截断',yes(r.responseCapped)],['协议终态',yes(r.protocolTerminal)],['连接结束',end[r.transportEnd]],['审计结果',end[r.terminationReason]],['输出令牌',r.outputTokens],['错误归类',({input:'输入错误',rate_limit:'限流',upstream:'上游或连接异常',ok:'无'})[r.failureClass]],['关联审计',r.links.map(x=>fmtRule(x.rule)+(x.peer?' · #'+x.peer:' · 未配对')).join('，')||'无关联告警'],['当前基线预热',progressText(r.progress)||'暂无样本'])
  }
  dialog.querySelector('h2').textContent=(event?'告警':'请求')+'详情 #'+r.id
  dialog.querySelector('dl').innerHTML=rows.map(([k,v])=>'<dt>'+esc(k)+'</dt><dd>'+esc(v)+'</dd>').join('')
  dialog.showModal()
}
const yes=v=>v==null?'未知':v?'是':'否'
$('#close-detail').onclick=()=>dialog.close()
filters.onsubmit=e=>{e.preventDefault();pages=[];load()}
filters.onreset=()=>{pages=[];setTimeout(load,0)}

async function render() {
  const id = ++generation
  const tab = tabs.find(t=>t===location.hash.slice(1))||tabs[0]
  if(!accessKnown){readOnly=(await api('access')).readOnly;accessKnown=true}
  filters.hidden=tab!=='Audits'
  $('h1').textContent = tabLabels[tab]
  $('nav').innerHTML = tabs.map(t=>'<a href="#'+t+'" '+(tab===t?'aria-current="page"':'')+'>'+tabLabels[t]+'</a>').join('')
  select.hidden = tab!=='Trends'
  incidentFilters.hidden = tab!=='Alerts' || !$('form').hidden
  recentAudits.hidden = tab!=='Overview' || !$('form').hidden
  if(tab==='Probes'||tab==='Gallery'){
    await activeTab(tab,id)
    return
  }
  let html='', perform, strip
  if (tab==='Overview') {
    // Loaded separately, so a slow New API never delays the rest of the page.
    strip=api('newapi?range=24h').then(newApiSummary).catch(()=>'')
    const [metrics,channels,audits,quotas,top]=await Promise.all([
      'metrics','channels','audits?'+filterQuery(auditFilters),'quotas','incidents?state=open&sort=priority&limit=5'
    ].map(p=>api(p)))
    if(id!==generation)return
    html = attention(metrics,top)
    html += '<div class="cards">'+[['审计记录',metrics.audits],['未恢复告警',metrics.openIncidents],['待发送通知',metrics.pending],['丢弃审计数',metrics.audit_dropped_total]]
      .map(([label,n])=>'<article>'+label+'<b>'+esc(n.toLocaleString())+'</b></article>').join('')+'</div>'
    html += newApiStrip + quotaSection(quotas) + channelTable(channels)
    $('#audit-results').innerHTML = auditTable(audits)
    recentAudits.hidden = false
  } else if (tab==='Channels') {
    const channels=await api('channels')
    const remote=channels.some(c=>c.newApi)
    html=channelTable(channels)+table('静态路由配置',['渠道','上游地址','提供方','New API ID','免费渠道',...(remote?['New API 状态','周期请求','周期 Tokens']:[])],
      channels.map(c=>[fmtChannel(c.slug),c.upstream,c.provider||'自动识别',c.newApiChannelId,c.free?'是':'否',
        ...(remote?[newApiStatus(c.newApi?.status),c.newApi?.periodRequests.toLocaleString(),c.newApi&&fmtTokens(c.newApi.periodTokens)]:[])]),'暂无静态路由配置。')
  } else if (tab==='NewApi') {
    if(!view.querySelector('.newapi-bar,.newapi-off'))view.innerHTML='<section><h2>New API</h2><p>正在加载用量与渠道…</p></section>'
    const force=newApiForce
    newApiForce=false
    html=newApiPage(await api('newapi?range='+newApiRange+(force?'&refresh=true':'')))
  } else if (tab==='Trends') {
    const channels=await api('channels')
    const current=select.value||'front'
    select.replaceChildren(...channels.map(c=>new Option(fmtChannel(c.slug),c.slug,false,current===c.slug)))
    const [scores,audits]=await Promise.all([api('channels/'+current+'/scores'),api('audits?channel='+current)])
    html=chart('健康分趋势',scores,'score',100)+chart('首字延迟 TTFT (ms)',audits,'ttftAnyMs')+chart('生成速度 TPS (tokens/s)',audits,'tps')
    const dims=['identity','reasoning','fidelity','billing','cache','performance']
    html+=table('各维度评分',['时间',...dims.map(k=>dimZh[k])],scores.slice(0,20).map(s=>[time(s.ts),...dims.map(k=>s.dimensions[k])]),'暂无评分记录。')
  } else if(tab==='Audits'){
    const rows=await api(historyPath())
    html=table('请求记录',['时间','渠道','请求模型','返回模型','HTTP','推理强度','结果'],rows.slice(0,25).map(a=>[time(a.ts),fmtChannel(a.channelSlug||a.source),a.requestedModel,a.returnedModel,a.status,a.requestedEffort,reasonZh[a.terminationReason]||'未知']),'没有匹配的请求。',i=>detailButton('audits',rows[i].id))+pager(rows)
  } else if (tab==='Alerts') {
    const [incidents,channels]=await Promise.all([api('incidents?'+filterQuery(incidentFilters)),api('channels')])
    if(id!==generation)return
    const channel = incidentFilters.elements.channel
    if(channel.options.length===1) {
      for(const c of channels)channel.add(new Option(fmtChannel(c.slug),c.slug))
    }
    incidentFilters.hidden = false
    html=table('告警事件',['最近更新','渠道','模型 / 账号','告警规则','级别','详情','次数','状态'],
      incidents.map(a=>[
        time(a.ts),
        fmtChannel(a.channelSlug),
        a.model,
        fmtRule(a.type),
        severityBadge(a.severity),
        a.message||'—',
        a.occurrences,
        stateZh[a.state]||a.state
      ]),
      '暂无告警事件。',
      i=>detailButton('incidents',incidents[i].id)+' '+(incidents[i].acked?'已确认':!readOnly&&incidents[i].state==='open'?action('确认',i):''),
      null,
      [5]
    )
    html+='<p>确认后停止重复提醒，并取消尚未领取的合并通知。已领取的投递不受影响。</p>'
    perform=i=>api('incidents/'+incidents[i].id+'/ack',{})
  } else if (tab==='Baselines') {
    const {live,golden}=await api('baselines')
    html=table('实时滑动窗口',['分组桶','样本数','中位 TPS','中位 TTFT (ms)','各指标预热'],live.map(b=>[bucket(b.bucket),b.samples,b.metrics.tps?.toFixed(1),b.metrics.ttft,progressText(b.progress)]),'等待正常且无告警的完成样本。',i=>action('冻结基线',i),null,[4])
    html+=table('黄金基线版本',['分组桶','版本','冻结时间'],golden.map(g=>[bucket(g.bucket),g.version,time(g.ts)]),'冻结一个实时窗口即可创建首个黄金基线版本。',i=>golden[i].active?'生效中':action('激活',live.length+i))
    perform=i=>i<live.length?api('baselines/freeze',{bucket:live[i].bucket}):api('baselines/'+golden[i-live.length].id+'/activate',{})
  } else if (tab==='Control') {
    const [status,log]=await Promise.all([api('breakers'),api('control-log')])
    const {channels,newApiEnabled,breakerEnabled,dryRun}=status
    const settings=s=>s ? s.priority+' / '+s.status : '—'
    const mode=!breakerEnabled?'自动熔断已关闭':dryRun?'演练模式（Dry Run）· 仅记录日志，不修改远端':'在线自动控制已启用'
    html=newApiEnabled ? '<article class="mode">'+mode+'</article>' : $('#standalone-template').innerHTML
    if(controlResult)html+='<section role="status"><h2>最近控制结果</h2><pre>'+esc(JSON.stringify(controlResult,(k,v)=>k==='reason'?controlReason(v):v,2))+'</pre></section>'
    html+=table('熔断器状态',['渠道','状态','演练模式','New API ID','优先级 / 状态（原始 → 当前）','失败次数','下次探测','最近原因'],
      channels.map(c=>[c.slug,(breakerStateZh[c.state]||c.state)+(c.paused?' · 已暂停':''),c.dryRun?'是':'否',c.newApiChannelId,
        settings(c.original)+' → '+settings(c.applied),c.failures,c.nextHalfOpenAt==null?'—':time(c.nextHalfOpenAt*1000),controlReason(c.lastReason)]),
      '未配置命名渠道。',i=>!newApiEnabled||!channels[i].newApiChannelId?'—':
        action('模拟',i)+(channels[i].original?' '+action('恢复',i+channels.length):''))
    html+=table('控制操作日志',['时间','渠道','动作','状态','原因','未覆盖分组 / 模型'],
      log.map(a=>[time(a.ts),a.channelSlug,fmtRule(a.action,actionZh),breakerStateZh[a.state]||a.state,controlReason(a.reason),a.details.uncovered?.map(p=>p.join(' / ')).join(', ')]),'暂无控制操作记录。')
    perform=async i=>{
      const restore=i>=channels.length,c=channels[i%channels.length]
      const path='breakers/'+c.slug+'/'
      controlling=true
      try {
        if(restore){
          const apply=!dryRun
          if(apply&&!confirm('确认将 '+c.slug+' 恢复为 优先级 / 状态 '+settings(c.original)+'？'+(c.paused?' 此操作会覆盖当前的远端配置。':'')))return
          controlResult=await api(path+'restore',{apply})
        }else controlResult=await api(path+'simulate',{})
      }finally{controlling=false}
    }
  }
  if(id!==generation)return
  const y=scrollY,positions=[...view.querySelectorAll('section')].map(el=>el.scrollLeft)
  view.innerHTML=html
  view.querySelectorAll('section').forEach((el,i)=>{el.scrollLeft=positions[i]||0})
  if(readOnly)view.querySelectorAll('[data-index]').forEach(b=>b.disabled=true)
  scrollTo(0,y)
  strip?.then(markup=>{
    newApiStrip=markup
    if(id!==generation)return
    view.querySelector('.newapi-strip')?.remove()
    view.querySelector('.cards')?.insertAdjacentHTML('afterend',markup)
  })
  const shown=pages
  view.onclick=async e=>{
    if(e.target.closest('.attention a[href="#Alerts"]')){
      incidentFilters.reset()
      return
    }
    const {detail:target,page,silence,minutes}=e.target.dataset
    if(target)return detail(target).catch(fail)
    if(page){pages=page==='prev'?shown.slice(0,-1):[...shown,page];return load()}
    if(silence){
      controlling=true;e.target.disabled=true
      try{await api('quotas/'+silence+'/silence',{minutes:Number(minutes)});await refresh()}catch(err){fail(err)}finally{controlling=false;e.target.disabled=false}
      return
    }
    const {newapiRange,newapiRefresh}=e.target.dataset
    if(newapiRange){newApiRange=newapiRange;return load()}
    if(newapiRefresh){
      e.target.disabled=true
      newApiForce=true
      try{await refresh()}catch(err){fail(err)}finally{e.target.disabled=false}
      return
    }
    if(e.target.dataset.quotaCheck){
      e.target.disabled=true
      controlling=true
      e.target.textContent='检测中…'
      try{await api('quotas/check',{});await refresh()}catch(err){fail(err)}
      finally{controlling=false;e.target.disabled=false;e.target.textContent='立即检测'}
      return
    }
    const i=e.target.dataset.index
    if(i===undefined)return
    e.target.disabled=true
    try {await perform(Number(i));await refresh()}catch(err){fail(err);e.target.disabled=false}
  }
  synced()
}
function synced(){
  $('#error').textContent=''
  $('#sync').textContent=(readOnly?'只读 · ':'')+'已同步 '+new Date().toLocaleTimeString('zh-CN',{hour12:false})
  $('form').hidden=true
}
function fail(e){$('#error').textContent=e instanceof TypeError?'页面渲染失败：'+e.message:e.message;$('#sync').textContent='同步失败'}
const load=()=>refresh().catch(fail)
$('form').onsubmit=e=>{e.preventDefault();accessKnown=false;token=$('input').value;$('input').value='';load()}
for(const form of [incidentFilters,auditFilters]) {
  form.onsubmit=e=>{e.preventDefault();load()}
  form.onchange=e=>{if(e.target.matches('select,[type=checkbox]'))load()}
  form.onreset=()=>{if(!form.hidden)setTimeout(load,0)}
}
$('#refresh').onclick=select.onchange=window.onhashchange=load

let timer, inFlight=0, running=false
const schedule=()=>{clearTimeout(timer);timer=setTimeout(poll,running&&location.hash==='#Probes'?2000:15000)}
const track=work=>async(...args)=>{
  inFlight++
  try{return await work(...args)}finally{inFlight--;schedule()}
}
const refresh=track(render), queue=track(renderQueue)
function poll(){
  const focus=document.activeElement
  const typing=focus?.type==='text'&&[filters,incidentFilters,auditFilters].some(form=>form.contains(focus))
  if(inFlight||document.hidden||controlling||dialog.open||typing||!$('form').hidden)return schedule()
  if(location.hash==='#Probes')queue(generation).catch(fail)
  else if(location.hash!=='#Gallery')load()
  else schedule()
}

let selectedRun, estimateVersion=0, galleryVersion=0, queueVersion=0
const input=name=>view.querySelector('[name="'+name+'"]')
const active=r=>['QUEUED','RUNNING','CANCELLING'].includes(r.status)
async function activeTab(tab,id){
  const channels=await api('channels')
  if(id!==generation)return
  view.onclick=null
  view.replaceChildren($('#'+tab.toLowerCase()+'-template').content.cloneNode(true))
  for(const c of channels)input('channel').add(new Option(fmtChannel(c.slug),c.slug))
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
        $('output').textContent='请输入有效的随机种子与上下文长度。'
        return
      }
      const e=await api('probes/estimate',body)
      if(id!==generation||version!==estimateVersion)return
      $('output').textContent='模型 '+e.model+' · 协议 '+e.protocol+' · 预计 '+e.calls+' 次请求'+(e.externalFpd?' + lmfpd':'')+
        ' · 上限 '+e.tokens.toLocaleString()+' tokens · 约 $'+e.cost.toFixed(4)+
        (['pelican','suite'].includes(body.probe)?(body.seed?' · 变体种子 SVG':' · 标准题 SVG'):'')
      $('#run').disabled=false
    }
    if(!readOnly)view.querySelector('.controls').oninput=()=>estimate().catch(fail)
    $('#run').onclick=async e=>{
      e.target.disabled=true
      try{
        selectedRun=(await api('probes/run',request())).runId
        await queue(id)
      }catch(err){fail(err)}finally{e.target.disabled=false}
    }
    if(readOnly){$('#run').disabled=true;await queue(id)}else await Promise.all([estimate(),queue(id)])
  }else{
    $('h1').textContent='鹈鹕 SVG 画廊'
    $('#filter').onclick=()=>gallery(id).catch(fail)
    $('#lock').onchange=()=>gallery(id).catch(fail)
    await gallery(id)
  }
  if(id===generation)synced()
}
async function renderQueue(id){
  if(!$('#queue'))return
  const version=++queueVersion
  const runs=await api('probes')
  if(id!==generation||version!==queueVersion)return
  running=runs.some(active)
  $('#queue').innerHTML=table('队列与近期运行',['任务 ID','开始时间','探针','渠道','模型','种子','状态','评分','费用'],
    runs.map(r=>[r.runId,time(r.ts),r.probe,fmtChannel(r.channel),r.model,r.seedText,probeStatusZh[r.status]||r.status,r.score,r.cost==null?'—':'$'+r.cost.toFixed(4)]),
    '暂无运行记录，请在上方选择探针与渠道发起测试。',i=>action('查看',i)+(!readOnly&&active(runs[i])?' '+action('取消',i+runs.length):''))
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
  if(id===generation)$('#sync').textContent=(readOnly?'只读 · ':'')+'已同步 '+new Date().toLocaleTimeString('zh-CN',{hour12:false})
}
async function inspect(id,run){
  const data=await api('probes/'+run)
  if(id!==generation||run!==selectedRun)return
  $('#result').hidden=false
  $('#result h2').textContent='任务 #'+run+' · '+(probeStatusZh[data.status]||data.status)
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
  grid.innerHTML=rows.map(r=>'<article><div class="bar"><strong>'+esc(fmtChannel(r.channel))+'</strong><b>'+esc(r.score)+'/100</b></div>'+
    esc(r.model)+' · '+esc(time(r.ts))+'<br>种子 '+esc(r.seed)+' · 任务 #'+esc(r.runId)+
    '<img loading="lazy" alt="净化后的鹈鹕 SVG 预览">'+Object.entries(caps).map(([name,max])=>
      '<div class="metric">'+esc(pelicanZh[name]||name)+'<progress max="'+max+'" value="'+esc(r.breakdown?.[name]??0)+'"></progress>'+esc(r.breakdown?.[name]??0)+'/'+max+'</div>').join('')+'</article>').join('')||
    '<section><h2>暂无匹配的 SVG 样本</h2><p>请先运行 pelican 探针以生成对比样本。</p></section>'
  const images=grid.querySelectorAll('img')
  const stale=()=>id!==generation||version!==galleryVersion
  const jobs=rows.entries()
  const worker=async()=>{
    for(const [i,row] of jobs){
      const src='/api/v3/artifacts/'+row.artifactId+'/preview'
      const img=images[i]
      if(!token){img.src=src;continue}
      try{
        const res=await fetch(src,{headers:{Authorization:'Bearer '+token}}).catch(network)
        if(!res.ok)throw Error('HTTP '+res.status)
        const blob=await res.blob().catch(network)
        if(stale())return
        img.loading='eager'
        const url=URL.createObjectURL(blob)
        img.onload=img.onerror=()=>URL.revokeObjectURL(url)
        img.src=url
      }catch(err){
        if(stale())return
        const note=document.createElement('p')
        note.textContent='预览加载失败：'+err.message
        img.replaceWith(note)
      }
    }
  }
  await Promise.all(Array.from({length:4},worker))
  if(stale())return
  synced()
}
load()
