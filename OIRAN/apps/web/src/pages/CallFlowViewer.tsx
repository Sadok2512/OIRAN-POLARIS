import { withDataset } from '../services/datasetScope';
import { useEffect, useMemo, useState, type PointerEvent as ReactPointerEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { ChevronDown, ChevronRight, Copy, Download, Filter, Lock, Maximize2, Search, ShieldAlert, ZoomIn, ZoomOut } from 'lucide-react';
import { api, downloadExport } from '../services/api';
import type { CallFlow, CallFlowEvent, CorrelationEdge, InformationElement, Session, SessionCorrelations } from '../types/api';
import { LoadingState, ErrorState, EmptyState } from '../components/AsyncState';
import { StatusBadge } from '../components/StatusBadge';
import { InspectorTabs } from '../components/InspectorTabs';
import { formatTimestampUtc } from '../utils/time';
import { withholdIdentity } from '../utils/identityIes';
import { assessCorrelations, type BridgeAssessment } from '../correlation/statusMapping';

// Backend routes for per-frame hex and session PCAP slice are not registered
// (grep '/download' OIRAN/apps/api/src/lib.rs → 0 match). The buttons stay
// locked and surface the exact reason to the operator — never a fake success.
const DOWNLOAD_LOCKED_REASON = 'GET /captures/:id/download is not served yet (404)';

const participantPriority=['UE','gNB','eNB','AMF','SCP','MME','SGW','SMF','UPF','PGW'];
const queryString=(params:URLSearchParams)=>{const value=params.toString();return value?`?${value}`:''};

// 2.8.0: extract the N3 flow aggregate information produced by
// live-probe-n3-flow-aggregator. The aggregator collapses an uplink
// or downlink G-PDU stream into ONE event carrying `aggregate_packet_count`
// (gtpu_frame_count), the (ipv4, teid) tuple, and the first/last packet
// in canonical `(capture_id, packet_number, event_id)` order via
// `packet_references[0]` and `packet_references.at(-1)`.
// A classic single-G-PDU event (no aggregator) returns null and the UI
// falls back to the per-packet display.
export interface N3Aggregate {
  teid:string|null;
  endpointIp:string|null;
  qfi:string|null;
  gtpuFrameCount:number|null;
  firstPacket:number|null;
  lastPacket:number|null;
}
function findIeValue(event:CallFlowEvent,name:string):string|null{
  const needle=name.toLowerCase();
  for(const ie of event.decoded_ie_tree){
    if(ie.name.toLowerCase()===needle&&ie.value!=null)return ie.value;
  }
  return null;
}
export function n3Aggregate(event:CallFlowEvent):N3Aggregate|null{
  if(event.protocol!=='GTP-U'||event.decoder_name!=='live-probe-n3-flow-aggregator')return null;
  const packetCountRaw=findIeValue(event,'aggregate_packet_count');
  const gtpuFrameCount=packetCountRaw!==null?Number.parseInt(packetCountRaw,10):null;
  const first=event.packet_references[0]?.packet_number??null;
  const last=event.packet_references.at(-1)?.packet_number??first;
  // The composed value lives either in a dedicated IE or is decomposed
  // into `teid` / `endpoint_ip` lookup keys. Keep this tolerant.
  const teid=findIeValue(event,'teid')??findIeValue(event,'gtp_teid');
  const endpointIp=findIeValue(event,'tunnel_endpoint_ip')??findIeValue(event,'endpoint_ip');
  const qfi=findIeValue(event,'qfi');
  return {teid,endpointIp,qfi,gtpuFrameCount:Number.isFinite(gtpuFrameCount)?gtpuFrameCount:null,firstPacket:first,lastPacket:last};
}
export function n3AggregateLabel(agg:N3Aggregate):string{
  const parts:string[]=[];
  if(agg.gtpuFrameCount!=null)parts.push(`${agg.gtpuFrameCount} frames`);
  if(agg.firstPacket!=null&&agg.lastPacket!=null){
    parts.push(agg.firstPacket===agg.lastPacket?`#${agg.firstPacket}`:`#${agg.firstPacket}→#${agg.lastPacket}`);
  }
  if(agg.teid)parts.push(`TEID=${agg.teid}`);
  if(agg.endpointIp)parts.push(agg.endpointIp);
  return parts.join(' · ');
}

export function CallFlowViewer(){
  const {sessionId}=useParams();
  const [params,setParams]=useSearchParams();
  const datasetId=params.get('dataset_id')??'',captureId=params.get('capture_id')??'',probeId=params.get('probe_id')??'';
  const available=useQuery({queryKey:['callflow-sessions',datasetId],queryFn:()=>api<Session[]>(`/sessions?page_size=100${datasetId?`&dataset_id=${encodeURIComponent(datasetId)}`:''}`).then(x=>x.data),enabled:!sessionId});
  const session=useQuery({queryKey:['callflow-session',datasetId,sessionId],queryFn:()=>api<{summary:Session}>(withDataset(`/sessions/${sessionId}`,datasetId)).then(x=>x.data),enabled:!!sessionId});
  const [cursorHistory,setCursorHistory]=useState<string[]>([]);
  const cursor=cursorHistory.at(-1)??null;
  useEffect(()=>setCursorHistory([]),[datasetId,sessionId]);
  const query=useQuery({queryKey:['callflow',datasetId,sessionId,cursor],queryFn:()=>api<CallFlow>(withDataset(`/sessions/${sessionId}/callflow?limit=100${cursor?`&cursor=${encodeURIComponent(cursor)}`:''}`,datasetId)).then(x=>x.data),enabled:!!sessionId});
  const correlations=useQuery({queryKey:['session-correlations',datasetId,sessionId],queryFn:()=>api<SessionCorrelations>(withDataset(`/sessions/${sessionId}/correlations`,datasetId)).then(x=>x.data),enabled:!!sessionId,staleTime:0,refetchOnMount:'always'});
  const search=params.get('search')??'',iface=params.get('interface')??'',protocol=params.get('protocol')??'',procedure=params.get('procedure')??'',selectedId=params.get('event_id')??'',allEvents=params.get('scope')==='all';
  const [zoom,setZoom]=useState(1),[collapsed,setCollapsed]=useState<Set<string>>(new Set()),[leftWidth,setLeftWidth]=useState(210),[rightWidth,setRightWidth]=useState(390);
  const setParam=(key:string,value:string)=>{const next=new URLSearchParams(params);value?next.set(key,value):next.delete(key);setParams(next)};
  const data=query.data;
  const pageStart=data?.pagination?cursorHistory.length*data.pagination.limit+1:1;
  const pageEnd=data?.pagination?pageStart+data.pagination.returned_events-1:data?.events.length??0;
  const correlationStatus=correlations.data?.status??data?.correlation_status;
  const correlationEdges=correlations.data?.edges??[];
  const correlationAssessments=useMemo(()=>data&&correlationStatus?assessCorrelations(data.technology,data.interfaces,correlationStatus,correlationEdges):[],[data,correlationStatus,correlationEdges]);
  const correlationBridges=correlationAssessments.filter(assessment=>assessment.key!=='E2E');
  const e2eAssessment=correlationAssessments.find(assessment=>assessment.key==='E2E');
  // LOT 3: messages are rendered in the order the API returned them.
  // No .sort() on timestamp here — if the backend sends events out of
  // order, that is a signal, not something the UI should hide.
  const events=useMemo(()=>data?.events.filter(event=>(allEvents||event.association==='SESSION')&&(!search||event.message_name.toLowerCase().includes(search.toLowerCase()))&&(!iface||event.interface===iface)&&(!protocol||event.protocol===protocol)&&(!procedure||event.procedure_group===procedure)&&!collapsed.has(event.procedure_group))??[],[data,allEvents,search,iface,protocol,procedure,collapsed]);
  const selected=data?.events.find(event=>event.event_id===selectedId);
  const participants=useMemo(()=>{
    if(!data)return [];
    const roles=new Set(data.participants.map(participant=>participant.role));
    data.events.forEach(event=>{if(event.source_participant)roles.add(event.source_participant);if(event.destination_participant)roles.add(event.destination_participant)});
    return [...roles].filter(role=>role&&role!=='UNKNOWN').sort((a,b)=>{const left=participantPriority.indexOf(a),right=participantPriority.indexOf(b);return (left<0?99:left)-(right<0?99:right)||a.localeCompare(b)}).map(role=>data.participants.find(participant=>participant.role===role)??{id:role.toLowerCase().replaceAll(' ','-'),role,addresses:[]});
  },[data]);
  const viewWidth=Math.max(760,participants.length*210),margin=72;
  const xByRole=useMemo(()=>new Map(participants.map((participant,index)=>[participant.role,participants.length===1?viewWidth/2:margin+index*((viewWidth-margin*2)/(participants.length-1))])),[participants,viewWidth]);
  const procedureMeta=useMemo(()=>data?.procedures.map(item=>{const procedureEvents=data.events.filter(event=>item.event_ids.includes(event.event_id));return {...item,count:procedureEvents.length,start:procedureEvents[0]?.timestamp,end:procedureEvents.at(-1)?.timestamp,interfaces:[...new Set(procedureEvents.map(event=>event.interface))]}})??[],[data]);
  const contextMismatch=!!datasetId&&!!session.data&&session.data.summary.dataset_id!==datasetId;
  const beginResize=(side:'left'|'right')=>(event:ReactPointerEvent)=>{event.preventDefault();const startX=event.clientX,start=side==='left'?leftWidth:rightWidth;const move=(moveEvent:PointerEvent)=>{const delta=moveEvent.clientX-startX;side==='left'?setLeftWidth(Math.min(300,Math.max(170,start+delta))):setRightWidth(Math.min(520,Math.max(320,start-delta)))};const stop=()=>{window.removeEventListener('pointermove',move);window.removeEventListener('pointerup',stop)};window.addEventListener('pointermove',move);window.addEventListener('pointerup',stop)};
  if(!sessionId){if(available.isLoading)return <LoadingState/>;if(available.error)return <ErrorState error={available.error as Error} retry={()=>void available.refetch()}/>;return <div className="page-stack"><section className="page-intro"><div><p className="eyebrow">INVESTIGATION</p><h1>Call Flow Viewer</h1><p>Select an independently reconstructed session.</p></div></section><section className="panel session-picker">{available.data?.length?available.data.map(item=>{const next=new URLSearchParams(params);next.set('dataset_id',item.dataset_id);next.set('session_id',item.session_id);return <Link key={item.session_id} className="session-choice" to={`/investigation/callflow/${item.session_id}${queryString(next)}`}><span><b>{item.session_id}</b><small>{item.ue_pseudonym} · PDU {item.pdu_session_id}</small></span><StatusBadge value={item.correlation_status}/></Link>}):<EmptyState title="No reconstructed sessions in this dataset"/>}</section></div>}
  if(query.isLoading||session.isLoading||correlations.isLoading)return <LoadingState/>;
  if(query.error||session.error||correlations.error||!data)return <ErrorState error={(query.error||session.error||correlations.error) as Error??new Error('Call Flow unavailable')} retry={()=>{void query.refetch();void session.refetch();void correlations.refetch()}}/>;
  if(contextMismatch)return <div className="page-stack"><section className="state-box error"><strong>Session outside the selected dataset</strong><span>Requested dataset: {datasetId}. Actual dataset: {session.data?.summary.dataset_id}. OIRAN did not switch context.</span></section></div>;
  const backParams=new URLSearchParams(params);backParams.delete('event_id');backParams.delete('interface');backParams.delete('protocol');backParams.delete('procedure');backParams.delete('scope');
  return <div className="callflow-page">
    <section className="page-intro compact"><div><p className="eyebrow">INVESTIGATION · DIRECTIONAL SEQUENCE · UTC</p><h1>Call Flow Viewer</h1><p><span className="mono">{data.session_id}</span> · {data.accounting.session_events} Persisted session events · {data.interfaces.join(' / ')}</p></div><div className="header-actions"><Link className="btn" to={`/investigation/sessions/${data.session_id}${queryString(backParams)}`}>Back to session</Link><StatusBadge value={`E2E_${e2eAssessment?.status??'NOT_EVALUATED'}`}/><button className="btn" onClick={()=>void downloadExport(data.session_id,'html',datasetId)}><Download/>HTML</button><button className="btn" onClick={()=>void downloadExport(data.session_id,'json',datasetId)}><Download/>JSON</button><button className="btn" disabled aria-disabled="true" title={DOWNLOAD_LOCKED_REASON} data-testid="callflow-download-frame"><Lock size={14}/>Download frame</button><button className="btn" disabled aria-disabled="true" title={DOWNLOAD_LOCKED_REASON} data-testid="callflow-pcap-slice"><Lock size={14}/>PCAP slice</button></div></section>
    <section className="callflow-toolbar"><label className="search-box"><Search/><input aria-label="Search messages" value={search} onChange={event=>setParam('search',event.target.value)} placeholder="Search message"/></label><select aria-label="Interface filter" value={iface} onChange={event=>setParam('interface',event.target.value)}><option value="">All interfaces</option>{data.interfaces.map(value=><option key={value}>{value}</option>)}</select><select aria-label="Protocol filter" value={protocol} onChange={event=>setParam('protocol',event.target.value)}><option value="">All protocols</option>{[...new Set(data.events.map(event=>event.protocol))].map(value=><option key={value}>{value}</option>)}</select><label className="toggle"><input type="checkbox" checked={allEvents} onChange={event=>setParam('scope',event.target.checked?'all':'')}/><span/>All capture events</label>{data.pagination&&<div className="callflow-pagination" data-testid="callflow-pagination"><button className="btn small" disabled={!cursorHistory.length} onClick={()=>setCursorHistory(current=>current.slice(0,-1))}>Previous</button><span>{pageStart}–{pageEnd} of {data.pagination.total_events} Served events (after server enrichment and filtering)</span><button className="btn small" disabled={!data.pagination.next_cursor} onClick={()=>{if(data.pagination?.next_cursor)setCursorHistory(current=>[...current,data.pagination!.next_cursor!])}}>Next</button></div>}<button className="icon-btn" aria-label="Fit to width" onClick={()=>setZoom(1)}><Maximize2/></button><button className="icon-btn" aria-label="Zoom out" onClick={()=>setZoom(value=>Math.max(.7,value-.1))}><ZoomOut/></button><span className="zoom-value">{Math.round(zoom*100)}%</span><button className="icon-btn" aria-label="Zoom in" onClick={()=>setZoom(value=>Math.min(1.7,value+.1))}><ZoomIn/></button></section>
    <div className="analysis-layout" style={{gridTemplateColumns:`${leftWidth}px 5px minmax(580px,1fr) 5px ${rightWidth}px`}}><aside className="analysis-left"><div className="analysis-title"><Filter/>Procedures</div><button className={!procedure?'tree active':'tree'} onClick={()=>setParam('procedure','')}><span>All observed procedures</span><b>{allEvents?data.events.length:data.accounting.session_events}</b></button>{procedureMeta.filter(item=>allEvents||item.name!=='Background / Lifecycle').map(item=><div className="procedure-node" key={item.id}><button className="collapse-procedure" aria-label={`${collapsed.has(item.name)?'Expand':'Collapse'} ${item.name}`} onClick={()=>setCollapsed(current=>{const next=new Set(current);next.has(item.name)?next.delete(item.name):next.add(item.name);return next})}>{collapsed.has(item.name)?<ChevronRight/>:<ChevronDown/>}</button><button className={procedure===item.name?'tree active':'tree'} onClick={()=>setParam('procedure',procedure===item.name?'':item.name)}><span>{item.name}<small>{item.start?formatTimestampUtc(item.start):'No timestamp'}<br/>{item.interfaces.join(' · ')}</small></span><b>{item.count}</b></button></div>)}<div className="procedure-actions"><button onClick={()=>setCollapsed(new Set())}>Expand all</button><button onClick={()=>setCollapsed(new Set(procedureMeta.map(item=>item.name)))}>Collapse all</button></div><BridgeEvidence assessments={correlationAssessments}/></aside>
      <button className="resize-handle" aria-label="Resize procedure panel" onPointerDown={beginResize('left')}/>
      <main className="flow-canvas"><div className="actor-bar" style={{gridTemplateColumns:`repeat(${Math.max(1,participants.length)},1fr)`}}>{participants.map(participant=><div key={participant.id}><b>{participant.role}</b><small>{participant.addresses.join(' · ')||'Observed endpoint'}</small></div>)}</div>{events.length?<><div className="svg-scroll"><svg aria-label="Directional signaling call flow" viewBox={`0 0 ${viewWidth} ${Math.max(330,events.length*62+38)}`} style={{width:`${zoom*100}%`,minWidth:viewWidth}}><defs>{['n2','sbi','n3','n4','neutral','failure','partial'].map(color=><marker key={color} id={`arrow-${color}`} markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z"/></marker>)}</defs>{participants.map(participant=><line className="lifeline" key={participant.id} x1={xByRole.get(participant.role)} x2={xByRole.get(participant.role)} y1="0" y2={events.length*62+38}/>)}{events.map((event,index)=><FlowArrow key={event.event_id} event={event} index={index} viewWidth={viewWidth} xByRole={xByRole} selected={event.event_id===selectedId} showProcedure={index===0||events[index-1]?.procedure_group!==event.procedure_group} onSelect={()=>setParam('event_id',event.event_id)}/>)}</svg></div><div className="message-index"><div className="message-index-head"><span>UTC timestamp</span><span>Message</span><span>Path</span><span>Status</span></div>{events.map(event=>{const agg=n3Aggregate(event);return <button key={event.event_id} className={event.event_id===selectedId?'selected':''} data-testid={agg?'flow-event-n3-aggregate':undefined} onClick={()=>setParam('event_id',event.event_id)}><time>{formatTimestampUtc(event.timestamp)}</time><span><b>{event.message_name}</b><small>{event.protocol} · {event.interface}{agg?` · ${n3AggregateLabel(agg)}`:event.protocol==='GTP-U'?' · DATA FLOW':''}</small></span><span>{event.source_participant} → {event.destination_participant}</span><StatusBadge value={event.decoding_status}/></button>})}</div></>:<EmptyState title="No events match the active filters"/>}</main>
      <button className="resize-handle" aria-label="Resize message inspector" onPointerDown={beginResize('right')}/>
      <aside className="analysis-right"><MessageInspector event={selected} edges={correlationEdges.filter(edge=>edge.source_event_id===selectedId||edge.target_event_id===selectedId)} datasetId={datasetId||session.data?.summary.dataset_id} probeId={probeId}/></aside>
    </div>
  </div>;
}

function BridgeEvidence({assessments}:{assessments:BridgeAssessment[]}){
  return <div className="mini-evidence" data-testid="bridge-evidence"><h3>Correlation bridges</h3><dl>{assessments.flatMap(assessment=>[<dt key={`${assessment.key}-label`}>{assessment.label}</dt>,<dd key={`${assessment.key}-status`}><StatusBadge value={assessment.status}/></dd>])}</dl><div className="bridge-details">{assessments.map(assessment=><details key={assessment.key} data-testid={`bridge-${assessment.key}`} data-status={assessment.status}><summary><span>{assessment.label}</span><StatusBadge value={assessment.status}/></summary><p>{assessment.reason}</p><dl><dt>Engine status</dt><dd>{assessment.rawStatus??'NOT PROVIDED'}</dd><dt>Matched rules</dt><dd className="mono break" data-testid={`bridge-${assessment.key}-rules`}>{assessment.matchedRules.join(' · ')||'NONE'}</dd><dt>Evidence IDs</dt><dd className="mono break">{assessment.evidenceIds.join(' · ')||'NONE'}</dd><dt>DSN</dt><dd className="mono break">{assessment.dsn.join(' · ')||'NONE'}</dd><dt>Matching keys</dt><dd className="mono break">{assessment.matchingIdentifiers.join(' · ')||'NONE'}</dd></dl></details>)}</div></div>;
}

function FlowArrow({event,index,viewWidth,xByRole,selected,showProcedure,onSelect}:{event:CallFlowEvent;index:number;viewWidth:number;xByRole:Map<string,number>;selected:boolean;showProcedure:boolean;onSelect:()=>void}){
  const y=index*62+46,x1=xByRole.get(event.source_participant),x2=xByRole.get(event.destination_participant),known=x1!==undefined&&x2!==undefined&&x1!==x2;
  const interfaceTone=event.interface.toLowerCase(),statusTone=event.semantic_status==='FAILURE'?'failure':event.decoding_status==='PARTIAL'?'partial':['n2','sbi','n3','n4'].includes(interfaceTone)?interfaceTone:'neutral';
  const agg=n3Aggregate(event);
  const middle=known?((x1 as number)+(x2 as number))/2:viewWidth/2;
  const label=agg?`DATA · ${event.message_name} · ${n3AggregateLabel(agg)}`:event.protocol==='GTP-U'?`DATA · ${event.message_name}`:event.message_name;
  return <g className={`flow-event ${statusTone} ${event.protocol==='GTP-U'?'data-flow':''} ${known?'':'unresolved'} ${selected?'selected':''}`} role="button" tabIndex={0} aria-label={`${event.message_name}, ${event.protocol}, ${event.source_participant} to ${event.destination_participant}`} onClick={onSelect} onKeyDown={key=>{if(key.key==='Enter'||key.key===' ')onSelect()}}>{showProcedure&&<><rect className="procedure-band" x="0" y={y-34} width={viewWidth} height="18"/><text className="procedure-band-label" x="10" y={y-21}>{event.procedure_group}</text></>}<rect className="row-hit" x="0" y={y-16} width={viewWidth} height="46"/>{known?<><line className="message-line" x1={x1} x2={x2} y1={y+12} y2={y+12} markerEnd={`url(#arrow-${statusTone})`}/><circle className="endpoint-dot" cx={x1} cy={y+12} r="2.5"/></>:<line className="message-line unresolved-line" x1={middle-72} x2={middle+72} y1={y+12} y2={y+12}/>}<text className="message-label" x={middle} y={y} textAnchor="middle">{label}</text><text className="message-meta" x={middle} y={y+10} textAnchor="middle">{formatTimestampUtc(event.timestamp)} · {event.interface}{known?'':' · DIRECTION UNRESOLVED'}</text>{event.association==='BACKGROUND'&&<text className="background-tag" x="8" y={y+15}>BACKGROUND</text>}</g>;
}

function MessageInspector({event,edges,datasetId,probeId}:{event?:CallFlowEvent;edges:CorrelationEdge[];datasetId?:string;probeId?:string}){
  if(!event)return <EmptyState title="Select a message"><span>Choose an arrow or message row to inspect decoded fields and provenance.</span></EmptyState>;
  // LOT 3: subscriber / equipment identities are withheld before any IE
  // tree is rendered. The banner tells the operator exactly how many IEs
  // were hidden; the Raw Hex tab is already honest about the absence of
  // raw bytes (OIRAN never synthesises them), so no change is needed there.
  const {tree:safeIeTree,withheldCount}=withholdIdentity(event.decoded_ie_tree);
  const withheldBanner=withheldCount>0
    ?<div className="withheld-banner" data-testid="identity-withheld-banner" role="status"><ShieldAlert size={14}/><span><b>{withheldCount} identity {withheldCount===1?'IE':'IEs'} withheld.</b> Mobile identities are never displayed, and this message is shown without raw bytes.</span></div>
    :null;
  const agg=n3Aggregate(event);
  return <div className="inspector"><div className="inspector-head"><div><p className="eyebrow">MESSAGE INSPECTOR</p><h2>{event.message_name}</h2><span>{event.protocol} · {event.interface}</span></div><StatusBadge value={event.decoding_status}/></div><InspectorTabs tabs={[
    {id:'overview',label:'Overview',content:<dl className="detail-list"><dt>Timestamp</dt><dd className="mono">{formatTimestampUtc(event.timestamp)}</dd><dt>Path</dt><dd>{event.source_participant} → {event.destination_participant}</dd><dt>Direction</dt><dd>{event.direction||'UNKNOWN'}</dd><dt>Procedure</dt><dd>{event.procedure_group}</dd><dt>Association</dt><dd>{event.association}</dd><dt>Decoder</dt><dd>{event.decoder_name} {event.decoder_version}</dd>{agg&&<><dt>N3 flow aggregate</dt><dd className="mono" data-testid="n3-aggregate-summary">{n3AggregateLabel(agg)||'empty'}</dd></>}{agg&&agg.firstPacket!=null&&agg.lastPacket!=null&&<><dt>Canonical packet range</dt><dd className="mono">#{agg.firstPacket} → #{agg.lastPacket}</dd></>}{event.errors.length>0&&<><dt>Unresolved</dt><dd>{event.errors.join(' · ')}</dd></>}</dl>},
    {id:'fields',label:`Decoded Fields (${safeIeTree.length})`,content:<>{withheldBanner}<IeTree ies={safeIeTree}/></>},
    {id:'asn1',label:event.protocol==='NGAP'?'ASN.1 Tree':'Protocol Tree',content:<>{withheldBanner}{event.protocol==='NGAP'?<IeTree ies={safeIeTree}/>:<div><p className="protocol-tree-label">{event.protocol} uses its native protocol field hierarchy, not ASN.1.</p><IeTree ies={safeIeTree}/></div>}</>},
    {id:'raw',label:'Raw Hex',content:<div className="masked-raw"><b>Raw bytes not available in this event model</b><p>No packet bytes are exposed, so OIRAN does not synthesize a hex dump or byte ranges.{withheldCount>0?' Identity IEs are withheld; this message is shown without hex.':''}</p><code>{event.raw_payload_reference}</code></div>},
    {id:'json',label:'JSON',content:<pre className="json-view">{JSON.stringify({...event,decoded_ie_tree:safeIeTree,identity_ies_withheld:withheldCount},null,2)}</pre>},
    {id:'evidence',label:`Correlation Evidence (${edges.length})`,content:edges.length?<div className="evidence-list">{edges.map(edge=><article key={edge.edge_id}><StatusBadge value={edge.confidence}/><b>{edge.evidence_type??'UNKNOWN'} · {edge.rule_id} · v{edge.rule_version}</b><p>{edge.evidence_description}</p>{edge.scope&&<small>Scope: {edge.scope}</small>}<div className="chips">{edge.matching_identifiers.map(identifier=><span key={identifier}>{identifier}</span>)}</div>{edge.limitations?.map(limit=><p className="muted" key={limit}>Limitation: {limit}</p>)}</article>)}</div>:<EmptyState title="No cross-interface edge"/>},
    {id:'provenance',label:'Provenance',content:<div className="provenance-summary"><dl className="detail-list"><dt>Probe</dt><dd className="mono break">{probeId||'NOT AVAILABLE'}</dd><dt>Capture</dt><dd className="mono break">{event.capture_id}</dd><dt>Dataset</dt><dd className="mono break">{datasetId||'NOT AVAILABLE'}</dd><dt>Decoder</dt><dd>{event.decoder_name} {event.decoder_version}</dd></dl><div className="provenance-list">{event.packet_references.map(packet=>{const query=new URLSearchParams({capture_id:event.capture_id,event_id:event.event_id,packet_number:String(packet.packet_number)});if(datasetId)query.set('dataset_id',datasetId);return <article key={`${packet.source_file}-${packet.packet_number}`}><b>Packet {packet.packet_number}</b><code>{packet.source_file}</code><small>Offset {packet.byte_offset} · {packet.captured_length}/{packet.original_length} bytes</small><Link className="link-btn" to={`/analysis/packets?${query}`}>Open exact packet</Link></article>})}</div></div>}
  ]}/></div>;
}

function IeTree({ies}:{ies:InformationElement[]}){
  const [search,setSearch]=useState(''),[expanded,setExpanded]=useState<Set<string>>(new Set(ies.slice(0,4).map((_,index)=>String(index))));
  const matches=(ie:InformationElement)=>`${ie.name} ${ie.value??''} ${ie.id??''}`.toLowerCase().includes(search.toLowerCase())||ie.children?.some(matches);
  const visible=ies.filter(matches);
  const allKeys=(nodes:InformationElement[],prefix=''):string[]=>nodes.flatMap((node,index)=>{const key=`${prefix}${index}`;return [key,...allKeys(node.children??[],`${key}.`)]});
  if(!ies.length)return <EmptyState title="No decoded fields"/>;
  return <div className="ie-browser"><div className="ie-tools"><label className="search-box"><Search/><input aria-label="Search decoded fields" value={search} onChange={event=>setSearch(event.target.value)} placeholder="Find field or value"/></label><button onClick={()=>setExpanded(new Set(allKeys(visible)))}>Expand All</button><button onClick={()=>setExpanded(new Set())}>Collapse All</button></div><div className="ie-tree">{visible.map((ie,index)=><IeNode ie={ie} path={String(index)} expanded={expanded} setExpanded={setExpanded} key={`${ie.name}-${index}`}/>)}</div></div>;
}

function IeNode({ie,path,expanded,setExpanded}:{ie:InformationElement;path:string;expanded:Set<string>;setExpanded:(value:Set<string>)=>void}){
  const open=expanded.has(path);return <details open={open} onToggle={event=>{const next=new Set(expanded);event.currentTarget.open?next.add(path):next.delete(path);setExpanded(next)}}><summary><span>{ie.name}</span><StatusBadge value={ie.status}/></summary><dl><dt>Value</dt><dd className="mono break">{ie.value??'Unresolved — raw hash retained'}</dd><dt>Length</dt><dd>{typeof ie.length==='number'?`${ie.length} bytes`:'—'}</dd>{ie.id!=null&&<><dt>Field ID</dt><dd>{ie.id}</dd></>}{ie.raw_sha256&&<><dt>Raw SHA-256</dt><dd className="mono break">{ie.raw_sha256}</dd></>}<dt>Copy</dt><dd><button className="copy-field" onClick={()=>void navigator.clipboard?.writeText(`${ie.name}=${ie.value??'UNRESOLVED'}`)}><Copy/> Name & value</button></dd></dl>{ie.children?.length?<div className="ie-children">{ie.children.map((child,index)=><IeNode ie={child} path={`${path}.${index}`} expanded={expanded} setExpanded={setExpanded} key={`${child.name}-${index}`}/>)}</div>:null}</details>;
}
