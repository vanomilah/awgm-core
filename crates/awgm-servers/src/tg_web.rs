use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use hmac::{Hmac, Mac};
use portable_atomic::{AtomicU64, Ordering};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use crate::guard::{ClientLease, ConnKind, ServerClientGuard, parse_client_ip};
use crate::tg_mtproto::TelegramProxyServer;
use crate::util::{
    IdleTracker, SecretKey32, cancel_or_timeout, is_http_token, link_cancellation, parse_ascii_u64,
    read_bounded_line, strip_http_line_ending,
};

type HmacSha256 = Hmac<Sha256>;

pub const FRAME_HEADER_SIZE: usize = 8;
pub const MAX_FRAME_PAYLOAD: usize = 1024 * 1024;
pub const MAX_STREAM_ID: u32 = 0x00ff_ffff;
pub const MAX_BATCH_FRAMES: usize = 4096;
pub const MAX_CARRIER_BATCH_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CREATE_BODY_BYTES: usize = 64;
pub const INITIAL_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
pub const DATA_CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_CLOSED_STREAM_IDS: usize = 4096;
const QUEUE_ITEM_COST: usize = 256;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADER_COUNT: usize = 64;
const MAX_HTTP_LINE_BYTES: usize = 4096;
const MAX_CONCURRENT_HTTP_CONNS: usize = 512;
const MAX_PROXY_HOPS: usize = 6;
const BODY_READ_DEADLINE: Duration = Duration::from_secs(30);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const WS_MAX_CONTINUATION_FRAMES: usize = 256;
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(), camera=(), clipboard-read=(), clipboard-write=(), display-capture=(), encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-create=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), web-share=(), xr-spatial-tracking=()";

const BUILTIN_WELCOME_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Service</title></head><body><h1>Welcome</h1></body></html>\n";

/// Verbatim `tproxy/bridge/page.go` HTML/JS bridge document for Telegram Desktop & Android WebView.
const BRIDGE_HTML_TEMPLATE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connection</title>
</head>
<body>
<script nonce="__NONCE__">
(()=>{
'use strict';
const relayBase=__RELAY_BASE__,bootstrap=__BOOTSTRAP__,carrierMode=__CARRIER_MODE__;
const fragment=location.hash,androidNonce=/^#android=([A-Za-z0-9_-]{43})$/.exec(fragment)?.[1]||'';
history.replaceState(null,'',location.pathname);
let initialized=false,closed=false,port=null,sessionToken='',createStarted=false;
let queuedBytes=0,queuedItems=0,pollController=null,webSocket=null,webSocketTimer=0;
const pending=[],upPending=[],lanes=new Map(),closedLanes=new Set(),closedLaneOrder=[];
const queueLimit=33554432,queueItemLimit=16384,closedLaneLimit=4096;
const laneQueueLimit=8388608,laneItemLimit=1024,batchLimit=__BATCH_LIMIT__;
let upSequence=1,downCursor='0',upRunning=false;
const status=state=>{if(port&&!closed)port.postMessage({t:'status',state})};
const pause=milliseconds=>new Promise(resolve=>setTimeout(resolve,milliseconds));
const options=(method,token,body,headers,signal,keepalive)=>({
 method,body,signal,keepalive:!!keepalive,mode:'same-origin',credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer',
 headers:Object.assign(token?{Authorization:'Bearer '+token}:{},body?{'Content-Type':'application/octet-stream'}:{},headers||{})
});
const bufferedBytes=()=>{
 let total=webSocket&&webSocket.readyState===WebSocket.OPEN?webSocket.bufferedAmount:0;
 if(carrierMode==='websocket-lanes')for(const lane of lanes.values())if(lane.socket&&lane.socket.readyState===WebSocket.OPEN)total+=lane.socket.bufferedAmount;
 return total;
};
function reserve(data,lane){
 if(!data.byteLength||queuedBytes+bufferedBytes()>queueLimit-data.byteLength||queuedItems>=queueItemLimit)return false;
 if(lane&&(lane.bytes>laneQueueLimit-data.byteLength||lane.items>=laneItemLimit))return false;
 queuedBytes+=data.byteLength;queuedItems++;
 if(lane){lane.bytes+=data.byteLength;lane.items++}
 return true;
}
function release(bytes,items,lane){
 queuedBytes-=bytes;queuedItems-=items;
 if(lane){lane.bytes-=bytes;lane.items-=items}
}
function splitFrames(value){
 const view=new DataView(value),result=[];let offset=0;
 while(offset<value.byteLength){
  if(value.byteLength-offset<8||result.length>=4096)throw new Error('invalid frame batch');
  const type=view.getUint8(offset),id=(view.getUint8(offset+1)<<16)|(view.getUint8(offset+2)<<8)|view.getUint8(offset+3);
  const size=view.getUint32(offset+4),end=offset+8+size;
  if((type===2&&!size)||size>1048576||end>value.byteLength)throw new Error('invalid frame');
  result.push({type,id,data:offset===0&&end===value.byteLength?value:value.slice(offset,end)});offset=end;
 }
 if(!result.length)throw new Error('empty frame batch');
 return result;
}
function frameBound(value,maxFrames,maxBytes){
 const view=new DataView(value);let offset=0,frames=0;
 while(offset<value.byteLength){
  if(value.byteLength-offset<8)throw new Error('invalid frame batch');
  const size=view.getUint32(offset+4),end=offset+8+size;
  if(end>value.byteLength)throw new Error('invalid frame');
  if(frames>0&&(frames>=maxFrames||end>maxBytes))break;
  frames++;offset=end;
 }
 return {frames,bytes:offset};
}
function joinPending(values,lane){
 let total=0,count=0,frames=0;
 while(count<values.length){
  const bound=frameBound(values[count],4096,batchLimit);
  const whole=bound.bytes===values[count].byteLength;
  if(count===0&&!whole){
   const head=new Uint8Array(values[0],0,bound.bytes).slice();
   values[0]=values[0].slice(bound.bytes);
   queuedItems++;if(lane)lane.items++;
   return {body:head.buffer,total:bound.bytes,count:1};
  }
  if(count!==0&&(total+values[count].byteLength>batchLimit||frames+bound.frames>4096))break;
  total+=values[count].byteLength;frames+=bound.frames;count++;
 }
 const joined=new Uint8Array(total);let offset=0;
 for(const data of values.splice(0,count)){joined.set(new Uint8Array(data),offset);offset+=data.byteLength}
 return {body:joined.buffer,total,count};
}
function retryAfterMs(response){
 const header=response.headers.get('Retry-After');
 if(!header)return 0;
 const seconds=Number(header);
 if(Number.isFinite(seconds)&&seconds>=0)return Math.min(seconds*1000,30000);
 const when=Date.parse(header);
 if(Number.isFinite(when)){const delta=when-Date.now();return delta>0?Math.min(delta,30000):0}
 return 0;
}
async function request(path,makeOptions){
 let delay=250,attempt=0;const deadline=Date.now()+90000;
 while(true){
  const requestOptions=makeOptions(),controller=new AbortController();
  const external=requestOptions.signal,abort=()=>controller.abort();
  if(external)external.addEventListener('abort',abort,{once:true});
  requestOptions.signal=controller.signal;
  const timer=setTimeout(abort,90000);
  let wait=0,serviceUnavailable=false;
  try{
   const response=await fetch(relayBase+path,requestOptions);
   if(response.status!==503)return response;
   serviceUnavailable=true;wait=retryAfterMs(response);
   await response.arrayBuffer();
  }catch(error){if(closed||(external&&external.aborted))throw error;attempt++;if(attempt===9)throw new Error('carrier retry limit reached')}
  finally{clearTimeout(timer);if(external)external.removeEventListener('abort',abort)}
  if(serviceUnavailable&&Date.now()>=deadline)throw new Error('carrier retry limit reached');
  status('reconnecting');
  const backoff=wait||(delay+Math.floor(Math.random()*Math.max(1,delay/4)));
  await pause(backoff);
  if(!serviceUnavailable)delay=Math.min(delay*2,5000);
 }
}
function fail(){
 if(closed)return;
 status('failed');
 if(port)port.postMessage({t:'close'});
 close(true);
}
async function createSession(first){
 try{
  status('connecting');
  const response=await request('api/v1/session',()=>options('POST',bootstrap,first));
  if(response.status!==200||response.headers.get('X-Carrier-Mode')!==carrierMode)throw new Error('session creation rejected');
  sessionToken=response.headers.get('X-Session-Token')||'';
  downCursor=response.headers.get('X-Down-Cursor')||'0';
  if(!sessionToken)throw new Error('missing session token');
  if(closed){fetch(relayBase+'api/v1/session',options('DELETE',sessionToken,null,null,undefined,true)).catch(()=>{});return}
  const welcome=await response.arrayBuffer();
  if(carrierMode==='websocket')await openWebSocket();
  if(closed){fetch(relayBase+'api/v1/session',options('DELETE',sessionToken,null,null,undefined,true)).catch(()=>{});return}
  port.postMessage(welcome,[welcome]);
  status('connected');
  for(const data of pending.splice(0)){release(data.byteLength,1,null);queueCarrier(data)}
  if(carrierMode==='https')poll();
  else if(carrierMode==='https-lanes')pollLane(ensureLane(0));
 }catch(error){fail()}
}
function queueCarrier(data){
 try{
  if(carrierMode==='https')queueUp(data);
  else if(carrierMode==='https-lanes')for(const value of splitFrames(data))queueLane(value);
  else if(carrierMode==='websocket')queueWebSocket(data);
  else for(const value of splitFrames(data))queueWebSocketLane(value);
 }catch(error){fail()}
}
function queueUp(data){
 if(!reserve(data,null)){fail();return}
 upPending.push(data);runUp();
}
async function runUp(){
 if(upRunning)return;
 upRunning=true;
 try{
  while(!closed&&sessionToken&&upPending.length){
   const batch=joinPending(upPending,null),sequence=String(upSequence);
   const response=await request('api/v1/up',()=>options('POST',sessionToken,batch.body,{'X-Up-Seq':sequence}));
   if(response.status!==204||response.headers.get('X-Up-Ack')!==sequence)throw new Error('uplink rejected');
   release(batch.total,batch.count,null);port.postMessage({t:'traffic',up:batch.total,down:0});upSequence++;
  }
 }catch(error){fail()}
 finally{upRunning=false;if(!closed&&sessionToken&&upPending.length)runUp()}
}
async function poll(){
 while(!closed&&sessionToken){
  try{
   pollController=new AbortController();
   const response=await request('api/v1/down',()=>options('POST',sessionToken,null,{'X-Down-Cursor':downCursor},pollController.signal));
   if(response.status===204){status('connected');continue}
   if(response.status!==200)throw new Error('downlink rejected');
   const next=response.headers.get('X-Down-Cursor')||'',data=await response.arrayBuffer();
   if(!next||!data.byteLength)throw new Error('invalid downlink response');
   if(closed)return;
   port.postMessage({t:'traffic',up:0,down:data.byteLength});port.postMessage(data,[data]);downCursor=next;status('connected');
  }catch(error){if(!closed)fail();return}
 }
}
function ensureLane(id){
 let lane=lanes.get(id);
 if(!lane){lane={id,sequence:1,cursor:'0',pending:[],bytes:0,items:0,running:false,polling:false,socket:null,timer:0,opened:false,localClosed:false,remoteClosed:false,finished:false};lanes.set(id,lane)}
 return lane;
}
function rememberLaneClosed(id){
 if(!id||closedLanes.has(id))return;
 if(closedLaneOrder.length===closedLaneLimit)closedLanes.delete(closedLaneOrder.shift());
 closedLanes.add(id);closedLaneOrder.push(id);
}
function queueLane(value){
 let lane=lanes.get(value.id);
 if(!lane&&(value.type===2||value.type===3||value.type===4))return;
 if(!lane&&closedLanes.has(value.id))throw new Error('closed lane was reused');
 if(!lane&&value.type!==1)throw new Error('lane did not begin with OPEN');
 lane=lane||ensureLane(value.id);
 if(!reserve(value.data,lane)){fail();return}
 lane.pending.push(value.data);runLaneUp(lane);
}
async function runLaneUp(lane){
 if(lane.running)return;
 lane.running=true;
 try{
  while(!closed&&sessionToken&&lane.pending.length){
   const batch=joinPending(lane.pending,lane),sequence=String(lane.sequence),laneID=String(lane.id);
   const response=await request('api/v1/up',()=>options('POST',sessionToken,batch.body,{'X-Up-Seq':sequence,'X-Lane-ID':laneID}));
   if(response.status!==204||response.headers.get('X-Up-Ack')!==sequence)throw new Error('lane uplink rejected');
   release(batch.total,batch.count,lane);port.postMessage({t:'traffic',up:batch.total,down:0});lane.sequence++;
   if(!lane.polling)pollLane(lane);
  }
 }catch(error){fail()}
 finally{lane.running=false;if(!closed&&sessionToken&&lane.pending.length)runLaneUp(lane)}
}
async function pollLane(lane){
 if(lane.polling)return;
 lane.polling=true;
 try{
  while(!closed&&sessionToken&&lanes.get(lane.id)===lane){
   const controller=new AbortController(),laneID=String(lane.id);
   lane.controller=controller;
   const response=await request('api/v1/down',()=>options('POST',sessionToken,null,{'X-Down-Cursor':lane.cursor,'X-Lane-ID':laneID},controller.signal));
   if(response.status===204){
    if(response.headers.get('X-Lane-Closed')==='1'){lanes.delete(lane.id);rememberLaneClosed(lane.id);return}
    status('connected');continue;
   }
   if(response.status!==200)throw new Error('lane downlink rejected');
   const next=response.headers.get('X-Down-Cursor')||'',data=await response.arrayBuffer();
   if(!next||!data.byteLength)throw new Error('invalid lane downlink response');
   for(const value of splitFrames(data))if(value.id!==lane.id)throw new Error('cross-lane frame');
   if(closed)return;
   port.postMessage({t:'traffic',up:0,down:data.byteLength});port.postMessage(data,[data]);lane.cursor=next;status('connected');
  }
 }catch(error){if(!closed)fail()}
 finally{lane.polling=false;lane.controller=null}
}
function openWebSocket(){
 return new Promise((resolve,reject)=>{
  const target=relayBase.replace(/^https:/,'wss:')+'api/v1/ws',socket=new WebSocket(target,'tproxy-v1.'+sessionToken);
  webSocket=socket;socket.binaryType='arraybuffer';
  socket.onopen=()=>resolve();
  socket.onmessage=event=>{
   if(!(event.data instanceof ArrayBuffer)||!event.data.byteLength){fail();return}
   port.postMessage({t:'traffic',up:0,down:event.data.byteLength});port.postMessage(event.data,[event.data]);status('connected');
  };
  socket.onerror=()=>reject(new Error('websocket failed'));
  socket.onclose=()=>{if(!closed)fail()};
 });
}
function queueWebSocket(data){
 if(!reserve(data,null)){fail();return}
 upPending.push(data);runWebSocketUp();
}
function runWebSocketUp(){
 if(closed||!webSocket||webSocket.readyState!==WebSocket.OPEN||!upPending.length)return;
 if(webSocket.bufferedAmount+queuedBytes>queueLimit||webSocket.bufferedAmount>=batchLimit){
  if(!webSocketTimer)webSocketTimer=setTimeout(()=>{webSocketTimer=0;runWebSocketUp()},10);
  return;
 }
 try{
  const batch=joinPending(upPending,null);webSocket.send(batch.body);release(batch.total,batch.count,null);
  port.postMessage({t:'traffic',up:batch.total,down:0});
  if(upPending.length)queueMicrotask(runWebSocketUp);
 }catch(error){fail()}
}
function closeFrame(id){
 const data=new ArrayBuffer(8),view=new DataView(data);
 view.setUint8(0,3);view.setUint8(1,id>>>16);view.setUint8(2,id>>>8);view.setUint8(3,id);view.setUint32(4,0);
 return data;
}
function finishWebSocketLane(lane,notify){
 if(lane.finished||lanes.get(lane.id)!==lane)return;
 lane.finished=true;if(lane.timer)clearTimeout(lane.timer);
 if(lane.bytes||lane.items)release(lane.bytes,lane.items,lane);
 lane.pending.length=0;lanes.delete(lane.id);rememberLaneClosed(lane.id);
 if(lane.socket&&(lane.socket.readyState===WebSocket.OPEN||lane.socket.readyState===WebSocket.CONNECTING))try{lane.socket.close()}catch(error){}
 if(notify&&port&&!closed){const frame=closeFrame(lane.id);port.postMessage(frame,[frame])}
}
function openWebSocketLane(lane){
 const target=relayBase.replace(/^https:/,'wss:')+'api/v1/ws';
 const socket=new WebSocket(target,'tproxy-lane-v1.'+sessionToken+'.'+lane.id);
 lane.socket=socket;socket.binaryType='arraybuffer';
 socket.onopen=()=>{if(closed||lane.finished){socket.close();return}lane.opened=true;status('connected');runWebSocketLaneUp(lane)};
 socket.onmessage=event=>{
  if(!(event.data instanceof ArrayBuffer)||!event.data.byteLength){fail();return}
  let values;try{values=splitFrames(event.data)}catch(error){fail();return}
  if(values.some(value=>value.id!==lane.id)){fail();return}
  if(values.some(value=>value.type===3))lane.remoteClosed=true;
  port.postMessage({t:'traffic',up:0,down:event.data.byteLength});port.postMessage(event.data,[event.data]);status('connected');
 };
 socket.onerror=()=>{};
 socket.onclose=()=>{
  if(closed||lane.finished)return;
  if(!lane.opened){fail();return}
  finishWebSocketLane(lane,!lane.localClosed&&!lane.remoteClosed);
 };
}
function queueWebSocketLane(value){
 let lane=lanes.get(value.id);
 if(!lane&&(value.type===2||value.type===3||value.type===4))return;
 if(!value.id||(!lane&&closedLanes.has(value.id)))throw new Error('closed lane was reused');
 if(!lane&&value.type!==1)throw new Error('lane did not begin with OPEN');
 lane=lane||ensureLane(value.id);
 if(value.type===3&&!lane.opened){finishWebSocketLane(lane,false);return}
 if(!reserve(value.data,lane)){fail();return}
 lane.pending.push(value.data);if(value.type===3)lane.localClosed=true;
 if(!lane.socket)openWebSocketLane(lane);else runWebSocketLaneUp(lane);
}
function runWebSocketLaneUp(lane){
 const socket=lane.socket;
 if(closed||lane.finished||!socket||socket.readyState!==WebSocket.OPEN||!lane.pending.length)return;
 if(socket.bufferedAmount>=batchLimit){
  if(!lane.timer)lane.timer=setTimeout(()=>{lane.timer=0;runWebSocketLaneUp(lane)},10);
  return;
 }
 try{
  const batch=joinPending(lane.pending,lane);socket.send(batch.body);release(batch.total,batch.count,lane);
  port.postMessage({t:'traffic',up:batch.total,down:0});
  if(lane.pending.length)queueMicrotask(()=>runWebSocketLaneUp(lane));
 }catch(error){fail()}
}
function close(notifyServer){
 if(closed)return;
 closed=true;
 if(pollController)pollController.abort();
 for(const lane of lanes.values()){
  if(lane.controller)lane.controller.abort();
  if(lane.timer)clearTimeout(lane.timer);
  if(lane.socket)try{lane.socket.close()}catch(error){}
 }
 if(webSocketTimer)clearTimeout(webSocketTimer);
 if(webSocket)webSocket.close();
 if(notifyServer&&sessionToken)fetch(relayBase+'api/v1/session',options('DELETE',sessionToken,null,null,undefined,true)).catch(()=>{});
 if(port)port.close();
}
function activatePort(nextPort){
 initialized=true;port=nextPort;
 port.onmessage=message=>{
  if(message.data instanceof ArrayBuffer){
   if(!createStarted){createStarted=true;createSession(message.data)}
   else if(!sessionToken){if(!reserve(message.data,null)){fail();return}pending.push(message.data)}
   else queueCarrier(message.data);
  }else if(message.data&&message.data.t==='close')close(true);
 };
 port.start();status('connecting');
}
addEventListener('message',event=>{
 if(initialized||event.source!==parent||event.data===null||typeof event.data!=='object')return;
 const keys=Object.keys(event.data).sort();
 if(keys.length!==2||keys[0]!=='t'||keys[1]!=='v'||event.data.t!=='tproxy-init'||event.data.v!==1||event.ports.length!==1)return;
 let source;try{source=new URL(event.origin)}catch(error){return}
 if(source.protocol!=='http:'||source.hostname!=='127.0.0.1'||!source.port||source.origin!==event.origin)return;
 activatePort(event.ports[0]);
},{once:false});
const androidBridge=globalThis.TelegramWebProxy;
if(!initialized&&androidNonce&&androidBridge&&typeof androidBridge.postMessage==='function'){
 const androidPort={onmessage:null,start(){},close(){androidBridge.onmessage=null},postMessage(value){
  if(value instanceof ArrayBuffer){
   let frames;try{frames=splitFrames(value)}catch(error){fail();return}
   for(const frame of frames)androidBridge.postMessage(frame.data);
  }else androidBridge.postMessage(JSON.stringify(value));
 }};
 androidBridge.onmessage=event=>{
  let data=event.data;if(typeof data==='string'){try{data=JSON.parse(data)}catch(error){return}}
  if(androidPort.onmessage)androidPort.onmessage({data});
 };
 activatePort(androidPort);androidBridge.postMessage(JSON.stringify({t:'tproxy-android-init',v:1,nonce:androidNonce}));
}
addEventListener('pagehide',()=>close(true),{once:true});
})();
</script>
</body>
</html>
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CarrierMode {
    Https,
    HttpsLanes,
    Websocket,
    WebsocketLanes,
}

impl CarrierMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::HttpsLanes => "https-lanes",
            Self::Websocket => "websocket",
            Self::WebsocketLanes => "websocket-lanes",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim() {
            "https" => Ok(Self::Https),
            "https-lanes" => Ok(Self::HttpsLanes),
            "websocket" => Ok(Self::Websocket),
            "websocket-lanes" => Ok(Self::WebsocketLanes),
            other => bail!("invalid carrier mode '{other}'"),
        }
    }

    pub fn is_https(self) -> bool {
        matches!(self, Self::Https | Self::HttpsLanes)
    }

    pub fn is_lanes(self) -> bool {
        matches!(self, Self::HttpsLanes | Self::WebsocketLanes)
    }

    pub fn is_ws(self) -> bool {
        matches!(self, Self::Websocket | Self::WebsocketLanes)
    }
}

pub fn validate_public_hostname(host: &str) -> Result<()> {
    if host.is_empty()
        || host.len() > 253
        || host.ends_with('.')
        || !host.contains('.')
        || host.parse::<IpAddr>().is_ok()
    {
        bail!("invalid public_hostname '{host}'");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid hostname label in '{host}'");
        }
        let b = label.as_bytes();
        if !b[0].is_ascii_lowercase() && !b[0].is_ascii_digit() {
            bail!("invalid hostname label start in '{host}'");
        }
        if !b[b.len() - 1].is_ascii_lowercase() && !b[b.len() - 1].is_ascii_digit() {
            bail!("invalid hostname label end in '{host}'");
        }
        if !b
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            bail!("invalid hostname char in '{host}'");
        }
    }
    Ok(())
}

pub fn validate_base_path(base_path: &str) -> Result<()> {
    if base_path.is_empty() {
        return Ok(());
    }
    if base_path.len() > 128 || base_path.starts_with('/') || base_path.ends_with('/') {
        bail!("invalid base_path '{base_path}'");
    }
    for seg in base_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("invalid segment in base_path '{base_path}'");
        }
        let b = seg.as_bytes();
        if !b[0].is_ascii_alphanumeric() {
            bail!("invalid segment start in base_path '{base_path}'");
        }
        if !b
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        {
            bail!("invalid segment char in base_path '{base_path}'");
        }
    }
    Ok(())
}

pub fn wire_base_prefix(base_path: &str) -> String {
    if base_path.is_empty() {
        "/".to_string()
    } else {
        format!("/{base_path}/")
    }
}

/// Decode a `tproxy` profile secret (32/34-char hex or base64url; 16 bytes or 17 bytes starting with `0xdd`).
pub fn decode_profile_secret(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    let decoded = if trimmed.len() == 32 || trimmed.len() == 34 {
        hex::decode(trimmed).context("invalid hex profile secret")?
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
            .context("invalid base64url profile secret")?
    };
    if decoded.len() == 16 || (decoded.len() == 17 && decoded[0] == 0xdd) {
        Ok(decoded)
    } else {
        bail!(
            "profile secret must be 16 bytes or 17 bytes with 0xdd prefix, got {}",
            decoded.len()
        )
    }
}

/// Derive the 32-byte `tproxy` bridge capability matching `tproxy/config/config.go`:
/// - `base_path == ""` (v1): `HMAC-SHA256(secret, "tdesktop-web-proxy-bridge-v1\n" || host)`
/// - `base_path != ""` (v2): `HMAC-SHA256(secret, "tdesktop-web-proxy-bridge-v2\n" || host || "\n" || base_path)`
pub fn derive_capability(
    secret: &[u8],
    public_hostname: &str,
    base_path: &str,
) -> Result<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret)
        .map_err(|_| anyhow!("invalid capability HMAC key"))?;
    if base_path.is_empty() {
        mac.update(b"tdesktop-web-proxy-bridge-v1\n");
        mac.update(public_hostname.as_bytes());
    } else {
        mac.update(b"tdesktop-web-proxy-bridge-v2\n");
        mac.update(public_hostname.as_bytes());
        mac.update(b"\n");
        mac.update(base_path.as_bytes());
    }
    let out = mac.finalize().into_bytes();
    let mut cap = [0u8; 32];
    cap.copy_from_slice(&out);
    Ok(cap)
}

/// Derive the 43-char base64url capability string (`tdesktop-web-proxy-bridge-v1` / `v2`).
pub fn derive_capability_b64(
    secret: &[u8],
    public_hostname: &str,
    base_path: &str,
) -> Result<String> {
    let cap = derive_capability(secret, public_hostname, base_path)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cap))
}

/// Derive `telegram-web-proxy-bridge-file-https-v1` capability (for `mux.go` compatibility).
pub fn derive_file_https_capability_b64(secret: &[u8], public_hostname: &str) -> Result<String> {
    let key16 = if secret.len() >= 17 && (secret[0] == 0xdd || secret[0] == 0xee) {
        &secret[1..17]
    } else if secret.len() == 16 {
        secret
    } else {
        bail!("invalid secret length for file-https capability");
    };
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key16)
        .map_err(|_| anyhow!("invalid file-https HMAC key"))?;
    mac.update(b"telegram-web-proxy-bridge-file-https-v1\n");
    mac.update(public_hostname.to_ascii_lowercase().as_bytes());
    let out = mac.finalize().into_bytes();
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(out))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenClass {
    External = 0,
    Bootstrap = 1,
    Session = 2,
}

/// 32-byte `tproxy` token signing key (`token.key`) with AES-128-ECB 4-byte filter tag
/// and HMAC-SHA256 verification (100% parity with `tproxy/session/token.go`).
#[derive(Clone)]
pub struct TokenSigner {
    key: SecretKey32,
    filter_cipher: Aes128,
}

impl TokenSigner {
    pub fn new(key: SecretKey32) -> Result<Self> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key.as_bytes())
            .map_err(|_| anyhow!("invalid token key"))?;
        mac.update(b"tproxy-server-token-filter-v1\0");
        let digest = mac.finalize().into_bytes();
        let mut filter_key = [0u8; 16];
        filter_key.copy_from_slice(&digest[..16]);
        let filter_cipher = Aes128::new((&filter_key).into());
        filter_key.zeroize();
        Ok(Self { key, filter_cipher })
    }

    pub fn random() -> Result<Self> {
        let mut raw = [0u8; 32];
        awgm_crypto::random_bytes(&mut raw)?;
        let key = SecretKey32::new(raw);
        raw.zeroize();
        Self::new(key)
    }

    fn compute_filter_tag(&self, prefix12: &[u8]) -> [u8; 4] {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(&prefix12[..12]);
        self.filter_cipher.encrypt_block((&mut block).into());
        [block[0], block[1], block[2], block[3]]
    }

    fn compute_token_mac(&self, kind: TokenClass, nonce16: &[u8]) -> [u8; 16] {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(self.key.as_bytes()).expect("HMAC accepts 32B key");
        mac.update(b"tproxy-server-token-v1\0");
        mac.update(&[kind as u8]);
        mac.update(&nonce16[..16]);
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }

    /// Issue a 43-char canonical `base64url_nopad` token + its SHA-256 lookup hash.
    pub fn issue(&self, kind: TokenClass) -> Result<(String, [u8; 32])> {
        let mut raw = [0u8; 32];
        awgm_crypto::random_bytes(&mut raw[..12])?;
        let tag = self.compute_filter_tag(&raw[..12]);
        raw[12..16].copy_from_slice(&tag);
        let mac = self.compute_token_mac(kind, &raw[..16]);
        raw[16..32].copy_from_slice(&mac);
        let tok_str = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let hash = token_hash(&raw);
        raw.zeroize();
        Ok((tok_str, hash))
    }

    /// Strict classification (verifies AES-128-ECB filter tag AND constant-time HMAC).
    pub fn classify(&self, decoded: &[u8]) -> TokenClass {
        if decoded.len() != 32 {
            return TokenClass::External;
        }
        let expected_tag = self.compute_filter_tag(&decoded[..12]);
        if !bool::from(expected_tag.ct_eq(&decoded[12..16])) {
            return TokenClass::External;
        }
        let boot_mac = self.compute_token_mac(TokenClass::Bootstrap, &decoded[..16]);
        let sess_mac = self.compute_token_mac(TokenClass::Session, &decoded[..16]);
        let is_boot = bool::from(boot_mac.ct_eq(&decoded[16..32]));
        let is_sess = bool::from(sess_mac.ct_eq(&decoded[16..32]));
        if is_boot {
            TokenClass::Bootstrap
        } else if is_sess {
            TokenClass::Session
        } else {
            TokenClass::External
        }
    }

    /// Legacy-compatible signature verification (checks HMAC without requiring filter tag).
    pub fn signed(&self, decoded: &[u8]) -> bool {
        if decoded.len() != 32 {
            return false;
        }
        let boot_mac = self.compute_token_mac(TokenClass::Bootstrap, &decoded[..16]);
        let sess_mac = self.compute_token_mac(TokenClass::Session, &decoded[..16]);
        bool::from(boot_mac.ct_eq(&decoded[16..32])) || bool::from(sess_mac.ct_eq(&decoded[16..32]))
    }
}

pub fn token_hash(decoded32: &[u8; 32]) -> [u8; 32] {
    let d = Sha256::digest(decoded32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Strictly decode a canonical 43-char `base64url_nopad` 32-byte token (rejecting non-canonical tail bits).
pub fn decode_canonical_token43(token: &str) -> Option<[u8; 32]> {
    if token.len() != 43 {
        return None;
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let reencoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&decoded);
    if reencoded != token {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Some(out)
}

/// Parse canonical decimal unsigned integer (non-empty ASCII digits, no leading `'0'` unless `"0"`, no `'+'`).
pub fn parse_canonical_uint(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    parse_ascii_u64(s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Open = 0x01,
    Data = 0x02,
    Close = 0x03,
    Window = 0x04,
    Ping = 0x05,
    Pong = 0x06,
    Hello = 0x10,
    Welcome = 0x11,
    Bye = 0x1F,
}

impl FrameType {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Open),
            0x02 => Some(Self::Data),
            0x03 => Some(Self::Close),
            0x04 => Some(Self::Window),
            0x05 => Some(Self::Ping),
            0x06 => Some(Self::Pong),
            0x10 => Some(Self::Hello),
            0x11 => Some(Self::Welcome),
            0x1F => Some(Self::Bye),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameType,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn hello() -> Self {
        Self {
            kind: FrameType::Hello,
            stream_id: 0,
            payload: vec![0x01],
        }
    }

    pub fn welcome() -> Self {
        Self {
            kind: FrameType::Welcome,
            stream_id: 0,
            payload: Vec::new(),
        }
    }

    pub fn open(stream_id: u32) -> Self {
        Self {
            kind: FrameType::Open,
            stream_id,
            payload: Vec::new(),
        }
    }

    pub fn data(stream_id: u32, payload: Vec<u8>) -> Self {
        Self {
            kind: FrameType::Data,
            stream_id,
            payload,
        }
    }

    pub fn close(stream_id: u32) -> Self {
        Self {
            kind: FrameType::Close,
            stream_id,
            payload: Vec::new(),
        }
    }

    pub fn window(stream_id: u32, delta: u32) -> Self {
        Self {
            kind: FrameType::Window,
            stream_id,
            payload: delta.to_be_bytes().to_vec(),
        }
    }

    pub fn wire_len(&self) -> usize {
        FRAME_HEADER_SIZE + self.payload.len()
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let sid = self.stream_id & MAX_STREAM_ID;
        out.push(self.kind as u8);
        out.push(((sid >> 16) & 0xff) as u8);
        out.push(((sid >> 8) & 0xff) as u8);
        out.push((sid & 0xff) as u8);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        self.encode_into(&mut out);
        out
    }
}

/// Strictly decode a batch of `1..=MAX_BATCH_FRAMES` binary `tproxy` frames.
pub fn decode_frame_batch(buf: &[u8], max_payload: usize) -> Result<Vec<Frame>> {
    if buf.is_empty() {
        bail!("empty frame batch");
    }
    let cap_payload = max_payload.min(MAX_FRAME_PAYLOAD);
    let mut frames = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        if buf.len() - off < FRAME_HEADER_SIZE {
            bail!("truncated frame header");
        }
        if frames.len() >= MAX_BATCH_FRAMES {
            bail!("batch exceeds MAX_BATCH_FRAMES");
        }
        let kind = FrameType::from_u8(buf[off])
            .ok_or_else(|| anyhow!("unknown frame type {:#x}", buf[off]))?;
        let stream_id =
            ((buf[off + 1] as u32) << 16) | ((buf[off + 2] as u32) << 8) | (buf[off + 3] as u32);
        let plen =
            u32::from_be_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]) as usize;
        off += FRAME_HEADER_SIZE;
        if plen > cap_payload || buf.len() - off < plen {
            bail!("invalid frame payload length {plen}");
        }
        let payload = buf[off..off + plen].to_vec();
        off += plen;

        // Validate frame shape invariants per `tproxy/frame/frame.go`.
        match kind {
            FrameType::Open | FrameType::Close => {
                if stream_id == 0 || !payload.is_empty() {
                    bail!("invalid {:?} frame shape", kind);
                }
            }
            FrameType::Data => {
                if stream_id == 0 || payload.is_empty() {
                    bail!("invalid Data frame shape");
                }
            }
            FrameType::Window => {
                if stream_id == 0 || payload.len() != 4 {
                    bail!("invalid Window frame shape");
                }
                let delta = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if delta == 0 {
                    bail!("zero Window delta");
                }
            }
            FrameType::Ping => {
                if stream_id != 0 || payload.len() > 64 {
                    bail!("invalid Ping frame shape");
                }
            }
            FrameType::Pong => {
                if stream_id != 0 || payload.len() > 64 {
                    bail!("invalid Pong frame shape");
                }
            }
            FrameType::Hello => {
                if stream_id != 0 || payload != [0x01] {
                    bail!("invalid Hello frame shape");
                }
            }
            FrameType::Welcome | FrameType::Bye => {
                if stream_id != 0 || !payload.is_empty() {
                    bail!("invalid {:?} frame shape", kind);
                }
            }
        }
        frames.push(Frame {
            kind,
            stream_id,
            payload,
        });
    }
    Ok(frames)
}

pub struct RenderedBridgePage {
    pub body: Vec<u8>,
    pub nonce: String,
    pub csp: String,
}

/// Render the `tproxy/bridge/page.go` HTML/JS page with exact CSP and random 18B base64url nonce.
pub fn render_bridge_page(
    hostname: &str,
    base_path: &str,
    bootstrap_token: &str,
    carrier_mode: CarrierMode,
    batch_bytes: usize,
) -> Result<RenderedBridgePage> {
    validate_public_hostname(hostname)?;
    validate_base_path(base_path)?;
    if batch_bytes == 0 || batch_bytes > MAX_CARRIER_BATCH_BYTES {
        bail!("carrier batch size out of range");
    }
    let mut nonce_raw = [0u8; 18];
    awgm_crypto::random_bytes(&mut nonce_raw)?;
    let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce_raw);
    let relay_base = format!("https://{hostname}{}", wire_base_prefix(base_path));
    let base_json = serde_json::to_string(&relay_base)?;
    let token_json = serde_json::to_string(bootstrap_token)?;
    let carrier_json = serde_json::to_string(carrier_mode.as_str())?;

    let body = BRIDGE_HTML_TEMPLATE
        .replace("__NONCE__", &nonce)
        .replace("__RELAY_BASE__", &base_json)
        .replace("__BOOTSTRAP__", &token_json)
        .replace("__CARRIER_MODE__", &carrier_json)
        .replace("__BATCH_LIMIT__", &batch_bytes.to_string());

    let csp = format!(
        "default-src 'none'; base-uri 'none'; child-src 'none'; connect-src 'self' wss://{hostname}; font-src 'none'; form-action 'none'; frame-ancestors http://127.0.0.1:*; frame-src 'none'; img-src 'none'; manifest-src 'none'; media-src 'none'; object-src 'none'; script-src 'nonce-{nonce}'; style-src 'none'; worker-src 'none'; sandbox allow-same-origin allow-scripts"
    );

    Ok(RenderedBridgePage {
        body: body.into_bytes(),
        nonce,
        csp,
    })
}

/// Backend target for logical `tproxy` streams (each logical stream carries one raw `obfuscated2` stream).
#[derive(Clone)]
pub enum TgWebBackend {
    /// Feed logical streams directly in-process into `TelegramProxyServer::handle_raw_web_stream`
    /// with the real extracted client IP (solving Go's `127.0.0.1` loopback IP collision).
    InProcess(Arc<TelegramProxyServer>),
    /// Dial an external loopback MTProto raw backend over TCP (standalone `tproxy` parity).
    Tcp(SocketAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicCoverMode {
    Builtin,
    NotFound,
    Upstream(SocketAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TgWebLimits {
    pub max_body_bytes: usize,
    pub max_frame_payload: usize,
    pub carrier_batch_bytes: usize,
    pub max_streams_per_session: usize,
    pub max_sessions_global: usize,
    pub max_streams_global: usize,
    pub max_pending_per_session: usize,
    pub max_pending_global: usize,
    pub max_bootstraps_global: usize,
}

impl Default for TgWebLimits {
    fn default() -> Self {
        #[cfg(target_pointer_width = "32")]
        let (max_pending_per_session, max_pending_global) = (4 * 1024 * 1024, 16 * 1024 * 1024);
        #[cfg(not(target_pointer_width = "32"))]
        let (max_pending_per_session, max_pending_global) = (16 * 1024 * 1024, 128 * 1024 * 1024);
        Self {
            max_body_bytes: 2 * 1024 * 1024,
            max_frame_payload: MAX_FRAME_PAYLOAD,
            carrier_batch_bytes: MAX_CARRIER_BATCH_BYTES,
            max_streams_per_session: 128,
            max_sessions_global: 128,
            max_streams_global: 4096,
            max_pending_per_session,
            max_pending_global,
            max_bootstraps_global: 512,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TgWebTimeouts {
    pub backend_dial: Duration,
    pub long_poll: Duration,
    pub reconnect_grace: Duration,
    pub bootstrap_lifetime: Duration,
    pub read_header: Duration,
}

impl Default for TgWebTimeouts {
    fn default() -> Self {
        Self {
            backend_dial: Duration::from_secs(5),
            long_poll: Duration::from_secs(25),
            reconnect_grace: Duration::from_secs(120),
            bootstrap_lifetime: Duration::from_secs(120),
            read_header: Duration::from_secs(10),
        }
    }
}

#[derive(Clone)]
pub struct TgWebProfile {
    pub name: String,
    /// Optional user ID in `ServerClientGuard` (enables shared `max_ips` / kick / block / cooldown).
    pub user_id: Option<String>,
    /// Raw 16B or 17B (`0xdd...`) MTProto secret used to derive bridge capability.
    pub secret: Vec<u8>,
    pub carrier_mode: CarrierMode,
    pub backend: TgWebBackend,
    pub carrier_batch_bytes: usize,
}

impl Drop for TgWebProfile {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Pre-validated and pre-compiled `tg_web` profiles ready for atomic hot-reload commit.
pub struct PreparedTgWebProfiles {
    compiled: Vec<CompiledProfile>,
}

#[derive(Clone)]
struct CompiledProfile {
    name: String,
    user_id: Option<String>,
    capability: [u8; 32],
    capability_prefix: u64,
    carrier_mode: CarrierMode,
    backend: TgWebBackend,
    carrier_batch_bytes: usize,
}

impl CompiledProfile {
    fn from_spec(
        p: &TgWebProfile,
        hostname: &str,
        base_path: &str,
        default_batch: usize,
    ) -> Result<Self> {
        let cap = derive_capability(&p.secret, hostname, base_path)?;
        let prefix = u64::from_le_bytes(cap[..8].try_into().expect("8B prefix"));
        let batch = if p.carrier_batch_bytes > 0 {
            p.carrier_batch_bytes.min(MAX_CARRIER_BATCH_BYTES)
        } else {
            default_batch.min(MAX_CARRIER_BATCH_BYTES)
        };
        Ok(Self {
            name: p.name.clone(),
            user_id: p.user_id.clone(),
            capability: cap,
            capability_prefix: prefix,
            carrier_mode: p.carrier_mode,
            backend: p.backend.clone(),
            carrier_batch_bytes: batch,
        })
    }

    fn matches_config(&self, other: &Self) -> bool {
        let same_backend = match (&self.backend, &other.backend) {
            (TgWebBackend::Tcp(a), TgWebBackend::Tcp(b)) => a == b,
            (TgWebBackend::InProcess(a), TgWebBackend::InProcess(b)) => Arc::ptr_eq(a, b),
            _ => false,
        };
        same_backend
            && self.name == other.name
            && self.user_id == other.user_id
            && self.carrier_mode == other.carrier_mode
            && self.carrier_batch_bytes == other.carrier_batch_bytes
            && bool::from(self.capability.ct_eq(&other.capability))
    }
}

/// Default trusted reverse-proxy peers (`127.0.0.1` and `::1`).
pub fn default_trusted_proxies() -> Vec<IpAddr> {
    vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ]
}

#[derive(Clone)]
pub struct TgWebConfig {
    pub public_hostname: String,
    pub base_path: String,
    pub token_signer: TokenSigner,
    pub cover: PublicCoverMode,
    pub limits: TgWebLimits,
    pub timeouts: TgWebTimeouts,
    pub profiles: Vec<TgWebProfile>,
    pub self_hop_label: String,
    /// Trusted local/reverse proxy peer IPs allowed to supply `X-Forwarded-For` / `X-Real-IP`.
    pub trusted_proxies: Vec<IpAddr>,
    /// Explicitly opt in to honoring `CF-Connecting-IP` from `trusted_proxies` (default `false`).
    pub trust_cf_connecting_ip: bool,
}

#[derive(Default)]
pub struct TgWebMetrics {
    pub sessions_live: AtomicU64,
    pub streams_live: AtomicU64,
    pub backend_dials_in_flight: AtomicU64,
    pub pending_bytes: AtomicU64,
    pub pending_items: AtomicU64,
    pub sessions_created_total: AtomicU64,
    pub sessions_closed_total: AtomicU64,
    pub streams_opened_total: AtomicU64,
    pub streams_rejected_total: AtomicU64,
    pub backend_dial_failures_total: AtomicU64,
    pub bytes_up_total: AtomicU64,
    pub bytes_down_total: AtomicU64,
    pub limit_hits_total: AtomicU64,
}

impl TgWebMetrics {
    pub fn render_prometheus(&self) -> String {
        format!(
            "tproxy_sessions_live {}\n\
             tproxy_streams_live {}\n\
             tproxy_backend_dials_in_flight {}\n\
             tproxy_pending_bytes {}\n\
             tproxy_pending_items {}\n\
             tproxy_sessions_created_total {}\n\
             tproxy_sessions_closed_total {}\n\
             tproxy_streams_opened_total {}\n\
             tproxy_streams_rejected_total {}\n\
             tproxy_backend_dial_failures_total {}\n\
             tproxy_bytes_up_total {}\n\
             tproxy_bytes_down_total {}\n\
             tproxy_limit_hits_total {}\n",
            self.sessions_live.load(Ordering::Relaxed),
            self.streams_live.load(Ordering::Relaxed),
            self.backend_dials_in_flight.load(Ordering::Relaxed),
            self.pending_bytes.load(Ordering::Relaxed),
            self.pending_items.load(Ordering::Relaxed),
            self.sessions_created_total.load(Ordering::Relaxed),
            self.sessions_closed_total.load(Ordering::Relaxed),
            self.streams_opened_total.load(Ordering::Relaxed),
            self.streams_rejected_total.load(Ordering::Relaxed),
            self.backend_dial_failures_total.load(Ordering::Relaxed),
            self.bytes_up_total.load(Ordering::Relaxed),
            self.bytes_down_total.load(Ordering::Relaxed),
            self.limit_hits_total.load(Ordering::Relaxed),
        )
    }
}

struct BootstrapEntry {
    profile: CompiledProfile,
    expires_at: Instant,
    used: bool,
    body_digest: [u8; 32],
    session_token: Option<String>,
    session_hash: Option<[u8; 32]>,
}

struct LaneState {
    last_up_seq: u64,
    last_up_digest: [u8; 32],
    down_cursor: u64,
    unacked_base: u64,
    unacked: Vec<u8>,
    unacked_bytes: usize,
    pending_frames: VecDeque<Frame>,
    /// Per-stream coalesced `FrameType::Window` credit updates (at most one entry per open stream,
    /// preventing alternating streams on lane 0 from growing `pending_frames` / `pending_bytes` unboundedly).
    pending_windows: BTreeMap<u32, u32>,
    poll_gen: u64,
    notify: Arc<Notify>,
    ws_active: bool,
    closed: bool,
}

impl LaneState {
    fn new() -> Self {
        Self {
            last_up_seq: 0,
            last_up_digest: [0u8; 32],
            down_cursor: 0,
            unacked_base: 0,
            unacked: Vec::new(),
            unacked_bytes: 0,
            pending_frames: VecDeque::new(),
            pending_windows: BTreeMap::new(),
            poll_gen: 0,
            notify: Arc::new(Notify::new()),
            ws_active: false,
            closed: false,
        }
    }
}

struct LogicalStreamHandle {
    up_tx: mpsc::Sender<Vec<u8>>,
    receive_window: u32,
    send_credit: Arc<AtomicU64>,
    credit_notify: Arc<Notify>,
    cancel: CancellationToken,
}

struct SessionInner {
    closed: bool,
    last_activity: Instant,
    client_ip: String,
    lease: Option<ClientLease>,
    ws_attached: bool,
    lanes: HashMap<u32, LaneState>,
    streams: HashMap<u32, LogicalStreamHandle>,
    closed_streams: HashSet<u32>,
    closed_stream_order: VecDeque<u32>,
    pending_bytes: usize,
    pending_items: usize,
}

struct Session {
    profile: CompiledProfile,
    cancel: CancellationToken,
    metrics: Arc<TgWebMetrics>,
    limits: TgWebLimits,
    timeouts: TgWebTimeouts,
    guard: Option<Arc<ServerClientGuard>>,
    has_external_lease: bool,
    space_notify: Arc<Notify>,
    global_space_notify: Arc<Notify>,
    inner: Mutex<SessionInner>,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    fn new(
        profile: CompiledProfile,
        client_ip: String,
        lease: Option<ClientLease>,
        guard: Option<Arc<ServerClientGuard>>,
        metrics: Arc<TgWebMetrics>,
        limits: TgWebLimits,
        timeouts: TgWebTimeouts,
        global_space_notify: Arc<Notify>,
    ) -> Arc<Self> {
        let cancel = CancellationToken::new();
        let has_external_lease = lease.is_some();
        let mut lanes = HashMap::new();
        lanes.insert(0, LaneState::new());
        Arc::new(Self {
            profile,
            cancel,
            metrics,
            limits,
            timeouts,
            guard,
            has_external_lease,
            space_notify: Arc::new(Notify::new()),
            global_space_notify,
            inner: Mutex::new(SessionInner {
                closed: false,
                last_activity: Instant::now(),
                client_ip,
                lease,
                ws_attached: false,
                lanes,
                streams: HashMap::new(),
                closed_streams: HashSet::new(),
                closed_stream_order: VecDeque::new(),
                pending_bytes: 0,
                pending_items: 0,
            }),
        })
    }

    fn record_lease_activity(&self, up_bytes: u64, down_bytes: u64) {
        let Some(ref guard) = self.guard else {
            return;
        };
        let slot_key = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.lease.as_ref().map(|l| {
                (
                    l.client_id().to_string(),
                    l.norm_ip().to_string(),
                    l.slot_gen(),
                )
            })
        };
        if let Some((cid, norm_ip, slot_gen)) = slot_key {
            guard.record_slot_activity(&cid, &norm_ip, slot_gen, up_bytes, down_bytes);
        }
    }

    fn close(&self) -> bool {
        let (
            was_open,
            lease,
            stream_cancels,
            lane_notifies,
            freed_bytes,
            freed_items,
            stream_count,
        ) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                return false;
            }
            g.closed = true;
            let freed_bytes = g.pending_bytes;
            let freed_items = g.pending_items;
            g.pending_bytes = 0;
            g.pending_items = 0;
            let lease = g.lease.take();
            let stream_cancels: Vec<CancellationToken> =
                g.streams.drain().map(|(_, s)| s.cancel).collect();
            let stream_count = stream_cancels.len() as u64;
            let notifies: Vec<Arc<Notify>> = g
                .lanes
                .values_mut()
                .map(|l| {
                    l.closed = true;
                    l.pending_frames.clear();
                    l.pending_windows.clear();
                    l.unacked.clear();
                    l.unacked_bytes = 0;
                    Arc::clone(&l.notify)
                })
                .collect();
            (
                true,
                lease,
                stream_cancels,
                notifies,
                freed_bytes,
                freed_items,
                stream_count,
            )
        };
        if was_open {
            // Cancel `self.cancel` immediately BEFORE dropping `lease` (which locks guard)
            // so concurrent tasks observe cancellation without any TOCTOU window.
            self.cancel.cancel();
            drop(lease);
            for c in stream_cancels {
                c.cancel();
            }
            for n in lane_notifies {
                n.notify_waiters();
            }
            if freed_bytes > 0 {
                self.metrics
                    .pending_bytes
                    .fetch_sub(freed_bytes as u64, Ordering::Relaxed);
            }
            if freed_items > 0 {
                self.metrics
                    .pending_items
                    .fetch_sub(freed_items as u64, Ordering::Relaxed);
            }
            self.space_notify.notify_waiters();
            self.global_space_notify.notify_waiters();
            if stream_count > 0 {
                self.metrics
                    .streams_live
                    .fetch_sub(stream_count, Ordering::Relaxed);
            }
            self.metrics.sessions_live.fetch_sub(1, Ordering::Relaxed);
            self.metrics
                .sessions_closed_total
                .fetch_add(1, Ordering::Relaxed);
        }
        was_open
    }

    fn record_tombstone(g: &mut SessionInner, stream_id: u32) {
        if stream_id == 0 || g.closed_streams.contains(&stream_id) {
            return;
        }
        if g.closed_stream_order.len() >= MAX_CLOSED_STREAM_IDS
            && let Some(old) = g.closed_stream_order.pop_front()
        {
            g.closed_streams.remove(&old);
        }
        g.closed_streams.insert(stream_id);
        g.closed_stream_order.push_back(stream_id);
    }

    fn target_lane_for(&self, stream_id: u32) -> u32 {
        if self.profile.carrier_mode.is_lanes() {
            stream_id
        } else {
            0
        }
    }

    fn enqueue_downlink_locked(
        g: &mut SessionInner,
        lane_id: u32,
        frame: Frame,
        max_frame_payload: usize,
        metrics: &TgWebMetrics,
    ) -> Arc<Notify> {
        Self::enqueue_downlink_locked_inner(
            g,
            lane_id,
            frame,
            max_frame_payload,
            metrics,
            false,
            false,
        )
    }

    fn enqueue_downlink_locked_inner(
        g: &mut SessionInner,
        lane_id: u32,
        frame: Frame,
        max_frame_payload: usize,
        metrics: &TgWebMetrics,
        session_prereserved: bool,
        global_prereserved: bool,
    ) -> Arc<Notify> {
        let lane = g.lanes.entry(lane_id).or_insert_with(LaneState::new);
        let added_cost = frame.wire_len() + QUEUE_ITEM_COST;

        // Coalesce `FrameType::Window` strictly per `stream_id` in O(log N) so alternating streams
        // on a shared lane can never accumulate more than one pending Window entry per open stream.
        if !session_prereserved
            && !global_prereserved
            && frame.kind == FrameType::Window
            && frame.payload.len() == 4
        {
            let inc = u32::from_be_bytes(frame.payload[..4].try_into().unwrap());
            if inc > 0 {
                match lane.pending_windows.entry(frame.stream_id) {
                    std::collections::btree_map::Entry::Occupied(mut e) => {
                        *e.get_mut() = e.get().saturating_add(inc);
                    }
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(inc);
                        g.pending_bytes = g.pending_bytes.saturating_add(added_cost);
                        g.pending_items = g.pending_items.saturating_add(1);
                        metrics
                            .pending_bytes
                            .fetch_add(added_cost as u64, Ordering::Relaxed);
                        metrics.pending_items.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            return Arc::clone(&lane.notify);
        }

        // Coalesce consecutive Data frames for the same stream_id when not pre-reserved.
        let coalesced = if session_prereserved || global_prereserved {
            false
        } else {
            match (lane.pending_frames.back_mut(), &frame.kind) {
                (Some(prev), FrameType::Data)
                    if prev.kind == FrameType::Data
                        && prev.stream_id == frame.stream_id
                        && prev.payload.len().saturating_add(frame.payload.len())
                            <= max_frame_payload =>
                {
                    let extra = frame.payload.len();
                    prev.payload.extend_from_slice(&frame.payload);
                    g.pending_bytes = g.pending_bytes.saturating_add(extra);
                    metrics
                        .pending_bytes
                        .fetch_add(extra as u64, Ordering::Relaxed);
                    true
                }
                _ => false,
            }
        };

        if !coalesced {
            if !session_prereserved {
                g.pending_bytes = g.pending_bytes.saturating_add(added_cost);
            }
            g.pending_items = g.pending_items.saturating_add(1);
            if !global_prereserved {
                metrics
                    .pending_bytes
                    .fetch_add(added_cost as u64, Ordering::Relaxed);
            }
            metrics.pending_items.fetch_add(1, Ordering::Relaxed);
            lane.pending_frames.push_back(frame);
        }
        Arc::clone(&lane.notify)
    }

    /// Non-reserving backpressure wait before reading from the backend socket: stalls reads while
    /// the downlink queue is already saturated without pinning `pending_bytes` across idle reads.
    async fn wait_downlink_budget(&self, stream_cancel: &CancellationToken) -> bool {
        loop {
            let s_notified = self.space_notify.notified();
            tokio::pin!(s_notified);
            s_notified.as_mut().enable();

            let g_notified = self.global_space_notify.notified();
            tokio::pin!(g_notified);
            g_notified.as_mut().enable();

            let (closed, sess_bytes) = {
                let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                (g.closed, g.pending_bytes)
            };
            if closed || stream_cancel.is_cancelled() || self.cancel.is_cancelled() {
                return false;
            }
            let global_bytes = self.metrics.pending_bytes.load(Ordering::Acquire);
            if sess_bytes < self.limits.max_pending_per_session
                && global_bytes < self.limits.max_pending_global as u64
            {
                return true;
            }

            tokio::select! {
                biased;
                _ = stream_cancel.cancelled() => return false,
                _ = self.cancel.cancelled() => return false,
                _ = s_notified => {}
                _ = g_notified => {}
            }
        }
    }

    /// Atomically reserve exact `actual_cost` against both per-session and global pending budgets
    /// (in `u64`, safe on 32-bit targets) and enqueue `Frame::data` under the same session lock so
    /// concurrent streams cannot overshoot router RAM caps while idle streams pin 0 bytes.
    async fn enqueue_downlink_data_bounded(
        &self,
        stream_cancel: &CancellationToken,
        stream_id: u32,
        payload: Vec<u8>,
    ) -> bool {
        let frame = Frame::data(stream_id, payload);
        let actual_cost = frame.wire_len() + QUEUE_ITEM_COST;
        let actual_cost_u64 = actual_cost as u64;
        let max_sess = self.limits.max_pending_per_session;
        let max_global = self.limits.max_pending_global as u64;
        let lane_id = self.target_lane_for(stream_id);
        let mut pending_frame = Some(frame);

        loop {
            let s_notified = self.space_notify.notified();
            tokio::pin!(s_notified);
            s_notified.as_mut().enable();

            let g_notified = self.global_space_notify.notified();
            tokio::pin!(g_notified);
            g_notified.as_mut().enable();

            if stream_cancel.is_cancelled() || self.cancel.is_cancelled() {
                return false;
            }

            let committed_notify: Option<Arc<Notify>> = {
                let mut lock = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let g = &mut *lock;
                if g.closed || !g.streams.contains_key(&stream_id) {
                    return false;
                }
                let sess_ok =
                    g.pending_bytes.saturating_add(actual_cost) <= max_sess || g.pending_bytes == 0;
                if sess_ok {
                    let mut cur_global = self.metrics.pending_bytes.load(Ordering::Acquire);
                    let mut reserved_global = false;
                    while cur_global.saturating_add(actual_cost_u64) <= max_global
                        || cur_global == 0
                    {
                        match self.metrics.pending_bytes.compare_exchange_weak(
                            cur_global,
                            cur_global.saturating_add(actual_cost_u64),
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => {
                                reserved_global = true;
                                break;
                            }
                            Err(actual) => cur_global = actual,
                        }
                    }
                    if reserved_global {
                        let f = pending_frame.take().unwrap();
                        Some(Self::enqueue_downlink_locked_inner(
                            g,
                            lane_id,
                            f,
                            self.limits.max_frame_payload,
                            &self.metrics,
                            false,
                            true,
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            if let Some(n) = committed_notify {
                n.notify_waiters();
                return true;
            }

            tokio::select! {
                biased;
                _ = stream_cancel.cancelled() => return false,
                _ = self.cancel.cancelled() => return false,
                _ = s_notified => {}
                _ = g_notified => {}
            }
        }
    }

    fn max_lanes(&self) -> usize {
        self.limits
            .max_streams_per_session
            .saturating_mul(4)
            .max(64)
    }

    /// Prune closed, fully-drained lanes (zero pending frames, zero unacked bytes, no active WS)
    /// so `SessionInner::lanes` stays strictly bounded even when a client never polls `/down`.
    fn prune_drained_lanes_locked(g: &mut SessionInner, keep_lane: u32) {
        g.lanes.retain(|&lid, l| {
            lid == 0
                || lid == keep_lane
                || !l.closed
                || !l.pending_frames.is_empty()
                || !l.pending_windows.is_empty()
                || !l.unacked.is_empty()
                || l.ws_active
        });
    }

    /// Atomically remove `stream_id`, record tombstone, enqueue `Frame::close` BEFORE marking the
    /// lane closed (preventing dropped CLOSE frames in `https-lanes`), and avoid duplicate CLOSE.
    fn finish_stream(&self, stream_id: u32, emit_close: bool) {
        let (removed, notifies, freed_win_cost) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let g = &mut *guard;
            let removed = g.streams.remove(&stream_id);
            Self::record_tombstone(g, stream_id);
            let mut notifies: Vec<Arc<Notify>> = Vec::new();
            let target_lane = self.target_lane_for(stream_id);
            let mut freed_win_cost = 0usize;
            if !g.closed
                && let Some(lane) = g.lanes.get_mut(&target_lane)
                && lane.pending_windows.remove(&stream_id).is_some()
            {
                let win_cost = FRAME_HEADER_SIZE + 4 + QUEUE_ITEM_COST;
                g.pending_bytes = g.pending_bytes.saturating_sub(win_cost);
                g.pending_items = g.pending_items.saturating_sub(1);
                freed_win_cost = win_cost;
            }
            if emit_close && removed.is_some() && !g.closed {
                let n = Self::enqueue_downlink_locked(
                    g,
                    target_lane,
                    Frame::close(stream_id),
                    self.limits.max_frame_payload,
                    &self.metrics,
                );
                notifies.push(n);
            }
            if stream_id != 0
                && let Some(lane) = g.lanes.get_mut(&stream_id)
            {
                lane.closed = true;
                notifies.push(Arc::clone(&lane.notify));
            }
            if g.lanes.len() > self.max_lanes() {
                Self::prune_drained_lanes_locked(g, stream_id);
            }
            (removed, notifies, freed_win_cost)
        };
        if freed_win_cost > 0 {
            self.metrics
                .pending_bytes
                .fetch_sub(freed_win_cost as u64, Ordering::Relaxed);
            self.metrics.pending_items.fetch_sub(1, Ordering::Relaxed);
            self.space_notify.notify_waiters();
            self.global_space_notify.notify_waiters();
        }
        if let Some(h) = removed {
            h.cancel.cancel();
            self.metrics.streams_live.fetch_sub(1, Ordering::Relaxed);
        }
        for n in notifies {
            n.notify_waiters();
        }
    }

    fn process_up_batch(
        self: &Arc<Self>,
        lane_id: u32,
        seq: u64,
        raw_body: &[u8],
        guard: Option<&Arc<ServerClientGuard>>,
        client_ip: &str,
    ) -> Result<(), ProcessUpError> {
        let digest: [u8; 32] = Sha256::digest(raw_body).into();

        // 1. Decode batch strictly outside lock.
        let frames = decode_frame_batch(raw_body, self.limits.max_frame_payload)
            .map_err(|_| ProcessUpError::Protocol)?;

        if self.profile.carrier_mode.is_lanes() {
            for f in &frames {
                if f.stream_id != lane_id {
                    return Err(ProcessUpError::Protocol);
                }
            }
        }

        struct PendingStreamSpawn {
            stream_id: u32,
            up_rx: mpsc::Receiver<Vec<u8>>,
            send_credit: Arc<AtomicU64>,
            credit_notify: Arc<Notify>,
            stream_cancel: CancellationToken,
            real_ip: String,
        }

        // 2. Single atomic validate + permit-reserve + commit critical section!
        //    No state (`streams`, `receive_window`, `last_up_seq`) is mutated until EVERY frame
        //    validates and EVERY `DATA` permit succeeds, preventing lost payloads on Backpressure retries
        //    and eliminating concurrent-`seq` races.
        let mut to_send: Vec<(mpsc::OwnedPermit<Vec<u8>>, Vec<u8>)> = Vec::new();
        let mut to_spawn: Vec<PendingStreamSpawn> = Vec::new();
        let mut to_close_streams: Vec<u32> = Vec::new();
        let mut lane_notifies: Vec<Arc<Notify>> = Vec::new();
        let mut credit_notifies: Vec<Arc<Notify>> = Vec::new();

        {
            let mut g_lock = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let g = &mut *g_lock;
            if g.closed {
                return Err(ProcessUpError::Closed);
            }
            g.last_activity = Instant::now();
            g.client_ip = client_ip.to_string();
            if let (Some(gr), Some(lease)) = (guard, g.lease.as_mut())
                && gr.observe_or_roam(lease, client_ip).is_err()
            {
                drop(g_lock);
                self.close();
                return Err(ProcessUpError::Closed);
            }

            {
                if self.profile.carrier_mode.is_lanes() && lane_id != 0 {
                    match g.lanes.get(&lane_id) {
                        Some(lane) => {
                            if seq == lane.last_up_seq && seq > 0 {
                                if bool::from(lane.last_up_digest.ct_eq(&digest)) {
                                    return Ok(()); // Idempotent retry
                                }
                                return Err(ProcessUpError::Protocol);
                            }
                            if seq != lane.last_up_seq.saturating_add(1) {
                                return Err(ProcessUpError::Protocol);
                            }
                            if lane.last_up_seq == 0
                                && !g.streams.contains_key(&lane_id)
                                && !g.closed_streams.contains(&lane_id)
                                && !frames.first().is_some_and(|f| f.kind == FrameType::Open)
                            {
                                return Err(ProcessUpError::Protocol);
                            }
                        }
                        None => {
                            if g.closed_streams.contains(&lane_id) {
                                // Lane was already closed and pruned by concurrent `poll_down_lane`.
                                // Reject any attempt to re-OPEN, but idempotently ACK late non-OPEN frames
                                // so in-flight `runLaneUp` requests never destroy the whole session!
                                if frames.iter().any(|f| f.kind == FrameType::Open) {
                                    return Err(ProcessUpError::Protocol);
                                }
                                return Ok(());
                            }
                            if seq != 1
                                || !frames.first().is_some_and(|f| f.kind == FrameType::Open)
                            {
                                return Err(ProcessUpError::Protocol);
                            }
                        }
                    }
                } else {
                    let (last_up_seq, last_up_digest) = g
                        .lanes
                        .get(&lane_id)
                        .map(|l| (l.last_up_seq, l.last_up_digest))
                        .unwrap_or((0, [0u8; 32]));
                    if seq == last_up_seq && seq > 0 {
                        if bool::from(last_up_digest.ct_eq(&digest)) {
                            return Ok(()); // Idempotent retry
                        }
                        return Err(ProcessUpError::Protocol);
                    }
                    if seq != last_up_seq.saturating_add(1) {
                        return Err(ProcessUpError::Protocol);
                    }
                }
            }

            // Dry-run validation + permit reservation phase (zero state mutations to active streams yet!).
            let cur_global = self.metrics.streams_live.load(Ordering::Relaxed) as usize;
            let max_lanes = self.max_lanes();
            let mut planned_opens: HashMap<u32, (LogicalStreamHandle, PendingStreamSpawn)> =
                HashMap::new();
            let mut planned_rejected: HashSet<u32> = HashSet::new();
            let mut planned_closed: HashSet<u32> = HashSet::new();
            let mut planned_recv_rem: HashMap<u32, u32> = HashMap::new();
            let mut planned_win_deltas: HashMap<u32, u32> = HashMap::new();
            let mut planned_data: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
            let mut planned_pongs: Vec<Frame> = Vec::new();
            let mut planned_new_lanes: usize = 0;

            for f in frames {
                match f.kind {
                    FrameType::Open => {
                        if g.streams.contains_key(&f.stream_id)
                            || g.closed_streams.contains(&f.stream_id)
                            || g.lanes.get(&f.stream_id).is_some_and(|l| l.closed)
                            || planned_opens.contains_key(&f.stream_id)
                            || planned_rejected.contains(&f.stream_id)
                            || planned_closed.contains(&f.stream_id)
                        {
                            return Err(ProcessUpError::Protocol);
                        }
                        if self.profile.carrier_mode.is_lanes()
                            && f.stream_id != 0
                            && !g.lanes.contains_key(&f.stream_id)
                        {
                            if g.lanes.len().saturating_add(planned_new_lanes) >= max_lanes {
                                Self::prune_drained_lanes_locked(g, lane_id);
                            }
                            if g.lanes.len().saturating_add(planned_new_lanes) >= max_lanes {
                                return Err(ProcessUpError::Backpressure);
                            }
                            planned_new_lanes += 1;
                        }
                        let projected_sess = g.streams.len() + planned_opens.len();
                        let projected_global = cur_global + planned_opens.len();
                        if projected_sess >= self.limits.max_streams_per_session
                            || projected_global >= self.limits.max_streams_global
                        {
                            planned_rejected.insert(f.stream_id);
                            continue;
                        }
                        let (up_tx, up_rx) = mpsc::channel::<Vec<u8>>(64);
                        let send_credit = Arc::new(AtomicU64::new(INITIAL_STREAM_WINDOW as u64));
                        let credit_notify = Arc::new(Notify::new());
                        let stream_cancel = self.cancel.child_token();
                        let handle = LogicalStreamHandle {
                            up_tx,
                            receive_window: INITIAL_STREAM_WINDOW,
                            send_credit: Arc::clone(&send_credit),
                            credit_notify: Arc::clone(&credit_notify),
                            cancel: stream_cancel.clone(),
                        };
                        let spawn = PendingStreamSpawn {
                            stream_id: f.stream_id,
                            up_rx,
                            send_credit,
                            credit_notify,
                            stream_cancel,
                            real_ip: g.client_ip.clone(),
                        };
                        planned_recv_rem.insert(f.stream_id, INITIAL_STREAM_WINDOW);
                        planned_opens.insert(f.stream_id, (handle, spawn));
                    }
                    FrameType::Data => {
                        if planned_closed.contains(&f.stream_id)
                            || planned_rejected.contains(&f.stream_id)
                            || g.closed_streams.contains(&f.stream_id)
                        {
                            // Late data for closed/rejected stream is silently ignored.
                            continue;
                        }
                        let (tx_closed, avail_win) =
                            if let Some((h, _)) = planned_opens.get(&f.stream_id) {
                                let rem = *planned_recv_rem
                                    .entry(f.stream_id)
                                    .or_insert(h.receive_window);
                                (false, rem)
                            } else if let Some(st) = g.streams.get(&f.stream_id) {
                                let rem = *planned_recv_rem
                                    .entry(f.stream_id)
                                    .or_insert(st.receive_window);
                                (st.up_tx.is_closed(), rem)
                            } else {
                                return Err(ProcessUpError::Protocol);
                            };
                        let len = f.payload.len() as u32;
                        if len > avail_win {
                            return Err(ProcessUpError::Protocol);
                        }
                        if tx_closed || len == 0 {
                            continue;
                        }
                        planned_recv_rem.insert(f.stream_id, avail_win - len);
                        // Coalesce uplink Data frames per stream into <= 64 KiB chunks so a
                        // valid batch with >64 small frames never exceeds channel capacity 64.
                        let chunks = planned_data.entry(f.stream_id).or_default();
                        if f.payload.len() <= DATA_CHUNK_SIZE
                            && chunks
                                .last()
                                .is_none_or(|last| last.len() >= DATA_CHUNK_SIZE)
                        {
                            chunks.push(f.payload);
                        } else {
                            let mut rem_slice = f.payload.as_slice();
                            if let Some(last) = chunks.last_mut()
                                && last.len() < DATA_CHUNK_SIZE
                            {
                                let take = (DATA_CHUNK_SIZE - last.len()).min(rem_slice.len());
                                last.extend_from_slice(&rem_slice[..take]);
                                rem_slice = &rem_slice[take..];
                            }
                            while !rem_slice.is_empty() {
                                let take = DATA_CHUNK_SIZE.min(rem_slice.len());
                                chunks.push(rem_slice[..take].to_vec());
                                rem_slice = &rem_slice[take..];
                            }
                        }
                    }
                    FrameType::Window => {
                        let delta = u32::from_be_bytes([
                            f.payload[0],
                            f.payload[1],
                            f.payload[2],
                            f.payload[3],
                        ]);
                        let entry = planned_win_deltas.entry(f.stream_id).or_insert(0);
                        *entry = entry.saturating_add(delta);
                    }
                    FrameType::Close => {
                        planned_closed.insert(f.stream_id);
                        to_close_streams.push(f.stream_id);
                    }
                    FrameType::Ping => {
                        planned_pongs.push(Frame {
                            kind: FrameType::Pong,
                            stream_id: 0,
                            payload: f.payload,
                        });
                    }
                    FrameType::Pong => {}
                    _ => return Err(ProcessUpError::Protocol),
                }
            }

            // Reserve channel permits for all coalesced chunks atomically before commit.
            for (sid, chunks) in planned_data {
                let tx_clone = if let Some((h, _)) = planned_opens.get(&sid) {
                    h.up_tx.clone()
                } else if let Some(st) = g.streams.get(&sid) {
                    st.up_tx.clone()
                } else {
                    continue;
                };
                for chunk in chunks {
                    match tx_clone.clone().try_reserve_owned() {
                        Ok(permit) => {
                            to_send.push((permit, chunk));
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            return Err(ProcessUpError::Backpressure);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            // Stream task already exited; drop remaining trailing chunks.
                            break;
                        }
                    }
                }
            }

            // Enforce per-session and global downlink byte budgets BEFORE committing
            // rejected-Open Close frames or Ping->Pong replies (prevents OOM DoS floods).
            let mut extra_down_bytes: usize = 0;
            for &sid in &planned_rejected {
                extra_down_bytes =
                    extra_down_bytes.saturating_add(Frame::close(sid).wire_len() + QUEUE_ITEM_COST);
            }
            for pong in &planned_pongs {
                extra_down_bytes =
                    extra_down_bytes.saturating_add(pong.wire_len() + QUEUE_ITEM_COST);
            }
            if extra_down_bytes > 0 {
                let projected_sess_bytes = g.pending_bytes.saturating_add(extra_down_bytes);
                if projected_sess_bytes > self.limits.max_pending_per_session {
                    return Err(ProcessUpError::Backpressure);
                }
                let max_global = self.limits.max_pending_global as u64;
                if self
                    .metrics
                    .pending_bytes
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        let next = cur.saturating_add(extra_down_bytes as u64);
                        (next <= max_global).then_some(next)
                    })
                    .is_err()
                {
                    return Err(ProcessUpError::Backpressure);
                }
            }

            // Commit phase (infallible!): apply all validated changes atomically.
            for sid in planned_rejected {
                Self::record_tombstone(g, sid);
                self.metrics
                    .streams_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .limit_hits_total
                    .fetch_add(1, Ordering::Relaxed);
                let target_lane = self.target_lane_for(sid);
                let n = Self::enqueue_downlink_locked_inner(
                    g,
                    target_lane,
                    Frame::close(sid),
                    self.limits.max_frame_payload,
                    &self.metrics,
                    false,
                    true,
                );
                lane_notifies.push(n);
                if self.profile.carrier_mode.is_lanes()
                    && sid != 0
                    && let Some(lane) = g.lanes.get_mut(&sid)
                {
                    lane.closed = true;
                    lane_notifies.push(Arc::clone(&lane.notify));
                }
            }

            let opened_n = planned_opens.len() as u64;
            for (sid, (handle, spawn)) in planned_opens {
                if self.profile.carrier_mode.is_lanes() {
                    g.lanes.entry(sid).or_insert_with(LaneState::new);
                }
                g.streams.insert(sid, handle);
                to_spawn.push(spawn);
            }
            if opened_n > 0 {
                self.metrics
                    .streams_live
                    .fetch_add(opened_n, Ordering::Relaxed);
                self.metrics
                    .streams_opened_total
                    .fetch_add(opened_n, Ordering::Relaxed);
            }

            for (sid, rem) in planned_recv_rem {
                if let Some(st) = g.streams.get_mut(&sid) {
                    st.receive_window = rem;
                }
            }

            // Cap `send_credit` at `INITIAL_STREAM_WINDOW` (4 MiB) so a malicious client cannot
            // inflate window to 4 GiB and trigger OOM.
            let max_credit = INITIAL_STREAM_WINDOW as u64;
            for (sid, delta) in planned_win_deltas {
                if let Some(st) = g.streams.get(&sid) {
                    let _ =
                        st.send_credit
                            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                Some(cur.saturating_add(delta as u64).min(max_credit))
                            });
                    credit_notifies.push(Arc::clone(&st.credit_notify));
                }
            }

            for pong in planned_pongs {
                let n = Self::enqueue_downlink_locked_inner(
                    g,
                    0,
                    pong,
                    self.limits.max_frame_payload,
                    &self.metrics,
                    false,
                    true,
                );
                lane_notifies.push(n);
            }

            if let Some(lane) = g.lanes.get_mut(&lane_id) {
                lane.last_up_seq = seq;
                lane.last_up_digest = digest;
            }
        }

        // 3. Deliver reserved payloads BEFORE spawning new stream tasks (so `up_rx` already
        //    contains any coalesced `DATA` before `run_logical_stream` runs its dial/cancel check),
        //    then spawn tasks and emit control frames strictly outside lock.
        for (permit, payload) in to_send {
            let n = payload.len() as u64;
            permit.send(payload);
            self.metrics.bytes_up_total.fetch_add(n, Ordering::Relaxed);
        }

        for s in to_spawn {
            let sess = Arc::clone(self);
            tokio::spawn(async move {
                run_logical_stream(
                    sess,
                    s.stream_id,
                    s.up_rx,
                    s.send_credit,
                    s.credit_notify,
                    s.stream_cancel,
                    s.real_ip,
                )
                .await;
            });
        }

        for n in credit_notifies {
            n.notify_waiters();
        }

        for n in lane_notifies {
            n.notify_waiters();
        }

        for sid in to_close_streams {
            self.finish_stream(sid, false);
        }

        Ok(())
    }

    async fn poll_down_lane(
        &self,
        lane_id: u32,
        cursor: u64,
        guard: Option<&Arc<ServerClientGuard>>,
        client_ip: &str,
        wait_timeout: Duration,
    ) -> Result<PollResult, ProcessUpError> {
        let (my_gen, notify) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                return Err(ProcessUpError::Closed);
            }
            g.last_activity = Instant::now();
            if let (Some(gr), Some(lease)) = (guard, g.lease.as_mut())
                && gr.observe_or_roam(lease, client_ip).is_err()
            {
                drop(g);
                self.close();
                return Err(ProcessUpError::Closed);
            }
            let g_ref = &mut *g;
            let Some(lane) = g_ref.lanes.get_mut(&lane_id) else {
                if self.profile.carrier_mode.is_lanes()
                    && lane_id != 0
                    && g_ref.closed_streams.contains(&lane_id)
                {
                    return Ok(PollResult::LaneClosed(cursor));
                }
                return Err(ProcessUpError::Protocol);
            };
            // Replay unacked batch if client re-requests unacked_base.
            if !lane.unacked.is_empty() && cursor == lane.unacked_base {
                return Ok(PollResult::Data {
                    next_cursor: lane.down_cursor,
                    body: lane.unacked.clone(),
                });
            }
            if cursor != lane.down_cursor {
                return Err(ProcessUpError::Protocol);
            }
            // Acknowledge and free previous unacked buffer.
            let acked_bytes = lane.unacked_bytes;
            lane.unacked.clear();
            lane.unacked_bytes = 0;
            if acked_bytes > 0 {
                g_ref.pending_bytes = g_ref.pending_bytes.saturating_sub(acked_bytes);
                self.metrics
                    .pending_bytes
                    .fetch_sub(acked_bytes as u64, Ordering::Relaxed);
                self.space_notify.notify_waiters();
                self.global_space_notify.notify_waiters();
            }

            // Supersede any older parked poll on this lane.
            lane.poll_gen = lane.poll_gen.wrapping_add(1).max(1);
            let poll_gen = lane.poll_gen;
            let n = Arc::clone(&lane.notify);
            n.notify_waiters();
            (poll_gen, n)
        };

        let deadline = tokio::time::Instant::now() + wait_timeout;
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if g.closed {
                    return Err(ProcessUpError::Closed);
                }
                let g_ref = &mut *g;
                let Some(lane) = g_ref.lanes.get_mut(&lane_id) else {
                    return Ok(PollResult::LaneClosed(cursor));
                };
                if lane.poll_gen != my_gen {
                    return Ok(PollResult::Empty(cursor));
                }
                if !lane.pending_windows.is_empty() || !lane.pending_frames.is_empty() {
                    let batch_limit = self
                        .profile
                        .carrier_batch_bytes
                        .min(MAX_CARRIER_BATCH_BYTES);
                    let mut body = Vec::new();
                    let mut count = 0usize;
                    let mut removed_cost = 0usize;
                    let win_wlen = FRAME_HEADER_SIZE + 4;
                    while !lane.pending_windows.is_empty() {
                        if count > 0
                            && (body.len() + win_wlen > batch_limit || count >= MAX_BATCH_FRAMES)
                        {
                            break;
                        }
                        let (sid, inc) = lane.pending_windows.pop_first().unwrap();
                        Frame::window(sid, inc).encode_into(&mut body);
                        removed_cost += win_wlen + QUEUE_ITEM_COST;
                        count += 1;
                    }
                    while let Some(front) = lane.pending_frames.front() {
                        let wlen = front.wire_len();
                        if count > 0
                            && (body.len() + wlen > batch_limit || count >= MAX_BATCH_FRAMES)
                        {
                            break;
                        }
                        let f = lane.pending_frames.pop_front().unwrap();
                        f.encode_into(&mut body);
                        removed_cost += wlen + QUEUE_ITEM_COST;
                        count += 1;
                    }
                    let next_cursor = lane.down_cursor.saturating_add(1);
                    lane.unacked_base = lane.down_cursor;
                    lane.down_cursor = next_cursor;
                    lane.unacked = body.clone();
                    lane.unacked_bytes = body.len();
                    if count > 0 {
                        g_ref.pending_items = g_ref.pending_items.saturating_sub(count);
                        self.metrics
                            .pending_items
                            .fetch_sub(count as u64, Ordering::Relaxed);
                    }
                    // Replace queued frame cost with unacked byte cost.
                    let net_drop = removed_cost.saturating_sub(body.len());
                    if net_drop > 0 {
                        g_ref.pending_bytes = g_ref.pending_bytes.saturating_sub(net_drop);
                        self.metrics
                            .pending_bytes
                            .fetch_sub(net_drop as u64, Ordering::Relaxed);
                        self.space_notify.notify_waiters();
                        self.global_space_notify.notify_waiters();
                    }
                    return Ok(PollResult::Data { next_cursor, body });
                }
                if lane.closed && lane_id != 0 {
                    // Lane is closed and drained (both pending_frames & unacked are empty) -> prune!
                    if lane.unacked.is_empty() && !lane.ws_active {
                        g_ref.lanes.remove(&lane_id);
                    }
                    return Ok(PollResult::LaneClosed(cursor));
                }
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err(ProcessUpError::Closed),
                _ = notified => {}
                _ = tokio::time::sleep_until(deadline) => return Ok(PollResult::Empty(cursor)),
            }
        }
    }
}

enum ProcessUpError {
    Closed,
    Protocol,
    Backpressure,
}

enum PollResult {
    Data { next_cursor: u64, body: Vec<u8> },
    Empty(u64),
    LaneClosed(u64),
}

async fn run_logical_stream(
    session: Arc<Session>,
    stream_id: u32,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    send_credit: Arc<AtomicU64>,
    credit_notify: Arc<Notify>,
    cancel: CancellationToken,
    real_client_ip: String,
) {
    session
        .metrics
        .backend_dials_in_flight
        .fetch_add(1, Ordering::Relaxed);

    let sess_cancel = session.cancel.clone();
    if sess_cancel.is_cancelled() {
        session
            .metrics
            .backend_dials_in_flight
            .fetch_sub(1, Ordering::Relaxed);
        session.finish_stream(stream_id, true);
        return;
    }
    let backend_stop = sess_cancel.child_token();
    let track_tcp_lease =
        matches!(session.profile.backend, TgWebBackend::Tcp(_)) && session.has_external_lease;

    let mut inprocess_handle: Option<tokio::task::JoinHandle<()>> = None;
    let (mut rd, mut wr): (
        Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    ) = match &session.profile.backend {
        TgWebBackend::InProcess(tg_srv) => {
            let (client_end, server_end) = tokio::io::duplex(65_536);
            let srv = Arc::clone(tg_srv);
            let stop = backend_stop.clone();
            let h = if session.has_external_lease {
                let sess_cb = Arc::clone(&session);
                let expected_uid = session.profile.user_id.clone();
                let sc = sess_cancel.clone();
                tokio::spawn(async move {
                    let _ = srv
                        .handle_raw_web_stream_with_external_lease(
                            server_end,
                            expected_uid.as_deref(),
                            sc,
                            move |up, down| sess_cb.record_lease_activity(up, down),
                            stop,
                        )
                        .await;
                })
            } else {
                let ip = real_client_ip;
                tokio::spawn(async move {
                    let _ = srv.handle_raw_web_stream(server_end, &ip, stop).await;
                })
            };
            inprocess_handle = Some(h);
            let (r, w) = tokio::io::split(client_end);
            (Box::new(r), Box::new(w))
        }
        TgWebBackend::Tcp(addr) => {
            let dial_fut = timeout(session.timeouts.backend_dial, TcpStream::connect(*addr));
            tokio::pin!(dial_fut);
            let dial_res = tokio::select! {
                biased;
                _ = sess_cancel.cancelled() => {
                    session.metrics.backend_dials_in_flight.fetch_sub(1, Ordering::Relaxed);
                    session.finish_stream(stream_id, true);
                    return;
                }
                r = &mut dial_fut => r,
                _ = cancel.cancelled() => {
                    // Re-check `up_rx.is_empty()` AT cancellation time (avoiding stale select! preconditions):
                    // if uplink bytes were queued before CLOSE, finish dialing so `up_task` can drain them.
                    if up_rx.is_empty() {
                        session.metrics.backend_dials_in_flight.fetch_sub(1, Ordering::Relaxed);
                        session.finish_stream(stream_id, true);
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = sess_cancel.cancelled() => {
                            session.metrics.backend_dials_in_flight.fetch_sub(1, Ordering::Relaxed);
                            session.finish_stream(stream_id, true);
                            return;
                        }
                        r = &mut dial_fut => r,
                    }
                }
            };
            let Ok(Ok(tcp)) = dial_res else {
                session
                    .metrics
                    .backend_dials_in_flight
                    .fetch_sub(1, Ordering::Relaxed);
                session
                    .metrics
                    .backend_dial_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                session.finish_stream(stream_id, true);
                return;
            };
            let _ = tcp.set_nodelay(true);
            let (r, w) = tcp.into_split();
            (Box::new(r), Box::new(w))
        }
    };

    session
        .metrics
        .backend_dials_in_flight
        .fetch_sub(1, Ordering::Relaxed);

    let sess_up = Arc::clone(&session);
    let cancel_up = cancel.clone();
    let sess_cancel_up = sess_cancel.clone();
    let up_task = tokio::spawn(async move {
        // Drain every already-queued uplink payload (including `DATA` coalesced with `CLOSE`)
        // until `up_rx` reaches clean EOF (`None`) or the whole session cancels.
        while let Some(mut chunk) = tokio::select! {
            biased;
            _ = sess_cancel_up.cancelled() => None,
            v = up_rx.recv() => v,
        } {
            // Coalesce adjacent queued uplink chunks up to 64 KiB.
            while chunk.len() < DATA_CHUNK_SIZE {
                match up_rx.try_recv() {
                    Ok(next) if chunk.len() + next.len() <= DATA_CHUNK_SIZE => {
                        chunk.extend_from_slice(&next);
                    }
                    Ok(next) => {
                        if !matches!(
                            cancel_or_timeout(
                                WS_WRITE_TIMEOUT,
                                &sess_cancel_up,
                                wr.write_all(&chunk),
                            )
                            .await,
                            Some(Ok(()))
                        ) {
                            cancel_up.cancel();
                            return;
                        }
                        if track_tcp_lease {
                            sess_up.record_lease_activity(chunk.len() as u64, 0);
                        }
                        restore_receive_window(&sess_up, stream_id, chunk.len() as u32);
                        chunk = next;
                        break;
                    }
                    Err(_) => break,
                }
            }
            if !matches!(
                cancel_or_timeout(WS_WRITE_TIMEOUT, &sess_cancel_up, wr.write_all(&chunk)).await,
                Some(Ok(()))
            ) {
                cancel_up.cancel();
                return;
            }
            if track_tcp_lease {
                sess_up.record_lease_activity(chunk.len() as u64, 0);
            }
            restore_receive_window(&sess_up, stream_id, chunk.len() as u32);
        }
        let _ = cancel_or_timeout(Duration::from_secs(2), &sess_cancel_up, wr.shutdown()).await;
    });

    let max_budget_chunk = session
        .limits
        .max_pending_per_session
        .min(session.limits.max_pending_global)
        .saturating_sub(FRAME_HEADER_SIZE + QUEUE_ITEM_COST)
        .clamp(1, DATA_CHUNK_SIZE);
    let mut down_buf = vec![0u8; max_budget_chunk];
    'down: loop {
        // Backpressure backend reads while queue is already full without pinning queue budget
        // across idle reads (so idle Telegram streams pin 0 `pending_bytes`).
        if !session.wait_downlink_budget(&cancel).await {
            break 'down;
        }
        // Respect downstream flow-control credit (`send_credit`).
        let credit = loop {
            let cur = send_credit.load(Ordering::Acquire);
            if cur > 0 {
                break cur.min(max_budget_chunk as u64) as usize;
            }
            let n = credit_notify.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if send_credit.load(Ordering::Acquire) > 0 {
                continue;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break 'down,
                _ = n => {}
            }
        };

        let n = match tokio::select! {
            biased;
            _ = cancel.cancelled() => break 'down,
            r = rd.read(&mut down_buf[..credit]) => r,
        } {
            Ok(0) | Err(_) => break 'down,
            Ok(n) => n,
        };
        if !session
            .enqueue_downlink_data_bounded(&cancel, stream_id, down_buf[..n].to_vec())
            .await
        {
            break 'down;
        }
        send_credit.fetch_sub(n as u64, Ordering::AcqRel);
        session
            .metrics
            .bytes_down_total
            .fetch_add(n as u64, Ordering::Relaxed);
        if track_tcp_lease {
            session.record_lease_activity(0, n as u64);
        }
    }

    // Drop client read half before draining so any in-process backend writing replies exits promptly,
    // finish stream (dropping `up_tx`), drain `up_task`, and give an in-process backend a bounded
    // window to flush buffered `DuplexStream` bytes to its DC before cancelling `backend_stop`.
    drop(rd);
    session.finish_stream(stream_id, true);
    if sess_cancel.is_cancelled() {
        up_task.abort();
    } else {
        let drain_deadline =
            tokio::time::Instant::now() + session.timeouts.backend_dial.max(Duration::from_secs(5));
        let mut up_task = up_task;
        tokio::select! {
            biased;
            _ = sess_cancel.cancelled() => up_task.abort(),
            _ = tokio::time::sleep_until(drain_deadline) => up_task.abort(),
            _ = &mut up_task => {}
        }
        if let Some(mut handle) = inprocess_handle {
            tokio::select! {
                biased;
                _ = sess_cancel.cancelled() => {}
                _ = tokio::time::sleep_until(drain_deadline) => {}
                _ = &mut handle => {}
            }
        }
    }
    backend_stop.cancel();
}

fn restore_receive_window(session: &Session, stream_id: u32, n: u32) {
    if n == 0 {
        return;
    }
    let notify = {
        let mut guard = session.inner.lock().unwrap_or_else(|e| e.into_inner());
        let g = &mut *guard;
        if g.closed {
            return;
        }
        if let Some(st) = g.streams.get_mut(&stream_id) {
            st.receive_window = st.receive_window.saturating_add(n);
            let lane_id = session.target_lane_for(stream_id);
            Some(Session::enqueue_downlink_locked(
                g,
                lane_id,
                Frame::window(stream_id, n),
                session.limits.max_frame_payload,
                &session.metrics,
            ))
        } else {
            None
        }
    };
    if let Some(notify) = notify {
        notify.notify_waiters();
    }
}

struct ManagerState {
    profiles: Arc<Vec<CompiledProfile>>,
    bootstraps: HashMap<[u8; 32], BootstrapEntry>,
    sessions: HashMap<[u8; 32], Arc<Session>>,
    closed_tokens: HashMap<[u8; 32], Instant>,
}

/// Native Telegram Web Proxy relay (`tproxy`) supporting `https`, `https-lanes`, `websocket`,
/// `websocket-lanes`, secret-first probing parity, bridge HTML/JS page, admin health/metrics,
/// and unified `ServerClientGuard` integration.
pub struct TgWebProxyServer {
    public_hostname: String,
    base_path: String,
    base_prefix: String,
    token_signer: TokenSigner,
    cover: PublicCoverMode,
    limits: TgWebLimits,
    timeouts: TgWebTimeouts,
    self_hop_label: String,
    trusted_proxies: Vec<IpAddr>,
    trust_cf_connecting_ip: bool,
    guard: Option<Arc<ServerClientGuard>>,
    metrics: Arc<TgWebMetrics>,
    global_space_notify: Arc<Notify>,
    state: RwLock<ManagerState>,
    conn_sem: Arc<Semaphore>,
}

impl TgWebProxyServer {
    pub fn new(config: TgWebConfig, guard: Option<Arc<ServerClientGuard>>) -> Result<Arc<Self>> {
        validate_public_hostname(&config.public_hostname)?;
        validate_base_path(&config.base_path)?;
        let base_prefix = wire_base_prefix(&config.base_path);
        let mut compiled = Vec::with_capacity(config.profiles.len());
        for p in &config.profiles {
            compiled.push(CompiledProfile::from_spec(
                p,
                &config.public_hostname,
                &config.base_path,
                config.limits.carrier_batch_bytes,
            )?);
        }
        let self_hop_label = if config.self_hop_label.trim().is_empty() {
            "tproxy:rust".to_string()
        } else {
            let trimmed = config.self_hop_label.trim().to_string();
            if trimmed.len() > 280 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b',') {
                bail!("invalid self_hop_label '{}'", config.self_hop_label);
            }
            trimmed
        };
        Ok(Arc::new(Self {
            public_hostname: config.public_hostname,
            base_path: config.base_path,
            base_prefix,
            token_signer: config.token_signer,
            cover: config.cover,
            limits: config.limits,
            timeouts: config.timeouts,
            self_hop_label,
            trusted_proxies: config.trusted_proxies,
            trust_cf_connecting_ip: config.trust_cf_connecting_ip,
            guard,
            metrics: Arc::new(TgWebMetrics::default()),
            global_space_notify: Arc::new(Notify::new()),
            state: RwLock::new(ManagerState {
                profiles: Arc::new(compiled),
                bootstraps: HashMap::new(),
                sessions: HashMap::new(),
                closed_tokens: HashMap::new(),
            }),
            conn_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS)),
        }))
    }

    /// Close all active sessions and release their leases/streams immediately (called on shutdown).
    pub fn close_all_sessions(&self) {
        let sessions: Vec<Arc<Session>> = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.bootstraps.clear();
            st.sessions.drain().map(|(_, s)| s).collect()
        };
        for s in sessions {
            s.close();
        }
    }

    pub fn metrics(&self) -> &Arc<TgWebMetrics> {
        &self.metrics
    }

    /// Pre-compile and validate a profile set for two-phase atomic hot-reload.
    pub fn prepare_profiles(&self, profiles: &[TgWebProfile]) -> Result<PreparedTgWebProfiles> {
        let mut compiled = Vec::with_capacity(profiles.len());
        for p in profiles {
            compiled.push(CompiledProfile::from_spec(
                p,
                &self.public_hostname,
                &self.base_path,
                self.limits.carrier_batch_bytes,
            )?);
        }
        Ok(PreparedTgWebProfiles { compiled })
    }

    /// Atomically commit a pre-validated profile set, closing revoked sessions/bootstraps.
    pub fn apply_prepared_profiles(&self, prepared: PreparedTgWebProfiles) {
        let to_close: Vec<Arc<Session>> = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.profiles = Arc::new(prepared.compiled);
            let current_profiles = Arc::clone(&st.profiles);
            st.bootstraps.retain(|_, b| {
                current_profiles
                    .iter()
                    .any(|p| p.matches_config(&b.profile))
            });
            let mut revoked = Vec::new();
            st.sessions.retain(|_, s| {
                let keep = current_profiles
                    .iter()
                    .any(|p| p.matches_config(&s.profile));
                if !keep {
                    revoked.push(Arc::clone(s));
                }
                keep
            });
            revoked
        };
        for s in to_close {
            s.close();
        }
    }

    /// Hot-reload authorized web profiles, immediately closing any session or bootstrap whose
    /// profile disappeared or changed capability/mode/user.
    pub fn update_profiles(&self, profiles: &[TgWebProfile]) -> Result<()> {
        let prepared = self.prepare_profiles(profiles)?;
        self.apply_prepared_profiles(prepared);
        Ok(())
    }

    fn has_capability_in_profiles(profiles: &[CompiledProfile], candidate32: &[u8]) -> bool {
        if candidate32.len() != 32 {
            return false;
        }
        let Ok(prefix_bytes) = candidate32[..8].try_into() else {
            return false;
        };
        let prefix = u64::from_le_bytes(prefix_bytes);
        profiles
            .iter()
            .any(|p| p.capability_prefix == prefix && bool::from(p.capability.ct_eq(candidate32)))
    }

    fn match_capability(&self, candidate32: &[u8]) -> Option<CompiledProfile> {
        if candidate32.len() != 32 {
            return None;
        }
        let prefix = u64::from_le_bytes(candidate32[..8].try_into().ok()?);
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        for p in st.profiles.iter() {
            if p.capability_prefix == prefix && bool::from(p.capability.ct_eq(candidate32)) {
                return Some(p.clone());
            }
        }
        None
    }

    /// Secret-first gate (`secrets.go`): inspects URL, Host, and all header names/values using a
    /// single-pass `%XX` unescape and sliding 43-char base64url window BEFORE routing.
    fn has_internal_secret(&self, req: &ParsedHttpReq) -> bool {
        // 1. Direct carrier credentials
        if let Some(auth) = req.first_header("authorization")
            && let Some(tok) = auth.strip_prefix("Bearer ")
            && let Some(dec) = decode_canonical_token43(tok)
            && self.token_signer.signed(&dec)
        {
            return true;
        }
        if let Some(proto_hdr) = req.first_header("sec-websocket-protocol") {
            for item in proto_hdr.split(',').map(str::trim) {
                if let Some(tok) = item.strip_prefix("tproxy-v1.")
                    && let Some(dec) = decode_canonical_token43(tok)
                    && self.token_signer.signed(&dec)
                {
                    return true;
                }
                if let Some(rest) = item.strip_prefix("tproxy-lane-v1.")
                    && let Some((tok, lane_s)) = rest.split_once('.')
                    && parse_canonical_uint(lane_s)
                        .is_some_and(|l| (1..=MAX_STREAM_ID as u64).contains(&l))
                    && let Some(dec) = decode_canonical_token43(tok)
                    && self.token_signer.signed(&dec)
                {
                    return true;
                }
            }
        }

        // 2. Sliding 43-char base64url scan across raw target and headers using a lock-free
        //    Arc snapshot of profiles so scanning never holds `self.state.read()` or starves
        //    writers, while scanning the entire bounded (16 KiB) request head without fail-open
        //    truncation that could leak secrets to `PublicCoverMode::Upstream`.
        let profiles = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            Arc::clone(&st.profiles)
        };
        if self.scan_string_for_secret_with_profiles(&profiles, &req.raw_target) {
            return true;
        }
        for (k, v) in &req.headers {
            if self.scan_string_for_secret_with_profiles(&profiles, k)
                || self.scan_string_for_secret_with_profiles(&profiles, v)
            {
                return true;
            }
        }
        false
    }

    #[cfg(test)]
    fn scan_string_for_secret(&self, raw: &str) -> bool {
        let profiles = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            Arc::clone(&st.profiles)
        };
        self.scan_string_for_secret_with_profiles(&profiles, raw)
    }

    fn scan_string_for_secret_with_profiles(
        &self,
        profiles: &[CompiledProfile],
        raw: &str,
    ) -> bool {
        if raw.len() < 43 {
            return false;
        }
        let unescaped: Cow<'_, str> = if raw.contains('%') {
            Cow::Owned(single_percent_unescape(raw))
        } else {
            Cow::Borrowed(raw)
        };
        let bytes = unescaped.as_bytes();
        // Use lenient trailing-bits base64url decoder inside the secret scanner so
        // trailing unrelated characters after a 43-char secret never cause false negatives.
        const LENIENT_B64: GeneralPurpose = GeneralPurpose::new(
            &base64::alphabet::URL_SAFE,
            GeneralPurposeConfig::new()
                .with_decode_allow_trailing_bits(true)
                .with_decode_padding_mode(DecodePaddingMode::Indifferent),
        );
        let mut i = 0;
        while i < bytes.len() {
            if !is_b64url_byte(bytes[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && is_b64url_byte(bytes[i]) {
                i += 1;
            }
            let run = &unescaped[start..i];
            if run.len() < 43 {
                continue;
            }
            for phase in 0..4usize {
                if run.len() < phase + 43 {
                    break;
                }
                let mut sub = &run[phase..];
                if sub.len() % 4 == 1 {
                    sub = &sub[..sub.len() - 1];
                }
                if sub.len() < 43 {
                    continue;
                }
                if let Ok(decoded) = LENIENT_B64.decode(sub) {
                    let mut off = 0usize;
                    while off + 32 <= decoded.len() {
                        let slice = &decoded[off..off + 32];
                        if Self::has_capability_in_profiles(profiles, slice)
                            || self.token_signer.classify(slice) != TokenClass::External
                        {
                            return true;
                        }
                        off += 3;
                    }
                }
            }
        }
        false
    }

    fn prune_expired(&self) {
        let now = Instant::now();
        let to_close: Vec<Arc<Session>> = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.bootstraps.retain(|_, b| b.expires_at > now);
            st.closed_tokens.retain(|_, exp| *exp > now);
            let mut expired = Vec::new();
            let grace = self.timeouts.reconnect_grace;
            st.sessions.retain(|_, s| {
                let dead = {
                    let g = s.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let has_active_ws = g.ws_attached || g.lanes.values().any(|l| l.ws_active);
                    g.closed
                        || g.lease
                            .as_ref()
                            .is_some_and(|l| l.cancel_token().is_cancelled())
                        || (!has_active_ws && now.duration_since(g.last_activity) > grace)
                };
                if dead {
                    expired.push(Arc::clone(s));
                    false
                } else {
                    true
                }
            });
            expired
        };
        for s in to_close {
            s.close();
        }
    }

    /// Serve relay HTTP/1.1 + WebSocket traffic on `listener` until `shutdown` is cancelled.
    pub async fn serve_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let srv_reaper = Arc::clone(self);
        let sd_reaper = shutdown.clone();
        let reaper = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = sd_reaper.cancelled() => break,
                    _ = tick.tick() => srv_reaper.prune_expired(),
                }
            }
        });

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    reaper.abort();
                    self.close_all_sessions();
                    return Ok(());
                }
                res = listener.accept() => match res {
                    Ok((stream, peer)) => {
                        let Ok(permit) = self.conn_sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let srv = Arc::clone(self);
                        let conn_sd = shutdown.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = srv.handle_http_conn(stream, peer, conn_sd).await;
                        });
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = shutdown.cancelled() => {
                                reaper.abort();
                                self.close_all_sessions();
                                return Ok(());
                            }
                            _ = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    }

    /// Serve loopback admin listener (`GET /healthz`, `GET /readyz`, `GET /metrics`).
    pub async fn serve_admin_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<()> {
        const MAX_ADMIN_CONNS: usize = 16;
        let admin_sem = Arc::new(Semaphore::new(MAX_ADMIN_CONNS));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                res = listener.accept() => match res {
                    Ok((stream, _)) => {
                        let Ok(permit) = Arc::clone(&admin_sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let srv = Arc::clone(self);
                        let sd = shutdown.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = srv.handle_admin_conn(stream, sd).await;
                        });
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = shutdown.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    }

    async fn handle_admin_conn(
        &self,
        stream: TcpStream,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let mut reader = BufReader::with_capacity(2048, stream);
        let Ok(Ok(req)) = tokio::select!(
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            r = timeout(Duration::from_secs(5), read_http_req_head(&mut reader)) => r,
        ) else {
            return Ok(());
        };
        let mut s = reader.into_inner();
        if req.method != "GET" {
            let _ = write_http_response(
                &mut s,
                405,
                "Method Not Allowed",
                "text/plain; charset=utf-8",
                &[],
                b"method not allowed\n",
                false,
                &shutdown,
            )
            .await;
            return Ok(());
        }
        match req.path.as_str() {
            "/healthz" => {
                let _ = write_http_response(
                    &mut s,
                    200,
                    "OK",
                    "text/plain; charset=utf-8",
                    &[],
                    b"ok\n",
                    false,
                    &shutdown,
                )
                .await;
            }
            "/readyz" => {
                let tcp_backends: BTreeSet<SocketAddr> = {
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                    st.profiles
                        .iter()
                        .filter_map(|p| match p.backend {
                            TgWebBackend::Tcp(sa) => Some(sa),
                            TgWebBackend::InProcess(_) => None,
                        })
                        .collect()
                };
                let readyz_deadline =
                    Instant::now() + self.timeouts.backend_dial.max(Duration::from_secs(10));
                let mut ok = true;
                for sa in tcp_backends {
                    let rem = readyz_deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        ok = false;
                        break;
                    }
                    let step = self.timeouts.backend_dial.min(rem);
                    let dial_res = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        r = timeout(step, TcpStream::connect(sa)) => r,
                    };
                    if !matches!(dial_res, Ok(Ok(_))) {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    let _ = write_http_response(
                        &mut s,
                        200,
                        "OK",
                        "text/plain; charset=utf-8",
                        &[],
                        b"ready\n",
                        false,
                        &shutdown,
                    )
                    .await;
                } else {
                    let _ = write_http_response(
                        &mut s,
                        503,
                        "Service Unavailable",
                        "text/plain; charset=utf-8",
                        &[],
                        b"backend unavailable\n",
                        false,
                        &shutdown,
                    )
                    .await;
                }
            }
            "/metrics" => {
                let body = self.metrics.render_prometheus();
                let _ = write_http_response(
                    &mut s,
                    200,
                    "OK",
                    "text/plain; version=0.0.4",
                    &[],
                    body.as_bytes(),
                    false,
                    &shutdown,
                )
                .await;
            }
            _ => {
                let _ = write_http_response(
                    &mut s,
                    404,
                    "Not Found",
                    "text/plain; charset=utf-8",
                    &[],
                    b"not found\n",
                    false,
                    &shutdown,
                )
                .await;
            }
        }
        Ok(())
    }

    async fn handle_http_conn(
        self: &Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let mut reader = BufReader::with_capacity(4096, stream);
        let req = match tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            r = timeout(self.timeouts.read_header, read_http_req_head(&mut reader)) => r,
        } {
            Ok(Ok(r)) => r,
            _ => return Ok(()),
        };

        // Probing-parity secret-first gate: unauthenticated traffic NEVER sees internal behavior.
        if !self.has_internal_secret(&req) {
            return self.serve_public(reader, &req, shutdown).await;
        }

        // Strict Host check for internal traffic (exactly one Host header matching `public_hostname` or `:443`).
        let host_hdr = req.first_header("host").unwrap_or("");
        let expected_host_443 = format!("{}:443", self.public_hostname);
        if req.header_count("host") != 1
            || (host_hdr != self.public_hostname && host_hdr != expected_host_443)
        {
            let mut s = reader.into_inner();
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        }

        let client_ip = extract_client_ip(
            &req,
            peer,
            &self.trusted_proxies,
            self.trust_cf_connecting_ip,
        );

        // 1. Bridge HTML page: `GET <Base>?bridge=<43-char-cap>`
        if req.method == "GET" && req.path == self.base_prefix && req.raw_query.len() == 50 {
            if let Some(cap_b64) = req.raw_query.strip_prefix("bridge=")
                && let Some(cap32) = decode_canonical_token43(cap_b64)
                && let Some(profile) = self.match_capability(&cap32)
            {
                return self
                    .serve_bridge_page(reader.into_inner(), profile, &client_ip, &shutdown)
                    .await;
            }
            let mut s = reader.into_inner();
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        }

        // Carrier API routes MUST have empty query string and <= 1 Authorization / Sec-WebSocket-Protocol header.
        if !req.raw_query.is_empty()
            || req.has_force_query
            || req.header_count("authorization") > 1
            || req.header_count("sec-websocket-protocol") > 1
        {
            let mut s = reader.into_inner();
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        }

        let Some(subpath) = req.path.strip_prefix(&self.base_prefix) else {
            let mut s = reader.into_inner();
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        };

        match (req.method.as_str(), subpath) {
            ("POST", "api/v1/session") => {
                if req.header_count("cookie") > 0 {
                    let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                    return Ok(());
                }
                self.serve_create_session(reader, &req, &client_ip, shutdown)
                    .await
            }
            ("DELETE", "api/v1/session") => {
                if req.header_count("cookie") > 0 {
                    let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                    return Ok(());
                }
                self.serve_delete_session(reader.into_inner(), &req, &shutdown)
                    .await
            }
            ("POST", "api/v1/up") => {
                if req.header_count("cookie") > 0 {
                    let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                    return Ok(());
                }
                self.serve_up(reader, &req, &client_ip, shutdown).await
            }
            ("POST", "api/v1/down") => {
                if req.header_count("cookie") > 0 {
                    let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                    return Ok(());
                }
                self.serve_down(reader.into_inner(), &req, &client_ip, shutdown)
                    .await
            }
            ("GET", "api/v1/ws") => {
                Box::pin(self.serve_ws(reader, &req, &client_ip, shutdown)).await
            }
            _ => {
                let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                Ok(())
            }
        }
    }

    async fn serve_public(
        &self,
        reader: BufReader<TcpStream>,
        req: &ParsedHttpReq,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let leftover = reader.buffer().to_vec();
        let mut s = reader.into_inner();
        match &self.cover {
            PublicCoverMode::NotFound => {
                let _ = write_http_response(
                    &mut s,
                    404,
                    "Not Found",
                    "text/plain; charset=utf-8",
                    &[("Cache-Control", "no-store")],
                    b"404 page not found\n",
                    req.method == "HEAD",
                    &shutdown,
                )
                .await;
                Ok(())
            }
            PublicCoverMode::Builtin => {
                if (req.method == "GET" || req.method == "HEAD")
                    && (req.path == "/" || req.path == "/index.html")
                {
                    let _ = write_http_response(
                        &mut s,
                        200,
                        "OK",
                        "text/html; charset=utf-8",
                        &[("Cache-Control", "no-store")],
                        BUILTIN_WELCOME_HTML.as_bytes(),
                        req.method == "HEAD",
                        &shutdown,
                    )
                    .await;
                } else {
                    let _ = write_http_response(
                        &mut s,
                        404,
                        "Not Found",
                        "text/plain; charset=utf-8",
                        &[("Cache-Control", "no-store")],
                        b"404 page not found\n",
                        req.method == "HEAD",
                        &shutdown,
                    )
                    .await;
                }
                Ok(())
            }
            PublicCoverMode::Upstream(upstream_addr) => {
                // Loop guard via `X-Awgm-Proxy-Hop`
                let hops: Vec<&str> = req
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("x-awgm-proxy-hop"))
                    .flat_map(|(_, v)| v.split(',').map(str::trim))
                    .filter(|s| !s.is_empty())
                    .collect();
                if hops.len() >= MAX_PROXY_HOPS || hops.contains(&self.self_hop_label.as_str()) {
                    let _ = write_http_response(
                        &mut s,
                        508,
                        "Loop Detected",
                        "text/plain; charset=utf-8",
                        &[("Cache-Control", "no-store")],
                        b"loop detected\n",
                        req.method == "HEAD",
                        &shutdown,
                    )
                    .await;
                    return Ok(());
                }
                let dial_res = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(()),
                    r = timeout(self.timeouts.backend_dial, TcpStream::connect(*upstream_addr)) => r,
                };
                let Ok(Ok(mut up)) = dial_res else {
                    let _ = write_http_response(
                        &mut s,
                        502,
                        "Bad Gateway",
                        "text/plain; charset=utf-8",
                        &[("Cache-Control", "no-store")],
                        b"bad gateway\n",
                        req.method == "HEAD",
                        &shutdown,
                    )
                    .await;
                    return Ok(());
                };
                // RFC 9110 §7.6.1: strip standard hop-by-hop headers and any custom headers
                // nominated in incoming `Connection` header(s) (never stripping framing/loop headers).
                let mut nominated: HashSet<String> = HashSet::new();
                for (k, v) in &req.headers {
                    if k.eq_ignore_ascii_case("connection") {
                        for tok in v.split(',') {
                            let t = tok.trim().to_ascii_lowercase();
                            if !t.is_empty()
                                && !matches!(
                                    t.as_str(),
                                    "host"
                                        | "content-length"
                                        | "transfer-encoding"
                                        | "x-awgm-proxy-hop"
                                )
                            {
                                nominated.insert(t);
                            }
                        }
                    }
                }
                let mut head_out = format!("{} {} HTTP/1.1\r\n", req.method, req.raw_target);
                for (k, v) in &req.headers {
                    let k_lower = k.to_ascii_lowercase();
                    if matches!(
                        k_lower.as_str(),
                        "connection"
                            | "keep-alive"
                            | "proxy-connection"
                            | "proxy-authenticate"
                            | "proxy-authorization"
                            | "te"
                            | "trailer"
                            | "upgrade"
                    ) || nominated.contains(&k_lower)
                    {
                        continue;
                    }
                    head_out.push_str(k);
                    head_out.push_str(": ");
                    head_out.push_str(v);
                    head_out.push_str("\r\n");
                }
                head_out.push_str("X-Awgm-Proxy-Hop: ");
                head_out.push_str(&self.self_hop_label);
                head_out.push_str("\r\nConnection: close\r\n\r\n");
                if !matches!(
                    cancel_or_timeout(HTTP_WRITE_TIMEOUT, &shutdown, async {
                        up.write_all(head_out.as_bytes()).await?;
                        if !leftover.is_empty() {
                            up.write_all(&leftover).await?;
                        }
                        Ok(())
                    })
                    .await,
                    Some(Ok(()))
                ) {
                    return Ok(());
                }
                let _ = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => Ok((0, 0)),
                    r = timeout(Duration::from_secs(30), tokio::io::copy_bidirectional(&mut s, &mut up)) => r.unwrap_or(Ok((0, 0))),
                };
                Ok(())
            }
        }
    }

    async fn serve_bridge_page(
        &self,
        mut s: TcpStream,
        profile: CompiledProfile,
        client_ip: &str,
        shutdown: &CancellationToken,
    ) -> Result<()> {
        if let (Some(gr), Some(uid)) = (&self.guard, profile.user_id.as_deref())
            && gr.is_admissible(uid, client_ip).is_err()
        {
            let _ = write_internal_404(&mut s, shutdown).await;
            return Ok(());
        }

        enum BridgeInsert {
            Ok,
            LimitHit,
            Revoked,
        }
        let (boot_token, boot_hash) = self.token_signer.issue(TokenClass::Bootstrap)?;
        let now = Instant::now();
        let insert_res = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.bootstraps.retain(|_, b| b.expires_at > now);
            if !st.profiles.iter().any(|p| p.matches_config(&profile)) {
                BridgeInsert::Revoked
            } else if st.bootstraps.len() >= self.limits.max_bootstraps_global {
                self.metrics
                    .limit_hits_total
                    .fetch_add(1, Ordering::Relaxed);
                BridgeInsert::LimitHit
            } else {
                st.bootstraps.insert(
                    boot_hash,
                    BootstrapEntry {
                        profile: profile.clone(),
                        expires_at: now + self.timeouts.bootstrap_lifetime,
                        used: false,
                        body_digest: [0u8; 32],
                        session_token: None,
                        session_hash: None,
                    },
                );
                BridgeInsert::Ok
            }
        };
        match insert_res {
            BridgeInsert::Revoked => {
                let _ = write_internal_404(&mut s, shutdown).await;
                return Ok(());
            }
            BridgeInsert::LimitHit => {
                let _ = write_http_response(
                    &mut s,
                    503,
                    "Service Unavailable",
                    "text/plain; charset=utf-8",
                    &[("Cache-Control", "no-store"), ("Retry-After", "1")],
                    b"service unavailable\n",
                    false,
                    shutdown,
                )
                .await;
                return Ok(());
            }
            BridgeInsert::Ok => {}
        }

        let rendered = render_bridge_page(
            &self.public_hostname,
            &self.base_path,
            &boot_token,
            profile.carrier_mode,
            profile.carrier_batch_bytes,
        )?;
        let _ = write_http_response(
            &mut s,
            200,
            "OK",
            "text/html; charset=utf-8",
            &[
                ("Cache-Control", "no-store"),
                ("Referrer-Policy", "no-referrer"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-DNS-Prefetch-Control", "off"),
                ("Content-Security-Policy", &rendered.csp),
                ("Permissions-Policy", PERMISSIONS_POLICY),
            ],
            &rendered.body,
            false,
            shutdown,
        )
        .await;
        Ok(())
    }

    async fn serve_create_session(
        self: &Arc<Self>,
        mut reader: BufReader<TcpStream>,
        req: &ParsedHttpReq,
        client_ip: &str,
        shutdown: CancellationToken,
    ) -> Result<()> {
        if req.first_header("content-type") != Some("application/octet-stream") {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        }
        let Some(boot_tok) = req
            .first_header("authorization")
            .and_then(|a| a.strip_prefix("Bearer "))
        else {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        };
        let Some(boot_dec) = decode_canonical_token43(boot_tok) else {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        };
        if self.token_signer.classify(&boot_dec) != TokenClass::Bootstrap {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        }
        let boot_hash = token_hash(&boot_dec);

        // Verify bootstrap exists BEFORE reading body.
        let now = Instant::now();
        let boot_valid = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            st.bootstraps
                .get(&boot_hash)
                .is_some_and(|entry| entry.expires_at > now)
        };
        if !boot_valid {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        }

        let body = match read_req_body(&mut reader, req, MAX_CREATE_BODY_BYTES, &shutdown).await {
            Ok(b) => b,
            Err(_) => {
                let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                return Ok(());
            }
        };
        let mut s = reader.into_inner();
        let Ok(frames) = decode_frame_batch(&body, MAX_CREATE_BODY_BYTES) else {
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        };
        if frames.len() != 1 || frames[0].kind != FrameType::Hello {
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        }
        let body_digest: [u8; 32] = Sha256::digest(&body).into();

        // Check idempotent retry or reserve creation.
        enum PreCreateCheck {
            Proceed(CompiledProfile),
            Idempotent { tok: String, mode_s: &'static str },
            LimitHit,
            NotFound,
        }
        let pre_check = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            match st.bootstraps.get(&boot_hash) {
                None => PreCreateCheck::NotFound,
                Some(entry) if entry.used => {
                    if bool::from(entry.body_digest.ct_eq(&body_digest))
                        && let (Some(tok), Some(sh)) = (&entry.session_token, entry.session_hash)
                        && st.sessions.contains_key(&sh)
                    {
                        PreCreateCheck::Idempotent {
                            tok: tok.clone(),
                            mode_s: entry.profile.carrier_mode.as_str(),
                        }
                    } else {
                        PreCreateCheck::NotFound
                    }
                }
                Some(entry) if !st.profiles.iter().any(|p| p.matches_config(&entry.profile)) => {
                    PreCreateCheck::NotFound
                }
                Some(entry) => {
                    if st.sessions.len() >= self.limits.max_sessions_global {
                        self.metrics
                            .limit_hits_total
                            .fetch_add(1, Ordering::Relaxed);
                        PreCreateCheck::LimitHit
                    } else {
                        PreCreateCheck::Proceed(entry.profile.clone())
                    }
                }
            }
        };
        let profile = match pre_check {
            PreCreateCheck::Proceed(p) => p,
            PreCreateCheck::Idempotent { tok, mode_s } => {
                let welcome = Frame::welcome().encode();
                let _ = write_http_response(
                    &mut s,
                    200,
                    "OK",
                    "application/octet-stream",
                    &[
                        ("Cache-Control", "no-store"),
                        ("X-Session-Token", &tok),
                        ("X-Carrier-Mode", mode_s),
                        ("X-Down-Cursor", "0"),
                    ],
                    &welcome,
                    false,
                    &shutdown,
                )
                .await;
                return Ok(());
            }
            PreCreateCheck::LimitHit => {
                let _ = write_http_response(
                    &mut s,
                    503,
                    "Service Unavailable",
                    "text/plain; charset=utf-8",
                    &[("Cache-Control", "no-store"), ("Retry-After", "1")],
                    b"service unavailable\n",
                    false,
                    &shutdown,
                )
                .await;
                return Ok(());
            }
            PreCreateCheck::NotFound => {
                let _ = write_internal_404(&mut s, &shutdown).await;
                return Ok(());
            }
        };

        // Acquire unified ServerClientGuard lease (ConnKind::Web) using real extracted client IP.
        let lease = if let (Some(gr), Some(uid)) = (&self.guard, profile.user_id.as_deref()) {
            match gr.acquire(uid, client_ip, ConnKind::Web) {
                Ok(l) => Some(l),
                Err(_) => {
                    let _ = write_internal_404(&mut s, &shutdown).await;
                    return Ok(());
                }
            }
        } else {
            None
        };

        let (sess_token, sess_hash) = self.token_signer.issue(TokenClass::Session)?;
        let lease_cancel = lease.as_ref().map(|l| l.cancel_token());
        let session = Session::new(
            profile.clone(),
            client_ip.to_string(),
            lease,
            self.guard.clone(),
            Arc::clone(&self.metrics),
            self.limits.clone(),
            self.timeouts.clone(),
            Arc::clone(&self.global_space_notify),
        );

        enum CommitOutcome {
            Committed,
            Idempotent(String),
            LimitHit,
            Rejected,
        }
        let now_commit = Instant::now();
        let outcome = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let sessions_full = st.sessions.len() >= self.limits.max_sessions_global;
            // Split check cleanly: verify bootstrap existence, expiry, idempotency, and session cap under write lock.
            match st.bootstraps.get(&boot_hash) {
                None => CommitOutcome::Rejected,
                Some(entry) if entry.expires_at <= now_commit => CommitOutcome::Rejected,
                Some(entry) if !st.profiles.iter().any(|p| p.matches_config(&entry.profile)) => {
                    CommitOutcome::Rejected
                }
                Some(entry) if entry.used => {
                    if bool::from(entry.body_digest.ct_eq(&body_digest))
                        && let (Some(existing_tok), Some(sh)) =
                            (entry.session_token.as_ref(), entry.session_hash)
                        && st.sessions.contains_key(&sh)
                    {
                        CommitOutcome::Idempotent(existing_tok.clone())
                    } else {
                        CommitOutcome::Rejected
                    }
                }
                Some(_) if sessions_full => {
                    self.metrics
                        .limit_hits_total
                        .fetch_add(1, Ordering::Relaxed);
                    CommitOutcome::LimitHit
                }
                Some(_) => {
                    let entry = st.bootstraps.get_mut(&boot_hash).unwrap();
                    entry.used = true;
                    entry.body_digest = body_digest;
                    entry.session_token = Some(sess_token.clone());
                    entry.session_hash = Some(sess_hash);
                    st.sessions.insert(sess_hash, Arc::clone(&session));
                    self.metrics.sessions_live.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .sessions_created_total
                        .fetch_add(1, Ordering::Relaxed);
                    CommitOutcome::Committed
                }
            }
        };
        match outcome {
            CommitOutcome::Committed => {}
            CommitOutcome::Idempotent(existing_tok) => {
                // Release unused newly-allocated session/lease and return the idempotent Welcome response.
                let mode_s = profile.carrier_mode.as_str();
                drop(session);
                let welcome = Frame::welcome().encode();
                let _ = write_http_response(
                    &mut s,
                    200,
                    "OK",
                    "application/octet-stream",
                    &[
                        ("Cache-Control", "no-store"),
                        ("X-Session-Token", &existing_tok),
                        ("X-Carrier-Mode", mode_s),
                        ("X-Down-Cursor", "0"),
                    ],
                    &welcome,
                    false,
                    &shutdown,
                )
                .await;
                return Ok(());
            }
            CommitOutcome::LimitHit => {
                drop(session);
                let _ = write_http_response(
                    &mut s,
                    503,
                    "Service Unavailable",
                    "text/plain; charset=utf-8",
                    &[("Cache-Control", "no-store"), ("Retry-After", "1")],
                    b"service unavailable\n",
                    false,
                    &shutdown,
                )
                .await;
                return Ok(());
            }
            CommitOutcome::Rejected => {
                drop(session);
                let _ = write_internal_404(&mut s, &shutdown).await;
                return Ok(());
            }
        }

        // Wire guard eviction/kick cancellation directly to immediate session eviction + close.
        if let Some(lc) = lease_cancel {
            let srv_weak = Arc::downgrade(self);
            let sess_weak = Arc::downgrade(&session);
            let sc = session.cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = lc.cancelled() => {
                        if let Some(s) = sess_weak.upgrade() {
                            if let Some(srv) = srv_weak.upgrade() {
                                srv.evict_and_close_session(sess_hash, &s);
                            } else {
                                s.close();
                            }
                        }
                    }
                    _ = sc.cancelled() => {}
                }
            });
        }

        let welcome = Frame::welcome().encode();
        let _ = write_http_response(
            &mut s,
            200,
            "OK",
            "application/octet-stream",
            &[
                ("Cache-Control", "no-store"),
                ("X-Session-Token", &sess_token),
                ("X-Carrier-Mode", profile.carrier_mode.as_str()),
                ("X-Down-Cursor", "0"),
            ],
            &welcome,
            false,
            &shutdown,
        )
        .await;
        Ok(())
    }

    fn lookup_session_by_bearer(&self, req: &ParsedHttpReq) -> Option<(Arc<Session>, [u8; 32])> {
        let tok = req
            .first_header("authorization")
            .and_then(|a| a.strip_prefix("Bearer "))?;
        let dec = decode_canonical_token43(tok)?;
        if self.token_signer.classify(&dec) != TokenClass::Session {
            return None;
        }
        let h = token_hash(&dec);
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.sessions.get(&h).cloned().map(|s| (s, h))
    }

    async fn serve_delete_session(
        &self,
        mut s: TcpStream,
        req: &ParsedHttpReq,
        shutdown: &CancellationToken,
    ) -> Result<()> {
        if req.first_header("content-type").is_some() || req.content_len > 0 || req.chunked {
            let _ = write_internal_404(&mut s, shutdown).await;
            return Ok(());
        }
        let Some(tok) = req
            .first_header("authorization")
            .and_then(|a| a.strip_prefix("Bearer "))
        else {
            let _ = write_internal_404(&mut s, shutdown).await;
            return Ok(());
        };
        let Some(dec) = decode_canonical_token43(tok) else {
            let _ = write_internal_404(&mut s, shutdown).await;
            return Ok(());
        };
        if self.token_signer.classify(&dec) != TokenClass::Session {
            let _ = write_internal_404(&mut s, shutdown).await;
            return Ok(());
        }
        let h = token_hash(&dec);
        let (removed, already_closed) = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            if let Some(sess) = st.sessions.remove(&h) {
                let exp = Instant::now() + self.timeouts.bootstrap_lifetime;
                st.closed_tokens.insert(h, exp);
                (Some(sess), false)
            } else {
                (None, st.closed_tokens.contains_key(&h))
            }
        };
        if let Some(sess) = removed {
            sess.close();
            let _ = write_http_204(&mut s, &[("Cache-Control", "no-store")], shutdown).await;
        } else if already_closed {
            let _ = write_http_204(&mut s, &[("Cache-Control", "no-store")], shutdown).await;
        } else {
            let _ = write_internal_404(&mut s, shutdown).await;
        }
        Ok(())
    }

    async fn serve_up(
        &self,
        mut reader: BufReader<TcpStream>,
        req: &ParsedHttpReq,
        client_ip: &str,
        shutdown: CancellationToken,
    ) -> Result<()> {
        if req.first_header("content-type") != Some("application/octet-stream") {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        }
        let Some((session, sess_hash)) = self.lookup_session_by_bearer(req) else {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        };
        if !session.profile.carrier_mode.is_https() {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        }
        let Some(seq) = req
            .first_header("x-up-seq")
            .and_then(parse_canonical_uint)
            .filter(|&v| v >= 1)
        else {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        };
        let lane_id = match (session.profile.carrier_mode, req.first_header("x-lane-id")) {
            (CarrierMode::Https, None) => 0u32,
            (CarrierMode::HttpsLanes, Some(s)) => match parse_canonical_uint(s) {
                Some(v) if v <= MAX_STREAM_ID as u64 => v as u32,
                _ => {
                    let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                    return Ok(());
                }
            },
            _ => {
                let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                return Ok(());
            }
        };

        let body =
            match read_req_body(&mut reader, req, self.limits.max_body_bytes, &shutdown).await {
                Ok(b) if !b.is_empty() => b,
                _ => {
                    let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                    return Ok(());
                }
            };
        let mut s = reader.into_inner();

        match session.process_up_batch(lane_id, seq, &body, self.guard.as_ref(), client_ip) {
            Ok(()) => {
                let ack = seq.to_string();
                let _ = write_http_204(
                    &mut s,
                    &[("Cache-Control", "no-store"), ("X-Up-Ack", &ack)],
                    &shutdown,
                )
                .await;
            }
            Err(ProcessUpError::Backpressure) => {
                let _ = write_http_response(
                    &mut s,
                    503,
                    "Service Unavailable",
                    "text/plain; charset=utf-8",
                    &[("Cache-Control", "no-store"), ("Retry-After", "1")],
                    b"backpressure\n",
                    false,
                    &shutdown,
                )
                .await;
            }
            Err(ProcessUpError::Protocol | ProcessUpError::Closed) => {
                self.evict_and_close_session(sess_hash, &session);
                let _ = write_internal_404(&mut s, &shutdown).await;
            }
        }
        Ok(())
    }

    async fn serve_down(
        &self,
        mut s: TcpStream,
        req: &ParsedHttpReq,
        client_ip: &str,
        shutdown: CancellationToken,
    ) -> Result<()> {
        if req.first_header("content-type").is_some() || req.content_len > 0 || req.chunked {
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        }
        let Some((session, sess_hash)) = self.lookup_session_by_bearer(req) else {
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        };
        if !session.profile.carrier_mode.is_https() {
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        }
        let Some(cursor) = req
            .first_header("x-down-cursor")
            .and_then(parse_canonical_uint)
        else {
            let _ = write_internal_404(&mut s, &shutdown).await;
            return Ok(());
        };
        let lane_id = match (session.profile.carrier_mode, req.first_header("x-lane-id")) {
            (CarrierMode::Https, None) => 0u32,
            (CarrierMode::HttpsLanes, Some(s_lane)) => match parse_canonical_uint(s_lane) {
                Some(v) if v <= MAX_STREAM_ID as u64 => v as u32,
                _ => {
                    let _ = write_internal_404(&mut s, &shutdown).await;
                    return Ok(());
                }
            },
            _ => {
                let _ = write_internal_404(&mut s, &shutdown).await;
                return Ok(());
            }
        };

        let poll_res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            r = session.poll_down_lane(
                lane_id,
                cursor,
                self.guard.as_ref(),
                client_ip,
                self.timeouts.long_poll,
            ) => r,
        };

        match poll_res {
            Ok(PollResult::Data { next_cursor, body }) => {
                let cur_s = next_cursor.to_string();
                let _ = write_http_response(
                    &mut s,
                    200,
                    "OK",
                    "application/octet-stream",
                    &[("Cache-Control", "no-store"), ("X-Down-Cursor", &cur_s)],
                    &body,
                    false,
                    &shutdown,
                )
                .await;
            }
            Ok(PollResult::Empty(c)) => {
                let cur_s = c.to_string();
                let _ = write_http_204(
                    &mut s,
                    &[("Cache-Control", "no-store"), ("X-Down-Cursor", &cur_s)],
                    &shutdown,
                )
                .await;
            }
            Ok(PollResult::LaneClosed(c)) => {
                let cur_s = c.to_string();
                let _ = write_http_204(
                    &mut s,
                    &[
                        ("Cache-Control", "no-store"),
                        ("X-Down-Cursor", &cur_s),
                        ("X-Lane-Closed", "1"),
                    ],
                    &shutdown,
                )
                .await;
            }
            Err(_) => {
                self.evict_and_close_session(sess_hash, &session);
                let _ = write_internal_404(&mut s, &shutdown).await;
            }
        }
        Ok(())
    }

    async fn serve_ws(
        &self,
        reader: BufReader<TcpStream>,
        req: &ParsedHttpReq,
        client_ip: &str,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let has_conn_upgrade = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
            .any(|(_, v)| {
                v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            });
        let valid_upgrade = req
            .first_header("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
            && has_conn_upgrade
            && req.first_header("sec-websocket-version") == Some("13");
        if !valid_upgrade
            || req.first_header("authorization").is_some()
            || req.content_len > 0
            || req.chunked
        {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        }
        let Some(ws_key) = req
            .first_header("sec-websocket-key")
            .filter(|k| !k.is_empty())
        else {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        };
        let Some(proto) = req.first_header("sec-websocket-protocol") else {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        };
        if proto.contains(',') {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        }

        let (tok_str, requested_lane): (&str, Option<u32>) =
            if let Some(t) = proto.strip_prefix("tproxy-v1.") {
                (t, None)
            } else if let Some(rest) = proto.strip_prefix("tproxy-lane-v1.") {
                let Some((t, l_str)) = rest.split_once('.') else {
                    let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                    return Ok(());
                };
                let Some(l) = parse_canonical_uint(l_str)
                    .filter(|&v| (1..=MAX_STREAM_ID as u64).contains(&v))
                else {
                    let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                    return Ok(());
                };
                (t, Some(l as u32))
            } else {
                let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                return Ok(());
            };

        let Some(dec) = decode_canonical_token43(tok_str) else {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        };
        if self.token_signer.classify(&dec) != TokenClass::Session {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        }
        let sess_hash = token_hash(&dec);
        let session = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            st.sessions.get(&sess_hash).cloned()
        };
        let Some(session) = session else {
            let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
            return Ok(());
        };

        let lane_id = match (session.profile.carrier_mode, requested_lane) {
            (CarrierMode::Websocket, None) => 0u32,
            (CarrierMode::WebsocketLanes, Some(l)) => l,
            _ => {
                let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                return Ok(());
            }
        };

        // Acquire WS slot on session or lane & observe client IP.
        enum WsAttachOutcome {
            Ok,
            NotFound,
            Evict,
        }
        let ws_attach = {
            let max_lanes = session.max_lanes();
            let mut g = session.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                WsAttachOutcome::NotFound
            } else if let (Some(gr), Some(lease)) = (&self.guard, g.lease.as_mut())
                && gr.observe_or_roam(lease, client_ip).is_err()
            {
                WsAttachOutcome::Evict
            } else if lane_id == 0 {
                if g.ws_attached {
                    WsAttachOutcome::NotFound
                } else {
                    g.ws_attached = true;
                    WsAttachOutcome::Ok
                }
            } else if g.closed_streams.contains(&lane_id) {
                WsAttachOutcome::NotFound
            } else {
                if !g.lanes.contains_key(&lane_id) {
                    if g.lanes.len() >= max_lanes {
                        Session::prune_drained_lanes_locked(&mut g, lane_id);
                    }
                    if g.lanes.len() >= max_lanes {
                        WsAttachOutcome::NotFound
                    } else {
                        let lane = g.lanes.entry(lane_id).or_insert_with(LaneState::new);
                        lane.ws_active = true;
                        WsAttachOutcome::Ok
                    }
                } else {
                    let lane = g.lanes.get_mut(&lane_id).unwrap();
                    if lane.ws_active || lane.closed {
                        WsAttachOutcome::NotFound
                    } else {
                        lane.ws_active = true;
                        WsAttachOutcome::Ok
                    }
                }
            }
        };
        match ws_attach {
            WsAttachOutcome::Ok => {}
            WsAttachOutcome::Evict => {
                self.evict_and_close_session(sess_hash, &session);
                let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                return Ok(());
            }
            WsAttachOutcome::NotFound => {
                let _ = write_internal_404(&mut reader.into_inner(), &shutdown).await;
                return Ok(());
            }
        }

        // Complete RFC 6455 WebSocket upgrade echoing the exact subprotocol.
        let accept = compute_ws_accept(ws_key);
        let leftover = reader.buffer().to_vec();
        let mut s = reader.into_inner();
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             Sec-WebSocket-Protocol: {proto}\r\n\
             Cache-Control: no-store\r\n\r\n"
        );
        if !matches!(
            cancel_or_timeout(HTTP_WRITE_TIMEOUT, &shutdown, async {
                s.write_all(resp.as_bytes()).await?;
                s.flush().await
            })
            .await,
            Some(Ok(()))
        ) {
            self.release_ws(sess_hash, &session, lane_id);
            return Ok(());
        }

        let wr_shutdown = shutdown.clone();
        let (stop, _stop_guard) = link_cancellation(session.cancel.clone(), shutdown);
        let ws_stop = stop.child_token();
        let (rd, mut wr) = s.into_split();
        let idle_limit = self
            .timeouts
            .long_poll
            .saturating_mul(2)
            .max(Duration::from_secs(10));
        let rx_idle = IdleTracker::new();
        rx_idle.touch();
        let (pong_tx, mut pong_rx) = mpsc::channel::<Vec<u8>>(16);

        // Split WebSocket reader and writer into independent tasks joined via `tokio::join!`
        // so `ws_read_frame` is NEVER cancelled mid-frame by concurrent downlink writes!
        // Note: pass `None` for `guard` to `process_up_batch` (relying on upgrade-time
        // `observe_or_roam`, the lease-cancellation watcher, and `record_lease_activity`) so a
        // lingering lane TCP socket from a prior IP never self-evicts a roamed IP under `max_ips = 1`.
        let rd_stop = ws_stop.clone();
        let rd_session = Arc::clone(&session);
        let rd_client_ip = client_ip.to_string();
        let rd_max_bytes = self.limits.max_body_bytes;
        let rd_idle = &rx_idle;
        let reader_fut = async move {
            let mut ws_reader = WsStreamReader::new(rd, leftover, rd_max_bytes);
            let mut up_seq = 1u64;
            while let Some(rem) = rd_idle.remaining(idle_limit) {
                let frame_res = tokio::select! {
                    biased;
                    _ = rd_stop.cancelled() => break,
                    _ = tokio::time::sleep(rem) => break,
                    r = ws_reader.read_frame() => r,
                };
                match frame_res {
                    Ok(WsFrame::Binary(payload)) => {
                        rd_idle.touch();
                        if payload.is_empty() {
                            break;
                        }
                        // Retry backpressure every 50ms up to 30s (matching `tproxy/server/server.go`).
                        let bp_deadline = Instant::now() + Duration::from_secs(30);
                        let mut failed = false;
                        loop {
                            match rd_session.process_up_batch(
                                lane_id,
                                up_seq,
                                &payload,
                                None,
                                &rd_client_ip,
                            ) {
                                Ok(()) => {
                                    up_seq += 1;
                                    break;
                                }
                                Err(ProcessUpError::Backpressure)
                                    if Instant::now() < bp_deadline =>
                                {
                                    tokio::select! {
                                        _ = rd_stop.cancelled() => { failed = true; break; }
                                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    }
                                }
                                Err(_) => {
                                    failed = true;
                                    break;
                                }
                            }
                        }
                        if failed {
                            break;
                        }
                    }
                    Ok(WsFrame::Ping(p)) => {
                        rd_idle.touch();
                        if pong_tx.try_send(p).is_err() {
                            break;
                        }
                    }
                    Ok(WsFrame::Pong) => {
                        rd_idle.touch();
                    }
                    Ok(WsFrame::Close) | Ok(WsFrame::NonBinary) | Err(_) => break,
                }
            }
            rd_stop.cancel();
        };

        let wr_stop = ws_stop.clone();
        let wr_session = Arc::clone(&session);
        let wr_client_ip = client_ip.to_string();
        let ping_period = self.timeouts.long_poll.max(Duration::from_secs(1));
        let writer_fut = async move {
            let mut down_cursor = 0u64;
            let mut ping_tick = tokio::time::interval(ping_period);
            ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ping_tick.tick().await; // consume immediate initial tick
            loop {
                let poll_fut = wr_session.poll_down_lane(
                    lane_id,
                    down_cursor,
                    None,
                    &wr_client_ip,
                    ping_period,
                );
                tokio::select! {
                    biased;
                    _ = wr_stop.cancelled() => break,
                    maybe_pong = pong_rx.recv() => match maybe_pong {
                        Some(p) => {
                            if !matches!(
                                cancel_or_timeout(WS_WRITE_TIMEOUT, &wr_stop, ws_write_frame(&mut wr, 0x0A, &p)).await,
                                Some(Ok(()))
                            ) {
                                break;
                            }
                        }
                        None => break,
                    },
                    _ = ping_tick.tick() => {
                        if !matches!(
                            cancel_or_timeout(WS_WRITE_TIMEOUT, &wr_stop, ws_write_frame(&mut wr, 0x09, &[])).await,
                            Some(Ok(()))
                        ) {
                            break;
                        }
                    }
                    down_res = poll_fut => match down_res {
                        Ok(PollResult::Data { next_cursor, body }) => {
                            down_cursor = next_cursor;
                            if !matches!(
                                cancel_or_timeout(WS_WRITE_TIMEOUT, &wr_stop, ws_write_frame(&mut wr, 0x02, &body)).await,
                                Some(Ok(()))
                            ) {
                                break;
                            }
                        }
                        Ok(PollResult::Empty(_)) => {}
                        Ok(PollResult::LaneClosed(_)) | Err(_) => break,
                    }
                }
            }
            let _ = cancel_or_timeout(
                Duration::from_secs(2),
                &wr_shutdown,
                ws_write_frame(&mut wr, 0x08, &[]),
            )
            .await;
            wr_stop.cancel();
        };

        tokio::join!(reader_fut, writer_fut);
        self.release_ws(sess_hash, &session, lane_id);
        Ok(())
    }

    fn release_ws(&self, sess_hash: [u8; 32], session: &Arc<Session>, lane_id: u32) {
        if lane_id == 0 || session.cancel.is_cancelled() {
            self.evict_and_close_session(sess_hash, session);
        } else {
            // In `websocket-lanes`, closing one lane closes ONLY that stream/lane and prunes its memory!
            session.finish_stream(lane_id, false);
            let (freed_bytes, freed_items) = {
                let mut g = session.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(mut lane) = g.lanes.remove(&lane_id) {
                    let mut bytes = lane.unacked_bytes;
                    let win_count = lane.pending_windows.len();
                    let items = lane.pending_frames.len() + win_count;
                    bytes += win_count * (FRAME_HEADER_SIZE + 4 + QUEUE_ITEM_COST);
                    for f in &lane.pending_frames {
                        bytes += f.wire_len() + QUEUE_ITEM_COST;
                    }
                    lane.pending_windows.clear();
                    lane.closed = true;
                    lane.notify.notify_waiters();
                    g.pending_bytes = g.pending_bytes.saturating_sub(bytes);
                    g.pending_items = g.pending_items.saturating_sub(items);
                    (bytes, items)
                } else {
                    (0, 0)
                }
            };
            if freed_bytes > 0 {
                self.metrics
                    .pending_bytes
                    .fetch_sub(freed_bytes as u64, Ordering::Relaxed);
                session.space_notify.notify_waiters();
                self.global_space_notify.notify_waiters();
            }
            if freed_items > 0 {
                self.metrics
                    .pending_items
                    .fetch_sub(freed_items as u64, Ordering::Relaxed);
            }
        }
    }

    fn evict_and_close_session(&self, sess_hash: [u8; 32], session: &Arc<Session>) {
        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.sessions.remove(&sess_hash);
            let exp = Instant::now() + self.timeouts.bootstrap_lifetime;
            st.closed_tokens.insert(sess_hash, exp);
        }
        session.close();
    }
}

/// Multi-endpoint `Mux` router matching `internal/tgwebproxy/mux.go` routing priority:
/// 1. `?bridge=`/`?b=` capability (v1/v2/file-https-v1)
/// 2. Cached `X-Session-Token` (24h TTL)
/// 3. CDN header + client IP affinity cache (30m TTL)
/// 4. Host / `X-Forwarded-Host` match -> fallback `endpoints[0]`.
#[derive(Clone)]
pub struct TgWebMuxEndpoint {
    pub id: String,
    pub hostname: String,
    pub base_path: String,
    pub is_cdn: bool,
    pub upstream: SocketAddr,
    pub secrets: Vec<Vec<u8>>,
}

struct MuxEndpointCompiled {
    id: String,
    hostname: String,
    is_cdn: bool,
    upstream: SocketAddr,
    capabilities: HashSet<String>,
}

pub struct TgWebMuxRouter {
    endpoints: RwLock<Vec<MuxEndpointCompiled>>,
    session_cache: Mutex<HashMap<String, (String, Instant)>>,
    ip_affinity: Mutex<HashMap<String, (String, Instant)>>,
    self_hop_label: String,
}

impl TgWebMuxRouter {
    pub fn new(endpoints: &[TgWebMuxEndpoint], self_hop_label: String) -> Result<Arc<Self>> {
        let compiled = compile_mux_endpoints(endpoints)?;
        Ok(Arc::new(Self {
            endpoints: RwLock::new(compiled),
            session_cache: Mutex::new(HashMap::new()),
            ip_affinity: Mutex::new(HashMap::new()),
            self_hop_label,
        }))
    }

    pub fn update_endpoints(&self, endpoints: &[TgWebMuxEndpoint]) -> Result<()> {
        let compiled = compile_mux_endpoints(endpoints)?;
        let mut w = self.endpoints.write().unwrap_or_else(|e| e.into_inner());
        *w = compiled;
        Ok(())
    }

    pub fn record_session_token(&self, token: &str, endpoint_id: &str) {
        if token.is_empty() {
            return;
        }
        let mut cache = self.session_cache.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        bounded_cache_insert(
            &mut cache,
            16_384,
            now,
            token.to_string(),
            (
                endpoint_id.to_string(),
                now + Duration::from_secs(24 * 3600),
            ),
        );
    }

    pub fn check_loop_guard(&self, hop_headers: &[&str]) -> bool {
        let hops: Vec<&str> = hop_headers
            .iter()
            .flat_map(|v| v.split(',').map(str::trim))
            .filter(|s| !s.is_empty())
            .collect();
        hops.len() < MAX_PROXY_HOPS && !hops.contains(&self.self_hop_label.as_str())
    }
}

/// Request metadata passed to [`TgWebMuxRouter::match_endpoint`].
#[derive(Debug, Clone, Copy)]
pub struct MuxMatchRequest<'a> {
    pub path: &'a str,
    pub raw_query: &'a str,
    pub host_header: &'a str,
    pub x_forwarded_host: Option<&'a str>,
    pub auth_header: Option<&'a str>,
    pub ws_proto_header: Option<&'a str>,
    pub is_cdn_req: bool,
    pub client_ip: &'a str,
}

impl TgWebMuxRouter {
    /// Resolve which `TgWebMuxEndpoint` (returning `(id, hostname, upstream)`) should serve a request.
    pub fn match_endpoint(
        &self,
        req: &MuxMatchRequest<'_>,
    ) -> Option<(String, String, SocketAddr)> {
        let path = req.path;
        let raw_query = req.raw_query;
        let host_header = req.host_header;
        let x_forwarded_host = req.x_forwarded_host;
        let auth_header = req.auth_header;
        let ws_proto_header = req.ws_proto_header;
        let is_cdn_req = req.is_cdn_req;
        let client_ip = req.client_ip;
        let eps = self.endpoints.read().unwrap_or_else(|e| e.into_inner());
        if eps.is_empty() {
            return None;
        }
        let now = Instant::now();

        // 1. Bridge capability query (`?bridge=` or `?b=`)
        for pair in raw_query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && (k == "bridge" || k == "b")
                && let Some(ep) = eps.iter().find(|e| e.capabilities.contains(v))
            {
                let mut aff = self.ip_affinity.lock().unwrap_or_else(|e| e.into_inner());
                bounded_cache_insert(
                    &mut aff,
                    16_384,
                    now,
                    client_ip.to_string(),
                    (ep.id.clone(), now + Duration::from_secs(30 * 60)),
                );
                return Some((ep.id.clone(), ep.hostname.clone(), ep.upstream));
            }
        }

        // 2. Active session token from `?s=`, `?b=`, Bearer, or Sec-WebSocket-Protocol
        let mut sess_tok: Option<&str> = None;
        for pair in raw_query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && (k == "s" || k == "b")
                && !v.is_empty()
            {
                sess_tok = Some(v);
                break;
            }
        }
        if sess_tok.is_none()
            && let Some(auth) = auth_header
            && let Some(tok) = auth.strip_prefix("Bearer ")
        {
            sess_tok = Some(tok);
        }
        if sess_tok.is_none()
            && let Some(ws) = ws_proto_header
        {
            for item in ws.split(',').map(str::trim) {
                if let Some(t) = item
                    .strip_prefix("tproxy-v1.")
                    .or_else(|| item.strip_prefix("tproxy-session."))
                {
                    sess_tok = Some(t);
                    break;
                }
                if let Some(rest) = item.strip_prefix("tproxy-lane-v1.")
                    && let Some((t, _)) = rest.split_once('.')
                {
                    sess_tok = Some(t);
                    break;
                }
            }
        }
        if let Some(tok) = sess_tok {
            let cache = self.session_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ep_id, exp)) = cache.get(tok)
                && *exp > now
                && let Some(ep) = eps.iter().find(|e| e.id == *ep_id)
            {
                return Some((ep.id.clone(), ep.hostname.clone(), ep.upstream));
            }
        }

        // 3. CDN request + `/api/v1/` or `/bridge/v1/` -> client IP affinity cache
        if is_cdn_req && (path.starts_with("/api/v1/") || path.starts_with("/bridge/v1/")) {
            let aff = self.ip_affinity.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ep_id, exp)) = aff.get(client_ip)
                && *exp > now
                && let Some(ep) = eps.iter().find(|e| e.id == *ep_id)
            {
                return Some((ep.id.clone(), ep.hostname.clone(), ep.upstream));
            }
        }

        let req_host = x_forwarded_host
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(host_header)
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        // 4. CDN endpoint match
        if is_cdn_req {
            if let Some(ep) = eps.iter().find(|e| e.is_cdn && e.hostname == req_host) {
                return Some((ep.id.clone(), ep.hostname.clone(), ep.upstream));
            }
            if let Some(ep) = eps.iter().find(|e| e.is_cdn) {
                return Some((ep.id.clone(), ep.hostname.clone(), ep.upstream));
            }
        }

        // 5. Exact hostname match -> fallback endpoints[0]
        if let Some(ep) = eps.iter().find(|e| e.hostname == req_host) {
            return Some((ep.id.clone(), ep.hostname.clone(), ep.upstream));
        }
        let first = &eps[0];
        Some((first.id.clone(), first.hostname.clone(), first.upstream))
    }
}

fn compile_mux_endpoints(endpoints: &[TgWebMuxEndpoint]) -> Result<Vec<MuxEndpointCompiled>> {
    let mut out = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        let host = ep.hostname.trim().to_ascii_lowercase();
        let mut caps = HashSet::new();
        for sec in &ep.secrets {
            if let Ok(c) = derive_capability_b64(sec, &host, &ep.base_path) {
                caps.insert(c);
            }
            if !ep.base_path.is_empty()
                && let Ok(c1) = derive_capability_b64(sec, &host, "")
            {
                caps.insert(c1);
            }
            if let Ok(cf) = derive_file_https_capability_b64(sec, &host) {
                caps.insert(cf);
            }
        }
        out.push(MuxEndpointCompiled {
            id: ep.id.clone(),
            hostname: host,
            is_cdn: ep.is_cdn,
            upstream: ep.upstream,
            capabilities: caps,
        });
    }
    Ok(out)
}

// ---- Minimal strict HTTP/1.1 & RFC 6455 WebSocket helpers ----

struct ParsedHttpReq {
    method: String,
    raw_target: String,
    path: String,
    raw_query: String,
    has_force_query: bool,
    headers: Vec<(String, String)>,
    content_len: usize,
    chunked: bool,
}

impl ParsedHttpReq {
    fn first_header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn header_count(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
    }
}

async fn read_http_req_head<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<ParsedHttpReq> {
    let mut total = 0usize;
    let first = read_bounded_line(reader, MAX_HTTP_LINE_BYTES)
        .await?
        .ok_or_else(|| anyhow!("EOF reading request line"))?;
    total += first.len();
    let clean = strip_http_line_ending(&first, false).ok_or_else(|| anyhow!("bad req line"))?;
    let line_str = std::str::from_utf8(clean).context("non-UTF8 req line")?;
    let mut parts = line_str.split(' ');
    let method = parts
        .next()
        .filter(|m| is_http_token(m))
        .ok_or_else(|| anyhow!("bad method"))?
        .to_string();
    let raw_target = parts
        .next()
        .filter(|t| t.starts_with('/') && !t.bytes().any(|b| b <= 0x20 || b == 0x7f))
        .ok_or_else(|| anyhow!("bad target"))?
        .to_string();
    let version = parts
        .next()
        .filter(|v| *v == "HTTP/1.1" || *v == "HTTP/1.0")
        .ok_or_else(|| anyhow!("bad http version"))?;
    let _ = version;
    if parts.next().is_some() {
        bail!("extra tokens in request line");
    }

    let (path, raw_query, has_force_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string(), q.is_empty()),
        None => (raw_target.clone(), String::new(), false),
    };

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut chunked = false;

    loop {
        let budget = MAX_HTTP_HEADER_BYTES
            .saturating_sub(total)
            .min(MAX_HTTP_LINE_BYTES);
        if budget == 0 {
            bail!("headers too large");
        }
        let line = read_bounded_line(reader, budget)
            .await?
            .ok_or_else(|| anyhow!("EOF in headers"))?;
        total += line.len();
        let clean =
            strip_http_line_ending(&line, false).ok_or_else(|| anyhow!("bad header line"))?;
        if clean.is_empty() {
            break;
        }
        if headers.len() >= MAX_HTTP_HEADER_COUNT {
            bail!("too many headers");
        }
        let s = std::str::from_utf8(clean).context("non-UTF8 header")?;
        let Some((name, val)) = s.split_once(':') else {
            bail!("malformed header");
        };
        if !is_http_token(name) {
            bail!("invalid header name");
        }
        let val_trimmed = val.trim_matches([' ', '\t']);
        if val_trimmed
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            bail!("invalid header value");
        }
        if name.eq_ignore_ascii_case("content-length") {
            let cl_u64 =
                parse_ascii_u64(val_trimmed).ok_or_else(|| anyhow!("bad content-length"))?;
            let cl = usize::try_from(cl_u64).map_err(|_| anyhow!("content-length overflow"))?;
            if let Some(prev) = content_len {
                if prev != cl {
                    bail!("conflicting content-length");
                }
            } else {
                content_len = Some(cl);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if val_trimmed.eq_ignore_ascii_case("chunked") && !chunked {
                chunked = true;
            } else {
                bail!("unsupported transfer-encoding");
            }
        }
        headers.push((name.to_string(), val_trimmed.to_string()));
    }
    if chunked && content_len.is_some() {
        bail!("conflicting transfer-encoding and content-length");
    }

    Ok(ParsedHttpReq {
        method,
        raw_target,
        path,
        raw_query,
        has_force_query,
        headers,
        content_len: content_len.unwrap_or(0),
        chunked,
    })
}

async fn read_req_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    req: &ParsedHttpReq,
    max_bytes: usize,
    shutdown: &CancellationToken,
) -> Result<Vec<u8>> {
    let read_fut = async {
        if req.chunked {
            let mut out = Vec::new();
            loop {
                let line = read_bounded_line(reader, 128)
                    .await?
                    .ok_or_else(|| anyhow!("EOF in chunk size"))?;
                let clean =
                    strip_http_line_ending(&line, true).ok_or_else(|| anyhow!("bad chunk CRLF"))?;
                let s = std::str::from_utf8(clean).context("non-UTF8 chunk size")?;
                let hex_part = s.split(';').next().unwrap_or("").trim();
                let sz = crate::util::parse_ascii_hex_usize(hex_part)
                    .ok_or_else(|| anyhow!("bad chunk hex"))?;
                if sz == 0 {
                    // Drain trailer lines up to empty CRLF
                    for _ in 0..32 {
                        let t = read_bounded_line(reader, 1024)
                            .await?
                            .ok_or_else(|| anyhow!("EOF in trailers"))?;
                        let tc = strip_http_line_ending(&t, true)
                            .ok_or_else(|| anyhow!("bad trailer CRLF"))?;
                        if tc.is_empty() {
                            return Ok(out);
                        }
                    }
                    bail!("too many chunk trailers");
                }
                if out.len().saturating_add(sz) > max_bytes {
                    bail!("chunked body too large");
                }
                let mut rem = sz;
                let mut tmp = vec![0u8; 8192];
                while rem > 0 {
                    let want = rem.min(tmp.len());
                    let n = reader.read(&mut tmp[..want]).await?;
                    if n == 0 {
                        bail!("EOF in chunk body");
                    }
                    out.extend_from_slice(&tmp[..n]);
                    rem -= n;
                }
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await?;
                if crlf != *b"\r\n" {
                    bail!("missing chunk CRLF");
                }
            }
        } else {
            if req.content_len > max_bytes {
                bail!("body too large");
            }
            let mut buf = Vec::with_capacity(req.content_len.min(4096));
            let mut rem = req.content_len;
            let mut tmp = vec![0u8; 8192];
            while rem > 0 {
                let want = rem.min(tmp.len());
                let n = reader.read(&mut tmp[..want]).await?;
                if n == 0 {
                    bail!("EOF in request body");
                }
                buf.extend_from_slice(&tmp[..n]);
                rem -= n;
            }
            Ok(buf)
        }
    };
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => bail!("shutdown"),
        r = timeout(BODY_READ_DEADLINE, read_fut) => r.map_err(|_| anyhow!("body read timeout"))?,
    }
}

fn bounded_cache_insert(
    map: &mut HashMap<String, (String, Instant)>,
    cap: usize,
    now: Instant,
    key: String,
    val: (String, Instant),
) {
    if !map.contains_key(&key) && map.len() >= cap {
        map.retain(|_, (_, exp)| *exp > now);
        if map.len() >= cap
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (_, exp))| *exp)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }
    map.insert(key, val);
}

fn normalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn is_trusted_proxy_ip(ip: IpAddr, trusted: &[IpAddr]) -> bool {
    let norm = normalize_peer_ip(ip);
    trusted.iter().any(|&tp| normalize_peer_ip(tp) == norm)
}

fn extract_client_ip(
    req: &ParsedHttpReq,
    peer: SocketAddr,
    trusted_proxies: &[IpAddr],
    trust_cf_connecting_ip: bool,
) -> String {
    let peer_ip = normalize_peer_ip(peer.ip());
    if !is_trusted_proxy_ip(peer_ip, trusted_proxies) {
        return peer_ip.to_string();
    }
    if trust_cf_connecting_ip {
        let mut cf_vals = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cf-connecting-ip"))
            .map(|(_, v)| v.as_str());
        if let (Some(v), None) = (cf_vals.next(), cf_vals.next())
            && !v.contains(',')
            && let Some(ip) = parse_client_ip(v)
        {
            return normalize_peer_ip(ip).to_string();
        }
    }
    // Combine all X-Forwarded-For headers in arrival order and walk right-to-left skipping trusted proxies.
    let xff_vals: Vec<&str> = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| v.as_str())
        .collect();
    if !xff_vals.is_empty() {
        let combined = xff_vals.join(", ");
        for item in combined.rsplit(',') {
            let Some(ip) = parse_client_ip(item) else {
                break;
            };
            let norm = normalize_peer_ip(ip);
            if !is_trusted_proxy_ip(norm, trusted_proxies) {
                return norm.to_string();
            }
        }
    }
    peer_ip.to_string()
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn single_percent_unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn compute_ws_accept(sec_websocket_key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(sec_websocket_key.as_bytes());
    sha.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(sha.finalize())
}

enum WsFrame {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
    NonBinary,
}

struct WsStreamReader {
    rd: tokio::net::tcp::OwnedReadHalf,
    buf: Vec<u8>,
    max_bytes: usize,
    frag_buf: Vec<u8>,
    frag_count: usize,
    in_binary: bool,
}

impl WsStreamReader {
    fn new(rd: tokio::net::tcp::OwnedReadHalf, initial: Vec<u8>, max_bytes: usize) -> Self {
        Self {
            rd,
            buf: initial,
            max_bytes,
            frag_buf: Vec::new(),
            frag_count: 0,
            in_binary: false,
        }
    }

    async fn read_exact_bytes(&mut self, n: usize) -> io::Result<Vec<u8>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        // Grow `out` incrementally as bytes actually arrive on the socket so a 14-byte WS
        // header claiming `max_bytes` (2 MiB) followed by stall/EOF cannot preallocate 2 MiB,
        // while keeping the scratch buffer on the heap (safe for 128 KiB MIPS32 stacks).
        let mut out = Vec::with_capacity(n.min(4096));
        if !self.buf.is_empty() {
            let take = self.buf.len().min(n);
            out.extend_from_slice(&self.buf[..take]);
            self.buf.drain(..take);
            if self.buf.is_empty() && self.buf.capacity() > 16_384 {
                self.buf = Vec::new();
            }
        }
        if out.len() < n {
            let mut tmp = vec![0u8; (n - out.len()).min(8192)];
            while out.len() < n {
                let want = (n - out.len()).min(tmp.len());
                let got = self.rd.read(&mut tmp[..want]).await?;
                if got == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "WS EOF"));
                }
                out.extend_from_slice(&tmp[..got]);
            }
        }
        Ok(out)
    }

    /// RFC 6455 compliant WS frame reader supporting interleaved Ping/Pong inside fragmented
    /// binary messages and enforcing RSV=0, client masking, and control-frame FIN=1 / len<=125.
    async fn read_frame(&mut self) -> io::Result<WsFrame> {
        loop {
            let h = self.read_exact_bytes(2).await?;
            let fin = (h[0] & 0x80) != 0;
            let rsv = h[0] & 0x70;
            let opcode = h[0] & 0x0f;
            let masked = (h[1] & 0x80) != 0;
            let len7 = (h[1] & 0x7f) as usize;
            if rsv != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-zero WS RSV bits",
                ));
            }
            if !masked {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unmasked client WS frame",
                ));
            }
            let is_control = (opcode & 0x08) != 0;
            if is_control && (!fin || len7 > 125) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid WS control frame (must be unfragmented and <= 125B)",
                ));
            }
            let plen = if len7 < 126 {
                len7
            } else if len7 == 126 {
                let b = self.read_exact_bytes(2).await?;
                u16::from_be_bytes([b[0], b[1]]) as usize
            } else {
                let b = self.read_exact_bytes(8).await?;
                let raw = u64::from_be_bytes(b.try_into().unwrap());
                if (raw & (1u64 << 63)) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid WS 64-bit length MSB",
                    ));
                }
                usize::try_from(raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WS frame too large"))?
            };
            if !is_control && self.frag_buf.len().saturating_add(plen) > self.max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WS frame exceeds limit",
                ));
            }
            let mask = self.read_exact_bytes(4).await?;
            let mut payload = self.read_exact_bytes(plen).await?;
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }

            match opcode {
                // Control frames may be interleaved inside fragmented messages (RFC 6455 §5.4).
                0x08 => return Ok(WsFrame::Close),
                0x09 => return Ok(WsFrame::Ping(payload)),
                0x0A => return Ok(WsFrame::Pong),
                0x02 => {
                    if self.in_binary {
                        return Ok(WsFrame::NonBinary);
                    }
                    if fin {
                        return Ok(WsFrame::Binary(payload));
                    }
                    self.in_binary = true;
                    self.frag_count = 0;
                    if self.frag_buf.capacity() > 16_384 {
                        self.frag_buf = Vec::new();
                    } else {
                        self.frag_buf.clear();
                    }
                    self.frag_buf.extend_from_slice(&payload);
                }
                0x00 => {
                    if !self.in_binary {
                        return Ok(WsFrame::NonBinary);
                    }
                    self.frag_count += 1;
                    if self.frag_count > WS_MAX_CONTINUATION_FRAMES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many WS continuation frames",
                        ));
                    }
                    self.frag_buf.extend_from_slice(&payload);
                    if fin {
                        self.in_binary = false;
                        self.frag_count = 0;
                        return Ok(WsFrame::Binary(std::mem::take(&mut self.frag_buf)));
                    }
                }
                _ => return Ok(WsFrame::NonBinary),
            }
        }
    }
}

async fn ws_write_frame(
    wr: &mut tokio::net::tcp::OwnedWriteHalf,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut hdr = Vec::with_capacity(10);
    hdr.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        hdr.push(len as u8);
    } else if len <= u16::MAX as usize {
        hdr.push(126);
        hdr.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        hdr.push(127);
        hdr.extend_from_slice(&(len as u64).to_be_bytes());
    }
    wr.write_all(&hdr).await?;
    if !payload.is_empty() {
        wr.write_all(payload).await?;
    }
    wr.flush().await
}

async fn write_internal_404(s: &mut TcpStream, stop: &CancellationToken) -> io::Result<()> {
    write_http_response(
        s,
        404,
        "Not Found",
        "text/plain; charset=utf-8",
        &[
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ],
        b"404 page not found\n",
        false,
        stop,
    )
    .await
}

async fn write_http_204(
    s: &mut TcpStream,
    extra_headers: &[(&str, &str)],
    stop: &CancellationToken,
) -> io::Result<()> {
    let mut resp = String::from("HTTP/1.1 204 No Content\r\n");
    for (k, v) in extra_headers {
        resp.push_str(k);
        resp.push_str(": ");
        resp.push_str(v);
        resp.push_str("\r\n");
    }
    resp.push_str("Connection: close\r\n\r\n");
    match cancel_or_timeout(HTTP_WRITE_TIMEOUT, stop, async {
        s.write_all(resp.as_bytes()).await?;
        s.flush().await
    })
    .await
    {
        Some(res) => res,
        None => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP 204 write timed out or cancelled",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_http_response(
    s: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    head_only: bool,
    stop: &CancellationToken,
) -> io::Result<()> {
    let mut resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(k);
        resp.push_str(": ");
        resp.push_str(v);
        resp.push_str("\r\n");
    }
    resp.push_str("Connection: close\r\n\r\n");
    match cancel_or_timeout(HTTP_WRITE_TIMEOUT, stop, async {
        s.write_all(resp.as_bytes()).await?;
        if !head_only && !body.is_empty() {
            s.write_all(body).await?;
        }
        s.flush().await
    })
    .await
    {
        Some(res) => res,
        None => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP response write timed out or cancelled",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{ClientSpec, DEFAULT_EVICT_COOLDOWN};
    use crate::tg_mtproto::{
        CONN_TYPE_INTERMEDIATE, TelegramProxyConfig, TelegramUserSpec,
        build_dc_obfuscated2_handshake,
    };
    use awgm_proto::{BoxFuture, Outbound, ProxyStream, TargetAddr};
    use ctr::cipher::{KeyIvInit, StreamCipher};

    type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

    #[test]
    fn capability_matches_all_four_frozen_go_vectors() {
        let s16 = decode_profile_secret("000102030405060708090a0b0c0d0e0f").unwrap();
        let s17 = decode_profile_secret("dd000102030405060708090a0b0c0d0e0f").unwrap();
        assert_eq!(
            derive_capability_b64(&s16, "proxy.example.com", "").unwrap(),
            "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk"
        );
        assert_eq!(
            derive_capability_b64(&s17, "proxy.example.com", "").unwrap(),
            "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA"
        );
        assert_eq!(
            derive_capability_b64(&s16, "proxy.example.com", "dobry-cola-super-app").unwrap(),
            "hHz99Xs93EN1j91G9gpNepXwGNNt5YdAFkEVk_LlqdQ"
        );
        assert_eq!(
            derive_capability_b64(&s17, "proxy.example.com", "dobry-cola-super-app").unwrap(),
            "TGUkZaevsavLbHvlNWipnRoYxgzZ51ioWvbxgGT3wHo"
        );
    }

    #[test]
    fn token_signer_and_frame_codec_and_mux_router_work() {
        let signer = TokenSigner::random().unwrap();
        let (boot, _) = signer.issue(TokenClass::Bootstrap).unwrap();
        let (sess, _) = signer.issue(TokenClass::Session).unwrap();
        let b_dec = decode_canonical_token43(&boot).unwrap();
        let s_dec = decode_canonical_token43(&sess).unwrap();
        assert_eq!(signer.classify(&b_dec), TokenClass::Bootstrap);
        assert_eq!(signer.classify(&s_dec), TokenClass::Session);
        assert!(signer.signed(&b_dec));
        assert!(signer.signed(&s_dec));

        let mut tampered = s_dec;
        tampered[20] ^= 0xff;
        assert_eq!(signer.classify(&tampered), TokenClass::External);
        assert!(!signer.signed(&tampered));

        // Frame encode/decode roundtrip
        let mut batch = Vec::new();
        Frame::open(7).encode_into(&mut batch);
        Frame::data(7, b"hello".to_vec()).encode_into(&mut batch);
        Frame::window(7, 4096).encode_into(&mut batch);
        Frame::close(7).encode_into(&mut batch);
        let decoded = decode_frame_batch(&batch, MAX_FRAME_PAYLOAD).unwrap();
        assert_eq!(decoded.len(), 4);
        assert_eq!(decoded[0].kind, FrameType::Open);
        assert_eq!(decoded[1].payload, b"hello");
        assert_eq!(decoded[3].kind, FrameType::Close);

        // Zero-length Data frame and zero Window delta must fail
        let bad_data = Frame {
            kind: FrameType::Data,
            stream_id: 1,
            payload: vec![],
        }
        .encode();
        assert!(decode_frame_batch(&bad_data, MAX_FRAME_PAYLOAD).is_err());

        // Mux router capability & session cache routing
        let sec_a = decode_profile_secret("000102030405060708090a0b0c0d0e0f").unwrap();
        let sec_b = decode_profile_secret("11111111111111111111111111111111").unwrap();
        let cap_b = derive_capability_b64(&sec_b, "b.example.com", "").unwrap();
        let mux = TgWebMuxRouter::new(
            &[
                TgWebMuxEndpoint {
                    id: "ep-a".into(),
                    hostname: "a.example.com".into(),
                    base_path: String::new(),
                    is_cdn: false,
                    upstream: "127.0.0.1:8084".parse().unwrap(),
                    secrets: vec![sec_a],
                },
                TgWebMuxEndpoint {
                    id: "ep-b".into(),
                    hostname: "b.example.com".into(),
                    base_path: String::new(),
                    is_cdn: true,
                    upstream: "127.0.0.1:18084".parse().unwrap(),
                    secrets: vec![sec_b],
                },
            ],
            "mux:8085".into(),
        )
        .unwrap();
        let m = mux
            .match_endpoint(&MuxMatchRequest {
                path: "/",
                raw_query: &format!("bridge={cap_b}"),
                host_header: "a.example.com",
                x_forwarded_host: None,
                auth_header: None,
                ws_proto_header: None,
                is_cdn_req: false,
                client_ip: "203.0.113.1",
            })
            .unwrap();
        assert_eq!(m.0, "ep-b");
        assert!(mux.check_loop_guard(&["tproxy:8084"]));
        assert!(!mux.check_loop_guard(&["mux:8085"]));
    }

    struct DirectLoopbackOutbound;
    impl Outbound for DirectLoopbackOutbound {
        fn tag(&self) -> &str {
            "direct"
        }
        fn kind(&self) -> &'static str {
            "direct"
        }
        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async move {
                let TargetAddr::Ip(sa) = target else {
                    bail!("expected IP");
                };
                Ok(Box::new(TcpStream::connect(sa).await?) as ProxyStream)
            })
        }
    }

    async fn raw_http(addr: SocketAddr, req_bytes: &[u8]) -> Vec<u8> {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req_bytes).await.unwrap();
        s.flush().await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        out
    }

    fn parse_http_resp(raw: &[u8]) -> (u16, HashMap<String, String>, Vec<u8>) {
        let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&raw[..pos]).unwrap();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap();
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut hdrs = HashMap::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (code, hdrs, raw[pos + 4..].to_vec())
    }

    #[tokio::test]
    async fn e2e_tg_web_https_and_ws_inprocess_obfuscated2_with_real_client_ip() {
        // Mock Telegram DC that decrypts outbound obfuscated2 and echoes MTProto payload back
        let dc_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dc_addr = dc_lis.local_addr().unwrap();
        let dc_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = dc_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut hs = [0u8; 64];
                    if s.read_exact(&mut hs).await.is_err() {
                        return;
                    }
                    let mut dc_recv = Aes256Ctr::new_from_slices(&hs[8..40], &hs[40..56]).unwrap();
                    let mut dec = hs;
                    dc_recv.apply_keystream(&mut dec);
                    let mut rev = [0u8; 48];
                    rev.copy_from_slice(&hs[8..56]);
                    rev.reverse();
                    let mut dc_send =
                        Aes256Ctr::new_from_slices(&rev[0..32], &rev[32..48]).unwrap();
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        dc_recv.apply_keystream(&mut buf[..n]);
                        dc_send.apply_keystream(&mut buf[..n]);
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let secret_hex = "000102030405060708090a0b0c0d0e0f";
        let secret_key = TelegramUserSpec::parse_secret_key(secret_hex).unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let mut dc_overrides = HashMap::new();
        dc_overrides.insert(2u16, vec![dc_addr.to_string()]);
        let tg_srv = TelegramProxyServer::new(
            Arc::new(DirectLoopbackOutbound),
            Arc::clone(&guard),
            TelegramProxyConfig {
                tls_domain: "ya.ru".to_string(),
                dc_overrides,
                users: vec![TelegramUserSpec {
                    id: "alice".to_string(),
                    secret_key,
                    allow_mtproto: true,
                    allow_web: true,
                    max_ips: 2,
                }],
            },
        );
        guard.sync_clients(&[ClientSpec {
            id: "alice".to_string(),
            max_ips: 2,
        }]);

        let web_srv = TgWebProxyServer::new(
            TgWebConfig {
                public_hostname: "proxy.example.com".to_string(),
                base_path: String::new(),
                token_signer: TokenSigner::random().unwrap(),
                cover: PublicCoverMode::Builtin,
                limits: TgWebLimits::default(),
                timeouts: TgWebTimeouts {
                    long_poll: Duration::from_secs(2),
                    ..Default::default()
                },
                profiles: vec![TgWebProfile {
                    name: "alice-https".to_string(),
                    user_id: Some("alice".to_string()),
                    secret: secret_key.to_vec(),
                    carrier_mode: CarrierMode::Https,
                    backend: TgWebBackend::InProcess(Arc::clone(&tg_srv)),
                    carrier_batch_bytes: 512 * 1024,
                }],
                self_hop_label: "tproxy:test".to_string(),
                trusted_proxies: default_trusted_proxies(),
                trust_cf_connecting_ip: false,
            },
            Some(Arc::clone(&guard)),
        )
        .unwrap();

        let web_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web_addr = web_lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&web_srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(web_lis, sd).await;
        });

        // 1. Probing parity: unauthenticated request to `/` gets builtin cover page; `/api/v1/session` gets 404
        let pub_home = raw_http(
            web_addr,
            b"GET / HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n",
        )
        .await;
        let (code, _, body) = parse_http_resp(&pub_home);
        assert_eq!(code, 200);
        assert!(String::from_utf8_lossy(&body).contains("Welcome"));

        let unauth_api = raw_http(
            web_addr,
            b"POST /api/v1/session HTTP/1.1\r\nHost: proxy.example.com\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert_eq!(parse_http_resp(&unauth_api).0, 404);

        // 2. Fetch Bridge HTML page with frozen capability vector
        let cap = "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk";
        let bridge_resp = raw_http(
            web_addr,
            format!(
                "GET /?bridge={cap} HTTP/1.1\r\nHost: proxy.example.com\r\nX-Forwarded-For: 203.0.113.42\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        let (b_code, b_hdrs, b_body) = parse_http_resp(&bridge_resp);
        assert_eq!(b_code, 200);
        assert!(b_hdrs.contains_key("content-security-policy"));
        assert!(!b_hdrs.contains_key("x-frame-options"));
        let html = String::from_utf8_lossy(&b_body);
        let boot_marker = "bootstrap=\"";
        let b_start = html.find(boot_marker).unwrap() + boot_marker.len();
        let boot_token = &html[b_start..b_start + 43];

        // 3. Create session via POST /api/v1/session with HELLO frame
        let hello = Frame::hello().encode();
        let mut create_req = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: proxy.example.com\r\nAuthorization: Bearer {boot_token}\r\nContent-Type: application/octet-stream\r\nX-Forwarded-For: 203.0.113.42\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        create_req.extend_from_slice(&hello);
        let create_resp = raw_http(web_addr, &create_req).await;
        let (c_code, c_hdrs, c_body) = parse_http_resp(&create_resp);
        assert_eq!(c_code, 200);
        assert_eq!(
            c_hdrs.get("x-carrier-mode").map(String::as_str),
            Some("https")
        );
        assert_eq!(c_body, Frame::welcome().encode());
        let sess_tok = c_hdrs.get("x-session-token").unwrap().clone();

        // 4. Build client -> proxy obfuscated2 handshake + encrypted payload "HELLO-TG-WEB"
        let (mut cli_hs, _, _) =
            build_dc_obfuscated2_handshake(CONN_TYPE_INTERMEDIATE, 2i16.to_le_bytes()).unwrap();
        // Re-encrypt client handshake with user secret_key (as Telegram client does)
        let mut h = Sha256::new();
        h.update(&cli_hs[8..40]);
        h.update(secret_key);
        let cli_send_key = h.finalize();
        let mut cli_send = Aes256Ctr::new_from_slices(&cli_send_key, &cli_hs[40..56]).unwrap();
        let orig56: [u8; 56] = cli_hs[..56].try_into().unwrap();
        cli_hs[56..60].copy_from_slice(&CONN_TYPE_INTERMEDIATE);
        cli_hs[60..62].copy_from_slice(&2i16.to_le_bytes());
        cli_send.apply_keystream(&mut cli_hs);
        cli_hs[..56].copy_from_slice(&orig56);

        let mut rev = [0u8; 48];
        rev.copy_from_slice(&orig56[8..56]);
        rev.reverse();
        let mut rh = Sha256::new();
        rh.update(&rev[..32]);
        rh.update(secret_key);
        let cli_recv_key = rh.finalize();
        let mut cli_recv = Aes256Ctr::new_from_slices(&cli_recv_key, &rev[32..48]).unwrap();

        let mut wire_payload = b"HELLO-TG-WEB".to_vec();
        cli_send.apply_keystream(&mut wire_payload);
        let mut stream_bytes = Vec::with_capacity(64 + wire_payload.len());
        stream_bytes.extend_from_slice(&cli_hs);
        stream_bytes.extend_from_slice(&wire_payload);

        let mut up_batch = Vec::new();
        Frame::open(1).encode_into(&mut up_batch);
        Frame::data(1, stream_bytes).encode_into(&mut up_batch);

        let mut up_req = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: proxy.example.com\r\nAuthorization: Bearer {sess_tok}\r\nContent-Type: application/octet-stream\r\nX-Up-Seq: 1\r\nX-Forwarded-For: 203.0.113.42\r\nContent-Length: {}\r\n\r\n",
            up_batch.len()
        )
        .into_bytes();
        up_req.extend_from_slice(&up_batch);
        let up_resp = raw_http(web_addr, &up_req).await;
        let (u_code, u_hdrs, _) = parse_http_resp(&up_resp);
        assert_eq!(u_code, 204);
        assert_eq!(u_hdrs.get("x-up-ack").map(String::as_str), Some("1"));

        // 5. Poll downlink until we get the echoed MTProto bytes
        let mut cursor = "0".to_string();
        let mut got_echo = Vec::new();
        for _ in 0..6 {
            let down_req = format!(
                "POST /api/v1/down HTTP/1.1\r\nHost: proxy.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Down-Cursor: {cursor}\r\nX-Forwarded-For: 203.0.113.42\r\n\r\n"
            );
            let down_resp = raw_http(web_addr, down_req.as_bytes()).await;
            let (d_code, d_hdrs, d_body) = parse_http_resp(&down_resp);
            assert_eq!(d_code, 200);
            cursor = d_hdrs.get("x-down-cursor").unwrap().clone();
            let frames = decode_frame_batch(&d_body, MAX_FRAME_PAYLOAD).unwrap();
            for f in frames {
                if f.kind == FrameType::Data && f.stream_id == 1 {
                    let mut dec = f.payload;
                    cli_recv.apply_keystream(&mut dec);
                    got_echo.extend_from_slice(&dec);
                }
            }
            if got_echo == b"HELLO-TG-WEB" {
                break;
            }
        }
        assert_eq!(got_echo, b"HELLO-TG-WEB");

        // Verify ServerClientGuard recorded the REAL client IP (203.0.113.42, NOT 127.0.0.1) and bytes!
        let stats = guard.snapshot_stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].id, "alice");
        assert!(stats[0].active_ips.contains(&"203.0.113.42".to_string()));
        assert!(!stats[0].active_ips.contains(&"127.0.0.1".to_string()));
        assert!(stats[0].up_bytes >= 12);
        assert!(stats[0].down_bytes >= 12);

        // 6. Kick user via ServerClientGuard -> active web session closes immediately
        guard.kick_client("alice", false);
        tokio::time::sleep(Duration::from_millis(40)).await;
        let after_kick = raw_http(
            web_addr,
            format!(
                "POST /api/v1/down HTTP/1.1\r\nHost: proxy.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Down-Cursor: {cursor}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(parse_http_resp(&after_kick).0, 404);

        // Verify Prometheus metrics output
        let prom = web_srv.metrics().render_prometheus();
        assert!(prom.contains("tproxy_sessions_created_total 1"));
        assert!(prom.contains("tproxy_streams_opened_total 1"));

        shutdown.cancel();
        dc_task.abort();
    }

    #[tokio::test]
    async fn e2e_tg_web_websocket_carrier_and_admin_endpoints() {
        // TCP echo backend simulating raw MTProto target.
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let secret = decode_profile_secret("dd00112233445566778899aabbccddeeff").unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        guard.sync_clients(&[ClientSpec {
            id: "ws-user".to_string(),
            max_ips: 2,
        }]);
        let web_srv = TgWebProxyServer::new(
            TgWebConfig {
                public_hostname: "ws.example.com".to_string(),
                base_path: String::new(),
                token_signer: TokenSigner::random().unwrap(),
                cover: PublicCoverMode::Builtin,
                limits: TgWebLimits::default(),
                timeouts: TgWebTimeouts::default(),
                profiles: vec![TgWebProfile {
                    name: "ws-prof".to_string(),
                    user_id: Some("ws-user".to_string()),
                    secret: secret.clone(),
                    carrier_mode: CarrierMode::Websocket,
                    backend: TgWebBackend::Tcp(echo_addr),
                    carrier_batch_bytes: MAX_CARRIER_BATCH_BYTES,
                }],
                self_hop_label: "tproxy-ws".to_string(),
                trusted_proxies: default_trusted_proxies(),
                trust_cf_connecting_ip: false,
            },
            Some(Arc::clone(&guard)),
        )
        .unwrap();

        let web_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web_addr = web_lis.local_addr().unwrap();
        let admin_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin_addr = admin_lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();

        let w1 = Arc::clone(&web_srv);
        let s1 = shutdown.clone();
        tokio::spawn(async move {
            let _ = w1.serve_listener(web_lis, s1).await;
        });
        let w2 = Arc::clone(&web_srv);
        let s2 = shutdown.clone();
        tokio::spawn(async move {
            let _ = w2.serve_admin_listener(admin_lis, s2).await;
        });

        // 1. Admin /healthz & /metrics.
        let hz = raw_http(
            admin_addr,
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert_eq!(parse_http_resp(&hz).0, 200);
        let met = raw_http(
            admin_addr,
            b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        let (m_code, _, m_body) = parse_http_resp(&met);
        assert_eq!(m_code, 200);
        assert!(String::from_utf8_lossy(&m_body).contains("tproxy_sessions_live"));

        // 2. Fetch bridge page & create session.
        let cap = derive_capability_b64(&secret, "ws.example.com", "").unwrap();
        let br = raw_http(
            web_addr,
            format!(
                "GET /?bridge={cap} HTTP/1.1\r\nHost: ws.example.com\r\nX-Forwarded-For: 198.51.100.10\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        let (b_code, _, b_body) = parse_http_resp(&br);
        assert_eq!(b_code, 200);
        let b_str = String::from_utf8(b_body).unwrap();
        let marker = "bootstrap=\"";
        let pos = b_str.find(marker).unwrap() + marker.len();
        let boot_tok = &b_str[pos..pos + 43];

        let hello = Frame::hello().encode();
        let mut create_req = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: ws.example.com\r\nAuthorization: Bearer {boot_tok}\r\nContent-Type: application/octet-stream\r\nX-Forwarded-For: 198.51.100.10\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        create_req.extend_from_slice(&hello);
        let c_resp = raw_http(web_addr, &create_req).await;
        let (c_code, c_hdrs, _) = parse_http_resp(&c_resp);
        assert_eq!(c_code, 200);
        assert_eq!(
            c_hdrs.get("x-carrier-mode").map(String::as_str),
            Some("websocket")
        );
        let sess_tok = c_hdrs.get("x-session-token").unwrap().clone();

        // 3. Upgrade WebSocket from roamed IP (198.51.100.11) and exchange binary frames!
        let mut ws = TcpStream::connect(web_addr).await.unwrap();
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let upg = format!(
            "GET /api/v1/ws HTTP/1.1\r\n\
             Host: ws.example.com\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Protocol: tproxy-v1.{sess_tok}\r\n\
             X-Forwarded-For: 198.51.100.11\r\n\r\n"
        );
        ws.write_all(upg.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let head_str = String::from_utf8_lossy(&head);
        assert!(head_str.starts_with("HTTP/1.1 101 "));
        assert!(head_str.contains(&format!("Sec-WebSocket-Protocol: tproxy-v1.{sess_tok}")));

        // Send masked client binary frame containing OPEN(1) + DATA(1, "WS-ECHO-OK").
        let mut batch = Vec::new();
        Frame::open(1).encode_into(&mut batch);
        Frame::data(1, b"WS-ECHO-OK".to_vec()).encode_into(&mut batch);
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut ws_pkt = Vec::with_capacity(6 + batch.len());
        ws_pkt.push(0x82); // FIN | binary
        ws_pkt.push(0x80 | (batch.len() as u8));
        ws_pkt.extend_from_slice(&mask);
        for (i, b) in batch.iter().enumerate() {
            ws_pkt.push(b ^ mask[i % 4]);
        }
        ws.write_all(&ws_pkt).await.unwrap();
        ws.flush().await.unwrap();

        // Read unmasked server binary WS frame(s) until DATA(1) arrives.
        let mut got = Vec::new();
        for _ in 0..4 {
            let mut h2 = [0u8; 2];
            timeout(Duration::from_secs(3), ws.read_exact(&mut h2))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(h2[0] & 0x0f, 0x02);
            let mut plen = (h2[1] & 0x7f) as usize;
            if plen == 126 {
                let mut ext = [0u8; 2];
                ws.read_exact(&mut ext).await.unwrap();
                plen = u16::from_be_bytes(ext) as usize;
            }
            let mut payload = vec![0u8; plen];
            ws.read_exact(&mut payload).await.unwrap();
            let frames = decode_frame_batch(&payload, MAX_FRAME_PAYLOAD).unwrap();
            for f in frames {
                if f.kind == FrameType::Data && f.stream_id == 1 {
                    got.extend_from_slice(&f.payload);
                }
            }
            if got == b"WS-ECHO-OK" {
                break;
            }
        }
        assert_eq!(got, b"WS-ECHO-OK");

        // Verify IP roamed to 198.51.100.11 in ServerClientGuard!
        let stats = guard.snapshot_stats();
        assert_eq!(stats.len(), 1);
        assert!(stats[0].active_ips.contains(&"198.51.100.11".to_string()));

        shutdown.cancel();
        echo_task.abort();
    }

    #[tokio::test]
    async fn regression_tg_web_secret_scanner_ip_spoof_ws_frag_and_roam_max_ips_1() {
        // 1. Secret scanner must detect capability even with trailing base64url chars (`?x=<CAP>abc`)!
        let secret = decode_profile_secret("dd00112233445566778899aabbccddeeff").unwrap();
        let cap = derive_capability_b64(&secret, "sec.example.com", "").unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let srv_untrusted = TgWebProxyServer::new(
            TgWebConfig {
                public_hostname: "sec.example.com".to_string(),
                base_path: String::new(),
                token_signer: TokenSigner::random().unwrap(),
                cover: PublicCoverMode::NotFound,
                limits: TgWebLimits::default(),
                timeouts: TgWebTimeouts::default(),
                profiles: vec![TgWebProfile {
                    name: "p".to_string(),
                    user_id: Some("u".to_string()),
                    secret: secret.clone(),
                    carrier_mode: CarrierMode::Https,
                    backend: TgWebBackend::Tcp("127.0.0.1:1".parse().unwrap()),
                    carrier_batch_bytes: MAX_CARRIER_BATCH_BYTES,
                }],
                self_hop_label: "tproxy:sec".to_string(),
                // Empty trusted_proxies -> must ignore spoofed XFF & CF-Connecting-IP!
                trusted_proxies: Vec::new(),
                trust_cf_connecting_ip: false,
            },
            Some(Arc::clone(&guard)),
        )
        .unwrap();
        assert!(
            srv_untrusted.scan_string_for_secret(&format!("/?x={cap}abc")),
            "scanner must not miss secret followed by trailing base64url chars"
        );
        assert!(
            srv_untrusted.scan_string_for_secret(&format!("/path/{cap}test")),
            "scanner must not miss secret followed by 4 trailing base64url chars"
        );
        let fake_req = ParsedHttpReq {
            method: "GET".to_string(),
            raw_target: "/".to_string(),
            path: "/".to_string(),
            raw_query: String::new(),
            has_force_query: false,
            headers: vec![
                ("X-Forwarded-For".to_string(), "198.51.100.77".to_string()),
                ("CF-Connecting-IP".to_string(), "198.51.100.88".to_string()),
            ],
            content_len: 0,
            chunked: false,
        };
        let peer: SocketAddr = "203.0.113.9:55555".parse().unwrap();
        assert_eq!(
            extract_client_ip(&fake_req, peer, &[], false),
            "203.0.113.9",
            "untrusted peer must NOT spoof X-Forwarded-For / CF-Connecting-IP"
        );

        // 2. Fragmented WS binary message with interleaved Ping -> Pong + complete binary reassembly!
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let ws_srv = TgWebProxyServer::new(
            TgWebConfig {
                public_hostname: "frag.example.com".to_string(),
                base_path: String::new(),
                token_signer: TokenSigner::random().unwrap(),
                cover: PublicCoverMode::Builtin,
                limits: TgWebLimits::default(),
                timeouts: TgWebTimeouts::default(),
                profiles: vec![TgWebProfile {
                    name: "ws-frag".to_string(),
                    user_id: None,
                    secret: secret.clone(),
                    carrier_mode: CarrierMode::Websocket,
                    backend: TgWebBackend::Tcp(echo_addr),
                    carrier_batch_bytes: MAX_CARRIER_BATCH_BYTES,
                }],
                self_hop_label: "tproxy-frag".to_string(),
                trusted_proxies: default_trusted_proxies(),
                trust_cf_connecting_ip: false,
            },
            None,
        )
        .unwrap();
        let ws_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let w_run = Arc::clone(&ws_srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = w_run.serve_listener(ws_lis, sd).await;
        });

        let cap_f = derive_capability_b64(&secret, "frag.example.com", "").unwrap();
        let br = raw_http(
            ws_addr,
            format!("GET /?bridge={cap_f} HTTP/1.1\r\nHost: frag.example.com\r\n\r\n").as_bytes(),
        )
        .await;
        let (_, _, b_body) = parse_http_resp(&br);
        let b_str = String::from_utf8(b_body).unwrap();
        let pos = b_str.find("bootstrap=\"").unwrap() + "bootstrap=\"".len();
        let boot_tok = &b_str[pos..pos + 43];
        let hello = Frame::hello().encode();
        let mut creq = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: frag.example.com\r\nAuthorization: Bearer {boot_tok}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        creq.extend_from_slice(&hello);
        let cresp = raw_http(ws_addr, &creq).await;
        let (_, chdrs, _) = parse_http_resp(&cresp);
        let sess_tok = chdrs.get("x-session-token").unwrap().clone();

        let mut ws = TcpStream::connect(ws_addr).await.unwrap();
        ws.write_all(
            format!(
                "GET /api/v1/ws HTTP/1.1\r\n\
                 Host: frag.example.com\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Protocol: tproxy-v1.{sess_tok}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101 "));

        // Build OPEN(1) + DATA(1, "FRAG-OK"), split across 2 WS fragments with interleaved Ping!
        let mut batch = Vec::new();
        Frame::open(1).encode_into(&mut batch);
        Frame::data(1, b"FRAG-OK".to_vec()).encode_into(&mut batch);
        let mid = batch.len() / 2;
        let mask_frame = |b0: u8, payload: &[u8]| {
            let mask = [0xAA, 0xBB, 0xCC, 0xDD];
            let mut out = vec![b0, 0x80 | (payload.len() as u8)];
            out.extend_from_slice(&mask);
            for (i, b) in payload.iter().enumerate() {
                out.push(b ^ mask[i & 3]);
            }
            out
        };
        ws.write_all(&mask_frame(0x02, &batch[..mid]))
            .await
            .unwrap(); // FIN=0, Binary
        ws.write_all(&mask_frame(0x89, b"P1")).await.unwrap(); // FIN=1, interleaved Ping
        ws.write_all(&mask_frame(0x80, &batch[mid..]))
            .await
            .unwrap(); // FIN=1, Continuation
        ws.flush().await.unwrap();

        let mut saw_pong = false;
        let mut got_data = Vec::new();
        for _ in 0..6 {
            let mut h2 = [0u8; 2];
            timeout(Duration::from_secs(3), ws.read_exact(&mut h2))
                .await
                .unwrap()
                .unwrap();
            let op = h2[0] & 0x0f;
            let plen = (h2[1] & 0x7f) as usize;
            let mut payload = vec![0u8; plen];
            ws.read_exact(&mut payload).await.unwrap();
            if op == 0x0A {
                assert_eq!(payload, b"P1");
                saw_pong = true;
            } else if op == 0x02 {
                for f in decode_frame_batch(&payload, MAX_FRAME_PAYLOAD).unwrap() {
                    if f.kind == FrameType::Data && f.stream_id == 1 {
                        got_data.extend_from_slice(&f.payload);
                    }
                }
            }
            if saw_pong && got_data == b"FRAG-OK" {
                break;
            }
        }
        assert!(saw_pong, "expected Pong for interleaved Ping");
        assert_eq!(got_data, b"FRAG-OK");

        shutdown.cancel();
        echo_task.abort();
    }

    #[tokio::test]
    async fn test_tg_web_round2_regressions() {
        // TCP echo backend.
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let secret = vec![0x22u8; 16];
        let limits = TgWebLimits {
            max_streams_per_session: 1,
            ..TgWebLimits::default()
        };
        let cfg = TgWebConfig {
            public_hostname: "r2.example.com".to_string(),
            base_path: String::new(),
            token_signer: TokenSigner::new(SecretKey32::new([0x33; 32])).unwrap(),
            cover: PublicCoverMode::NotFound,
            limits,
            timeouts: TgWebTimeouts {
                long_poll: Duration::from_secs(2),
                ..TgWebTimeouts::default()
            },
            profiles: vec![
                TgWebProfile {
                    name: "lanes".to_string(),
                    user_id: None,
                    secret: secret.clone(),
                    carrier_mode: CarrierMode::HttpsLanes,
                    backend: TgWebBackend::Tcp(echo_addr),
                    carrier_batch_bytes: 0,
                },
                TgWebProfile {
                    name: "ws".to_string(),
                    user_id: None,
                    secret: vec![0x44u8; 16],
                    carrier_mode: CarrierMode::Websocket,
                    backend: TgWebBackend::Tcp(echo_addr),
                    carrier_batch_bytes: 0,
                },
            ],
            self_hop_label: "r2-test".to_string(),
            trusted_proxies: default_trusted_proxies(),
            trust_cf_connecting_ip: false,
        };
        let srv = TgWebProxyServer::new(cfg, None).unwrap();
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        // 1. https-lanes: batch with 80 small Data frames (> channel cap 64) succeeds,
        //    and rejected OPEN on lane 2 returns CLOSE followed by X-Lane-Closed: 1!
        let cap_lanes = derive_capability_b64(&secret, "r2.example.com", "").unwrap();
        let br = raw_http(
            addr,
            format!("GET /?bridge={cap_lanes} HTTP/1.1\r\nHost: r2.example.com\r\n\r\n").as_bytes(),
        )
        .await;
        let (_, _, b_body) = parse_http_resp(&br);
        let b_str = String::from_utf8(b_body).unwrap();
        let pos = b_str.find("bootstrap=\"").unwrap() + "bootstrap=\"".len();
        let boot_tok = &b_str[pos..pos + 43];
        let hello = Frame::hello().encode();
        let mut creq = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: r2.example.com\r\nAuthorization: Bearer {boot_tok}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        creq.extend_from_slice(&hello);
        let cresp = raw_http(addr, &creq).await;
        let (_, chdrs, _) = parse_http_resp(&cresp);
        let sess_tok = chdrs.get("x-session-token").unwrap().clone();

        // Build OPEN(1) + 80 x DATA(1, "xy") = 160 bytes in ONE batch!
        let mut batch80 = Vec::new();
        Frame::open(1).encode_into(&mut batch80);
        for _ in 0..80 {
            Frame::data(1, b"xy".to_vec()).encode_into(&mut batch80);
        }
        let mut up1 = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: r2.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nX-Lane-Id: 1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            batch80.len()
        )
        .into_bytes();
        up1.extend_from_slice(&batch80);
        let r_up1 = raw_http(addr, &up1).await;
        let (st_up1, _, _) = parse_http_resp(&r_up1);
        assert_eq!(
            st_up1, 204,
            "80-frame batch must not fail with Backpressure"
        );

        // Drain echoed 160 bytes on lane 1.
        let mut echoed = Vec::new();
        let mut cur1 = 0u64;
        for _ in 0..6 {
            let dp = raw_http(
                addr,
                format!(
                    "POST /api/v1/down HTTP/1.1\r\nHost: r2.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Down-Cursor: {cur1}\r\nX-Lane-Id: 1\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            let (st, hdrs, body) = parse_http_resp(&dp);
            if let Some(nc) = hdrs
                .get("x-down-cursor")
                .and_then(|v| v.parse::<u64>().ok())
            {
                cur1 = nc;
            }
            if st == 200 {
                for f in decode_frame_batch(&body, MAX_FRAME_PAYLOAD).unwrap() {
                    if f.kind == FrameType::Data && f.stream_id == 1 {
                        echoed.extend_from_slice(&f.payload);
                    }
                }
            }
            if echoed.len() >= 160 {
                break;
            }
        }
        assert_eq!(echoed, b"xy".repeat(80));

        // Open lane 2 while max_streams_per_session = 1 -> rejected OPEN -> must deliver CLOSE(2) then X-Lane-Closed: 1.
        let open2 = Frame::open(2).encode();
        let mut up2 = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: r2.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nX-Lane-Id: 2\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            open2.len()
        )
        .into_bytes();
        up2.extend_from_slice(&open2);
        let r_up2 = raw_http(addr, &up2).await;
        let (st_up2, _, _) = parse_http_resp(&r_up2);
        assert_eq!(st_up2, 204);

        let d2_first = raw_http(
            addr,
            format!(
                "POST /api/v1/down HTTP/1.1\r\nHost: r2.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Down-Cursor: 0\r\nX-Lane-Id: 2\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        let (st2a, hdrs2a, body2a) = parse_http_resp(&d2_first);
        assert_eq!(st2a, 200);
        let frames2a = decode_frame_batch(&body2a, MAX_FRAME_PAYLOAD).unwrap();
        assert!(
            frames2a
                .iter()
                .any(|f| f.kind == FrameType::Close && f.stream_id == 2)
        );
        let next_cur2 = hdrs2a.get("x-down-cursor").unwrap();

        let d2_second = raw_http(
            addr,
            format!(
                "POST /api/v1/down HTTP/1.1\r\nHost: r2.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Down-Cursor: {next_cur2}\r\nX-Lane-Id: 2\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        let (st2b, hdrs2b, _) = parse_http_resp(&d2_second);
        assert_eq!(st2b, 204);
        assert_eq!(hdrs2b.get("x-lane-closed").map(String::as_str), Some("1"));

        // 2. Multi-line `Connection: keep-alive` + `Connection: Upgrade` WS handshake must succeed!
        let cap_ws = derive_capability_b64(&[0x44u8; 16], "r2.example.com", "").unwrap();
        let br_ws = raw_http(
            addr,
            format!("GET /?bridge={cap_ws} HTTP/1.1\r\nHost: r2.example.com\r\n\r\n").as_bytes(),
        )
        .await;
        let (_, _, b_ws_body) = parse_http_resp(&br_ws);
        let b_ws_str = String::from_utf8(b_ws_body).unwrap();
        let pos_w = b_ws_str.find("bootstrap=\"").unwrap() + "bootstrap=\"".len();
        let boot_ws = &b_ws_str[pos_w..pos_w + 43];
        let mut creq_ws = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: r2.example.com\r\nAuthorization: Bearer {boot_ws}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        creq_ws.extend_from_slice(&hello);
        let cresp_ws = raw_http(addr, &creq_ws).await;
        let (_, chdrs_ws, _) = parse_http_resp(&cresp_ws);
        let ws_tok = chdrs_ws.get("x-session-token").unwrap().clone();

        let mut ws = TcpStream::connect(addr).await.unwrap();
        ws.write_all(
            format!(
                "GET /api/v1/ws HTTP/1.1\r\n\
                 Host: r2.example.com\r\n\
                 Upgrade: websocket\r\n\
                 Connection: keep-alive\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Protocol: tproxy-v1.{ws_tok}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101 "),
            "expected 101 for multi-line Connection headers, got {}",
            String::from_utf8_lossy(&head)
        );

        shutdown.cancel();
        echo_task.abort();
    }

    #[tokio::test]
    async fn test_tg_web_round3_regressions() {
        // TCP backend that collects every received connection's payload into a channel and echoes it.
        let sink_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink_lis.local_addr().unwrap();
        let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<u8>>(32);
        let sink_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = sink_lis.accept().await else {
                    break;
                };
                let tx = rx_tx.clone();
                tokio::spawn(async move {
                    let mut all = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                all.extend_from_slice(&buf[..n]);
                                let _ = s.write_all(&buf[..n]).await;
                            }
                        }
                    }
                    let _ = tx.send(all).await;
                });
            }
        });

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        guard.sync_clients(&[ClientSpec {
            id: "u-tcp".to_string(),
            max_ips: 2,
        }]);
        let secret = vec![0x77u8; 16];
        let cfg = TgWebConfig {
            public_hostname: "r3.example.com".to_string(),
            base_path: String::new(),
            token_signer: TokenSigner::new(SecretKey32::new([0x88; 32])).unwrap(),
            cover: PublicCoverMode::NotFound,
            limits: TgWebLimits {
                max_streams_per_session: 4,
                ..TgWebLimits::default()
            },
            timeouts: TgWebTimeouts {
                long_poll: Duration::from_secs(2),
                ..TgWebTimeouts::default()
            },
            profiles: vec![TgWebProfile {
                name: "lanes-tcp".to_string(),
                user_id: Some("u-tcp".to_string()),
                secret: secret.clone(),
                carrier_mode: CarrierMode::HttpsLanes,
                backend: TgWebBackend::Tcp(sink_addr),
                carrier_batch_bytes: 0,
            }],
            self_hop_label: "r3-test".to_string(),
            trusted_proxies: default_trusted_proxies(),
            trust_cf_connecting_ip: false,
        };
        let srv = TgWebProxyServer::new(cfg, Some(Arc::clone(&guard))).unwrap();
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        let cap = derive_capability_b64(&secret, "r3.example.com", "").unwrap();
        let br = raw_http(
            addr,
            format!("GET /?bridge={cap} HTTP/1.1\r\nHost: r3.example.com\r\n\r\n").as_bytes(),
        )
        .await;
        let (_, _, b_body) = parse_http_resp(&br);
        let b_str = String::from_utf8(b_body).unwrap();
        let pos = b_str.find("bootstrap=\"").unwrap() + "bootstrap=\"".len();
        let boot_tok = &b_str[pos..pos + 43];
        let hello = Frame::hello().encode();
        let mut creq = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: r3.example.com\r\nAuthorization: Bearer {boot_tok}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        creq.extend_from_slice(&hello);
        let cresp = raw_http(addr, &creq).await;
        let (_, chdrs, _) = parse_http_resp(&cresp);
        let sess_tok = chdrs.get("x-session-token").unwrap().clone();

        // 1. Coalesced [OPEN(1), DATA(1, "FINAL-DATA"), CLOSE(1)] must NOT drop "FINAL-DATA"!
        let mut batch1 = Vec::new();
        Frame::open(1).encode_into(&mut batch1);
        Frame::data(1, b"FINAL-DATA".to_vec()).encode_into(&mut batch1);
        Frame::close(1).encode_into(&mut batch1);
        let mut up1 = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: r3.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nX-Lane-Id: 1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            batch1.len()
        )
        .into_bytes();
        up1.extend_from_slice(&batch1);
        let (st1, _, _) = parse_http_resp(&raw_http(addr, &up1).await);
        assert_eq!(st1, 204);

        let delivered = timeout(Duration::from_secs(3), rx_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(delivered, b"FINAL-DATA");

        // Drain lane 1 down so lane 1 is pruned from `g.lanes`.
        let (st_d1, hdrs_d1, _) = parse_http_resp(
            &raw_http(
                addr,
                format!(
                    "POST /api/v1/down HTTP/1.1\r\nHost: r3.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Down-Cursor: 0\r\nX-Lane-Id: 1\r\n\r\n"
                )
                .as_bytes(),
            )
            .await,
        );
        assert_eq!(st_d1, 204);
        assert_eq!(hdrs_d1.get("x-lane-closed").map(String::as_str), Some("1"));

        // 2. Late in-flight DATA (seq=2) on pruned lane 1 must return 204 without killing session!
        let late_data = Frame::data(1, b"late".to_vec()).encode();
        let mut up_late = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: r3.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 2\r\nX-Lane-Id: 1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            late_data.len()
        )
        .into_bytes();
        up_late.extend_from_slice(&late_data);
        let (st_late, _, _) = parse_http_resp(&raw_http(addr, &up_late).await);
        assert_eq!(
            st_late, 204,
            "late DATA on pruned closed lane must not destroy session"
        );

        // 3. Open lane 2 and verify TgWebBackend::Tcp records both up_bytes and down_bytes in ServerClientGuard!
        let mut batch2 = Vec::new();
        Frame::open(2).encode_into(&mut batch2);
        Frame::data(2, b"GUARD-PING".to_vec()).encode_into(&mut batch2);
        let mut up2 = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: r3.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nX-Lane-Id: 2\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            batch2.len()
        )
        .into_bytes();
        up2.extend_from_slice(&batch2);
        let (st2, _, _) = parse_http_resp(&raw_http(addr, &up2).await);
        assert_eq!(st2, 204);

        let mut got_guard_ping = Vec::new();
        let mut cur2 = 0u64;
        for _ in 0..6 {
            let (st_d2, hdrs_d2, body_d2) = parse_http_resp(
                &raw_http(
                    addr,
                    format!(
                        "POST /api/v1/down HTTP/1.1\r\nHost: r3.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Down-Cursor: {cur2}\r\nX-Lane-Id: 2\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await,
            );
            if let Some(nc) = hdrs_d2
                .get("x-down-cursor")
                .and_then(|v| v.parse::<u64>().ok())
            {
                cur2 = nc;
            }
            if st_d2 == 200 {
                for f in decode_frame_batch(&body_d2, MAX_FRAME_PAYLOAD).unwrap() {
                    if f.kind == FrameType::Data && f.stream_id == 2 {
                        got_guard_ping.extend_from_slice(&f.payload);
                    }
                }
            }
            if got_guard_ping == b"GUARD-PING" {
                break;
            }
        }
        assert_eq!(got_guard_ping, b"GUARD-PING");

        let snap = guard.snapshot_stats();
        let u_stats = snap.iter().find(|c| c.id == "u-tcp").unwrap();
        assert!(
            u_stats.up_bytes >= 20,
            "expected TCP backend up_bytes >= 20, got {}",
            u_stats.up_bytes
        );
        assert!(
            u_stats.down_bytes >= 10,
            "expected TCP backend down_bytes >= 10, got {}",
            u_stats.down_bytes
        );

        // 4. Rapid [OPEN(i), CLOSE(i)] across 100 lanes without polling /down keeps `lanes` bounded!
        for i in 10u32..110 {
            let mut b = Vec::new();
            Frame::open(i).encode_into(&mut b);
            Frame::close(i).encode_into(&mut b);
            let mut req = format!(
                "POST /api/v1/up HTTP/1.1\r\nHost: r3.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nX-Lane-Id: {i}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                b.len()
            )
            .into_bytes();
            req.extend_from_slice(&b);
            let (st, _, _) = parse_http_resp(&raw_http(addr, &req).await);
            assert_eq!(st, 204);
        }
        let lanes_len = {
            let st = srv.state.read().unwrap();
            let sess = st.sessions.values().next().unwrap();
            let g = sess.inner.lock().unwrap();
            g.lanes.len()
        };
        assert!(
            lanes_len <= 66,
            "expected bounded SessionInner::lanes (<= 66), got {lanes_len}"
        );

        // 5. Unopened lane at seq=1 with non-OPEN frame (`WINDOW`) must be rejected (404)!
        let bad_win = Frame::window(999, 64).encode();
        let mut up_bad = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: r3.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nX-Lane-Id: 999\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            bad_win.len()
        )
        .into_bytes();
        up_bad.extend_from_slice(&bad_win);
        let (st_bad, _, _) = parse_http_resp(&raw_http(addr, &up_bad).await);
        assert_eq!(st_bad, 404);

        shutdown.cancel();
        sink_task.abort();
    }

    #[tokio::test]
    async fn test_tg_web_inprocess_coalesced_open_data_close_no_drop() {
        let dc_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dc_addr = dc_lis.local_addr().unwrap();
        let (dc_tx, mut dc_rx) = mpsc::channel::<Vec<u8>>(4);
        let dc_task = tokio::spawn(async move {
            let Ok((mut s, _)) = dc_lis.accept().await else {
                return;
            };
            let mut hs = [0u8; 64];
            if s.read_exact(&mut hs).await.is_err() {
                return;
            }
            let mut dc_recv = Aes256Ctr::new_from_slices(&hs[8..40], &hs[40..56]).unwrap();
            let mut dec = hs;
            dc_recv.apply_keystream(&mut dec);
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                dc_recv.apply_keystream(&mut buf[..n]);
                out.extend_from_slice(&buf[..n]);
            }
            let _ = dc_tx.send(out).await;
        });

        let secret_hex = "101112131415161718191a1b1c1d1e1f";
        let secret_key = TelegramUserSpec::parse_secret_key(secret_hex).unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let mut dc_overrides = HashMap::new();
        dc_overrides.insert(2u16, vec![dc_addr.to_string()]);
        let tg_srv = TelegramProxyServer::new(
            Arc::new(DirectLoopbackOutbound),
            Arc::clone(&guard),
            TelegramProxyConfig {
                tls_domain: "ya.ru".to_string(),
                dc_overrides,
                users: vec![TelegramUserSpec {
                    id: "inproc-u".to_string(),
                    secret_key,
                    allow_mtproto: true,
                    allow_web: true,
                    max_ips: 2,
                }],
            },
        );
        let secret_bytes = decode_profile_secret(secret_hex).unwrap();
        let cfg = TgWebConfig {
            public_hostname: "inproc.example.com".to_string(),
            base_path: String::new(),
            token_signer: TokenSigner::new(SecretKey32::new([0x99; 32])).unwrap(),
            cover: PublicCoverMode::NotFound,
            limits: TgWebLimits::default(),
            timeouts: TgWebTimeouts {
                long_poll: Duration::from_secs(2),
                ..TgWebTimeouts::default()
            },
            profiles: vec![TgWebProfile {
                name: "inproc".to_string(),
                user_id: Some("inproc-u".to_string()),
                secret: secret_bytes.clone(),
                carrier_mode: CarrierMode::Https,
                backend: TgWebBackend::InProcess(tg_srv),
                carrier_batch_bytes: 0,
            }],
            self_hop_label: "inproc-test".to_string(),
            trusted_proxies: default_trusted_proxies(),
            trust_cf_connecting_ip: false,
        };
        let srv = TgWebProxyServer::new(cfg, Some(guard)).unwrap();
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        let cap = derive_capability_b64(&secret_bytes, "inproc.example.com", "").unwrap();
        let br = raw_http(
            addr,
            format!("GET /?bridge={cap} HTTP/1.1\r\nHost: inproc.example.com\r\n\r\n").as_bytes(),
        )
        .await;
        let (_, _, b_body) = parse_http_resp(&br);
        let b_str = String::from_utf8(b_body).unwrap();
        let pos = b_str.find("bootstrap=\"").unwrap() + "bootstrap=\"".len();
        let boot_tok = &b_str[pos..pos + 43];
        let hello = Frame::hello().encode();
        let mut creq = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: inproc.example.com\r\nAuthorization: Bearer {boot_tok}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        creq.extend_from_slice(&hello);
        let (_, chdrs, _) = parse_http_resp(&raw_http(addr, &creq).await);
        let sess_tok = chdrs.get("x-session-token").unwrap().clone();

        // Build obfuscated2 handshake + "INPROC-FINAL" encrypted with user secret_key.
        let (mut cli_hs, _, _) =
            build_dc_obfuscated2_handshake(CONN_TYPE_INTERMEDIATE, 2i16.to_le_bytes()).unwrap();
        let mut h = Sha256::new();
        h.update(&cli_hs[8..40]);
        h.update(secret_key);
        let cli_send_key = h.finalize();
        let mut cli_send = Aes256Ctr::new_from_slices(&cli_send_key, &cli_hs[40..56]).unwrap();
        let orig56: [u8; 56] = cli_hs[..56].try_into().unwrap();
        cli_hs[56..60].copy_from_slice(&CONN_TYPE_INTERMEDIATE);
        cli_hs[60..62].copy_from_slice(&2i16.to_le_bytes());
        cli_send.apply_keystream(&mut cli_hs);
        cli_hs[..56].copy_from_slice(&orig56);

        let mut payload = b"INPROC-FINAL".to_vec();
        cli_send.apply_keystream(&mut payload);
        let mut stream_bytes = Vec::with_capacity(64 + payload.len());
        stream_bytes.extend_from_slice(&cli_hs);
        stream_bytes.extend_from_slice(&payload);

        // Coalesce [OPEN(1), DATA(1, obf2 + "INPROC-FINAL"), CLOSE(1)] in ONE batch!
        let mut batch = Vec::new();
        Frame::open(1).encode_into(&mut batch);
        Frame::data(1, stream_bytes).encode_into(&mut batch);
        Frame::close(1).encode_into(&mut batch);
        let mut up = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: inproc.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            batch.len()
        )
        .into_bytes();
        up.extend_from_slice(&batch);
        let (st, _, _) = parse_http_resp(&raw_http(addr, &up).await);
        assert_eq!(st, 204);

        let got = timeout(Duration::from_secs(3), dc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"INPROC-FINAL");

        shutdown.cancel();
        dc_task.abort();
    }

    #[tokio::test]
    async fn test_tg_web_update_profiles_revokes_session_on_backend_addr_change() {
        let secret_bytes = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let addr_a: SocketAddr = "127.0.0.1:2398".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:2399".parse().unwrap();
        let make_profile = |backend_addr: SocketAddr| TgWebProfile {
            name: "main".to_string(),
            user_id: Some("alice".to_string()),
            secret: secret_bytes.clone(),
            carrier_mode: CarrierMode::Https,
            backend: TgWebBackend::Tcp(backend_addr),
            carrier_batch_bytes: 0,
        };
        let cfg = TgWebConfig {
            public_hostname: "swap.example.com".to_string(),
            base_path: String::new(),
            token_signer: TokenSigner::random().unwrap(),
            cover: PublicCoverMode::NotFound,
            limits: TgWebLimits::default(),
            timeouts: TgWebTimeouts::default(),
            profiles: vec![make_profile(addr_a)],
            self_hop_label: "swap-test".to_string(),
            trusted_proxies: default_trusted_proxies(),
            trust_cf_connecting_ip: false,
        };
        let srv = TgWebProxyServer::new(cfg, None).unwrap();
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        let cap = derive_capability_b64(&secret_bytes, "swap.example.com", "").unwrap();
        let br = raw_http(
            addr,
            format!("GET /?bridge={cap} HTTP/1.1\r\nHost: swap.example.com\r\n\r\n").as_bytes(),
        )
        .await;
        let (_, _, b_body) = parse_http_resp(&br);
        let b_str = String::from_utf8(b_body).unwrap();
        let pos = b_str.find("bootstrap=\"").unwrap() + "bootstrap=\"".len();
        let boot_tok = &b_str[pos..pos + 43];
        let hello = Frame::hello().encode();
        let mut creq = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: swap.example.com\r\nAuthorization: Bearer {boot_tok}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        creq.extend_from_slice(&hello);
        let (st, chdrs, _) = parse_http_resp(&raw_http(addr, &creq).await);
        assert_eq!(st, 200);
        let sess_tok = chdrs.get("x-session-token").unwrap().clone();

        // Changing backend_addr via prepare_profiles + apply_prepared_profiles must revoke
        // the active session immediately so new streams never dial the stale backend.
        let prepared = srv.prepare_profiles(&[make_profile(addr_b)]).unwrap();
        srv.apply_prepared_profiles(prepared);
        assert_eq!(
            srv.metrics().sessions_live.load(Ordering::Relaxed),
            0,
            "active session must be closed immediately after backend_addr hot-reload"
        );

        let down_req = format!(
            "POST /api/v1/down HTTP/1.1\r\nHost: swap.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Down-Cursor: 0\r\nContent-Length: 0\r\n\r\n"
        );
        let (st2, _, _) = parse_http_resp(&raw_http(addr, down_req.as_bytes()).await);
        assert_eq!(
            st2, 404,
            "revoked session must receive cover NotFound (404) response"
        );

        shutdown.cancel();
    }

    #[tokio::test]
    async fn test_tgweb_ping_and_rejected_open_respect_downlink_pending_budget() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let _bg = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = backend.accept().await {
                held.push(s);
            }
        });

        let secret_bytes = hex::decode("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a").unwrap();
        let limits = TgWebLimits {
            max_streams_per_session: 1,
            max_pending_per_session: 700, // fits ~2 frames (265B each), rejects 3rd!
            max_pending_global: 4096,
            ..TgWebLimits::default()
        };

        let cfg = TgWebConfig {
            public_hostname: "budget.example.com".to_string(),
            base_path: String::new(),
            token_signer: TokenSigner::random().unwrap(),
            cover: PublicCoverMode::NotFound,
            limits,
            timeouts: TgWebTimeouts::default(),
            profiles: vec![TgWebProfile {
                name: "main".to_string(),
                user_id: Some("u1".to_string()),
                secret: secret_bytes.clone(),
                carrier_mode: CarrierMode::Https,
                backend: TgWebBackend::Tcp(backend_addr),
                carrier_batch_bytes: 0,
            }],
            self_hop_label: "budget-test".to_string(),
            trusted_proxies: default_trusted_proxies(),
            trust_cf_connecting_ip: false,
        };

        let srv = TgWebProxyServer::new(cfg, None).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let sd_c = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, sd_c).await;
        });

        let cap = derive_capability_b64(&secret_bytes, "budget.example.com", "").unwrap();
        let br = raw_http(
            addr,
            format!("GET /?bridge={cap} HTTP/1.1\r\nHost: budget.example.com\r\n\r\n").as_bytes(),
        )
        .await;
        let (_, _, b_body) = parse_http_resp(&br);
        let b_str = String::from_utf8(b_body).unwrap();
        let pos = b_str.find("bootstrap=\"").unwrap() + "bootstrap=\"".len();
        let boot_tok = &b_str[pos..pos + 43];

        let hello = Frame::hello().encode();
        let mut creq = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: budget.example.com\r\nAuthorization: Bearer {boot_tok}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            hello.len()
        )
        .into_bytes();
        creq.extend_from_slice(&hello);
        let (st, chdrs, _) = parse_http_resp(&raw_http(addr, &creq).await);
        assert_eq!(st, 200);
        let sess_tok = chdrs.get("x-session-token").unwrap().clone();

        // Batch of 4 Ping frames exceeds 700-byte per-session pending budget -> must return 503.
        let mut ping_batch = Vec::new();
        for i in 0..4u8 {
            ping_batch.extend_from_slice(
                &Frame {
                    kind: FrameType::Ping,
                    stream_id: 0,
                    payload: vec![i; 32],
                }
                .encode(),
            );
        }
        let mut up_req = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: budget.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            ping_batch.len()
        )
        .into_bytes();
        up_req.extend_from_slice(&ping_batch);
        let (st_ping, _, _) = parse_http_resp(&raw_http(addr, &up_req).await);
        assert_eq!(st_ping, 503, "Ping flood must hit downlink pending budget");
        assert_eq!(
            srv.metrics().pending_bytes.load(Ordering::Acquire),
            0,
            "rejected batch must not enqueue partial Pong frames"
        );

        // Batch with 1 valid Open + 4 rejected Opens (max_streams_per_session=1) -> 4 Close frames
        // exceed 700-byte budget -> must return 503 without mutating streams or queueing Close frames.
        let mut open_batch = Vec::new();
        for sid in 1..=5u32 {
            open_batch.extend_from_slice(&Frame::open(sid).encode());
        }
        let mut up_open = format!(
            "POST /api/v1/up HTTP/1.1\r\nHost: budget.example.com\r\nAuthorization: Bearer {sess_tok}\r\nX-Up-Seq: 1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            open_batch.len()
        )
        .into_bytes();
        up_open.extend_from_slice(&open_batch);
        let (st_open, _, _) = parse_http_resp(&raw_http(addr, &up_open).await);
        assert_eq!(
            st_open, 503,
            "rejected-Open Close flood must hit downlink pending budget"
        );
        assert_eq!(srv.metrics().streams_live.load(Ordering::Acquire), 0);
        assert_eq!(srv.metrics().pending_bytes.load(Ordering::Acquire), 0);

        shutdown.cancel();
    }
}
