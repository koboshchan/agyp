import type {IncomingMessage} from 'node:http';
import {isIP} from 'node:net';
import proxyaddr from 'proxy-addr';

// Only the immediate, explicitly trusted peer may supply a client address.
// Prefer nginx's overwritten X-Real-IP; for append-only XFF use the rightmost
// address, never a client-controlled leftmost entry.
export function clientAddress(trustedProxies: string[] = []) {
 const trust=trustedProxies.length?proxyaddr.compile(trustedProxies):()=>false;
 const normalize=(ip:string)=>ip.toLowerCase().startsWith('::ffff:')&&isIP(ip.slice(7))===4?ip.slice(7):ip.toLowerCase();
 return (req:IncomingMessage):string=>{
  const peer=req.socket.remoteAddress;
  if(!peer)return 'unknown';
  if(!isIP(peer)||!trust(peer,0))return normalize(peer);
  const real=req.headers['x-real-ip'],forwarded=req.headers['x-forwarded-for'];
  const candidate=typeof real==='string'?real.trim():typeof forwarded==='string'?forwarded.split(',').at(-1)?.trim():undefined;
  return candidate&&isIP(candidate)?normalize(candidate):normalize(peer);
 };
}
