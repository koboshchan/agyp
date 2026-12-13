import {test} from 'node:test';
import assert from 'node:assert/strict';
import type {IncomingMessage} from 'node:http';
import {clientAddress} from '../server/client-ip.js';
const req=(peer:string,headers:Record<string,string|string[]>={})=>({socket:{remoteAddress:peer},headers}) as IncomingMessage;
test('forwarded addresses require configured immediate TCP proxy',()=>{
 const address=clientAddress(['192.168.0.19/32','2001:db8::19/128']);
 assert.equal(address(req('192.168.0.19',{'x-real-ip':'203.0.113.1'})),'203.0.113.1');
 assert.equal(address(req('::ffff:192.168.0.19',{'x-real-ip':'203.0.113.2'})),'203.0.113.2');
 assert.equal(address(req('2001:db8::19',{'x-real-ip':'2001:DB8::2'})),'2001:db8::2');
 for(const peer of ['192.168.0.20','203.0.113.3','2001:db8::20'])assert.equal(address(req(peer,{'x-real-ip':'1.2.3.4','x-forwarded-for':'5.6.7.8'})),peer);
 assert.equal(clientAddress()(req('192.168.0.19',{'x-real-ip':'1.2.3.4'})),'192.168.0.19');
});
test('single overwritten real IP wins, append-only XFF uses nearest client',()=>{
 const address=clientAddress(['192.168.0.19']);
 assert.equal(address(req('192.168.0.19',{'x-real-ip':'203.0.113.1','x-forwarded-for':'1.2.3.4, 203.0.113.2'})),'203.0.113.1');
 assert.equal(address(req('192.168.0.19',{'x-forwarded-for':'spoof, 203.0.113.2'})),'203.0.113.2');
 for(const v of ['','bad','1.2.3.4, 5.6.7.8','1.2.3.4:123','[::1]'])assert.equal(address(req('192.168.0.19',{'x-real-ip':v})),'192.168.0.19');
 assert.equal(address(req('192.168.0.19',{'x-real-ip':['1.2.3.4','2.3.4.5']})),'192.168.0.19');
 assert.equal(address(req('192.168.0.19',{'x-forwarded-for':'1.2.3.4, bad'})),'192.168.0.19');
 assert.equal(address(req('192.168.0.19',{'x-real-ip':'::ffff:203.0.113.1'})),'203.0.113.1');
});
