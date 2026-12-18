import {test} from 'node:test';
import assert from 'node:assert/strict';
import {accountActiveLabels,accountFamilies,accountQuotaColumns,quotaWindow,quotaLevel,relativeReset} from '../ui/src/lib/accounts.js';
test('account quota labels never invent missing windows and level boundaries match demo',()=>{
 assert.equal(quotaWindow('Gemini Models · Five Hour Limit Remaining · gemini-5h · 5h'),'5h');
 assert.equal(quotaWindow('Gemini 4 Argon Weekly Limit · weekly'),'Week');
 assert.equal(quotaWindow('Custom window'),'Custom window');
 assert.equal(quotaLevel(.5),'high');assert.equal(quotaLevel(.2),'medium');assert.equal(quotaLevel(.19),'low');assert.equal(quotaLevel(undefined),'unknown');assert.equal(quotaLevel(NaN),'unknown');
});
test('account resets are relative and honest about absent data',()=>{
 assert.equal(relativeReset(0,100),'Unknown reset');assert.equal(relativeReset(100,100),'Reset due');
 assert.equal(relativeReset(60000,0),'in 1m');assert.equal(relativeReset(3600000,0),'in 1h');assert.equal(relativeReset(86400000,0),'in 1d');
});

test('account quota columns omit Argon without removing its family metadata or leaking into details',()=>{
 assert.deepEqual(accountQuotaColumns,[['gemini','Gemini'],['claude','Claude & GPT']]);
 assert.ok(accountFamilies.some(([family])=>family==='argon'));
 const buckets=[{family:'gemini',label:'Gemini · 5h'},{family:'argon',label:'Argon · weekly'},{family:'experimental',label:'Experimental · 5h'}];
 const extra=buckets.filter(b=>!accountFamilies.some(([f])=>f===b.family));
 assert.deepEqual(extra,[{family:'experimental',label:'Experimental · 5h'}]);
});

test('account active labels map Argon to Gemini only on shared Gemini pool accounts and preserve unknown',()=>{
 assert.deepEqual(accountActiveLabels({argon:'u1'},{id:'u1',shared:true}),['Gemini']);
 assert.deepEqual(accountActiveLabels({gemini:'u1',argon:'u1'},{id:'u1',shared:true}),['Gemini']);
 assert.deepEqual(accountActiveLabels({argon:'u1',claude:'u1'},{id:'u1',shared:true}),['Gemini','Claude & GPT']);
 assert.deepEqual(accountActiveLabels({argon:'u1',unknown:'u1'},{id:'u1',shared:true}),['Gemini','unknown']);
 assert.deepEqual(accountActiveLabels({unknown:'u1'},{id:'u1',shared:true}),['unknown']);
 assert.deepEqual(accountActiveLabels({argon:'p1'},{id:'p1',shared:false}),['Argon']);
 assert.deepEqual(accountActiveLabels({argon:'p1',unknown:'p1'},{id:'p1',shared:false}),['Argon','unknown']);
});
