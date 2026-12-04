'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadFirewallScope, sample } = require('./helper');

const FS = loadFirewallScope();
const leaky = () => FS.parse(sample('iptables-leaky.txt'));

test('trace accepts SSH when an explicit ssh ACCEPT rule matches', () => {
  const r = FS.trace(leaky(), { direction: 'input', protocol: 'tcp', dport: 22, source: '203.0.113.5' });
  assert.equal(r.error, null);
  assert.equal(r.verdict, 'ACCEPT');
  assert.ok(r.finalRule, 'a concrete matching rule should be reported');
});

test('an ACCEPT-policy INPUT chain accepts even an unmatched port (the leak)', () => {
  const r = FS.trace(leaky(), { direction: 'input', protocol: 'tcp', dport: 9999, source: '203.0.113.5' });
  assert.equal(r.verdict, 'ACCEPT');
});

test('trace reports an error for an invalid direction', () => {
  const r = FS.trace(leaky(), { direction: 'sideways' });
  assert.ok(r.error);
  assert.match(r.error, /direction/i);
});

test('trace reports an error against an unparsed ruleset', () => {
  const r = FS.trace(FS.parse('garbage'), { direction: 'input' });
  assert.ok(r.error);
});

test('trace records a skip (not a guess) for matches it does not model', () => {
  const rs = [
    '*filter',
    ':INPUT DROP [0:0]',
    '-A INPUT -p tcp --dport 22 -m limit --limit 3/min -j ACCEPT',
    '-A INPUT -p tcp --dport 80 -j ACCEPT',
    'COMMIT',
  ].join('\n');
  const r = FS.trace(FS.parse(rs), { direction: 'input', protocol: 'tcp', dport: 22, source: '1.2.3.4' });

  const skip = r.steps.find((s) => s.type === 'skip');
  assert.ok(skip, 'the -m limit rule is skipped rather than guessed at');
  assert.match(skip.reason, /does not model/i);
  // The skipped ACCEPT no longer fires, so the packet falls through to DROP.
  assert.equal(r.verdict, 'DROP');
});

// v1.64: firewalld's table is `inet firewalld` — main found "no filter table".
// Measured on firewalld 2.4.1 (zone public): ssh (22) connected, 3306 was
// refused by `reject with icmpx admin-prohibited`; with --add-port=3306/tcp,
// it connected.
const probe = (dport) => ({ direction: 'input', protocol: 'tcp', source: '1.2.3.4', destination: '10.0.0.1', dport, state: 'NEW' });
const at = (r) => `${r.verdict}@${r.finalRule && r.finalRule.chain}#${r.finalRule && r.finalRule.ruleIdx}`;

test('trace follows a firewalld dump through its zone jumps, as the host did', () => {
  const fw = sample('nft-firewalld.txt');
  assert.equal(at(FS.trace(FS.parse(fw), probe(22))), 'ACCEPT@filter_IN_public_allow#0');
  assert.equal(at(FS.trace(FS.parse(fw), probe(3306))), 'ACCEPT@filter_IN_public_allow#3');
  const noMysql = fw.split('\n').filter((l) => !/tcp dport 3306 accept/.test(l)).join('\n');
  assert.equal(at(FS.trace(FS.parse(noMysql), probe(3306))), 'REJECT@filter_INPUT_POLICIES#2');
});

test('trace: a condition the simulator does not read is a skip, not a match', () => {
  const nft = (...rules) => FS.parse(['table inet filter {', '  chain input {', '    type filter hook input priority filter; policy drop;',
    ...rules.map((x) => `    ${x}`), '  }', '}'].join('\n'));
  // an ICMP-only drop used to take the TCP probe too
  assert.equal(FS.trace(nft('icmp type != echo-request drop', 'tcp dport 22 accept'), probe(22)).verdict, 'ACCEPT');
  // `ct status dnat accept` used to accept every probe
  assert.equal(FS.trace(nft('ct status dnat accept'), probe(3306)).verdict, 'DROP');
  assert.equal(FS.trace(nft('ct state { established, related } accept'), probe(3306)).verdict, 'DROP');
});

test('trace: in a firewalld-style table the nat walk uses the type nat chain, not the mangle one before it', () => {
  const rs = FS.parse([
    'table ip fw {',
    '  chain mangle_PREROUTING {',
    '    type filter hook prerouting priority mangle; policy accept;',
    '  }',
    '  chain nat_PREROUTING {',
    '    type nat hook prerouting priority dstnat; policy accept;',
    '    tcp dport 2222 dnat to 10.0.0.5:22',
    '  }',
    '  chain filter_FORWARD {',
    '    type filter hook forward priority filter; policy drop;',
    '    ip daddr 10.0.0.5 tcp dport 22 accept',
    '  }',
    '}',
  ].join('\n'));
  const r = FS.trace(rs, { direction: 'forward', protocol: 'tcp', source: '203.0.113.9', dport: 2222, state: 'NEW' });
  assert.equal(r.verdict, 'ACCEPT');
  const dnat = r.steps.find((s) => s.type === 'dnat');
  assert.ok(dnat);
  assert.equal(dnat.after.dport, 22);
});
