// FirewallScope linter — detects common firewall smells on the parsed IR.
// Each finding carries a severity (error / warning / info), a smell id, the
// chain it points at, and (when applicable) the rule index inside that chain.
// All detectors are pure functions over the parser output; the linter never
// reads raw text, only the structured tokens parsed earlier.
(function () {
  'use strict';

  // Ports that should almost never be reachable from the whole internet:
  // remote-access shells, databases, and unauthenticated data/admin services.
  // Accepting any of these from 0.0.0.0/0 is flagged as an error.
  const ADMIN_PORTS = {
    21:    'ftp',
    22:    'ssh',
    23:    'telnet',
    445:   'smb',
    1433:  'mssql',
    2375:  'docker-api',   // Docker daemon without TLS — remote root, trivially
    3306:  'mysql',
    3389:  'rdp',
    5432:  'postgres',
    5900:  'vnc',
    6379:  'redis',
    9200:  'elasticsearch',
    11211: 'memcached',
    27017: 'mongodb'
  };

  function lint(result) {
    const findings = [];
    if (!result || !result.tables || result.error) {
      return { findings: [], counts: zeroCounts(), byKey: {} };
    }

    for (const table of result.tables) {
      const isFilterTable = isFilteringTable(table, result.format);
      for (const chain of table.chains) {
        if (isFilterTable && isBuiltInInputChain(chain, result.format)) {
          flagMissingInputDrop(chain, table, findings);
          flagLoopbackNotAllowed(chain, table, findings);
          flagMissingLoopbackSpoofDrop(chain, table, findings, result.format);
          flagMissingEstablishedAccept(chain, table, findings, result.format);
          flagIcmpv6Blocked(chain, table, findings, result.format);
        }
        if (isFilterTable && isBuiltInForwardChain(chain, result.format)) {
          flagForwardNoDefaultDeny(chain, table, findings);
        }
        if (isFilterTable &&
            (isBuiltInInputChain(chain, result.format) || isBuiltInForwardChain(chain, result.format))) {
          flagDropWithoutLog(chain, table, findings, result.format);
          flagMissingInvalidDrop(chain, table, findings, result.format);
          flagIcmpPmtudBlocked(chain, table, findings, result.format);
        }
        const admits = admitsPackets(chain, result.format);
        if (admits) scanChainRules(chain, table, findings);
        if (isFilterTable && admits) {
          detectOverbroadSource(chain, table, findings);
          detectBogonSourceAccept(chain, table, findings);
          detectMacBasedTrust(chain, table, findings, result.format);
          detectAdminPortNoRateLimit(chain, table, findings, result.format);
          detectRateLimitNotPerSource(chain, table, findings, result.format);
          detectRateLimitDropInverted(chain, table, findings, result.format);
          detectRateLimitAcceptInverted(chain, table, findings, result.format);
          detectAllowUnderDefaultAllow(chain, table, findings, result.format);
          detectDenyUnderDefaultDeny(chain, table, findings, result.format);
        }
        detectUnlimitedLog(chain, table, findings, result.format);
        detectLogTcpSequence(chain, table, findings, result.format);
        detectLogWithoutPrefix(chain, table, findings, result.format);
        if (isFilterTable && admits) {
          detectUnlimitedIcmpEcho(chain, table, findings, result.format);
        }
        detectDuplicateRules(chain, table, findings, result.format);
        detectShadowedRules(chain, table, findings, result.format);
        detectRuleAfterPolicyDrop(chain, table, findings);
        detectUnreachableAfterAcceptAll(chain, table, findings);
        if (isFilterTable && admits) {
          detectFallthroughAccept(result, chain, table, result.format, findings);
        }
        if (isNatPreroutingChain(table, chain, result.format)) {
          detectExposedViaDnat(table, chain, findings);
          detectDnatUnscoped(table, chain, findings);
          detectDnatToLoopback(table, chain, findings);
        }
        if (isNatPostroutingChain(table, chain, result.format)) {
          detectMasqueradeAnySource(table, chain, findings);
        }
      }
      detectUnusedChains(table, findings, result.format);
      if (isFilterTable) {
        detectUnrestrictedEgress(table, findings, result.format);
        detectSourcePortTrust(table, findings, result.format);
        detectUdpAmplifierExposed(table, findings, result.format);
      }
    }

    if (result.format === 'nftables') {
      detectIpv6Unfiltered(result, findings);
    }
    detectDnatForwardBlocked(result, findings);
    detectDnatNoHairpin(result, findings);
    detectDockerUserUnfiltered(result, findings);
    detectNotrackDefeatsStateMatch(result, findings);
    detectNotrackOneWay(result, findings);
    detectRecentOneWay(result, findings);
    detectPortMatchWithoutProtocol(result, findings);
    detectRejectTypeMismatch(result, findings);
    detectPortMatchProtocolMismatch(result, findings);
    detectNatStateMatchDead(result, findings);
    detectTcpFlagsNeverMatch(result, findings);
    detectTcpOptionWithoutTcp(result, findings);
    detectIcmpMatchWithoutIcmp(result, findings);
    detectIcmpTypeUnknown(result, findings);
    detectIcmpType255(result, findings);
    detectInterfaceMatchWrongDirection(result, findings);
    detectJumpToUndefinedChain(result, findings);
    detectMultiportTooManyPorts(result, findings);
    detectMultiportOneOption(result, findings);
    detectPortOptionRepeated(result, findings);
    detectPortMatchNeverMatches(result, findings);
    detectLogPrefixTooLong(result, findings);
    detectCommentTooLong(result, findings);
    detectLimitDefaultRate(result, findings);
    detectLimitRateInvalid(result, findings);
    detectLimitBurstInvalid(result, findings);
    detectCidrHostBitsSet(result, findings);
    detectLogLevelUnknown(result, findings);
    detectCtStateUnknown(result, findings);
    detectCtStateNeverMatches(result, findings);
    detectCommentMatchWithoutText(result, findings);
    detectInterfaceNameTooLong(result, findings);
    detectChainNotInTable(result, findings);
    detectTargetNotValidHere(result, findings);
    detectNftNatPlacement(result, findings);
    detectOwnerMatchNotValidHere(result, findings);
    detectStringMatchIncomplete(result, findings);
    detectConntrackHelperEnabled(result, findings);

    return summarize(findings);
  }

  // ── conntrack-helper-enabled ────────────────────────────────────────
  // An application-layer conntrack helper (ALG) widens the firewall on its
  // own, at runtime, from data it reads inside the connection. The FTP
  // helper is the textbook case: it parses the cleartext `PORT`/`PASV`
  // exchange and opens a RELATED pinhole to whatever address:port it saw —
  // so a deny-postured ruleset that accepts RELATED (almost all do) can be
  // steered into opening arbitrary high ports by anyone who can talk to the
  // FTP control channel. The same class covers the SIP, H.323, IRC and TFTP
  // helpers. The mechanism is enabled three ways, all detected here:
  //   iptables raw/CT:  `-j CT --helper ftp`  (assign a helper to a flow)
  //   iptables filter:  `-m helper --helper ftp`  (match on a helped flow)
  //   nft:              `ct helper set "ftp"`
  // Warn, not error: a legacy FTP server sometimes genuinely needs its
  // helper — but it must be scoped to that one server and that one port,
  // and modern deployments should prefer explicit rules or FTPS/SFTP. The
  // finding names the helper so an operator can see whether it's the one
  // service they meant or a blanket enable.
  function detectConntrackHelperEnabled(result, findings) {
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const helper = conntrackHelperName(rule, result.format);
          if (!helper) return;
          findings.push({
            id: 'conntrack-helper-enabled',
            severity: 'warning',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title: `enables the ${helper} conntrack helper (dynamic pinholes from connection data)`,
            details: `The ${helper} application-layer helper widens the firewall at runtime from data it reads inside the connection — the FTP helper's class is famous for it: it parses the cleartext control channel and opens a RELATED pinhole to the address and port it sees there, so any ruleset that accepts RELATED (almost all do) can be steered into opening arbitrary ports by whoever can reach the control channel. Enable a helper only for the one legacy server that needs it, scoped to its address and port; prefer FTPS/SFTP (or protocol-native rules) where you can. If nothing here needs an ALG, drop the \`${result.format === 'nftables' ? 'ct helper set' : rule.action === 'CT' ? '-j CT --helper' : '-m helper'}\` rule entirely.`
          });
        });
      }
    }
  }

  // The helper name if this rule enables/matches a conntrack helper, else
  // null. iptables: the CT target's `--helper X`, or an `-m helper --helper
  // X` match. nft: `ct helper set "X"`. Quotes are stripped; a custom name
  // (ftp-2121) is kept as written so the operator sees their own label.
  function conntrackHelperName(rule, format) {
    if (format === 'nftables') {
      const m = (rule.raw || '').match(/\bct\s+helper\s+set\s+"?([\w.-]+)"?/i);
      return m ? m[1] : null;
    }
    if (rule.action === 'CT') {
      const m = (rule.actionDetail || '').match(/--helper\s+(\S+)/);
      if (m) return m[1].replace(/^"|"$/g, '');
    }
    const mm = (rule.match || '').match(/-m\s+helper\s+--helper\s+(\S+)/);
    return mm ? mm[1].replace(/^"|"$/g, '') : null;
  }

  // ── notrack-defeats-state-match ─────────────────────────────────────
  // The performance tweak that quietly turns off the firewall's memory for
  // one flow. A raw-table NOTRACK (iptables `-j NOTRACK` / `-j CT
  // --notrack`, nft `notrack`) is the standard tuning for high-pps
  // services — busy DNS and NTP boxes skip conntrack to survive — but an
  // untracked packet has conntrack state UNTRACKED: it is neither NEW nor
  // ESTABLISHED, so EVERY --ctstate / --state / `ct state` match in the
  // filter path is blind to it. The classic combination: raw/PREROUTING
  // NOTRACK udp/53 for performance, INPUT deny-postured with the textbook
  // `-p udp --dport 53 --ctstate NEW -j ACCEPT` — and the tuned port is
  // dead, because the accept that looks like it covers the traffic can
  // never match it. The only ctstate that matches is UNTRACKED itself.
  //
  // Fires per NOTRACK rule, and only when the pieces make the trap real:
  //  - the NOTRACK sits in an inbound raw hook (raw/PREROUTING, or an nft
  //    prerouting-hook chain containing `notrack`);
  //  - a family-matching filter INPUT chain is deny-postured — with an
  //    open INPUT the untracked packet gets in regardless;
  //  - at least one ACCEPT covering that traffic is state-qualified, and
  //    NO covering accept is stateless or matches UNTRACKED. A stateless
  //    accept works for untracked packets, so it dissolves the trap; no
  //    covering accept at all means the operator never meant to serve the
  //    port, and that is not this smell's story.
  function detectNotrackDefeatsStateMatch(result, findings) {
    if (result.format === 'ufw') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        if (!isInboundNotrackChain(table, chain, result.format)) continue;
        chain.rules.forEach((rule, idx) => {
          if (!isNotrackRule(rule, result.format)) return;
          const input = findDenyPosturedInput(result, table);
          if (!input) return;
          const blind = coveringStateAccepts(input, rule);
          if (!blind) return;
          const traffic = notrackTrafficDesc(rule);
          const plural = blind.length === 1 ? 'accept' : 'accepts';
          findings.push({
            id: 'notrack-defeats-state-match',
            severity: 'warning',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title: `NOTRACK on ${traffic} makes ${blind.length} state-qualified ${plural} blind to it`,
            details: `An untracked packet has conntrack state UNTRACKED — neither NEW nor ESTABLISHED — so the state-qualified ${plural} covering this traffic (\`${blind[0].raw.trim()}\`) can never match it, and the deny-postured INPUT drops the flow: the port looks served and is dead. The NOTRACK itself is usually right (conntrack costs real CPU per packet on high-rate services like DNS or NTP) — it is the accept that must stop asking conntrack about a flow conntrack never saw: match the untracked state explicitly (\`-m conntrack --ctstate UNTRACKED\`, nft \`ct state untracked\`) or accept the port statelessly (\`-p udp --dport 53 -j ACCEPT\` with no state match). And mind the reply direction: with conntrack out of the loop, a state-filtered OUTPUT needs the same treatment for the responses.`
          });
        });
      }
    }
  }

  function isInboundNotrackChain(table, chain, format) {
    if (format === 'nftables') return chain.hook === 'prerouting';
    return /^raw$/i.test(table.name) && /^PREROUTING$/i.test(chain.name);
  }

  function isNotrackRule(rule, format) {
    if (format === 'nftables') return /\bnotrack\b/i.test(rule.raw || '');
    if (rule.action === 'NOTRACK') return true;
    return rule.action === 'CT' && /--notrack\b/.test(rule.actionDetail || '');
  }

  function findDenyPosturedInput(result, rawTable) {
    for (const table of result.tables) {
      if (!isFilteringTable(table, result.format)) continue;
      if (!familiesOverlap(rawTable.family, table.family)) continue;
      for (const chain of table.chains) {
        if (!isBuiltInInputChain(chain, result.format)) continue;
        if (isDropPolicy(chain.policy) || isRejectPolicy(chain.policy) ||
            hasFinalCatchAllDrop(chain)) {
          return chain;
        }
      }
    }
    return null;
  }

  // nft's inet family sees both v4 and v6, so it overlaps everything;
  // iptables/ip6tables tables carry no family — the format splits them.
  function familiesOverlap(a, b) {
    if (!a || !b) return true;
    if (a === b) return true;
    return a === 'inet' || b === 'inet';
  }

  // The accepts in INPUT that cover the notracked traffic, when ALL of
  // them are state-qualified (the trap). A single covering accept that is
  // stateless or matches UNTRACKED returns null — it serves the flow.
  // Loopback accepts are excluded up front: `-i lo -j ACCEPT` is stateless
  // and portless, but it serves exactly nothing that arrives on a wire —
  // every real ruleset has one, and it must not dissolve the trap (the
  // sample caught precisely this before the exclusion existed).
  function coveringStateAccepts(chain, notrack) {
    const nProto = normalizeProto((notrack.tokens && notrack.tokens.protocol) || '');
    const nDport = (notrack.tokens && notrack.tokens.dport) || null;
    const blind = [];
    for (const rule of chain.rules) {
      if (!isAcceptAction(rule)) continue;
      if (isLoopbackRule(rule)) continue;
      const rProto = normalizeProto((rule.tokens && rule.tokens.protocol) || '');
      if (nProto && rProto && nProto !== rProto) continue;
      const rDport = (rule.tokens && rule.tokens.dport) || null;
      if (nDport && rDport && !dportCoversNotrack(rDport, nDport)) continue;
      const st = ruleStateSpec(rule);
      if (!st) return null;
      if (/untracked/i.test(st)) return null;
      blind.push(rule);
    }
    return blind.length ? blind : null;
  }

  function ruleStateSpec(rule) {
    const m = rule.match || '';
    const ct = m.match(/--ctstate\s+(\S+)/) || m.match(/--state\s+(\S+)/) ||
               m.match(/\bct\s+state\s+(\{[^}]*\}|[\w,]+)/i);
    return ct ? ct[1] : null;
  }

  // Conservative coverage: a numeric notracked port is checked against the
  // accept's dport expression; anything we can't model counts as NOT
  // covered, so an unreadable match never produces a false alarm.
  function dportCoversNotrack(acceptDport, notrackDport) {
    const n = String(notrackDport).trim();
    if (String(acceptDport).trim() === n) return true;
    if (/^\d+$/.test(n)) return portInDport(+n, String(acceptDport));
    return false;
  }

  function notrackTrafficDesc(rule) {
    const p = normalizeProto((rule.tokens && rule.tokens.protocol) || '');
    const d = (rule.tokens && rule.tokens.dport) || null;
    if (p && d) return `${p}/${d}`;
    if (p) return `all ${p}`;
    return 'all inbound traffic';
  }

  // ── notrack-one-way ─────────────────────────────────────────────────
  // A conntrack exemption is a PAIR, because a flow has two directions and
  // NOTRACK only ever matches packets crossing the hook it sits in. The
  // canonical high-pps recipe is raw/PREROUTING `udp dport 53 notrack`
  // PLUS raw/OUTPUT `udp sport 53 notrack`: skip tracking for the queries
  // coming in AND for the replies going out. Write only one half and the
  // other direction is still tracked — every reply is a locally-generated
  // packet conntrack has never seen, so it opens a FRESH entry with the
  // reply as the "original" direction: the conntrack table still fills at
  // line rate (exactly what the NOTRACK was deployed to prevent), and any
  // state-qualified rule on that path judges the replies as NEW forever
  // (an ESTABLISHED accept never matches them).
  //
  // Conservative on purpose: only port-qualified NOTRACK rules are judged
  // (a protocol we can read plus a dport or sport) — a bare `notrack` or an
  // unmodelable match stays silent. The mirror is matched by protocol with
  // dport<->sport swapped; a broader mirror (same protocol, no ports) also
  // satisfies it. ufw is exempt by construction (no raw-table syntax).
  function detectNotrackOneWay(result, findings) {
    if (result.format === 'ufw') return;
    const sides = collectNotrackRules(result);
    for (const entry of sides.inbound) {
      judgeNotrackMirror(entry, sides.outbound, 'inbound', findings);
    }
    for (const entry of sides.outbound) {
      judgeNotrackMirror(entry, sides.inbound, 'outbound', findings);
    }
  }

  function collectNotrackRules(result) {
    const inbound = [];
    const outbound = [];
    for (const table of result.tables) {
      for (const chain of table.chains) {
        const dirIn = isInboundNotrackChain(table, chain, result.format);
        const dirOut = isOutboundNotrackChain(table, chain, result.format);
        if (!dirIn && !dirOut) continue;
        chain.rules.forEach((rule, idx) => {
          if (!isNotrackRule(rule, result.format)) return;
          const entry = { table, chain, rule, idx };
          (dirIn ? inbound : outbound).push(entry);
        });
      }
    }
    return { inbound, outbound };
  }

  function isOutboundNotrackChain(table, chain, format) {
    if (format === 'nftables') return chain.hook === 'output';
    return /^raw$/i.test(table.name) && /^OUTPUT$/i.test(chain.name);
  }

  function judgeNotrackMirror(entry, opposite, direction, findings) {
    const t = entry.rule.tokens || {};
    const proto = normalizeProto(t.protocol || '');
    const dport = t.dport ? String(t.dport).trim() : null;
    const sport = t.sport ? String(t.sport).trim() : null;
    // Only judge what we can fully read: protocol plus at least one port.
    if (!proto || (!dport && !sport)) return;
    const mirrored = opposite.some((cand) => {
      const c = cand.rule.tokens || {};
      const cProto = normalizeProto(c.protocol || '');
      if (!cProto) return true; // a bare notrack covers everything
      if (cProto !== proto) return false;
      const cDport = c.dport ? String(c.dport).trim() : null;
      const cSport = c.sport ? String(c.sport).trim() : null;
      if (!cDport && !cSport) return true; // proto-wide mirror covers it
      if (dport && cSport !== dport) return false;
      if (sport && cDport !== sport) return false;
      return true;
    });
    if (mirrored) return;
    const traffic = dport ? `${proto}/${dport}` : `${proto} sport ${sport}`;
    const here = direction === 'inbound' ? 'inbound' : 'outbound';
    const missing = direction === 'inbound' ? 'outbound (raw/OUTPUT)' : 'inbound (raw/PREROUTING)';
    const mirrorSpec = direction === 'inbound'
      ? `${proto} sport ${dport || sport}`
      : `${proto} dport ${sport || dport}`;
    findings.push({
      id: 'notrack-one-way',
      severity: 'warning',
      table: entry.table.name,
      tableFamily: entry.table.family || null,
      chain: entry.chain.name,
      ruleIdx: entry.idx,
      title: `NOTRACK on ${traffic} covers only the ${here} direction — the ${direction === 'inbound' ? 'replies' : 'responses coming back'} are still tracked`,
      details: `NOTRACK only matches packets crossing the hook it sits in, and a flow has two directions. With just this ${here} half, every packet of the other direction opens a FRESH conntrack entry (conntrack never saw the flow, so the ${direction === 'inbound' ? 'reply' : 'response'} becomes the "original" direction of a new one): the conntrack table still fills at line rate — exactly what this exemption was deployed to prevent — and any state-qualified rule on that path judges those packets as NEW forever, never ESTABLISHED. Add the missing ${missing} half: a \`${mirrorSpec}\` NOTRACK, the second line of the canonical recipe.`
    });
  }

  // ── recent-one-way ──────────────────────────────────────────────────
  // `-m recent` is a two-line recipe, and each half is useless alone. The
  // canonical ssh brute-force limiter:
  //   -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --set
  //   -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 4 -j DROP
  // The first line WRITES the per-source kernel list (--set, matches
  // unconditionally — pure bookkeeping); the second READS it (--update /
  // --rcheck / --remove) and is where the protection actually happens. Copy
  // only the writer and the list fills forever while nothing consults it —
  // the port keeps accepting at full line speed while the ruleset reads like
  // it throttles. Copy only the reader and it consults a list nothing ever
  // fills — the plain check is constant-false (the DROP that looks like
  // brute-force protection can never match), and a NEGATED check
  // (`! --rcheck`) is constant-TRUE, silently unconditional. Both halves
  // load without a word. Same state-written-that-nothing-reads family as
  // notrack-one-way. Lists are keyed kernel-wide by --name (default
  // "DEFAULT"), so pairing is judged across every table and chain in the
  // paste. iptables/ip6tables only: nft's equivalent (a dynamic set / meter)
  // declares the state and its use in one statement and cannot be split, and
  // ufw's `limit` verb compiles both halves itself.
  function detectRecentOneWay(result, findings) {
    if (result.format !== 'iptables' && result.format !== 'ip6tables') return;
    const byName = new Map(); // list name -> { writers: [entry], readers: [entry] }
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const raw = String(rule.raw || '');
          if (!/-m\s+recent\b/.test(raw)) return;
          const nameM = raw.match(/--name\s+(\S+)/);
          const name = nameM ? nameM[1] : 'DEFAULT';
          const group = byName.get(name) || { writers: [], readers: [] };
          const opM = raw.match(/--(rcheck|update|remove)\b/);
          if (/--set\b/.test(raw)) group.writers.push({ table, chain, rule, idx });
          if (opM) {
            group.readers.push({
              table, chain, rule, idx,
              op: opM[1],
              negated: new RegExp(`!\\s+--${opM[1]}\\b`).test(raw),
            });
          }
          byName.set(name, group);
        });
      }
    }
    for (const [name, { writers, readers }] of byName) {
      if (writers.length && !readers.length) {
        for (const w of writers) {
          findings.push({
            id: 'recent-one-way',
            severity: 'warning',
            table: w.table.name,
            tableFamily: w.table.family || null,
            chain: w.chain.name,
            ruleIdx: w.idx,
            title: `-m recent --set fills list "${name}" that nothing ever consults — the limiter it was meant to feed never fires`,
            details: `\`--set\` is the bookkeeping half of the \`-m recent\` recipe: it records the source address in kernel list \`${name}\` (/proc/net/xt_recent/${name}) and matches unconditionally — the protection lives in a second rule that READS the list and acts on it, and no rule in this paste does (\`--update\`, \`--rcheck\` or \`--remove\` on the same \`--name\`). The list fills forever while the traffic it was deployed to throttle keeps arriving at full speed; nothing errors, and the ruleset reads like it limits. Add the reader half, above the ACCEPT: \`-m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 4 --name ${name} -j DROP\` with the same protocol/port match as this rule.`
          });
        }
      } else if (readers.length && !writers.length) {
        for (const r of readers) {
          findings.push({
            id: 'recent-one-way',
            severity: 'warning',
            table: r.table.name,
            tableFamily: r.table.family || null,
            chain: r.chain.name,
            ruleIdx: r.idx,
            title: `-m recent --${r.op} consults list "${name}" that nothing ever fills — ${r.negated ? 'the negated check matches every packet' : 'this rule can never match'}`,
            details: `\`--${r.op}\` reads kernel list \`${name}\`, but no rule in this paste ever writes to it (\`--set\` on the same \`--name\`). A check against a list that stays empty is a constant: ${r.negated ? 'this NEGATED check is constant-TRUE — the match is decoration and the rule fires for every packet, whatever the intent was' : 'constant-false — this rule never matches, and the verdict it carries (the brute-force DROP, the port-knock ACCEPT) is silently inert; every attempt sails past it'}. Add the writer half on the same traffic: \`-m conntrack --ctstate NEW -m recent --set --name ${name}\` (a rule with no \`-j\` is valid — it only does the bookkeeping).`
          });
        }
      }
    }
  }

  // ── port-match-without-protocol ─────────────────────────────────────
  // `--dport` / `--sport` (and multiport `--dports` / `--sports`) are
  // options of the tcp/udp match extensions — they don't exist until a
  // protocol pulls that extension in. Write a port match with NO `-p` and
  // the rule doesn't just misbehave, it FAILS TO PARSE, and because
  // iptables-restore is atomic the WHOLE ruleset is refused: on boot the
  // firewall never comes up (open or shut depending on the kernel's default
  // policy — neither is what the file describes). Measured with
  // `iptables-restore --test` (no root needed, v1.8.11):
  //   -A INPUT --dport 22 -j ACCEPT      -> unknown option "--dport"
  //   -A INPUT -m tcp --dport 22 ...      -> TCP match requires '-p tcp'
  //   -A INPUT -m multiport --dports ...  -> multiport needs `-p tcp', ...
  //   -A INPUT --sport 53 -j ACCEPT       -> unknown option "--sport"
  // and each aborts the load at that line. Conservative on purpose: it fires
  // ONLY when a port match is present and there is NO `-p` at all — the
  // unambiguous, measured case. A protocol that is present but wrong for
  // ports (`-p icmp --dport`) also fails, but judging every protocol name
  // risks a false positive that cries "won't load" over a rule that will,
  // so a present `-p` stays silent. An iptables-save DUMP always writes
  // `-p tcp -m tcp --dport`, so this only ever catches HAND-WRITTEN rules —
  // exactly its audience. iptables/ip6tables only: nft and ufw have their
  // own grammar where ports and protocol are expressed together.
  function detectPortMatchWithoutProtocol(result, findings) {
    if (result.format !== 'iptables' && result.format !== 'ip6tables') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const t = rule.tokens || {};
          if (t.protocol) return; // a protocol is present — stay silent (conservative)
          const raw = String(rule.raw || '');
          const portOpt =
            (t.dport && '--dport') ||
            (t.sport && '--sport') ||
            (/--dports\s/.test(raw) && '--dports') ||
            (/--sports\s/.test(raw) && '--sports') ||
            null;
          if (!portOpt) return;
          findings.push({
            id: 'port-match-without-protocol',
            severity: 'error',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title: `\`${portOpt}\` with no \`-p tcp\`/\`-p udp\` — this rule will not load, and takes the whole ruleset down with it`,
            details: `\`${portOpt}\` is an option of the tcp/udp match extension, which only exists once a protocol pulls it in — with no \`-p\`, iptables refuses the rule (\`unknown option "${portOpt}"\`, or \`TCP match requires '-p tcp'\` under an explicit \`-m tcp\`; measured). And iptables-restore is ATOMIC: this one bad line makes the ENTIRE ruleset fail to load, so on boot the firewall never comes up — the box is left on the kernel's default policy, not the one in this file. Add the protocol the port belongs to: \`-p tcp ${portOpt} <port>\` (or \`-p udp\`). Only hand-written rules hit this; \`iptables-save\` always emits the \`-p tcp\` itself.`
          });
        });
      }
    }
  }

  // ── reject-type-mismatch ────────────────────────────────────────────
  // REJECT's `--reject-with` names the packet sent back, and it has to fit
  // the rule it rides on — twice over. (1) `tcp-reset` is a TCP RST: the
  // kernel refuses to install it on a rule that isn't pinned to `-p tcp`
  // (no `-p`, another protocol, or `! -p tcp`). And this one is a trap the
  // dry run cannot see: `iptables-restore --test` says nothing (the check
  // lives in the kernel's target verification, not in the parser) and the
  // REAL commit fails — measured in a NET_ADMIN container, both backends:
  //   -A INPUT -j REJECT --reject-with tcp-reset            -> COMMIT fails
  //   -A INPUT -p udp --dport 53 -j REJECT --reject-with tcp-reset -> fails
  //   -A INPUT ! -p tcp -j REJECT --reject-with tcp-reset   -> fails
  //   -A INPUT -p tcp / -p 6 ... --reject-with tcp-reset    -> loads
  // and, restore being atomic, a good `-p tcp --dport 22 -j ACCEPT` above
  // the bad line went down with it. The catch-all "reject everything else
  // with a reset" at the bottom of a hand-written INPUT chain is exactly
  // this mistake, and it means the firewall never comes up at boot.
  // (2) The ICMP reject types are per family: iptables knows the `icmp-*`
  // names, ip6tables the `icmp6-*` ones (plus short aliases) — cross them
  // and the PARSER refuses (`unknown reject type "icmp6-port-unreachable"`
  // under iptables, `unknown reject type "icmp-port-unreachable"` under
  // ip6tables; measured, rc 2), so a typo'd name fails the same way.
  // nft has the same two edges with its own grammar, measured with `nft -c`:
  // `udp dport 53 reject with tcp reset` / `ip protocol udp reject with tcp
  // reset` -> "you cannot use tcp reset with this protocol"; `reject with
  // icmpv6 type …` inside `table ip` (or `icmp type` inside `table ip6`)
  // -> "conflicting protocols specified: ip vs ip6"; and nft -f is atomic
  // too. Two nft forms are FINE and stay silent: a bare `reject with tcp
  // reset` with no transport match (nft adds the `meta l4proto tcp`
  // dependency itself — the rule simply only ever sees TCP), and `icmp type`
  // / `icmpv6 type` inside `table inet` (accepted; `icmpx` is the
  // family-neutral spelling). Reject types nobody named (a bare `-j REJECT`)
  // default to port-unreachable and are always valid.
  const REJECT_TYPES_V4 = new Set([
    'icmp-net-unreachable', 'icmp-host-unreachable', 'icmp-port-unreachable',
    'icmp-proto-unreachable', 'icmp-net-prohibited', 'icmp-host-prohibited',
    'icmp-admin-prohibited', 'tcp-reset', 'tcp-rst'
  ]);
  const REJECT_TYPES_V6 = new Set([
    'icmp6-no-route', 'no-route', 'icmp6-adm-prohibited', 'adm-prohibited',
    'icmp6-addr-unreachable', 'addr-unreach', 'icmp6-port-unreachable',
    'port-unreach', 'icmp6-policy-fail', 'policy-fail', 'icmp6-reject-route',
    'reject-route', 'tcp-reset', 'tcp-rst'
  ]);
  const TCP_PROTOCOL_NAMES = new Set(['tcp', '6']);

  function detectRejectTypeMismatch(result, findings) {
    const format = result.format;
    const isIpt = format === 'iptables' || format === 'ip6tables';
    if (!isIpt && format !== 'nftables') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          if (rule.action !== 'REJECT') return;
          const detail = String(rule.actionDetail || '').trim().toLowerCase();
          if (!detail) return;
          const where = {
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx
          };
          const t = rule.tokens || {};

          if (isIpt) {
            const m = detail.match(/--reject-with\s+(\S+)/);
            if (!m) return;
            const type = m[1];
            if (type === 'tcp-reset' || type === 'tcp-rst') {
              const proto = t.protocol ? String(t.protocol).toLowerCase() : null;
              const negated = /(?:^|\s)!\s+-p\s/.test(String(rule.match || ''));
              if (proto && !negated && TCP_PROTOCOL_NAMES.has(proto)) return;
              const why = !proto
                ? 'no `-p` at all — it matches every protocol'
                : negated ? '`! -p tcp` — it matches everything BUT tcp' : `\`-p ${proto}\``;
              findings.push({
                id: 'reject-type-mismatch',
                severity: 'error',
                ...where,
                title: `\`--reject-with tcp-reset\` on a rule not pinned to \`-p tcp\` (${why}) — the kernel refuses it at load, and the whole ruleset with it`,
                details: `A TCP reset can only answer TCP, so the REJECT target's kernel-side check demands \`-p tcp\` on the rule — and this rule has ${why}. The trap: \`iptables-restore --test\` passes (the check is not in the parser) and the REAL commit fails (measured: both the legacy and the nf_tables backends refuse it, \`! -p tcp\` included). Restore is ATOMIC, so this one line takes the ENTIRE ruleset down: at boot the firewall never comes up and the box sits on the kernel's default policy. Either pin the rule to TCP (\`-p tcp -j REJECT --reject-with tcp-reset\`, with a separate \`-j REJECT\` for the rest) or drop the type and let the default \`icmp-port-unreachable\` answer everything.`
              });
              return;
            }
            const valid = format === 'iptables' ? REJECT_TYPES_V4 : REJECT_TYPES_V6;
            if (valid.has(type)) return;
            const other = format === 'iptables' ? REJECT_TYPES_V6 : REJECT_TYPES_V4;
            const otherTool = format === 'iptables' ? 'ip6tables' : 'iptables';
            const crossed = other.has(type);
            findings.push({
              id: 'reject-type-mismatch',
              severity: 'error',
              ...where,
              title: `\`--reject-with ${type}\` is not a ${format} reject type${crossed ? ` (it is ${otherTool}'s)` : ''} — this rule will not parse, and takes the whole ruleset down with it`,
              details: `${format} refuses the rule at parse time (\`unknown reject type "${type}"\`, measured) — ${crossed ? `the ICMP reject types are per address family, and \`${type}\` belongs to ${otherTool}; ${format} spells its own as ${format === 'iptables' ? '`icmp-port-unreachable`, `icmp-host-unreachable`, `icmp-admin-prohibited`…' : '`icmp6-port-unreachable` (`port-unreach`), `icmp6-adm-prohibited` (`adm-prohibited`), `icmp6-no-route`…'}` : `no such reject type exists in ${format}; check the spelling against \`${format} -j REJECT --help\``}. And iptables-restore is ATOMIC: one unparsable line and the ENTIRE ruleset fails to load, so on boot the firewall never comes up. Use a type of this family — or drop \`--reject-with\` altogether: the default (port-unreachable) is valid everywhere.`
            });
            return;
          }

          // nftables
          const l4 = (t.protocol || t.l4proto) ? String(t.protocol || t.l4proto).toLowerCase() : null;
          if (/^tcp\s+reset\b/.test(detail)) {
            if (!l4 || TCP_PROTOCOL_NAMES.has(l4)) return; // bare form: nft adds the tcp dependency itself
            findings.push({
              id: 'reject-type-mismatch',
              severity: 'error',
              ...where,
              title: `\`reject with tcp reset\` on a \`${l4}\` rule — nft refuses to load it ("you cannot use tcp reset with this protocol"), and the whole file with it`,
              details: `A TCP reset can only answer TCP, and this rule pins the transport to \`${l4}\` — nft rejects the combination at load time (measured with \`nft -c\`: "you cannot use tcp reset with this protocol"), and \`nft -f\` is atomic, so the ENTIRE ruleset is refused and the firewall never comes up at boot. Match tcp (\`tcp dport …\` / \`meta l4proto tcp\`) if a reset is what you want, or use the protocol-neutral \`reject\` (port-unreachable) / \`reject with icmpx type …\`. A bare \`reject with tcp reset\` with no transport match is fine: nft adds the \`meta l4proto tcp\` dependency itself.`
            });
            return;
          }
          const fam = String(table.family || '').toLowerCase();
          const icmpv6 = /^icmpv6\s+type\b/.test(detail);
          const icmpv4 = /^icmp\s+type\b/.test(detail);
          if ((icmpv6 && fam === 'ip') || (icmpv4 && fam === 'ip6')) {
            const typeWord = icmpv6 ? 'icmpv6' : 'icmp';
            const wantWord = icmpv6 ? 'icmp' : 'icmpv6';
            findings.push({
              id: 'reject-type-mismatch',
              severity: 'error',
              ...where,
              title: `\`reject with ${typeWord} type …\` inside \`table ${fam}\` — nft refuses it ("conflicting protocols specified: ip vs ip6"), and the whole file with it`,
              details: `\`${typeWord} type\` reject types belong to the ${icmpv6 ? 'IPv6' : 'IPv4'} family, and this table is \`${fam}\` — nft rejects the file at load time (measured with \`nft -c\`: "conflicting protocols specified: ip vs ip6"), and \`nft -f\` is atomic: the ENTIRE ruleset is refused. Use \`reject with ${wantWord} type …\` in this table, \`reject with icmpx type …\` (family-neutral, valid everywhere), or a bare \`reject\`. Inside \`table inet\` either spelling is accepted (nft scopes it to the matching family).`
            });
          }
        });
      }
    }
  }

  // ── port-match-protocol-mismatch ────────────────────────────────────
  // The sibling of port-match-without-protocol for the OTHER half of the
  // mistake: a protocol IS named, and it is the wrong one for the port option
  // that follows. Measured with `iptables-restore --test` (these are PARSER
  // errors, so the dry run does see them — v1.8.11) and with `nft -c`:
  //   -A INPUT -p icmp --dport 80 -j ACCEPT         -> unknown option "--dport"
  //   -A INPUT -p esp | igmp | all | 1 --dport …     -> unknown option "--dport"
  //   -A INPUT -p udplite --dport 80                 -> unknown option (no udplite match carries ports)
  //   -A INPUT -p tcp -m udp --dport 53              -> UDP match requires '-p udp'
  //   -A INPUT -p icmp -m tcp --dport 80             -> TCP match requires '-p tcp'
  //   -A INPUT -p icmp -m multiport --dports 53,123  -> multiport only works with TCP, UDP, UDPLITE, SCTP and DCCP
  //   ip6tables -p ipv6-icmp | icmpv6 --dport 80     -> unknown option "--dport"
  //   LOADS fine: -p sctp/dccp --dport, -p 17 --dport, -p 6 --sport,
  //               -p udp -m multiport --dports, and ! -p tcp --dport 22.
  //   nft: meta l4proto udp tcp dport 22 / ip protocol udp tcp dport 22 /
  //        udp dport 53 tcp dport 22 / icmp type echo-request udp dport 53 /
  //        icmpv6 type echo-request tcp dport 22
  //          -> "conflicting transport layer protocols specified: X vs. Y"
  //        (same-protocol pairs and `meta l4proto { tcp, udp } th dport` load.)
  // Same consequence as its sibling: one unparsable line and the ATOMIC
  // restore refuses the whole ruleset, so the firewall never comes up at
  // boot. The negated form loads (measured) and stays silent, as does any
  // protocol the linter cannot read.
  const PORT_PROTOCOLS = new Set(['tcp', 'udp', 'sctp', 'dccp', '6', '17', '132', '33']);
  const MULTIPORT_PROTOCOLS = new Set([...PORT_PROTOCOLS, 'udplite', '136']);
  const MATCH_EXTENSION_PROTOCOL = {
    tcp: new Set(['tcp', '6']),
    udp: new Set(['udp', '17']),
    sctp: new Set(['sctp', '132']),
    dccp: new Set(['dccp', '33']),
    udplite: new Set(['udplite', '136'])
  };
  const NFT_TRANSPORT_PORT_RE = /(?:^|\s)(tcp|udp|sctp|dccp|udplite)\s+(?:dport|sport)\b/g;
  const NFT_PROTO_NUMBERS = { 1: 'icmp', 6: 'tcp', 17: 'udp', 33: 'dccp', 58: 'icmpv6', 132: 'sctp', 136: 'udplite' };

  function detectPortMatchProtocolMismatch(result, findings) {
    const format = result.format;
    const isIpt = format === 'iptables' || format === 'ip6tables';
    if (!isIpt && format !== 'nftables') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const where = {
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx
          };
          const t = rule.tokens || {};
          const match = String(rule.match || '');

          if (isIpt) {
            if (!t.protocol) return; // no -p at all: port-match-without-protocol's case
            if (/(?:^|\s)!\s+-p\s/.test(match)) return; // negated protocol loads (measured)
            const proto = String(t.protocol).toLowerCase();
            const multi = match.match(/--(dports|sports)\s/);
            const plain = (t.dport && '--dport') || (t.sport && '--sport') || null;
            if (!multi && !plain) return;
            const portOpt = multi ? `--${multi[1]}` : plain;
            const ext = match.match(/(?:^|\s)-m\s+(tcp|udp|sctp|dccp|udplite)\b/i);
            let title, details;
            if (ext && !MATCH_EXTENSION_PROTOCOL[ext[1].toLowerCase()].has(proto)) {
              const e = ext[1].toLowerCase();
              title = `\`-m ${e}\` with \`-p ${proto}\` — ${e.toUpperCase()} match requires \`-p ${e}\`, so this rule will not parse and takes the whole ruleset down with it`;
              details = `The \`${e}\` match extension only attaches to its own protocol: iptables refuses the line (\`${e.toUpperCase()} match requires '-p ${e}'\`, measured with \`iptables-restore --test\`). And iptables-restore is ATOMIC — one unparsable rule and the ENTIRE ruleset fails to load, so at boot the firewall never comes up and the box sits on the kernel's default policy. Make the two agree: \`-p ${e} -m ${e} ${portOpt} …\` (or drop the explicit \`-m\` — \`-p ${proto} ${portOpt}\` pulls the right match in by itself when ${proto} carries ports).`;
            } else if (multi && !MULTIPORT_PROTOCOLS.has(proto)) {
              title = `\`${portOpt}\` (multiport) with \`-p ${proto}\` — multiport only works with TCP, UDP, UDPLITE, SCTP and DCCP; this rule will not parse and takes the whole ruleset down with it`;
              details = `\`-m multiport\` needs a protocol that has ports, and \`${proto}\` has none: iptables refuses the line (\`multiport only works with TCP, UDP, UDPLITE, SCTP and DCCP\`, measured with \`iptables-restore --test\`). iptables-restore is ATOMIC, so the ENTIRE ruleset fails to load and the firewall never comes up at boot. Name the protocol the ports belong to (\`-p tcp\` / \`-p udp\`), or drop the port list if \`${proto}\` really is what you meant to match.`;
            } else if (!multi && !PORT_PROTOCOLS.has(proto)) {
              title = `\`${portOpt}\` with \`-p ${proto}\` — ${proto} has no ports, so this rule will not parse and takes the whole ruleset down with it`;
              details = `\`${portOpt}\` is an option of the tcp/udp/sctp/dccp match extensions, and \`-p ${proto}\` pulls none of them in: iptables refuses the line (\`unknown option "${portOpt}"\`, measured with \`iptables-restore --test\` — the same failure as a missing \`-p\`, and udplite is in this group too: no udplite match carries ports). iptables-restore is ATOMIC, so the ENTIRE ruleset fails to load and at boot the firewall never comes up. Name the protocol the port belongs to (\`-p tcp ${portOpt} …\` / \`-p udp\`), or drop the port option if \`${proto}\` is what you meant to match.`;
            } else {
              return;
            }
            findings.push({ id: 'port-match-protocol-mismatch', severity: 'error', ...where, title, details });
            return;
          }

          // nftables: two different transport protocols named in one rule,
          // reported in the order they appear (nft's own "X vs. Y" order).
          const found = [];
          let m;
          NFT_TRANSPORT_PORT_RE.lastIndex = 0;
          while ((m = NFT_TRANSPORT_PORT_RE.exec(match)) !== null) {
            found.push({ proto: m[1].toLowerCase(), at: m.index });
          }
          const l4 = match.match(/(?:ip\s+protocol|ip6\s+nexthdr|meta\s+l4proto)\s+(?!!=)(\w+)/);
          if (l4) found.push({ proto: NFT_PROTO_NUMBERS[l4[1]] || l4[1].toLowerCase(), at: l4.index });
          const ic = match.match(/(?:^|\s)(icmpv6|icmp)\s+type\b/);
          if (ic) found.push({ proto: ic[1], at: ic.index });
          found.sort((a, b) => a.at - b.at);
          const list = [];
          for (const f of found) if (!list.includes(f.proto)) list.push(f.proto);
          if (list.length < 2) return;
          findings.push({
            id: 'port-match-protocol-mismatch',
            severity: 'error',
            ...where,
            title: `\`${list[0]}\` and \`${list[1]}\` in one rule — nft refuses it ("conflicting transport layer protocols specified"), and the whole file with it`,
            details: `A rule can match ONE transport protocol; this one names ${list.map((p) => `\`${p}\``).join(' and ')} (a \`dport\`/\`sport\` match, \`meta l4proto\`, \`ip protocol\` or an \`icmp type\` all pin it). nft rejects the file at load time (measured with \`nft -c\`: "conflicting transport layer protocols specified: ${list[0]} vs. ${list[1]}"), and \`nft -f\` is atomic, so the ENTIRE ruleset is refused and the firewall never comes up at boot. Split it into one rule per protocol, or match several at once with a set: \`meta l4proto { tcp, udp } th dport 53\`.`
          });
        });
      }
    }
  }

  // ── nat-state-match-dead ─────────────────────────────────────────────
  // The nat table sees ONE packet per connection: the first one, the one
  // conntrack has just classified NEW. Every later packet of that flow
  // follows the mapping already recorded and never traverses nat again. So
  // a nat rule matching a conntrack state other than NEW can never match —
  // ESTABLISHED, RELATED, INVALID and UNTRACKED packets do not reach it.
  // MEASURED in a NET_ADMIN container (iptables 1.8.11): a nat OUTPUT chain
  // with four rules on the same port — `--ctstate NEW`, `--ctstate
  // ESTABLISHED,RELATED`, `--ctstate INVALID`, unconditional — after three
  // curl connections counted 3 / 0 / 0 / 0 packets, while the identical pair
  // in the filter table counted 3 NEW and 10 ESTABLISHED. iptables accepts
  // the rule without a word; nft accepts `ct state established` in a `type
  // nat` chain the same way. The usual shape is a copy-paste from a filter
  // chain — the "allow replies" line that belongs in filter, or a DNAT
  // meant to exempt existing connections, which exempts nothing. A state
  // set that INCLUDES new (`NEW,ESTABLISHED`) still matches (on NEW) and is
  // left alone; only a set without NEW is dead. ufw has no nat rules to
  // show and is exempt by construction.
  function detectNatStateMatchDead(result, findings) {
    const format = result.format;
    if (format === 'ufw') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        const inNat = format === 'nftables'
          ? String(chain.type || '').toLowerCase() === 'nat'
          : String(table.name || '').toLowerCase() === 'nat';
        if (!inNat) continue; // `return` here skipped the nat table whenever filter came first (measured: 0 findings on a filter-first dump)
        chain.rules.forEach((rule, idx) => {
          const t = rule.tokens || {};
          const raw = String(t.ctstate || t.state || '');
          if (!raw) return;
          if (/(^|\s)!\s+(--ctstate|--state|ct\s+state)/.test(String(rule.match || ''))) return; // negated: leave alone
          const states = raw.toLowerCase().split(/[,\s]+/).filter(Boolean);
          if (!states.length || states.includes('new')) return;
          const spelled = format === 'nftables' ? `ct state ${raw}` : (t.ctstate ? `--ctstate ${raw}` : `--state ${raw}`);
          findings.push({
            id: 'nat-state-match-dead',
            severity: 'warning',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title: `\`${spelled}\` in the nat table can never match — nat sees only the first (NEW) packet of a connection, so this rule is dead`,
            details: `The nat table is consulted ONCE per connection, for the packet conntrack has just classified NEW; every later packet follows the recorded mapping and never traverses nat again. A nat rule matching ${states.map((x) => x.toUpperCase()).join('/')} therefore matches nothing (measured: 3 connections counted 3 packets on the NEW rule and 0 on the ESTABLISHED,RELATED / INVALID rules in the same nat chain, against 3 / 10 for the same pair in filter). Whatever this rule was meant to do — allow replies, exempt existing connections from a DNAT, drop invalid packets — is not happening, and neither iptables nor nft complains. Move it to the filter table (where ESTABLISHED,RELATED and INVALID mean something), or drop the state match here: in nat, every packet that arrives is NEW by definition.`
          });
        });
      }
    }
  }
  // ── tcp-flags-never-match ────────────────────────────────────────────
  // The kernel evaluates a tcp-flags match as (packet flags AND mask) ==
  // comp. A flag named in comp but absent from the mask is cleared by the
  // AND before the comparison, so equality can never hold: the rule is
  // dead. MEASURED in a NET_ADMIN container (iptables 1.8.11, nft 1.1.3):
  // every form loads with rc 0 — `--tcp-flags SYN FIN`, `--tcp-flags
  // SYN,ACK FIN,SYN`, even `--tcp-flags NONE SYN` — and over three TCP
  // connections the two dead rules counted 0 packets. The negated form is
  // the mirror image and worse: an impossible test negated is ALWAYS true,
  // so `! --tcp-flags SYN FIN` matched all 12 packets and shadowed the
  // correct `--tcp-flags FIN,SYN,RST,ACK SYN` rule and the unconditional
  // one after it (both at 0). nft accepts `tcp flags & syn == fin` the same
  // way. The usual shape is an anti-scan block copied from a blog with the
  // mask narrowed by hand. Correct shapes — comp inside the mask, `ALL
  // NONE`, `--syn` (printed as `FIN,SYN,RST,ACK SYN`) — are left alone, as
  // is anything whose flag spelling we cannot read (conservative). ufw
  // shows no flag matches.
  const TCP_FLAG_BITS = { fin: 1, syn: 2, rst: 4, psh: 8, ack: 16, urg: 32, ecn: 64, ece: 64, cwr: 128 };
  function tcpFlagBits(spec) {
    const s = String(spec || '').trim().replace(/^\(|\)$/g, '').trim();
    if (!s) return null;
    if (/^0x[0-9a-f]+$/i.test(s) || /^\d+$/.test(s)) return { bits: Number(s) };
    let bits = 0;
    for (const p of s.toLowerCase().split(/[,|\s]+/).filter(Boolean)) {
      if (p === 'all') bits |= 0x3f;
      else if (p === 'none') continue;
      else if (p in TCP_FLAG_BITS) bits |= TCP_FLAG_BITS[p];
      else return null;
    }
    return { bits };
  }
  function tcpFlagNames(bits) {
    const out = [];
    for (const [n, b] of Object.entries(TCP_FLAG_BITS)) if ((bits & b) && n !== 'ece') out.push(n.toUpperCase());
    return out;
  }
  function detectTcpFlagsNeverMatch(result, findings) {
    const format = result.format;
    if (format === 'ufw') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const t = rule.tokens || {};
          if (t.tcp_flags_mask === undefined) return;
          const mask = tcpFlagBits(t.tcp_flags_mask);
          const comp = tcpFlagBits(t.tcp_flags_comp);
          if (!mask || !comp) return;
          const outside = comp.bits & ~mask.bits;
          if (!outside) return;
          const names = tcpFlagNames(outside).join('/');
          const spelled = format === 'nftables'
            ? `tcp flags & ${t.tcp_flags_mask} ${t.tcp_flags_negated ? '!=' : '=='} ${t.tcp_flags_comp}`
            : `${t.tcp_flags_negated ? '! ' : ''}--tcp-flags ${t.tcp_flags_mask} ${t.tcp_flags_comp}`;
          const title = t.tcp_flags_negated
            ? `\`${spelled}\` matches EVERY TCP packet — ${names} is tested but not in the mask, the test is impossible and its negation is always true: the flag check is a no-op`
            : `\`${spelled}\` can never match — ${names} is tested but not in the mask, so (flags & mask) == comp is impossible: this rule is dead`;
          findings.push({
            id: 'tcp-flags-never-match',
            severity: 'error',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title,
            details: `The kernel evaluates a tcp-flags match as (packet flags AND mask) == comp. ${names} is named in comp but absent from the mask, so the AND clears it before the comparison and equality can never hold. Measured (iptables 1.8.11 / nft 1.1.3): every such rule loads with rc 0 — \`--tcp-flags SYN FIN\` and \`--tcp-flags SYN,ACK FIN,SYN\` counted 0 packets over three TCP connections, while the negated \`! --tcp-flags SYN FIN\` took all 12 and shadowed every rule after it. ${t.tcp_flags_negated ? 'Negated, this rule applies to every TCP packet that reaches it — a DROP here blackholes TCP, an ACCEPT lets everything through.' : 'If this rule was meant as a guard (an anti-scan DROP, say), that guard does not exist.'} Put the tested flags in the mask — \`--tcp-flags ${format === 'nftables' ? '' : ''}SYN,FIN FIN\` tests FIN with SYN clear — or use the canonical scan patterns (\`--tcp-flags ALL FIN,SYN\`, \`--tcp-flags ALL NONE\`, \`--syn\`).`
          });
        });
      }
    }
  }
  // What a refused line costs in a saved ruleset, measured once and shared by
  // every smell whose line iptables refuses (iptables 1.8.11, nf_tables and
  // legacy backends alike): the restore stops at that line, the table it sits
  // in and every table after it load nothing, a table COMMITted above it DOES
  // load, and the refused table's policies never apply (INPUT stayed ACCEPT
  // under a `:INPUT DROP` header).
  const RESTORE_REFUSED = 'iptables-restore stops at that line: this table and every table after it in the file load NOTHING (a section COMMITted above it still loads — measured, both backends), and the policies it declares never apply — a `:INPUT DROP` header leaves INPUT at ACCEPT, so the boot that replays this file leaves the box open';

  // ── tcp-option-without-tcp ───────────────────────────────────────────
  // `--syn`, `--tcp-flags` and `--tcp-option` are options of the tcp match
  // extension, which only exists once `-p tcp` pulls it in. Under another
  // protocol, or with no `-p` at all, iptables does not have the option:
  // MEASURED (iptables 1.8.11): `-p udp --syn`, `-p icmp --syn`, a bare
  // `--syn`, `-p udp --tcp-flags SYN SYN` and `-p udp --tcp-option 8` all die
  // with `unknown option "--syn"` (rc 2) — and iptables-restore stops at that
  // line and loads NOTHING ("Error occurred at line: 4", 0 rules present).
  // The negated `! -p tcp --syn` loads (measured) and is left alone, as is a
  // protocol the linter cannot read. nft has the same wall for `tcp flags`:
  // `udp dport 53 tcp flags syn`, `meta l4proto udp tcp flags syn` and `ip
  // protocol udp tcp flags syn` are refused with "conflicting transport layer
  // protocols specified: udp vs. tcp" (nft -c rc 1, the whole file). nft
  // ACCEPTS `udp dport 53 tcp option maxseg exists` (measured), so only `tcp
  // flags` is judged there. Rules whose only tcp-ness is `-m tcp` with a port
  // option belong to port-match-protocol-mismatch and are not repeated here.
  const TCP_ONLY_OPTION_RE = /(?:^|\s)(--syn|--tcp-flags|--tcp-option)(?=\s|$)/;
  const NFT_NON_TCP_TRANSPORT_RE = /(?:^|\s)(?:(udp|sctp|dccp|udplite)\s+(?:dport|sport)\b|(?:meta\s+l4proto|ip\s+protocol|ip6\s+nexthdr)\s+(?!!=)(udp|sctp|dccp|udplite|icmp|icmpv6|ipv6-icmp|17|132|33|136|1|58)\b|(icmp|icmpv6)\s+type\b)/;
  function detectTcpOptionWithoutTcp(result, findings) {
    const format = result.format;
    const isIpt = format === 'iptables' || format === 'ip6tables';
    if (!isIpt && format !== 'nftables') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const match = String(rule.match || '');
          const t = rule.tokens || {};
          const where = { table: table.name, tableFamily: table.family || null, chain: chain.name, ruleIdx: idx };
          if (isIpt) {
            const opt = match.match(TCP_ONLY_OPTION_RE);
            if (!opt) return;
            if (/(?:^|\s)!\s+-p\s/.test(match)) return; // negated protocol loads (measured)
            const proto = t.protocol ? String(t.protocol).toLowerCase() : null;
            if (proto === 'tcp' || proto === '6') return;
            const spelledProto = proto ? `-p ${proto}` : 'no -p at all';
            findings.push({
              id: 'tcp-option-without-tcp',
              severity: 'error',
              ...where,
              title: `\`${opt[1]}\` with ${spelledProto} — a TCP-only option, so this rule will not parse and takes the whole ruleset down with it`,
              details: `\`${opt[1]}\` belongs to the tcp match extension, which only exists once \`-p tcp\` pulls it in. Measured (iptables 1.8.11): \`-p udp --syn\`, \`-p icmp --syn\`, a bare \`--syn\`, \`-p udp --tcp-flags SYN SYN\` and \`-p udp --tcp-option 8\` all fail with \`unknown option "${opt[1]}"\` (rc 2), and ${RESTORE_REFUSED}. ${proto ? `${proto.toUpperCase()} has no SYN flag to test; if the rule is about TCP, change the protocol; if it is about ${proto}, drop the option.` : 'Add `-p tcp` (the option makes no sense for any other protocol).'}`
            });
            return;
          }
          // nftables: `tcp flags` alongside a non-tcp transport is refused
          // ("conflicting transport layer protocols"); `tcp option` is not.
          if (!/(?:^|\s)tcp\s+flags\b/.test(match)) return;
          const other = match.match(NFT_NON_TCP_TRANSPORT_RE);
          if (!other) return;
          const named = other[1] || other[2] || other[3];
          findings.push({
            id: 'tcp-option-without-tcp',
            severity: 'error',
            ...where,
            title: `\`tcp flags\` next to a ${named} transport match — nft refuses the rule ("conflicting transport layer protocols specified: ${named} vs. tcp") and the whole file with it`,
            details: `A rule can name one transport protocol; \`tcp flags\` pins it to TCP and the ${named} match pins it elsewhere. Measured (nft 1.1.3): \`udp dport 53 tcp flags syn\`, \`meta l4proto udp tcp flags syn\` and \`ip protocol udp tcp flags syn\` are all refused at \`nft -c\` with "conflicting transport layer protocols specified" — nothing loads. Decide which protocol the rule is about and drop the other half.`
          });
        });
      }
    }
  }
  // ── icmp-match-without-icmp ──────────────────────────────────────────
  // The ICMP sibling of tcp-option-without-tcp: `--icmp-type` (iptables) and
  // `--icmpv6-type` (ip6tables) belong to the icmp / icmp6 match, which only
  // exists under `-p icmp` / `-p ipv6-icmp`. Under any other protocol, or no
  // `-p`, iptables refuses the line and iptables-restore loads NOTHING.
  // MEASURED (iptables 1.8.11): `-p tcp --icmp-type echo-request` and
  // `-p udp --icmp-type echo-request` die with `unknown option "--icmp-type"`
  // (rc 2); `-p tcp -m icmp --icmp-type 8` dies with `Invalid argument`
  // (rc 1). `-p icmp --icmp-type echo-request` loads. nft has the same wall:
  // `tcp dport 22 icmp type echo-request` and `meta l4proto tcp icmp type
  // echo-request` are refused at `nft -c` with "conflicting transport layer
  // protocols specified: tcp vs. icmp"; a lone `icmp type echo-request`
  // loads. The negated `! -p icmp` form and unreadable protocols are left
  // alone (the tcp-option-without-tcp trade).
  const ICMP_OPT_RE = /(?:^|\s)(--icmp-type|--icmpv6-type)(?=\s|$)/;
  const ICMP_PROTO = { '--icmp-type': new Set(['icmp', '1']), '--icmpv6-type': new Set(['ipv6-icmp', 'icmpv6', '58']) };
  const NFT_NON_ICMP_TRANSPORT_RE = /(?:^|\s)(?:(tcp|udp|sctp|dccp|udplite)\s+(?:dport|sport)\b|(?:meta\s+l4proto|ip\s+protocol|ip6\s+nexthdr)\s+(?!!=)(tcp|udp|sctp|dccp|udplite|6|17|132|33|136)\b)/;
  function detectIcmpMatchWithoutIcmp(result, findings) {
    const format = result.format;
    const isIpt = format === 'iptables' || format === 'ip6tables';
    if (!isIpt && format !== 'nftables') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const match = String(rule.match || '');
          const t = rule.tokens || {};
          const where = { table: table.name, tableFamily: table.family || null, chain: chain.name, ruleIdx: idx };
          if (isIpt) {
            const opt = match.match(ICMP_OPT_RE);
            if (!opt) return;
            if (/(?:^|\s)!\s+-p\s/.test(match)) return;
            const proto = t.protocol ? String(t.protocol).toLowerCase() : null;
            if (proto && ICMP_PROTO[opt[1]].has(proto)) return;
            const spelledProto = proto ? `-p ${proto}` : 'no -p at all';
            const want = opt[1] === '--icmp-type' ? '-p icmp' : '-p ipv6-icmp';
            findings.push({
              id: 'icmp-match-without-icmp',
              severity: 'error',
              ...where,
              title: `\`${opt[1]}\` with ${spelledProto} — an ICMP-only option, so this rule will not parse and takes the whole ruleset down with it`,
              details: `\`${opt[1]}\` belongs to the icmp match extension, which only exists under \`${want}\`. Measured (iptables 1.8.11): \`-p tcp --icmp-type echo-request\` dies with \`unknown option "--icmp-type"\` (rc 2) and \`-p tcp -m icmp --icmp-type 8\` with \`Invalid argument\` (rc 1); ${RESTORE_REFUSED}. ${proto ? `${proto.toUpperCase()} has no ICMP types; if the rule is about ICMP, change the protocol to ${want.slice(3)}; if it is about ${proto}, drop the option.` : `Add \`${want}\`.`}`
            });
            return;
          }
          // nftables: `icmp type` / `icmpv6 type` next to a non-icmp transport
          // is refused ("conflicting transport layer protocols").
          const nftIcmp = match.match(/(?:^|\s)(icmpv6|icmp)\s+type\b/);
          if (!nftIcmp) return;
          const other = match.match(NFT_NON_ICMP_TRANSPORT_RE);
          if (!other) return;
          const named = other[1] || other[2];
          findings.push({
            id: 'icmp-match-without-icmp',
            severity: 'error',
            ...where,
            title: `\`${nftIcmp[1]} type\` next to a ${named} transport match — nft refuses the rule ("conflicting transport layer protocols specified: ${named} vs. ${nftIcmp[1]}") and the whole file with it`,
            details: `A rule can name one transport protocol; \`${nftIcmp[1]} type\` pins it to ${nftIcmp[1]} and the ${named} match pins it elsewhere. Measured (nft 1.1.3): \`tcp dport 22 icmp type echo-request\` and \`meta l4proto tcp icmp type echo-request\` are refused at \`nft -c\` with "conflicting transport layer protocols specified". Decide which protocol the rule is about and drop the other half.`
          });
        });
      }
    }
  }





  // ── icmp-type-unknown ────────────────────────────────────────────────
  // A named `--icmp-type` / `--icmpv6-type` (iptables) or `icmp type` /
  // `icmpv6 type` (nft) value the tools do not know is refused at load, so a
  // hand-written rules.v4 / nft -f file with a typo ("echo-reqest") boots with
  // no firewall. MEASURED (iptables/ip6tables 1.8.13, nft 1.1.6, real loads):
  // `--icmp-type bogus-type` and `--icmp-type 300` -> "Unknown ICMP type",
  // rc 2; `--icmpv6-type bogus6` -> "Unknown ICMPv6 type"; nft `icmp type
  // bogus-type` -> "Could not parse ICMP type", the whole file refused. A
  // NUMERIC type is accepted silently for 0-255, so numbers are judged only
  // by range here (255 is not "a type with no name": IPv4 iptables reads it
  // as ANY type - icmp-type-255-matches-any); names are judged against the
  // union of what iptables AND nft accept (so a name valid on either backend
  // is never flagged), compared case-insensitively. Like cidr-host-bits-set
  // and log-level-unknown, a dump is already normalised to numbers, so this
  // lives in the files people write by hand. The type/code form (`8/0`) is
  // split and each half range-checked; `any` is allowed everywhere. nft
  // also loads an operator before the value (`!=`/`ne`, `==`/`eq`, `<`
  // `>` `<=` `>=` and lt/gt/le/ge) and numeric ranges (`0-8`), measured
  // with nftables 1.1.3; those used to be read as the type and called
  // unloadable — now the value after the operator is what gets judged.
  // iptables' old `--icmp-type ! TYPE` gets its own message.
  const ICMP4_TYPES = new Set([
    'any', 'echo-reply', 'pong', 'destination-unreachable', 'network-unreachable', 'host-unreachable',
    'protocol-unreachable', 'port-unreachable', 'fragmentation-needed', 'source-route-failed',
    'network-unknown', 'host-unknown', 'network-prohibited', 'host-prohibited', 'tos-network-unreachable',
    'tos-host-unreachable', 'communication-prohibited', 'host-precedence-violation', 'precedence-cutoff',
    'source-quench', 'redirect', 'network-redirect', 'host-redirect', 'tos-network-redirect', 'tos-host-redirect',
    'echo-request', 'ping', 'router-advertisement', 'router-solicitation', 'time-exceeded', 'ttl-exceeded',
    'ttl-zero-during-transit', 'ttl-zero-during-reassembly', 'parameter-problem', 'ip-header-bad',
    'required-option-missing', 'timestamp-request', 'timestamp-reply', 'info-request', 'info-reply',
    'address-mask-request', 'address-mask-reply'
  ]);
  const ICMP6_TYPES = new Set([
    'any', 'destination-unreachable', 'no-route', 'communication-prohibited', 'beyond-scope', 'address-unreachable',
    'port-unreachable', 'failed-policy', 'reject-route', 'packet-too-big', 'time-exceeded', 'ttl-exceeded',
    'ttl-zero-during-transit', 'ttl-zero-during-reassembly', 'parameter-problem', 'bad-header', 'unknown-header-type',
    'unknown-option', 'echo-request', 'ping', 'echo-reply', 'pong', 'mld-listener-query', 'mld-listener-report',
    'mld-listener-done', 'mld-listener-reduction', 'router-solicitation', 'router-advertisement',
    'neighbour-solicitation', 'neighbor-solicitation', 'neighbour-advertisement', 'neighbor-advertisement', 'redirect',
    // nft's own spellings for the ND family (and a few nft-only types)
    'nd-router-solicit', 'nd-router-advert', 'nd-neighbor-solicit', 'nd-neighbor-advert', 'nd-redirect',
    'router-renumbering', 'ind-neighbor-solicit', 'ind-neighbor-advert', 'mld2-listener-report'
  ]);

  // Validate one type token (possibly `type/code`). Returns null when fine, or
  // a short reason when not.
  function badIcmpType(value, v6) {
    for (const part of value.split('/')) {
      if (part === '') return `empty type part in "${value}"`;
      if (/^\d+$/.test(part)) {
        if (Number(part) > 255) return `${part} is out of range (an ICMP type/code is a single byte, 0-255)`;
      } else if (!(v6 ? ICMP6_TYPES : ICMP4_TYPES).has(part.toLowerCase())) {
        return `"${part}" is not ${v6 ? 'an ICMPv6' : 'an ICMP'} type name`;
      }
    }
    return null;
  }

  function detectIcmpTypeUnknown(result, findings) {
    const format = result.format;
    const isIpt = format === 'iptables' || format === 'ip6tables';
    if (!isIpt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw != null ? rule.raw : (rule.match || ''));
      const where = { table: table.name, tableFamily: table.family || null, chain: chain.name, ruleIdx: idx };
      const hits = [];
      if (isIpt) {
        const m = /(?:^|\s)--(icmpv6|icmp)-type\s+(\S+)/.exec(raw);
        if (m && m[2] === '!') {
          // The old intrapositioned negation. MEASURED (iptables 1.8.11,
          // nf_tables and legacy): `--icmp-type ! echo-request` dies with
          // "Unknown ICMP type `!'", rc 2; `! --icmp-type echo-request` loads.
          // ip6tables-nft: "Unknown ICMPv6 type `!'", rc 2 (legacy ip6tables
          // could not start in the measuring kernel).
          findings.push({
            id: 'icmp-type-unknown',
            severity: 'error',
            ...where,
            title: `\`--${m[1]}-type !\` — the negation goes before the option; the rule will not load`,
            details: `Old iptables took \`--${m[1]}-type ! TYPE\`; iptables 1.8 reads the \`!\` as the type itself and refuses it (measured, ${m[1] === 'icmpv6' ? 'ip6tables 1.8.11 nf_tables: "Unknown ICMPv6 type' : 'iptables 1.8.11 nf_tables and legacy: "Unknown ICMP type'} \`!'", rc 2), and ${RESTORE_REFUSED}. Write \`! --${m[1]}-type TYPE\`. Before you do, read what it means: a negated type matches every other ICMP message, so a DROP like that also drops fragmentation-needed (see icmp-pmtud-blocked).`
          });
          return;
        }
        if (m) hits.push({ v6: m[1] === 'icmpv6', values: [m[2]], opt: `--${m[1]}-type` });
      } else {
        // An operator may sit between `type` and the value: `!=` / `ne`
        // (negation), `==` / `eq`, or a relational (`< 8`, `ge 13`) — all
        // load (measured, nftables 1.1.3), and the value after them is
        // still checked: `icmp type != echo-reqest` is refused like the bare typo.
        const m = /(?:^|\s)(icmpv6|icmp)\s+type\s+(?:(?:==|eq|!=|ne|<=|>=|<|>|le|ge|lt|gt)\s+)?(\{[^}]*\}|\S+)/.exec(raw);
        if (m) {
          const values = m[2].replace(/[{}]/g, ' ').split(/[\s,]+/).filter(Boolean);
          hits.push({ v6: m[1] === 'icmpv6', values, opt: `${m[1]} type` });
        }
      }
      for (const hit of hits) {
        for (const value of hit.values) {
          // nft takes a numeric range (`0-8`, measured): each end is a type,
          // and the range must run upwards (`8-0`: "Range negative size").
          const range = isIpt ? null : /^(\d+)-(\d+)$/.exec(value);
          let reason;
          if (!range) reason = badIcmpType(value, hit.v6);
          else if (Number(range[1]) > Number(range[2])) reason = `the range ${value} runs backwards (nft: "Range negative size")`;
          else reason = badIcmpType(range[1], hit.v6) || badIcmpType(range[2], hit.v6);
          if (!reason) continue;
          findings.push({
            id: 'icmp-type-unknown',
            severity: 'error',
            ...where,
            title: `\`${hit.opt} ${value}\` — ${reason}; the rule will not load`,
            details: isIpt
              ? `${hit.v6 ? 'ip6tables' : 'iptables'} refuses an unknown ${hit.v6 ? 'ICMPv6' : 'ICMP'} type at load (measured: "Unknown ${hit.v6 ? 'ICMPv6' : 'ICMP'} type \`${value}\`", rc 2), and ${RESTORE_REFUSED}. Check the spelling against \`${hit.v6 ? 'ip6tables -p ipv6-icmp -h' : 'iptables -p icmp -h'}\` (or use the numeric type, 0-255).`
              : `nft refuses an unknown ${hit.v6 ? 'ICMPv6' : 'ICMP'} type at load (measured: "Could not parse ${hit.v6 ? 'ICMPv6' : 'ICMP'} type"), and ${NFT_REFUSED}. Check the spelling against \`nft describe ${hit.v6 ? 'icmpv6' : 'icmp'} type\` (or use the numeric type, 0-255).`
          });
          break; // one finding per rule is enough
        }
      }
    });
  }

  // ── icmp-type-255-matches-any ────────────────────────────────────────
  // IPv4 iptables reads ICMP type 255 as "any type": the kernel's icmp match
  // passes a packet when the rule's type is 0xFF OR type and code agree, so
  // a rule written for type 255 matches EVERY ICMP packet, whatever code
  // follows it. MEASURED (iptables 1.8.11, nf_tables and legacy, 3 real
  // pings = 3 echo-requests + 3 echo-replies through INPUT): `--icmp-type 8`
  // and `0` matched 3 of 6 each; `255`, `255/0` and `255/255` matched 6 of 6.
  // iptables-save prints a bare `255` back as `any` (iptables-restore too)
  // but keeps `255/0` as written, so a dump hides it. `! --icmp-type 255` is
  // saved as `! --icmp-type any` and matched 0 of 6: never fires for ICMP.
  // ip6tables reads 255 literally (`--icmpv6-type 255`: 0 of 6) and so does
  // nft (`icmp type 255` counted 0) - this is IPv4 iptables only. The sample
  // (a "drop the oddballs" block with `255/0`) answered 0 of 3 pings from
  // another netns; without that line, 3 of 3. iptIcmpTypeIsAny is shared with
  // the ICMP analyses (PMTUD, unlimited echo), which used to read 255 as one
  // literal type and miss that it swallows all of ICMP.
  function iptIcmpTypeIsAny(value) {
    const type = String(value || '').split('/')[0].toLowerCase();
    return type === 'any' || type === '255';
  }

  function detectIcmpType255(result, findings) {
    if (result.format !== 'iptables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw != null ? rule.raw : (rule.match || ''));
      const m = /(?:^|\s)(!\s+)?--icmp-type\s+(\S+)/.exec(raw);
      if (!m || m[2].split('/')[0] !== '255') return;
      const value = m[2];
      const negated = Boolean(m[1]);
      findings.push({
        id: 'icmp-type-255-matches-any',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: idx,
        title: negated
          ? `\`! --icmp-type ${value}\` matches no ICMP packet at all — iptables reads type 255 as "any"`
          : `\`--icmp-type ${value}\` matches EVERY ICMP packet — iptables reads type 255 as "any", whatever the code`,
        details: negated
          ? `The kernel's IPv4 icmp match treats type 255 as a wildcard, so \`! --icmp-type ${value}\` is \`! --icmp-type any\` (that is how iptables-save prints it): the rule never fires for an ICMP packet. Measured (iptables 1.8.11, nf_tables and legacy, 3 pings through INPUT): 0 of 6 packets matched. If you meant "every ICMP type but one", name that type after the \`!\`.`
          : `The kernel's IPv4 icmp match treats type 255 as a wildcard, so this rule acts on echo requests, echo replies, destination-unreachable (fragmentation-needed included), time-exceeded — all of ICMP. Measured (iptables 1.8.11, nf_tables and legacy, 3 pings through INPUT): \`--icmp-type 8\` matched 3 of 6 packets, \`255\`, \`255/0\` and \`255/255\` matched 6 of 6; a DROP like this answered 0 of 3 pings that got 3 of 3 without it. iptables-save turns a bare 255 into \`any\` but keeps \`255/0\` as written. If all of ICMP is what you mean, write \`any\` (or drop the type match); if you meant one type, use its name or number. ip6tables and nft read 255 literally.`
      });
    });
  }

  // ── interface-match-wrong-direction ──────────────────────────────────
  // A packet only has an INPUT interface where it arrived on one, and an
  // OUTPUT interface once routing has picked one. Netfilter's hooks are not
  // symmetric about that, and the two front-ends disagree about what to do
  // with a rule that asks anyway.
  //
  // MEASURED, iptables 1.8.11 (nf_tables backend), every built-in chain of
  // filter/nat/mangle/raw:
  //   filter/INPUT -o, nat|mangle|raw/PREROUTING -o  -> refused:
  //     "Can't use --out-interface with INPUT / PREROUTING"
  //   filter|nat|raw/OUTPUT -i, nat|mangle/POSTROUTING -i  -> refused:
  //     "Can't use --in-interface with OUTPUT / POSTROUTING"
  // and iptables-restore stops at that line: `iptables -S OUTPUT` shows 0
  // rules loaded. Same class as tcp-option-without-tcp and
  // icmp-match-without-icmp — one typo, no firewall at all after the boot.
  //
  // MEASURED, nft 1.1.x: every combination is ACCEPTED. The rule loads and
  // is simply dead, which is worse than an error because nothing says so.
  // With one HTTP request through the box, the counters read:
  //   input hook:       iifname eth0 = 5 pkts,  oifname eth0 = 0
  //   prerouting hook:  iifname eth0 = 5 pkts,  oifname eth0 = 0
  //   output hook:      iifname eth0 = 0,       oifname eth0 = 7 pkts
  //   postrouting hook: iifname eth0 = 0,       oifname eth0 = 7 pkts
  // Three of those zeros are structural: at input the packet is already
  // home, at prerouting the route has not been chosen yet, and a locally
  // generated packet entered on no interface at all. The fourth is NOT —
  // `iifname` at postrouting is the standard NAT idiom for FORWARDED
  // traffic (`iifname "wg0" oifname "eth0" masquerade`), which this box
  // simply wasn't doing, so postrouting is deliberately left alone.
  const IPT_NO_IFACE_IN = new Set(['OUTPUT', 'POSTROUTING']);
  const IPT_NO_IFACE_OUT = new Set(['INPUT', 'PREROUTING']);
  const NFT_NO_IFACE_IN = new Set(['output']);
  const NFT_NO_IFACE_OUT = new Set(['input', 'prerouting']);
  function detectInterfaceMatchWrongDirection(result, findings) {
    const format = result.format;
    const isIpt = format === 'iptables' || format === 'ip6tables';
    if (!isIpt && format !== 'nftables') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        // A user-defined chain can be jumped to from any hook, so which
        // interfaces exist there is unknowable from the paste alone.
        if (!chain.builtIn) continue;
        const hook = isIpt ? String(chain.name || '').toUpperCase() : String(chain.hook || '');
        const noIn = isIpt ? IPT_NO_IFACE_IN.has(hook) : NFT_NO_IFACE_IN.has(hook);
        const noOut = isIpt ? IPT_NO_IFACE_OUT.has(hook) : NFT_NO_IFACE_OUT.has(hook);
        if (!noIn && !noOut) continue;
        chain.rules.forEach((rule, idx) => {
          const t = rule.tokens || {};
          const dead = noIn ? (t.iface_in ? 'in' : null) : (t.iface_out ? 'out' : null);
          if (!dead) return;
          const iface = dead === 'in' ? t.iface_in : t.iface_out;
          const spelled = isIpt
            ? `${dead === 'in' ? '-i' : '-o'} ${iface}`
            : `${dead === 'in' ? 'iifname' : 'oifname'} "${iface}"`;
          const why = dead === 'in'
            ? (hook === 'OUTPUT' || hook === 'output'
              ? 'a locally generated packet entered on no interface at all'
              : 'the incoming interface is not part of what this hook decides')
            : (hook === 'INPUT' || hook === 'input'
              ? 'a packet delivered to this host never leaves it, so it has no outgoing interface'
              : 'routing has not run yet at this hook, so no outgoing interface has been chosen');
          findings.push({
            id: 'interface-match-wrong-direction',
            severity: isIpt ? 'error' : 'warning',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title: isIpt
              ? `\`${spelled}\` in ${hook} — iptables refuses this line and the whole ruleset with it`
              : `\`${spelled}\` in ${/^[aeiou]/.test(hook) ? 'an' : 'a'} ${hook}-hook chain — the rule loads and can never match`,
            details: isIpt
              ? `Measured (iptables 1.8.11): \`iptables -A ${hook} ${spelled} -j ACCEPT\` is refused with "Can't use --${dead === 'in' ? 'in' : 'out'}-interface with ${hook}" — ${why}. In a saved ruleset that is worse than a dead rule: ${RESTORE_REFUSED}. ${dead === 'in' ? 'Match the outgoing interface here (`-o`), or move the rule to a chain that sees the arrival (INPUT / FORWARD / PREROUTING).' : 'Match the incoming interface here (`-i`), or move the rule to a chain that sees the departure (OUTPUT / FORWARD / POSTROUTING).'}`
              : `nft accepts the rule — and then it never matches, because ${why}. Measured (nft 1.1.x) with one HTTP request through the box: in ${/^[aeiou]/.test(hook) ? 'an' : 'a'} ${hook}-hook chain \`${dead === 'in' ? 'iifname' : 'oifname'}\` counted 0 packets while its opposite counted every one of them. A dead \`accept\` under a deny policy is a service that looks configured and is unreachable; a dead \`drop\` is a hole. Use \`${dead === 'in' ? 'oifname' : 'iifname'}\` here, or move the rule to the hook that sees that side. (\`iifname\` in a postrouting chain is a different case and not flagged: it is the standard idiom for FORWARDED traffic.)`
          });
        });
      }
    }
  }


  // ── multiport-too-many-ports ────────────────────────────────────────
  // `-m multiport` holds at most 15 ports per list, and a range `a:b` takes
  // TWO of those slots (its two ends). Measured (iptables 1.8.13, nf_tables
  // AND legacy, real loads with NET_ADMIN): 15 singles, 13 singles + one
  // range, 7 ranges + one port all load; 16 singles, 14 singles + one range
  // and 8 ranges are refused with "too many ports specified" and 0 rules
  // loaded — for --dports, --sports, --ports, a negated `! --dports`, and
  // ip6tables alike. The cap is per match: two `-m multiport` of 8 each in
  // one rule load. It is the typical fate of a port list that grows one
  // service at a time until the 16th. Unlike jump-to-undefined-chain this
  // one IS caught by `iptables-restore --test` (a parser error) — but only
  // if someone runs it. nft has no such cap (a set holds any number).
  const MULTIPORT_MAX_SLOTS = 15;
  const MULTIPORT_LIST_RE = /(?:^|\s)(?:!\s+)?--(dports|sports|ports|destination-ports|source-ports)\s+(!\s+)?(\S+)/g;
  function detectMultiportTooManyPorts(result, findings) {
    const format = result.format;
    if (format !== 'iptables' && format !== 'ip6tables') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const match = String(rule.match || '');
          let m;
          MULTIPORT_LIST_RE.lastIndex = 0;
          while ((m = MULTIPORT_LIST_RE.exec(match)) !== null) {
            const items = m[3].split(',').filter(Boolean);
            const ranges = items.filter((p) => p.includes(':')).length;
            const slots = items.length + ranges;
            if (slots <= MULTIPORT_MAX_SLOTS) continue;
            const rangeNote = ranges
              ? ` (${items.length - ranges} single port${items.length - ranges === 1 ? '' : 's'} + ${ranges} range${ranges === 1 ? '' : 's'} — a range takes two slots)`
              : '';
            findings.push({
              id: 'multiport-too-many-ports',
              severity: 'error',
              table: table.name,
              tableFamily: table.family || null,
              chain: chain.name,
              ruleIdx: idx,
              title: `\`--${m[1]}\` lists ${slots} port slots${rangeNote}; multiport holds 15 — iptables-restore refuses the file`,
              details: `\`-m multiport\` takes at most 15 ports per list, and each range \`a:b\` counts as two. Measured (iptables 1.8.13, both backends): one slot over is refused with "too many ports specified" — ${RESTORE_REFUSED}. \`iptables-restore --test\` does catch this one, so a pre-flight check in the deploy would have. Split the list across two rules (or two \`-m multiport\` matches in one rule — the cap is per match), fold neighbouring ports into ranges only where they are truly contiguous, or move to an ipset (\`-m set --match-set\`) / an nft set, which have no such cap.`
            });
          }
        });
      }
    }
  }

  // ── multiport-one-option ────────────────────────────────────────────
  // One `-m multiport` match takes ONE port list: --dports, --sports or
  // --ports. Measured (iptables 1.8.11, nf_tables AND legacy, real loads):
  // `--dports 22,80 --sports 1024:65535`, `--ports 22 --dports 80` and
  // `--dports` twice are refused ('multiport: option "--source-ports"
  // cannot be used together with "--destination-ports"' / 'can only be used
  // once') and the file loads nothing. The trap is the singular: after
  // `-m multiport`, `--sport` / `--dport` are NOT the tcp match's options -
  // getopt takes them as abbreviations of multiport's `--sports` / `--dports`
  // (`-m multiport --dport 22,80` alone loads and is saved as `--dports`), so
  // `-p tcp -m multiport --dports 22,80 --sport 1024:65535` is refused the
  // same way. Options bind to whichever loaded match knows them, not by
  // position: a `-m comment` in between changes nothing, while an EXACT name
  // in a loaded tcp/udp match wins over the abbreviation - that match is
  // loaded by `-m tcp` before the option, or by an earlier option multiport
  // does not know (`--syn`, `--tcp-flags`, a `--dport` ahead of the
  // multiport), which makes iptables load the protocol match itself. A second
  // `-m multiport` takes the options after it, so two matches of one list
  // each load fine (all measured, both backends).
  const MULTIPORT_PORT_OPTS = { dports: 'dports', 'destination-ports': 'dports', sports: 'sports', 'source-ports': 'sports', ports: 'ports' };
  const PROTO_MATCH_OPTS = {
    tcp: ['dport', 'sport', 'destination-port', 'source-port', 'tcp-flags', 'syn', 'tcp-option'],
    udp: ['dport', 'sport', 'destination-port', 'source-port'],
    udplite: ['dport', 'sport', 'destination-port', 'source-port'],
    sctp: ['dport', 'sport', 'destination-port', 'source-port', 'chunk-types'],
    dccp: ['dport', 'sport', 'destination-port', 'source-port', 'dccp-types', 'dccp-option'],
  };
  // The multiport matches of one rule and the port options each one ends up
  // with, resolved the way iptables' getopt does (see above).
  function multiportOptionsPerMatch(match) {
    const toks = String(match || '').replace(/"[^"]*"|'[^']*'/g, '""').split(/\s+/).filter(Boolean);
    let proto = '';
    let protoLoaded = false;
    let cur = null;
    const matches = [];
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (t === '-p' || t === '--protocol') {
        if (toks[i + 1] === '!') i++;
        proto = String(toks[++i] || '').toLowerCase();
        continue;
      }
      if (t === '-m' || t === '--match') {
        const name = String(toks[++i] || '').toLowerCase();
        if (name === 'multiport') matches.push((cur = []));
        else if (name === proto && PROTO_MATCH_OPTS[name]) protoLoaded = true;
        continue;
      }
      if (!t.startsWith('--')) continue;
      const opt = t.slice(2);
      const protoOpts = PROTO_MATCH_OPTS[proto] || [];
      // A loaded protocol match claims its exact names (and makes a shared
      // prefix ambiguous - refused for another reason, not judged here).
      if (protoLoaded && protoOpts.some((o) => o.startsWith(opt))) continue;
      const full = Object.keys(MULTIPORT_PORT_OPTS).find((o) => o.startsWith(opt));
      if (cur && full) {
        cur.push({ written: t, list: MULTIPORT_PORT_OPTS[full], abbreviated: opt !== full });
        continue;
      }
      if (protoOpts.some((o) => o.startsWith(opt))) protoLoaded = true;
    }
    return matches;
  }
  function detectMultiportOneOption(result, findings) {
    const format = result.format;
    if (format !== 'iptables' && format !== 'ip6tables') return;
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          for (const opts of multiportOptionsPerMatch(rule.match)) {
            if (opts.length < 2) continue;
            const [first, second] = opts;
            const repeat = first.list === second.list;
            const swallowed = opts.find((o) => o.abbreviated);
            const asRead = (o) => (o.abbreviated ? `\`${o.written}\` (read as \`--${o.list}\`)` : `\`${o.written}\``);
            const long = { dports: 'destination-ports', sports: 'source-ports', ports: 'ports' };
            const message = repeat
              ? `multiport: option "--${long[first.list]}" can only be used once`
              : `multiport: option "--${long[second.list]}" cannot be used together with "--${long[first.list]}"`;
            findings.push({
              id: 'multiport-one-option',
              severity: 'error',
              table: table.name,
              tableFamily: table.family || null,
              chain: chain.name,
              ruleIdx: idx,
              title: `one \`-m multiport\` with ${asRead(first)} and ${asRead(second)} — a multiport match takes one port list; iptables-restore refuses the file`,
              details: `A \`-m multiport\` match takes ONE port list — \`--dports\`, \`--sports\` or \`--ports\` (either side) — and iptables refuses a second one in the same match (*${message}*, measured on both backends). ${RESTORE_REFUSED}.${swallowed ? ` The trap here is the singular: \`${swallowed.written}\` looks like the tcp/udp match's option, but after \`-m multiport\` getopt takes it as an abbreviation of multiport's \`--${swallowed.list}\` — nothing had loaded the protocol match yet, so multiport claims it (measured: \`-m multiport --dport 22,80\` on its own loads and is saved as \`--dports 22,80\`).` : ''} To match both, give each list its own match (\`-m multiport --dports 22,80 -m multiport --sports 1024:65535\`), or, for a single port, load the protocol match explicitly so its exact \`--sport\` / \`--dport\` wins (\`-m multiport --dports 22,80 -m tcp --sport 1024:65535\`) — both load (measured). \`iptables-restore --test\` catches this one.`
            });
          }
        });
      }
    }
  }

  // ── port-match-never-matches / port-option-repeated ─────────────────
  // Every match on a rule must hold at once, so two destination-port (or two
  // source-port) constraints with no port in common make a rule that loads
  // and never matches. Measured with real SYNs over loopback (debian:13,
  // iptables 1.8.11 nf_tables AND legacy, nftables 1.1.3): `-p tcp --dport 443
  // -m multiport --dports 22,80`, two multiport lists `22,80` / `443`, two
  // `-m tcp` matches `--dport 22` / `--dport 80`, `--dport 1000:2000` with
  // `--dports 22,80`, `--sport 1024:65535` with `--sports 22,80`, the udp
  // forms, and nft `tcp dport 443 tcp dport { 22, 80 }` / `tcp dport 443 tcp
  // dport 22` / a range with a disjoint set all load with rc 0 and count 0.
  // Overlapping lists count (`--dport 80` + `--dports 22,80`, `1000:2000` +
  // `22,1500`); so do the cases this does NOT judge: multiport `--ports`
  // (either side - `--dport 443 --ports 22,80` matched sport 22 and 80), a
  // `--dport` against a `--sport` (different fields), and negations. Two
  // `-m tcp` matches have a twist on the nf_tables backend: the kernel rule
  // is `tcp dport 22 tcp dport 80` (dead), but iptables-nft-save prints only
  // `-m tcp --dport 80` - and restoring that dump turns the dead rule into a
  // live port-80 accept (measured: 0 packets before, 1 after the round trip).
  //
  // The same side twice in ONE tcp/udp match is a different failure: it does
  // not load (`Only one '--destination-port' allowed`, rc 2, both backends -
  // including a trailing `--dport` that binds back to an already-loaded tcp
  // match), so it is port-option-repeated (error), not a dead rule.
  //
  // Options bind exactly as in multiportOptionsPerMatch above; the values are
  // kept this time. Port names (`--dport ssh`) are not resolved: such a
  // constraint is left out, so the rule can only be judged on the others.
  function portSpecIntervals(spec) {
    const items = String(spec || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (!items.length) return null;
    const norm = items.map((s) => s.replace(/^:(\d+)$/, '0:$1').replace(/^(\d+):$/, '$1:65535'));
    return portIntervals(norm.join(','));
  }
  function intersectIntervals(a, b) {
    const out = [];
    for (const [aL, aH] of a) {
      for (const [bL, bH] of b) {
        const lo = Math.max(aL, bL);
        const hi = Math.min(aH, bH);
        if (lo <= hi) out.push([lo, hi]);
      }
    }
    return out;
  }
  const PROTO_SIDE = { dport: 'dport', 'destination-port': 'dport', sport: 'sport', 'source-port': 'sport' };
  function iptPortConstraints(match) {
    const toks = String(match || '').replace(/"[^"]*"|'[^']*'/g, '""').split(/\s+/).filter(Boolean);
    let proto = '';
    let protoNegated = false;
    let protoInst = null;
    let multi = null;
    const instances = [];
    const valueAt = (i) => {
      let j = i + 1;
      let neg = toks[i - 1] === '!';
      if (toks[j] === '!') { neg = true; j++; }
      return { value: toks[j], negated: neg };
    };
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (t === '-p' || t === '--protocol') {
        if (toks[i - 1] === '!' || toks[i + 1] === '!') protoNegated = true;
        if (toks[i + 1] === '!') i++;
        proto = String(toks[++i] || '').toLowerCase();
        continue;
      }
      if (t === '-m' || t === '--match') {
        const name = String(toks[++i] || '').toLowerCase();
        if (name === 'multiport') instances.push((multi = { kind: 'multiport', opts: [] }));
        else if (name === proto && PROTO_MATCH_OPTS[name]) instances.push((protoInst = { kind: proto, explicit: true, opts: [] }));
        continue;
      }
      if (!t.startsWith('--')) continue;
      const opt = t.slice(2);
      const protoOpts = PROTO_MATCH_OPTS[proto] || [];
      const protoFull = protoOpts.find((o) => o.startsWith(opt));
      if (protoInst && protoFull) {
        if (PROTO_SIDE[protoFull]) protoInst.opts.push({ written: t, side: PROTO_SIDE[protoFull], long: protoFull, ...valueAt(i) });
        continue;
      }
      const mpFull = Object.keys(MULTIPORT_PORT_OPTS).find((o) => o.startsWith(opt));
      if (multi && mpFull) {
        multi.opts.push({ written: t, side: MULTIPORT_PORT_OPTS[mpFull].replace(/s$/, ''), multiport: true, ...valueAt(i) });
        continue;
      }
      if (protoFull) {
        // An option only the protocol match knows: iptables loads it here.
        instances.push((protoInst = { kind: proto, explicit: false, opts: [] }));
        if (PROTO_SIDE[protoFull]) protoInst.opts.push({ written: t, side: PROTO_SIDE[protoFull], long: protoFull, ...valueAt(i) });
      }
    }
    return { proto, protoNegated, instances };
  }
  function spelledIpt(o) {
    return `${o.negated ? '! ' : ''}${o.written} ${o.value}`;
  }
  function detectPortOptionRepeated(result, findings) {
    const format = result.format;
    if (format !== 'iptables' && format !== 'ip6tables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const { instances } = iptPortConstraints(rule.match);
      for (const inst of instances) {
        if (inst.kind === 'multiport') continue;
        for (const side of ['dport', 'sport']) {
          const opts = inst.opts.filter((o) => o.side === side);
          if (opts.length < 2) continue;
          const long = side === 'dport' ? 'destination-port' : 'source-port';
          findings.push({
            id: 'port-option-repeated',
            severity: 'error',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title: `\`${spelledIpt(opts[0])}\` and \`${spelledIpt(opts[1])}\` in one ${inst.kind} match — iptables-restore refuses the file`,
            details: `A ${inst.kind} match takes one \`--${long}\`, and iptables refuses a second one in the same match (*Only one \`--${long}' allowed*, rc 2, measured on both backends). ${RESTORE_REFUSED}. Options bind to the loaded match that knows them, not by position, so a \`--dport\` written after a \`-m multiport\` still lands in the tcp/udp match when that one is already loaded (measured: \`-p tcp --dport 22 -m multiport --dports 80 --dport 443\` is refused the same way). For several ports use one list (\`-m multiport --${side}s 22,80\`); if the two values were meant to hold together, see port-match-never-matches — no packet can carry two ${side === 'dport' ? 'destination' : 'source'} ports.`
          });
          break;
        }
      }
    });
  }
  function nftPortConstraints(raw) {
    const text = String(raw || '').replace(/"(?:[^"\\]|\\.)*"/g, '""');
    const out = [];
    const re = /(?:^|\s)(tcp|udp|udplite|sctp|dccp|th)\s+(dport|sport)\s+/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      const rest = text.slice(re.lastIndex);
      const negated = /^!=/.test(rest);
      const body = rest.replace(/^(?:==|!=)\s*/, '');
      let value = null;
      const set = /^\{([^}]*)\}/.exec(body);
      if (set) {
        const after = body.slice(set[0].length);
        if (!/^\s*:/.test(set[1]) && !/:/.test(set[1])) value = set[1].replace(/\s+/g, '');
        if (/^\s*(?:vmap|map)\b/.test(after)) value = null;
      } else {
        const tok = /^([0-9][0-9-]*)(?=\s|$|;)/.exec(body);
        if (tok) value = tok[1];
      }
      out.push({ proto: m[1], side: m[2], value, negated, spelled: `${m[1]} ${m[2]} ${negated ? '!= ' : ''}${set ? `{ ${set[1].trim()} }` : (body.split(/\s+/)[0] || '')}` });
    }
    return out;
  }
  function detectPortMatchNeverMatches(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      let byside;
      let twoProtoMatches = false;
      if (ipt) {
        const c = iptPortConstraints(rule.match);
        if (c.protoNegated) return;
        // A repeat inside one match does not load: port-option-repeated's
        // (tcp/udp) or multiport-one-option's (a second list in a multiport).
        for (const inst of c.instances) {
          if (inst.kind === 'multiport' ? inst.opts.length > 1
            : ['dport', 'sport'].some((s) => inst.opts.filter((o) => o.side === s).length > 1)) return;
        }
        twoProtoMatches = c.instances.filter((x) => x.kind !== 'multiport').length > 1;
        byside = { dport: [], sport: [] };
        for (const inst of c.instances) {
          for (const o of inst.opts) {
            if (o.negated || !byside[o.side]) continue;
            byside[o.side].push({ spelled: spelledIpt(o), iv: portSpecIntervals(o.value) });
          }
        }
      } else {
        const cons = nftPortConstraints(rule.raw);
        const protos = new Set(cons.map((x) => x.proto).filter((p) => p !== 'th'));
        if (protos.size > 1) return;
        byside = { dport: [], sport: [] };
        for (const o of cons) {
          if (o.negated || o.value === null) continue;
          byside[o.side].push({ spelled: o.spelled, iv: portSpecIntervals(o.value) });
        }
      }
      for (const side of ['dport', 'sport']) {
        const known = byside[side].filter((x) => x.iv);
        if (known.length < 2) continue;
        let common = known[0].iv;
        for (const x of known.slice(1)) common = intersectIntervals(common, x.iv);
        if (common.length) continue;
        const accept = isAcceptAction(rule);
        const what = side === 'dport' ? 'destination' : 'source';
        findings.push({
          id: 'port-match-never-matches',
          severity: 'warning',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: idx,
          title: `${known.map((x) => `\`${x.spelled}\``).join(' and ')} share no port — this rule never matches`,
          details: `A packet has one ${what} port and every match on a rule must hold together, so these leave nothing that could match: the rule loads (rc 0) and its counter stays at 0 (measured with real connections${ipt ? ', iptables nf_tables and legacy alike' : ', nft'}).${accept ? ' The traffic it was written to accept falls through to the rules below — usually the default drop.' : ''} The usual origin is a rule edited from both ends: a \`--dport\` left in front when the port list moved to a multiport, or a list narrowed without the other.${ipt && twoProtoMatches ? ' Two tcp/udp matches here also hide on the nf_tables backend: the kernel keeps both (dead), but iptables-nft-save prints only the last port — so the dump of that box shows a rule that looks live, and restoring the dump really makes it live (measured: 0 packets before the round trip, the last port matching after).' : ''} Keep one list with the ports you mean.`
        });
      }
    });
  }

  // ── log-prefix-too-long / comment-too-long ──────────────────────────
  // Both labels live in fixed-size kernel buffers, and the tools disagree on
  // what to do with a longer one. Measured (iptables 1.8.13 both backends,
  // nft 1.1.x, real loads with NET_ADMIN):
  //   - iptables `--log-prefix`: kept to 29 bytes, SILENTLY — rc 0, no
  //     warning, from the command line and from restore alike. The prefix is
  //     what a fail2ban filter or a SIEM rule greps for, so "FW-DROP-SSH-
  //     BRUTEFORCE: " (30) is logged as "...BRUTEFORCE:" and the alert keyed
  //     on the full string never fires again.
  //   - NFLOG `--nflog-prefix`: legacy keeps 63 bytes; the nf_tables backend
  //     kept 70 of 70. Truncated on one backend only.
  //   - iptables `--comment`: kept to 255 bytes, silently.
  //   - nft `log prefix`: 128 bytes or more is refused ("log prefix is too
  //     long"); nft `comment`: more than 128 refused ("comment too long, 128
  //     characters maximum allowed") — and `nft -f` is atomic, so the whole
  //     ruleset with it.
  // Lengths are bytes (the kernel's char arrays), so a UTF-8 label runs out
  // sooner than its character count suggests.
  function utf8Length(s) {
    let n = 0;
    for (const ch of s) {
      const c = ch.codePointAt(0);
      n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    }
    return n;
  }

  function truncateUtf8(s, max) {
    let out = '';
    let n = 0;
    for (const ch of s) {
      const len = utf8Length(ch);
      if (n + len > max) break;
      out += ch;
      n += len;
    }
    return out;
  }

  // The value after `key`: "double", 'single' or a bare token.
  function quotedValueAfter(raw, keyRe) {
    const m = new RegExp(keyRe.source + String.raw`\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+))`).exec(raw);
    if (!m) return null;
    return m[1] != null ? m[1].replace(/\\(.)/g, '$1') : m[2] != null ? m[2] : m[3];
  }

  const IPT_LOG_PREFIX_MAX = 29;
  const IPT_NFLOG_PREFIX_MAX = 63;
  const IPT_COMMENT_MAX = 255;
  const NFT_LOG_PREFIX_MAX = 127;
  const NFT_COMMENT_MAX = 128;
  const NFT_REFUSED = '`nft -f` is atomic: the ENTIRE ruleset is refused, and the firewall never comes up at boot';

  function eachRule(result, fn) {
    for (const table of result.tables) {
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => fn(rule, idx, chain, table));
      }
    }
  }

  function detectLogPrefixTooLong(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw || '');
      const base = { table: table.name, tableFamily: table.family || null, chain: chain.name, ruleIdx: idx };
      if (ipt) {
        for (const [key, max, nflog] of [['--log-prefix', IPT_LOG_PREFIX_MAX, false], ['--nflog-prefix', IPT_NFLOG_PREFIX_MAX, true]]) {
          const value = quotedValueAfter(raw, new RegExp(`(?:^|\\s)${key}`));
          if (value == null || utf8Length(value) <= max) continue;
          const kept = truncateUtf8(value, max);
          findings.push({
            id: 'log-prefix-too-long',
            severity: nflog ? 'info' : 'warning',
            ...base,
            title: nflog
              ? `\`${key}\` is ${utf8Length(value)} bytes; the legacy backend keeps ${max}`
              : `\`${key}\` is ${utf8Length(value)} bytes; the kernel keeps ${max} — silently`,
            details: nflog
              ? `NFLOG stores at most ${max} bytes of prefix on the legacy backend (measured: a longer one is cut, rc 0, no warning); the nf_tables backend kept 70 of 70. On a legacy box the log lines read "${kept}". Keep it within ${max} bytes so both backends log the same label.`
              : `The LOG target keeps at most ${max} bytes of prefix and cuts the rest without a word — rc 0, no warning, from the command line and from iptables-restore, both backends (measured). Every line this rule logs reads "${kept}"${utf8Length(kept) < max ? ' plus half of the next character (it counts bytes and cuts a multi-byte UTF-8 character in two — measured)' : ''}, so a fail2ban filter or SIEM rule that greps for the full prefix never matches. Shorten it to ${max} bytes or fewer (the trailing space counts).`
          });
        }
        return;
      }
      const value = quotedValueAfter(raw, /(?:^|\s)log\b(?:\s+(?!prefix\b)\S+)*?\s+prefix/);
      if (value == null || utf8Length(value) <= NFT_LOG_PREFIX_MAX) return;
      findings.push({
        id: 'log-prefix-too-long',
        severity: 'error',
        ...base,
        title: `\`log prefix\` is ${utf8Length(value)} bytes; nft accepts ${NFT_LOG_PREFIX_MAX} — the ruleset will not load`,
        details: `nft refuses a log prefix of ${NFT_LOG_PREFIX_MAX + 1} bytes or more at load time (measured: "log prefix is too long"), and ${NFT_REFUSED}. Shorten it to ${NFT_LOG_PREFIX_MAX} bytes — and note that a box still on iptables would keep only the first ${IPT_LOG_PREFIX_MAX}.`
      });
    });
  }

  function detectCommentTooLong(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw || '');
      const value = quotedValueAfter(raw, ipt ? /(?:^|\s)--comment/ : /(?:^|\s)comment/);
      if (value == null) return;
      const len = utf8Length(value);
      const base = { table: table.name, tableFamily: table.family || null, chain: chain.name, ruleIdx: idx };
      if (ipt && len > IPT_COMMENT_MAX) {
        findings.push({
          id: 'comment-too-long',
          severity: 'info',
          ...base,
          title: `\`--comment\` is ${len} bytes; the kernel keeps ${IPT_COMMENT_MAX} — silently`,
          details: `The comment match stores at most ${IPT_COMMENT_MAX} bytes and drops the rest with no warning (measured, both backends): \`iptables-save\` gives back a different comment than the one written, so a diff against this file — or a tool keyed on the comment, like a config-management marker — sees a change that is not one.`
        });
      } else if (!ipt && len > NFT_COMMENT_MAX) {
        findings.push({
          id: 'comment-too-long',
          severity: 'error',
          ...base,
          title: `\`comment\` is ${len} bytes; nft accepts ${NFT_COMMENT_MAX} — the ruleset will not load`,
          details: `nft refuses a rule comment over ${NFT_COMMENT_MAX} bytes at load time (measured: "comment too long, 128 characters maximum allowed"), and ${NFT_REFUSED}. Shorten it, or move the prose to a \`#\` comment line, which has no limit.`
        });
      }
    });
  }

  // ── jump-to-undefined-chain ──────────────────────────────────────────
  // A jump to a chain that does not exist in THIS table is not a dead rule:
  // it is a file that does not load. Measured (iptables 1.8.11, both
  // backends, and nft 1.1.3), every shape refused, 0 rules loaded:
  //   - `-j SSH_IN` with no `:SSH_IN` line         "Chain 'SSH_IN' does not exist"
  //   - `-j accept` (targets are case-sensitive: lowercase is a chain name)
  //   - `-j NATCHAIN` from filter, NATCHAIN declared in *nat — chains are
  //     per table
  //   - `-A LOGDROP ...` with no `:LOGDROP` / -N — appending does not create
  //   - nft `jump ssh_in` with no chain ssh_in ("Could not process rule")
  // And the trap that makes it worth a smell: `iptables-restore --test` with
  // the nf_tables backend (the default on every current distro) returned 0
  // for all four iptables files; only the legacy backend's --test refused
  // them. The dry run says the file is fine; the boot that replays it ends
  // with the box open (see RESTORE_REFUSED for exactly what still loads).
  const IPT_BUILTIN_CHAINS = new Set(['INPUT', 'OUTPUT', 'FORWARD', 'PREROUTING', 'POSTROUTING']);
  function detectJumpToUndefinedChain(result, findings) {
    const format = result.format;
    const isIpt = format === 'iptables' || format === 'ip6tables';
    if (!isIpt && format !== 'nftables') return;
    for (const table of result.tables) {
      const chains = table.chains || [];
      // A fragment with no declarations at all (a pasted handful of -A
      // lines) says nothing about which chains exist.
      if (isIpt && !chains.some((c) => c.declared)) continue;
      if (!isIpt && chains.length === 0) continue;
      const names = new Set(chains.map((c) => c.name));
      const where = isIpt ? `*${table.name}` : `table ${table.family ? table.family + ' ' : ''}${table.name}`;
      if (isIpt) {
        for (const chain of chains) {
          if (chain.declared !== false || IPT_BUILTIN_CHAINS.has(chain.name)) continue;
          findings.push({
            id: 'jump-to-undefined-chain',
            severity: 'error',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: null,
            title: `Rules are appended to ${chain.name}, which ${where} never declares — iptables-restore refuses the file`,
            details: `Appending does not create a chain: measured (iptables 1.8.11), \`-A ${chain.name} ...\` with no \`:${chain.name} - [0:0]\` line (or \`-N ${chain.name}\`) is refused with "Chain '${chain.name}' does not exist" — ${RESTORE_REFUSED}. \`iptables-restore --test\` does NOT catch it with the nf_tables backend (rc 0, measured); only a real load or the legacy backend does. Declare the chain at the top of the *${table.name} section.`
          });
        }
      }
      for (const chain of chains) {
        (chain.rules || []).forEach((rule, idx) => {
          if (!rule.isJumpToChain || !rule.action) return;
          if (names.has(rule.action) || (isIpt && IPT_BUILTIN_CHAINS.has(rule.action))) return;
          const verb = isIpt ? (rule.isGoto ? '-g' : '-j') : (rule.isGoto ? 'goto' : 'jump');
          const upper = String(rule.action).toUpperCase();
          const caseHint = isIpt && rule.action !== upper && (upper === 'ACCEPT' || upper === 'DROP' || upper === 'REJECT' || upper === 'RETURN' || upper === 'LOG')
            ? ` Targets are case-sensitive: \`${verb} ${rule.action}\` names a CHAIN called "${rule.action}", not the ${upper} target — write \`${verb} ${upper}\`.`
            : '';
          findings.push({
            id: 'jump-to-undefined-chain',
            severity: 'error',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title: `\`${verb} ${rule.action}\` — no chain ${rule.action} in ${where}, so the whole file is refused`,
            details: isIpt
              ? `Measured (iptables 1.8.11): a jump to a chain the table does not declare is refused ("Chain '${rule.action}' does not exist" on the nf_tables backend, "Couldn't load target" on legacy): ${RESTORE_REFUSED}. Chains are per table: one declared in another *table section does not count. \`iptables-restore --test\` does NOT catch this with the nf_tables backend (rc 0, measured). If ${rule.action} is an extension target firewallscope does not know, ignore this.${caseHint}`
              : `Measured (nft 1.1.3): \`${verb} ${rule.action}\` with no chain ${rule.action} in the table fails with "Could not process rule: No such file or directory", and \`nft -f\` is atomic — none of the file loads. Define the chain (anywhere in the table: nft resolves the whole file first), or fix the name.`
          });
        });
      }
    }
  }


  // ── docker-user-unfiltered ─────────────────────────────────────────
  // The most famous iptables surprise of the container era: a published
  // Docker port never traverses INPUT. The packet is DNATed in the nat
  // DOCKER chain (jumped from PREROUTING) and delivered through FORWARD —
  // so every carefully-curated INPUT rule in the paste is blind to it, ufw
  // included (its user rules live in INPUT too). Appending to FORWARD is no
  // better: Docker re-inserts its own jumps at the TOP of FORWARD on every
  // restart, so admin rules sink below the accepts. The ONE chain Docker
  // creates for the operator, consults first, and guarantees never to
  // touch is DOCKER-USER — and its factory content is a single RETURN,
  // i.e. no filtering at all. Docker managing the firewall + published
  // ports + a factory DOCKER-USER = every published port reachable from
  // anywhere the host routes, whatever the rest of the ruleset says.
  //
  // Note the rest of the DNAT family cannot speak here: those detectors
  // are dispatched on nat/PREROUTING itself, and Docker's DNATs live in
  // the user chain DOCKER. This smell is the mechanism-level counterpart —
  // and the ruleset-side view of dockerscope's `port-public` (a compose
  // file publishing 5432 to 0.0.0.0 lands as exactly this DNAT).
  //
  // Three conditions, all visible in the paste, keep it honest:
  //  - the filter table shows Docker's wiring (a DOCKER-USER chain jumped
  //    from the built-in FORWARD) — without the jump nothing consults it;
  //  - DOCKER-USER is factory content: empty, or nothing but RETURN. One
  //    real rule means the operator knows the mechanism — judging their
  //    rules' quality is other smells' job;
  //  - at least one port is actually published: a DNAT rule in a chain
  //    named DOCKER. No DNAT (internal-only networks, no -p flags) means
  //    nothing is exposed and the empty chain is simply Docker's default.
  // ufw pastes are exempt by construction (ufw status never shows Docker's
  // chains — which is itself part of the trap this smell describes).
  function detectDockerUserUnfiltered(result, findings) {
    const format = result.format;
    if (format === 'ufw') return;
    const tables = result.tables || [];

    let filterTable = null;
    let dockerUser = null;
    for (const table of tables) {
      if (!isFilteringTable(table, format)) continue;
      const du = (table.chains || []).find((c) => String(c.name) === 'DOCKER-USER');
      if (!du) continue;
      const fwd = (table.chains || []).find((c) => isBuiltInForwardChain(c, format));
      if (!fwd) continue;
      const wired = (fwd.rules || []).some((r) => r.isJumpToChain && r.action === 'DOCKER-USER');
      if (!wired) continue;
      filterTable = table;
      dockerUser = du;
      break;
    }
    if (!dockerUser) return;

    const noop = (dockerUser.rules || []).every(
      (r) => String(r.action || '').toUpperCase() === 'RETURN'
    );
    if (!noop) return;

    const published = [];
    for (const table of tables) {
      for (const chain of table.chains || []) {
        if (String(chain.name) !== 'DOCKER') continue;
        for (const rule of chain.rules || []) {
          if (String(rule.action || '').toUpperCase() !== 'DNAT') continue;
          const t = rule.tokens || {};
          published.push(t.dport != null ? String(t.dport) : '?');
        }
      }
    }
    if (published.length === 0) return;

    const plural = published.length === 1 ? 'port' : 'ports';
    findings.push({
      id: 'docker-user-unfiltered',
      severity: 'warning',
      table: filterTable.name,
      tableFamily: filterTable.family || null,
      chain: dockerUser.name,
      ruleIdx: null,
      title: `Docker publishes ${plural} ${published.join(', ')} and DOCKER-USER filters nothing`,
      details: `A published container port never traverses INPUT: the packet is DNATed in the nat DOCKER chain and delivered through FORWARD, so every INPUT rule in this ruleset is blind to it (ufw's user rules included). Appending to FORWARD is no better — Docker re-inserts its own jumps at the top on every restart. The one chain Docker consults first and guarantees to leave alone is DOCKER-USER, and here it only RETURNs: the published ${plural} are reachable from anywhere the host routes. Put the restriction there, e.g. \`iptables -I DOCKER-USER -i <wan-iface> ! -s 10.0.0.0/8 -j DROP\` — and mind that the packet is already rewritten by then, so match the original published port with \`-m conntrack --ctdir ORIGINAL --ctorigdstport <port>\`, not \`--dport\`.`
    });
  }

  // A DNAT in nat/PREROUTING rewrites the packet BEFORE the filter table
  // sees it — but the rewritten packet still has to survive FORWARD. Publish
  // :2222 -> 10.0.0.20:22 and forget the matching `FORWARD -d 10.0.0.20
  // --dport 22 ACCEPT`, and a deny-postured FORWARD silently drops it: the
  // port-forward looks configured, the service is dark, and the operator
  // debugs the DNAT for an hour. The exact opposite failure of
  // exposed-via-dnat (there the forward WORKS and exposes an admin port) —
  // they compose: a sample can trip one, the other, or neither.
  //
  // Fires only when FORWARD is deny-postured (an open FORWARD forwards
  // everything, nothing is blocked) and no ACCEPT rule covers the target.
  // Conservative: a conntrack ESTABLISHED/RELATED rule doesn't count (the
  // first forwarded packet is NEW), but any accept whose destination and
  // port cover the target suppresses the finding — including ones with
  // matches we don't model, so we never cry "blocked" over a rule we can't
  // fully read. REDIRECT and DNAT-to-loopback (any 127/8 address, not just
  // 127.0.0.1 — 127.0.0.53 is systemd-resolved) are skipped: they don't
  // forward anywhere, the rewritten packet is delivered locally.
  function detectDnatForwardBlocked(result, findings) {
    if (!window.FirewallScope || typeof window.FirewallScope.extractDnatRewrite !== 'function') return;
    const extract = window.FirewallScope.extractDnatRewrite;
    const tables = result.tables || [];
    const format = result.format;

    let fwd = null;
    for (const table of tables) {
      if (!isFilteringTable(table, format)) continue;
      fwd = (table.chains || []).find((c) => isBuiltInForwardChain(c, format));
      if (fwd) break;
    }
    if (!fwd) return; // no FORWARD chain visible → can't reason about it
    const denyPosture =
      isDropPolicy(fwd.policy) || isRejectPolicy(fwd.policy) || hasFinalCatchAllDrop(fwd);
    if (!denyPosture) return;

    for (const table of tables) {
      for (const chain of table.chains || []) {
        if (!isNatPreroutingChain(table, chain, format)) continue;
        const rules = chain.rules || [];
        for (let i = 0; i < rules.length; i++) {
          const rule = rules[i];
          if (String(rule.action || '').toUpperCase() !== 'DNAT') continue;
          const rw = extract(rule);
          if (!rw || !rw.destination || rw.dport == null) continue;
          if (cidrSubsetOrAny(rw.destination, '127.0.0.0/8')) continue; // local, not forwarded
          if (forwardCoversTarget(fwd, rw.destination, rw.dport)) continue;
          findings.push({
            id: 'dnat-forward-blocked',
            severity: 'warning',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: i,
            title: `Port-forward to ${rw.destination}:${rw.dport} is dropped by FORWARD`,
            details: `This DNAT rewrites to ${rw.destination}:${rw.dport}, but the deny-postured FORWARD chain has no ACCEPT rule for that destination and port — the rewritten packet is dropped and the forward never works. Add \`FORWARD -d ${rw.destination} -p tcp --dport ${rw.dport} -j ACCEPT\` (nft: \`ip daddr ${rw.destination} tcp dport ${rw.dport} accept\`).`
          });
        }
      }
    }
  }

  // A conntrack rule that only accepts existing flows can't be what lets a
  // freshly-forwarded (NEW) connection through.
  function isEstablishedOnlyRule(rule) {
    const raw = String(rule.raw || '');
    const m = raw.match(/(?:--ctstate|ct\s+state)\s+(\{[^}]*\}|[A-Za-z,]+)/i);
    if (!m) return false;
    const states = m[1].replace(/[{}\s]/g, '').toUpperCase();
    return /ESTABLISHED|RELATED/.test(states) && !/\bNEW\b/.test(states);
  }

  // Does some ACCEPT rule in FORWARD let a NEW connection to destIp:dport
  // through? Destination and port use the same subset arithmetic as
  // shadowed-rule; an unconstrained field covers everything.
  function forwardCoversTarget(fwd, destIp, dport) {
    for (const rule of fwd.rules || []) {
      if (!isAcceptAction(rule)) continue;
      if (isEstablishedOnlyRule(rule)) continue;
      const t = rule.tokens || {};
      if (!cidrSubsetOrAny(destIp, t.destination)) continue;
      if (!portSubsetOrAny(String(dport), t.dport)) continue;
      return true;
    }
    return false;
  }

  // IPv6 is the forgotten front door: nftables families are independent
  // pipelines, so a carefully deny-postured `table ip` filters ONLY IPv4 —
  // every dual-stack service is still reachable over the address the LAN's
  // router advertisements handed each host, and attackers scan v6 too.
  // Fires only for nftables pastes: an iptables-save dump can't show the
  // other family (ip6tables may well be fine), and ufw manages both stacks
  // itself. Only when some family-ip input hook is deny-postured — that
  // posture proves filtering was intended, so its absence for v6 is almost
  // never a choice. If an ip6/inet input hook EXISTS but is wide open,
  // missing-input-drop already says the important thing about that chain.
  function detectIpv6Unfiltered(result, findings) {
    const tables = result.tables || [];
    const denyPosture = (c) =>
      isDropPolicy(c.policy) || isRejectPolicy(c.policy) || hasFinalCatchAllDrop(c);
    let lockedTable = null;
    let lockedChain = null;
    for (const table of tables) {
      if ((table.family || 'ip') !== 'ip') continue;
      const chain = (table.chains || []).find(
        (c) => c.builtIn && c.hook === 'input' && denyPosture(c)
      );
      if (chain) { lockedTable = table; lockedChain = chain; break; }
    }
    if (!lockedTable) return;
    const v6Covered = tables.some(
      (t) =>
        (t.family === 'ip6' || t.family === 'inet') &&
        (t.chains || []).some((c) => c.builtIn && c.hook === 'input')
    );
    if (v6Covered) return;
    findings.push({
      id: 'ipv6-unfiltered',
      severity: 'warning',
      table: lockedTable.name,
      tableFamily: lockedTable.family || null,
      chain: lockedChain.name,
      ruleIdx: null,
      title: 'IPv4 input is filtered but IPv6 is not',
      details: `Table ip ${lockedTable.name} deny-postures its input hook, but no ip6 or inet table hooks input at all. nftables families are independent pipelines: every dual-stack service is reachable over IPv6 unfiltered. Add an inet table (or mirror the rules in a family ip6 table).`
    });
  }

  function flagMissingInputDrop(chain, table, findings) {
    if (isDropPolicy(chain.policy) || isRejectPolicy(chain.policy)) return;
    if (hasFinalCatchAllDrop(chain)) return;
    findings.push({
      id: 'missing-input-drop',
      severity: 'error',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: null,
      title: `Chain ${chain.name} has no default-deny`,
      details: `Policy is ${chain.policy || 'ACCEPT'} and there is no catch-all DROP / REJECT rule at the end. Unmatched packets are accepted.`
    });
  }

  // ufw's whole UX is `ufw allow <port>` — but under `Default: allow` every
  // packet is accepted before the rule list matters, so those allows are
  // DECORATIVE: the output reads like a whitelist while restricting nothing.
  // missing-input-drop already reports the open door (error, the policy
  // axis); this reports the lie in the list (warning, the rules axis) — the
  // same silent-no-op family as dockerscope's ports-with-host-network.
  // Two exemptions keep it honest: an ALLOW with a DENY/REJECT *below* it
  // still does real work (it can punch a hole through that deny — different
  // problem, not a no-op), and LIMIT rules keep their throttle either way.
  // ufw-only on purpose: raw iptables/nft pastes can be partial rulesets,
  // and the whitelist illusion is ufw's own UX.
  // ufw lists the IPv4 rules first and the whole IPv6 block ("(v6)") after
  // them, in ONE list — but the two stacks are separate universes: a v6 rule
  // sitting "below" a v4 rule can neither save it nor shadow it. Every
  // position-based judgement over a ufw chain must partition first (measured:
  // a v4 deny added after `allow 80` sat ABOVE the v6 allows, and judging the
  // flat list called it functional when it was dead).
  function ufwFamilyPartitions(chain) {
    const v4 = [];
    const v6 = [];
    for (let i = 0; i < chain.rules.length; i++) {
      (/\(v6\)/.test(chain.rules[i].raw || '') ? v6 : v4).push(i);
    }
    return [v4, v6];
  }

  function detectAllowUnderDefaultAllow(chain, table, findings, format) {
    if (format !== 'ufw') return;
    if ((chain.policy || '').toUpperCase() !== 'ACCEPT') return;
    if (!chain.rules || chain.rules.length === 0) return;
    const noOps = [];
    for (const idxs of ufwFamilyPartitions(chain)) {
      let lastDeny = -1;
      for (let k = 0; k < idxs.length; k++) {
        const a = (chain.rules[idxs[k]].action || '').toUpperCase();
        if (a === 'DROP' || a === 'REJECT') lastDeny = k;
      }
      for (let k = lastDeny + 1; k < idxs.length; k++) {
        if ((chain.rules[idxs[k]].action || '').toUpperCase() === 'ACCEPT') noOps.push(idxs[k]);
      }
    }
    if (noOps.length === 0) return;
    noOps.sort((a, b) => a - b);
    const plural = noOps.length === 1 ? 'rule is a no-op' : 'rules are no-ops';
    findings.push({
      id: 'allow-under-default-allow',
      severity: 'warning',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: noOps[0],
      title: `${noOps.length} allow ${plural} under ${chain.name}'s default-allow policy`,
      details: 'The default already accepts everything, so these allow rules restrict nothing — the list reads like a whitelist but is decorative. Set the default to deny (`ufw default deny incoming`) to make the allows real, or delete them. Allows sitting above a deny rule are not flagged: those still punch holes through it. IPv4 and IPv6 are judged as the separate stacks they are.'
    });
  }

  // The mirror image: under `Default: deny (incoming)` a DENY rule with no
  // allow below it refuses what the policy already refuses — decorative, and
  // it reads like extra hardening. Three things keep their job and are spared:
  // a deny ABOVE an allow/limit (it carves an exception out of it — ufw is
  // first-match), a REJECT under a deny policy (the policy drops silently,
  // the rule answers with a reset: a different, observable refusal — and
  // vice versa under `default reject`), and a `(log)` rule (it changes what
  // you SEE even when it cannot change the verdict).
  function detectDenyUnderDefaultDeny(chain, table, findings, format) {
    if (format !== 'ufw') return;
    const policy = (chain.policy || '').toUpperCase();
    if (policy !== 'DROP' && policy !== 'REJECT') return;
    if (!chain.rules || chain.rules.length === 0) return;
    const noOps = [];
    for (const idxs of ufwFamilyPartitions(chain)) {
      let lastAllow = -1;
      for (let k = 0; k < idxs.length; k++) {
        const a = (chain.rules[idxs[k]].action || '').toUpperCase();
        if (a === 'ACCEPT' || a === 'LIMIT') lastAllow = k;
      }
      for (let k = lastAllow + 1; k < idxs.length; k++) {
        const rule = chain.rules[idxs[k]];
        const a = (rule.action || '').toUpperCase();
        if (a !== policy) continue;               // the other refusal mode is real work
        if (/\(log\)/i.test(rule.raw || '')) continue; // observability is real work
        noOps.push(idxs[k]);
      }
    }
    if (noOps.length === 0) return;
    noOps.sort((a, b) => a - b);
    const plural = noOps.length === 1 ? 'rule is a no-op' : 'rules are no-ops';
    const mode = policy === 'REJECT' ? 'reject' : 'deny';
    findings.push({
      id: 'deny-under-default-deny',
      severity: 'info',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: noOps[0],
      title: `${noOps.length} ${mode} ${plural} under ${chain.name}'s default-${mode} policy`,
      details: `The default already refuses everything these rules refuse, and no allow below them needs the exception — they read like extra hardening while doing nothing. Denies above an allow are spared (they carve exceptions out of it), a REJECT under a deny policy is spared (a reset instead of a silent drop is a different refusal), and \`(log)\` rules are spared (they change what you see). IPv4 and IPv6 are judged as the separate stacks they are.`
    });
  }

  // A dport that opens more than this many ports at once, from any source, is
  // almost always a mistake (e.g. `--dport 1024:65535`). Ordinary app ranges
  // (a few hundred ports) stay under it and are not flagged.
  const WIDE_PORT_THRESHOLD = 1024;

  function scanChainRules(chain, table, findings) {
    const isBuiltIn = chain.builtIn !== false; // many parsers omit the flag for built-ins
    for (let i = 0; i < chain.rules.length; i++) {
      const rule = chain.rules[i];
      if (!isAcceptAction(rule)) continue;
      if (!isSourceAny(rule)) continue;

      // A very wide range subsumes any admin ports it contains, so check it
      // first and report the range rather than a misleading single-port hit.
      const span = dportSpan(rule);
      if (span > WIDE_PORT_THRESHOLD) {
        findings.push({
          id: 'wide-open-port-range',
          severity: 'warning',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: i,
          title: `Accepts a wide port range (${span} ports) from any source`,
          details: rule.raw || ''
        });
        continue;
      }

      const portHit = matchAdminPort(rule);
      if (portHit) {
        findings.push({
          id: 'exposed-admin-port',
          severity: 'error',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: i,
          title: `${portHit.service} (port ${portHit.port}) accepted from any source`,
          details: rule.raw || ''
        });
        continue;
      }

      if (isBuiltIn && hasNoPortRestriction(rule) && !isLoopbackRule(rule) && !isLoopbackOutRule(rule) &&
          !isEstablishedRule(rule) && !isDnatStatusRule(rule)) {
        findings.push({
          id: 'permissive-accept',
          severity: 'warning',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: i,
          title: 'Accepts all traffic from any source',
          details: rule.raw || ''
        });
      }
    }
  }

  function isBuiltInInputChain(chain, format) {
    if (format === 'nftables') return isNftFilterHook(chain, 'input');
    return chain.name === 'INPUT';
  }

  function isBuiltInForwardChain(chain, format) {
    if (format === 'nftables') return isNftFilterHook(chain, 'forward');
    return chain.name === 'FORWARD';
  }

  function isBuiltInOutputChain(chain, format) {
    if (format === 'nftables') return isNftFilterHook(chain, 'output');
    return chain.name === 'OUTPUT';
  }

  // A locked-down INPUT next to a wide-open OUTPUT is what post-compromise
  // tooling counts on: reverse shells, exfiltration and C2 beacons all dial
  // *out*, and ingress filtering never sees them. Flagged only when some
  // INPUT-like chain in the same table has a deny posture — on a firewall
  // open in both directions, missing-input-drop already says the important
  // thing and this would be noise on top. Info severity: egress filtering is
  // defense in depth, not an open door.
  function detectUnrestrictedEgress(table, findings, format) {
    const chains = table.chains || [];
    const denyPosture = (c) =>
      isDropPolicy(c.policy) || isRejectPolicy(c.policy) || hasFinalCatchAllDrop(c);
    const lockedInput = chains.find((c) => isBuiltInInputChain(c, format) && denyPosture(c));
    if (!lockedInput) return;
    for (const chain of chains) {
      if (!isBuiltInOutputChain(chain, format)) continue;
      if (denyPosture(chain)) continue;
      findings.push({
        id: 'unrestricted-egress',
        severity: 'info',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: null,
        title: `${lockedInput.name} is locked down but egress is unrestricted`,
        details: `${chain.name} has policy ${chain.policy || 'ACCEPT'} and no catch-all deny, so any process on this host can connect out anywhere. Ingress filtering does not stop what already runs inside — consider egress filtering: allow loopback, ESTABLISHED, DNS/NTP and the destinations the host actually needs, then default-deny the rest.`
      });
    }
  }

  // FORWARD with policy ACCEPT and no catch-all deny routes anything between
  // any interfaces the moment ip_forward is on — the classic way a Docker or
  // VPN host quietly becomes an open router. Warning rather than error: on a
  // non-routing host (ip_forward=0) the chain never sees a packet, which the
  // ruleset alone can't tell us.
  function flagForwardNoDefaultDeny(chain, table, findings) {
    if (isDropPolicy(chain.policy) || isRejectPolicy(chain.policy)) return;
    if (hasFinalCatchAllDrop(chain)) return;
    findings.push({
      id: 'forward-no-default-deny',
      severity: 'warning',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: null,
      title: `Chain ${chain.name} routes anything — no default-deny`,
      details: `Policy is ${chain.policy || 'ACCEPT'} and there is no catch-all DROP / REJECT rule. If IP forwarding is enabled, this host forwards traffic between any networks it can reach.`
    });
  }

  // A deny-posture INPUT without an ESTABLISHED,RELATED accept drops the
  // replies to the host's own outbound connections — DNS answers, apt/dnf
  // downloads, everything. Skipped for ufw: its iptables backend inserts the
  // conntrack rule automatically and `ufw status` never shows it.
  function flagMissingEstablishedAccept(chain, table, findings, format) {
    if (format === 'ufw') return;
    const hasDenyPosture =
      isDropPolicy(chain.policy) ||
      isRejectPolicy(chain.policy) ||
      hasFinalCatchAllDrop(chain);
    if (!hasDenyPosture) return;
    const allowsEstablished = (chain.rules || []).some(r => isAcceptAction(r) && isEstablishedRule(r));
    if (allowsEstablished) return;
    findings.push({
      id: 'missing-established-accept',
      severity: 'warning',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: null,
      title: `${chain.name} has default-deny but never accepts ESTABLISHED traffic`,
      details: 'No `-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT` (or nft `ct state established,related accept`) rule found. Replies to this host\'s own outbound connections (DNS answers, package downloads) will be dropped.'
    });
  }

  // A user-defined chain that no packet can ever reach is dead configuration —
  // and worse than clutter: an ACCEPT sitting in an unwired chain reads as if
  // it were active. Reachability is computed by BFS from the built-in chains
  // (following jump/goto within the table), so a chain referenced only by
  // another dead chain is flagged too. Skipped for ufw (its status output has
  // no user chains) and for tables with no built-in chain at all (a partial
  // paste — reachability can't be reasoned about).
  function detectUnusedChains(table, findings, format) {
    if (format === 'ufw') return;
    const chains = table.chains || [];
    const byName = new Map(chains.map(c => [c.name, c]));
    const visited = new Set();
    const queue = [];
    for (const chain of chains) {
      if (chain.builtIn === true) {
        visited.add(chain.name);
        queue.push(chain);
      }
    }
    if (queue.length === 0) return;
    while (queue.length) {
      const chain = queue.shift();
      for (const rule of chain.rules || []) {
        if (!rule.isJumpToChain || !rule.action) continue;
        const target = byName.get(rule.action);
        if (target && !visited.has(target.name)) {
          visited.add(target.name);
          queue.push(target);
        }
      }
    }
    for (const chain of chains) {
      if (visited.has(chain.name)) continue;
      const ruleCount = (chain.rules || []).length;
      findings.push({
        id: 'unused-chain',
        severity: ruleCount > 0 ? 'warning' : 'info',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: null,
        title: `Chain ${chain.name} is never reached`,
        details: ruleCount > 0
          ? `No reachable chain jumps to ${chain.name}, so its ${ruleCount} rule${ruleCount === 1 ? '' : 's'} never see a packet. If they were meant to be active, the jump is missing; if not, the chain is dead weight.`
          : `Defined but empty and never jumped to — dead configuration, safe to delete.`
      });
    }
  }

  // An IPv6 default-deny INPUT that never accepts ICMPv6 doesn't harden the
  // host — it breaks it. Neighbor Discovery (the IPv6 replacement for ARP)
  // runs over ICMPv6, so dropping it kills address resolution, SLAAC and
  // router discovery; Path MTU Discovery dies with it (IPv6 routers never
  // fragment, so black-holed big packets just hang). Skipped for ufw (its
  // before6.rules accepts ICMPv6 invisibly) and for plain iptables (an
  // IPv4-only ruleset says nothing about the host's IPv6 posture).
  function flagIcmpv6Blocked(chain, table, findings, format) {
    if (format === 'ufw' || format === 'iptables') return;
    if (format === 'nftables') {
      const fam = String(table.family || '').toLowerCase();
      if (fam !== 'ip6' && fam !== 'inet') return;
    }
    const hasDenyPosture =
      isDropPolicy(chain.policy) ||
      isRejectPolicy(chain.policy) ||
      hasFinalCatchAllDrop(chain);
    if (!hasDenyPosture) return;
    if (chainAcceptsIcmpv6(chain, table, new Set())) return;
    findings.push({
      id: 'icmpv6-blocked',
      severity: 'error',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: null,
      title: `${chain.name} default-denies IPv6 but never accepts ICMPv6`,
      details: 'IPv6 needs ICMPv6 to function: Neighbor Discovery (the ARP replacement) and Path MTU Discovery both run over it. Blocking it breaks address resolution and black-holes large packets. Add `-p ipv6-icmp -j ACCEPT` (nft: `meta l4proto ipv6-icmp accept`) before the deny.'
    });
  }

  // True if the chain — or any chain it jumps to, followed recursively within
  // the same table — has an ACCEPT that matches ICMPv6.
  function chainAcceptsIcmpv6(chain, table, seen) {
    if (seen.has(chain.name)) return false;
    seen.add(chain.name);
    for (const rule of chain.rules || []) {
      if (isAcceptAction(rule) && isIcmpv6Rule(rule)) return true;
      if (rule.isJumpToChain && rule.action) {
        const target = (table.chains || []).find(c => c.name === rule.action);
        if (target && chainAcceptsIcmpv6(target, table, seen)) return true;
      }
    }
    return false;
  }

  function isIcmpv6Rule(rule) {
    const proto = String((rule.tokens && rule.tokens.protocol) || '').toLowerCase();
    if (proto === 'icmpv6' || proto === 'ipv6-icmp' || proto === 'icmp6') return true;
    // nftables spellings never land in tokens.protocol: `ip6 nexthdr icmpv6`,
    // `meta l4proto ipv6-icmp`, `icmpv6 type ...`
    const text = `${rule.raw || ''} ${rule.match || ''}`;
    return /icmpv6|ipv6-icmp|icmp6/i.test(text);
  }

  // ── icmp-pmtud-blocked ─────────────────────────────────────────────
  // The IPv4 sibling of icmpv6-blocked, scoped to the one message IPv4
  // genuinely cannot live without: ICMP type 3 (destination-unreachable,
  // whose code 4 is fragmentation-needed). TCP sends every segment with
  // DF set and relies on routers answering "too big" with that message;
  // a firewall that swallows it turns any smaller-MTU path (VPN, PPPoE,
  // tunnels) into a black hole — the handshake's small packets pass, the
  // payload's full-size ones vanish, connections just hang. Two triggers:
  // an explicit ICMP drop with no covering accept before it (the classic
  // "block ping" rule that takes PMTUD down with it), and a deny-posture
  // chain that never accepts ICMP at all. Quiet when ICMP is accepted
  // broadly / type 3 explicitly, or when a RELATED-state accept lets
  // conntrack pass the errors for tracked connections — ESTABLISHED
  // alone is not enough, ICMP errors about a connection are RELATED.
  // The trap with a name of its own: "drop all ICMP but ping" written as a
  // negation (`! --icmp-type echo-request -j DROP`, nft `icmp type !=
  // echo-request drop`) reads like a scoped drop and is a drop of every
  // other message, fragmentation-needed included — measured with a real
  // 1400-byte hop: 0 of 300,000 bytes of a TCP transfer got through, and
  // the same rule without the `!` let all of them through. Type matches
  // are judged by what they take in (icmpMatchCovers), not by spelling.
  // Skipped for ufw (before.rules accepts dest-unreach invisibly) and
  // ip6tables (the twin's job); nftables only for ip / inet families.
  function flagIcmpPmtudBlocked(chain, table, findings, format) {
    if (format === 'ufw' || format === 'ip6tables') return;
    if (format === 'nftables') {
      const fam = String(table.family || '').toLowerCase();
      if (fam !== 'ip' && fam !== 'inet') return;
    }
    const rules = chain.rules || [];
    let flaggedRule = false;
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      const a = String(rule.action || '').toUpperCase();
      if (a !== 'DROP' && a !== 'REJECT') continue;
      if (!isIcmpv4Rule(rule) || !icmpSpecCoversPmtud(rule)) continue;
      if (rules.slice(0, i).some(isPmtudAcceptRule)) continue;
      flaggedRule = true;
      const typeMatch = icmpTypeMatch(rule);
      const negated = Boolean(typeMatch && typeMatch.neg);
      findings.push({
        id: 'icmp-pmtud-blocked',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: negated
          ? `\`${typeMatch.written}\` drops every other ICMP message — fragmentation-needed too: PMTUD black hole`
          : 'ICMP drop swallows fragmentation-needed — PMTUD black hole',
        details: negated
          ? `The negation inverts the match: this drops every ICMP message except the one(s) it names, and destination-unreachable — type 3, whose code 4 is fragmentation-needed — is one of them. TCP needs that message to learn the path MTU, so any smaller-MTU path (VPN, PPPoE, tunnels) black-holes: small packets pass, full-size ones vanish, connections hang. Measured (iptables 1.8.11 nf_tables and legacy, nftables 1.1.3; client, router and server in three netns, the router's link to the server at MTU 1400): with \`! --icmp-type echo-request -j DROP\` (nft \`icmp type != echo-request drop\`) on the client's INPUT, 0 of 300,000 bytes of a TCP transfer reached the server and the client never learned the path MTU; with \`--icmp-type echo-request -j DROP\` all 300,000 arrived (MTU 1400 learned). Put \`-p icmp --icmp-type fragmentation-needed -j ACCEPT\` (nft: \`icmp type destination-unreachable accept\`) or the \`--ctstate RELATED,ESTABLISHED\` accept (nft: \`ct state established,related accept\`) above this rule — measured, either brings the transfer back to 300,000 of 300,000 — or drop the types you mean to drop by name instead of keeping a list of the ones that pass.`
          : 'Blocking ping is fine; blocking all of ICMP is not. TCP relies on ICMP type 3 code 4 (fragmentation-needed) to learn the path MTU — swallow it and any smaller-MTU path (VPN, PPPoE, tunnels) black-holes: small packets pass, full-size ones vanish, connections hang. Scope the drop with `--icmp-type echo-request`, or put a `-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT` (nft: `ct state related accept`) before it.'
      });
    }
    if (flaggedRule) return;
    const hasDenyPosture =
      isDropPolicy(chain.policy) ||
      isRejectPolicy(chain.policy) ||
      hasFinalCatchAllDrop(chain);
    if (!hasDenyPosture) return;
    // A deny-posture chain that accepts nothing (a non-forwarding host's
    // empty FORWARD DROP, a loopback-only INPUT) passes no traffic whose
    // PMTUD could break — correct config, not a black hole.
    if (!chainHasRealAccept(chain, table, new Set())) return;
    if (chainAcceptsPmtud(chain, table, new Set())) return;
    findings.push({
      id: 'icmp-pmtud-blocked',
      severity: 'warning',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: null,
      title: `${chain.name} default-denies but never accepts ICMP fragmentation-needed`,
      details: 'A deny posture with no ICMP accept and no RELATED-state accept swallows ICMP type 3 (destination-unreachable, incl. fragmentation-needed) — the message Path MTU Discovery depends on. Add `-p icmp --icmp-type destination-unreachable -j ACCEPT` (nft: `icmp type destination-unreachable accept`) or a `--ctstate RELATED,ESTABLISHED` accept before the deny. ESTABLISHED alone is not enough: ICMP errors arrive as RELATED.'
    });
  }

  // True if the chain — or any chain it jumps to, followed recursively within
  // the same table — has an ACCEPT that lets fragmentation-needed through.
  function chainAcceptsPmtud(chain, table, seen) {
    if (seen.has(chain.name)) return false;
    seen.add(chain.name);
    for (const rule of chain.rules || []) {
      if (isPmtudAcceptRule(rule)) return true;
      if (rule.isJumpToChain && rule.action) {
        const target = (table.chains || []).find(c => c.name === rule.action);
        if (target && chainAcceptsPmtud(target, table, seen)) return true;
      }
    }
    return false;
  }

  function isPmtudAcceptRule(rule) {
    if (!isAcceptAction(rule)) return false;
    if (isRelatedStateRule(rule)) return true;
    return isIcmpv4Rule(rule) && icmpSpecCoversPmtud(rule);
  }

  // True if the chain accepts any non-loopback traffic at all (directly or
  // via a jumped chain) — i.e. there is traffic whose PMTUD could break.
  function chainHasRealAccept(chain, table, seen) {
    if (seen.has(chain.name)) return false;
    seen.add(chain.name);
    for (const rule of chain.rules || []) {
      if (isAcceptAction(rule) && !isLoopbackRule(rule)) return true;
      if (rule.isJumpToChain && rule.action) {
        const target = (table.chains || []).find(c => c.name === rule.action);
        if (target && chainHasRealAccept(target, table, seen)) return true;
      }
    }
    return false;
  }

  function isIcmpv4Rule(rule) {
    const proto = String((rule.tokens && rule.tokens.protocol) || '').toLowerCase();
    if (proto === 'icmp') return true;
    if (proto) return false; // any other explicit protocol (incl. the v6 names) is not v4 ICMP
    // nftables spellings: `ip protocol icmp`, `meta l4proto icmp`, `icmp type ...`
    // — the lookahead keeps icmpv6 / icmp6 from matching.
    const text = `${rule.raw || ''} ${rule.match || ''}`;
    return /(?:ip\s+protocol|meta\s+l4proto)\s+icmp(?![a-z0-9-])/i.test(text) ||
           /(^|\s)icmp\s+type\b/i.test(text);
  }

  // IPv4 ICMP type names as [type, code], code null = every code of the
  // type. The numbers come from the tools, not from memory: iptables-save
  // 1.8.11 stores each iptables name (aliases included) as its number, and
  // `nft describe icmp type` lists nft's, which name whole types only and
  // add info-request / info-reply (15, 16; iptables refuses those two).
  const ICMP4_TYPE_NUM = {
    'echo-reply': [0, null], 'pong': [0, null],
    'destination-unreachable': [3, null], 'network-unreachable': [3, 0], 'host-unreachable': [3, 1],
    'protocol-unreachable': [3, 2], 'port-unreachable': [3, 3], 'fragmentation-needed': [3, 4],
    'source-route-failed': [3, 5], 'network-unknown': [3, 6], 'host-unknown': [3, 7],
    'network-prohibited': [3, 9], 'host-prohibited': [3, 10], 'tos-network-unreachable': [3, 11],
    'tos-host-unreachable': [3, 12], 'communication-prohibited': [3, 13],
    'host-precedence-violation': [3, 14], 'precedence-cutoff': [3, 15],
    'source-quench': [4, null], 'redirect': [5, null], 'network-redirect': [5, 0], 'host-redirect': [5, 1],
    'tos-network-redirect': [5, 2], 'tos-host-redirect': [5, 3],
    'echo-request': [8, null], 'ping': [8, null],
    'router-advertisement': [9, null], 'router-solicitation': [10, null],
    'time-exceeded': [11, null], 'ttl-exceeded': [11, null],
    'ttl-zero-during-transit': [11, 0], 'ttl-zero-during-reassembly': [11, 1],
    'parameter-problem': [12, null], 'ip-header-bad': [12, 0], 'required-option-missing': [12, 1],
    'timestamp-request': [13, null], 'timestamp-reply': [14, null],
    'info-request': [15, null], 'info-reply': [16, null],
    'address-mask-request': [17, null], 'address-mask-reply': [18, null]
  };
  // nft's relational operators on a type, word and symbol spellings alike.
  const NFT_RELATIONAL = { '<': '<', 'lt': '<', '>': '>', 'gt': '>', '<=': '<=', 'le': '<=', '>=': '>=', 'ge': '>=' };

  // How the rule matches IPv4 ICMP types, or null when it matches all of
  // ICMP: { neg, rel, items, ipt, written }. neg = the match is inverted,
  // so it takes in every type its items do NOT name: iptables
  // `! --icmp-type X` (the only place the `!` loads — `--icmp-type ! X` is
  // refused, see icmp-type-unknown) and nft `icmp type != X` / `ne X`
  // (`==` / `eq` are the plain match). rel is an nft relational (`< 8`,
  // `ge 13`), items the written value(s), lower-cased, an nft set split.
  function icmpTypeMatch(rule) {
    const text = `${rule.raw || ''} ${rule.match || ''}`;
    let m = text.match(/(!\s+)?--icmp-type[\s=]+(\S+)/i);
    if (m) return { neg: Boolean(m[1]), rel: null, items: [m[2].toLowerCase()], ipt: true, written: m[0].trim() };
    m = text.match(/(?:^|\s)icmp\s+type\s+(?:(==|eq|!=|ne|<=|>=|<|>|le|ge|lt|gt)\s+)?(\{[^}]*\}|\S+)/i);
    if (!m) return null;
    const op = (m[1] || '').toLowerCase();
    return {
      neg: op === '!=' || op === 'ne',
      rel: NFT_RELATIONAL[op] || null,
      items: m[2].toLowerCase().replace(/[{}]/g, ' ').split(/[\s,]+/).filter(Boolean),
      ipt: false,
      written: m[0].trim()
    };
  }

  // One written type as a number (name or digits), or null.
  function icmpTypeNumber(item) {
    if (Object.prototype.hasOwnProperty.call(ICMP4_TYPE_NUM, item)) return ICMP4_TYPE_NUM[item][0];
    return /^\d+$/.test(item) ? Number(item) : null;
  }

  // Does one written item take in ICMP (type, code)? A name, a number,
  // iptables' `T/C`, or an nft range `A-B`. iptables' any / 255 is every
  // message (icmp-type-255-matches-any). An unknown name takes in nothing:
  // the rule does not load (icmp-type-unknown).
  function icmpItemCovers(item, ipt, type, code) {
    if (ipt && iptIcmpTypeIsAny(item)) return true;
    const range = /^(\d+)-(\d+)$/.exec(item);
    if (range) return type >= Number(range[1]) && type <= Number(range[2]);
    const [base, writtenCode] = item.split('/');
    const t = icmpTypeNumber(base);
    if (t === null) return false;
    let wantCode = Object.prototype.hasOwnProperty.call(ICMP4_TYPE_NUM, base) ? ICMP4_TYPE_NUM[base][1] : null;
    if (writtenCode !== undefined && /^\d+$/.test(writtenCode)) wantCode = Number(writtenCode);
    return t === type && (wantCode === null || wantCode === code);
  }

  // Does the rule's IPv4 ICMP match take in the message (type, code)? No
  // type match = all of ICMP = yes. A negated match takes in everything
  // its items do not — `! --icmp-type echo-request` is every message BUT
  // the ping, fragmentation-needed included — which a spelling-based check
  // read the other way round.
  function icmpMatchCovers(rule, type, code) {
    const m = icmpTypeMatch(rule);
    if (m === null) return true;
    let hit;
    if (m.rel) {
      const v = icmpTypeNumber(m.items[0]);
      if (v === null) return false;
      hit = m.rel === '<' ? type < v : m.rel === '>' ? type > v : m.rel === '<=' ? type <= v : type >= v;
    } else {
      hit = m.items.some((item) => icmpItemCovers(item, m.ipt, type, code));
    }
    return hit !== m.neg;
  }

  // Does the rule's ICMP match take in type 3 code 4 (fragmentation-needed)?
  function icmpSpecCoversPmtud(rule) {
    return icmpMatchCovers(rule, 3, 4);
  }

  function isRelatedStateRule(rule) {
    const raw = String(rule.raw || '');
    return /--(?:ctstate|state)[\s=]+[A-Z,_]*RELATED/i.test(raw) ||
           /ct\s+state\s+\{?[a-z,_\s]*related/i.test(raw);
  }

  // Only the filter table (and its variants across formats) actually drops
  // packets. nat / mangle / raw / security chains with policy ACCEPT are
  // normal and must not be flagged for missing default-deny.
  // ── overbroad-source-trust ─────────────────────────────────────────
  // A source prefix this short is "any" wearing a costume: 0.0.0.0/1 is
  // half the internet, a public /8 is 16M addresses — yet none of them
  // match isSourceAny, so an admin port "restricted" to 128.0.0.0/2
  // sails past every any-source check (and past most human reviews,
  // which see "-s something" and move on). Private space is exempt: a
  // 10.0.0.0/8 or ULA trust is a normal site-wide rule. Flagged per
  // ACCEPT rule in filter tables only; the fix is to scope the CIDR to
  // the real network — or drop the pretence so the any-source smells
  // can see it for what it is.
  const OVERBROAD_V4_BITS = 8;   // /0../8 public v4 → flag
  const OVERBROAD_V6_BITS = 16;  // /0../16 public v6 → flag (2000::/3 = all global unicast)

  const PRIVATE_EXEMPT = ['10.0.0.0/8', '127.0.0.0/8', 'fc00::/7', 'fe80::/10', '::1/128'];

  // cidrSubsetOrAny already handles family mismatch and unparseable input
  // (both → false), so membership is a plain subset test per exempt net.
  function isPrivateExempt(src) {
    return PRIVATE_EXEMPT.some(net => cidrSubsetOrAny(src, net));
  }

  function detectOverbroadSource(chain, table, findings) {
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isAcceptAction(rule)) continue;
      const src = rule.tokens && rule.tokens.source;
      if (!src || isAnyCidr(src)) continue;      // true "any" is the other smells' job
      const parsed = parseCidr(src);
      if (!parsed) continue;
      const threshold = parsed.family === 'v6' ? OVERBROAD_V6_BITS : OVERBROAD_V4_BITS;
      if (parsed.bits > threshold) continue;
      if (isPrivateExempt(src)) continue;
      findings.push({
        id: 'overbroad-source-trust',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: `Accepts from ${src} — a /${parsed.bits} public range is "any" in costume`,
        details: `A source prefix this short${parsed.family === 'v4' && parsed.bits === 1 ? ' (half the internet)' : ''} evades every any-source check while restricting almost nothing. Scope it to the real network, or remove the source match so the any-source smells can judge the rule honestly. Rule: ${rule.raw || ''}`
      });
    }
  }

  // Source ranges that can never legitimately ORIGINATE inbound traffic:
  // "this network" (0/8), link-local (169.254/16 — never routed off the
  // wire), the TEST-NET / documentation blocks, reserved future-use space
  // (240/4), and the v6 documentation prefix. A packet ARRIVING with one of
  // these as its source is spoofed; an ACCEPT that trusts it is either
  // botched anti-spoofing or a copy-paste that trusts the untrustable.
  // Loopback (127/8, ::1) is deliberately NOT here — its own pair of smells
  // (loopback-not-allowed / missing-loopback-spoof-drop) owns that story.
  // CGNAT (100.64/10) and RFC1918 are legitimate behind many networks, so
  // they stay out to avoid crying wolf.
  const BOGON_NETS = [
    '0.0.0.0/8', '169.254.0.0/16', '192.0.2.0/24', '198.51.100.0/24',
    '203.0.113.0/24', '240.0.0.0/4', '2001:db8::/32',
  ];

  // A DROP/REJECT of a bogon source is correct anti-spoofing; only an ACCEPT
  // that trusts it is the problem — same "wide caution ok, wide trust not"
  // rule as overbroad-source-trust and mac-based-trust.
  function detectBogonSourceAccept(chain, table, findings) {
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isAcceptAction(rule)) continue;
      const src = rule.tokens && rule.tokens.source;
      if (!src || isAnyCidr(src)) continue;
      const bogon = BOGON_NETS.find((net) => cidrSubsetOrAny(src, net));
      if (!bogon) continue;
      findings.push({
        id: 'bogon-source-accept',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: `Accepts from ${src} — a bogon/non-routable source (${bogon})`,
        details: `Traffic arriving with a source in ${bogon} is spoofed: that range can't legitimately originate a packet reaching this host. Accepting it is either botched anti-spoofing or misplaced trust — drop these sources on external interfaces instead. Rule: ${rule.raw || ''}`
      });
    }
  }

  function isFilterTableName(name) {
    if (!name) return true; // some formats lack table names (ufw): treat as filter
    const n = String(name).toLowerCase();
    return n === 'filter';
  }

  // An nftables table is named by whoever wrote it: firewalld's is `table
  // inet firewalld`, a hand-written one is often `table inet fw`. The kernel
  // does not read the name (measured, nftables 1.1.6: `policy drop` on the
  // input hook answered 0 of 3 pings under `filter`, `fw` and `firewalld`
  // alike), so neither may the linter: an nft table filters when it holds a
  // base chain of type filter on input, forward or output. A table called
  // `filter` keeps counting, for pastes that leave the base chains out.
  function isFilteringTable(table, format) {
    if (isFilterTableName(table.name)) return true;
    if (format !== 'nftables') return false;
    return (table.chains || []).some((c) => isNftFilterHook(c, 'input') ||
      isNftFilterHook(c, 'forward') || isNftFilterHook(c, 'output'));
  }

  // Where an `accept` admits the packet. An nft base chain on prerouting,
  // postrouting or ingress (firewalld's filter_PREROUTING, a raw-priority
  // notrack chain) only ends its own hook: the packet still meets input or
  // forward. Measured (nftables 1.1.6): prerouting `tcp dport 3306 accept`
  // under an input `policy drop` — a connection to 3306 stayed refused.
  // Regular chains are reached by jumps and judged as before; iptables is
  // left as it was (its filter table has no such chains).
  function admitsPackets(chain, format) {
    if (format !== 'nftables' || !chain.builtIn) return true;
    return isNftFilterHook(chain, 'input') || isNftFilterHook(chain, 'forward') ||
      isNftFilterHook(chain, 'output');
  }

  // A base chain on `hook` whose type filters. firewalld keeps its nat
  // chains (`type nat hook output`, …) in the same table as the filter
  // ones; those rewrite addresses and are not the host's filtering posture.
  function isNftFilterHook(chain, hook) {
    return Boolean(chain.builtIn) && chain.hook === hook &&
      (!chain.type || String(chain.type).toLowerCase() === 'filter');
  }

  function isDropPolicy(p)   { return typeof p === 'string' && /^drop$/i.test(p); }
  function isRejectPolicy(p) { return typeof p === 'string' && /^reject$/i.test(p); }

  function hasFinalCatchAllDrop(chain) {
    if (!Array.isArray(chain.rules) || chain.rules.length === 0) return false;
    const last = chain.rules[chain.rules.length - 1];
    if (!last) return false;
    // catch-all = no match at all (any traffic). This used to look at the
    // five tokens only, so a chain with policy ACCEPT whose last line is
    // `-m conntrack --ctstate INVALID -j DROP` (nft `ct state invalid drop`)
    // passed for default-deny: missing-input-drop stayed silent and the
    // deny-posture smells spoke. Measured (nftables 1.1.6): that chain let a
    // connection to an unlisted port through.
    return isCatchAllDeny(last);
  }

  function isAcceptAction(rule) {
    const a = String(rule.action || '').toUpperCase();
    return a === 'ACCEPT';
  }

  function isSourceAny(rule) {
    const s = rule.tokens && rule.tokens.source;
    if (!s) return true;
    const v = String(s).trim();
    return v === '0.0.0.0/0' || v === '::/0' || /^any(where)?$/i.test(v);
  }

  function hasNoPortRestriction(rule) {
    const t = rule.tokens || {};
    return !t.dport && !t.sport;
  }

  function isLoopbackRule(rule) {
    const t = rule.tokens || {};
    const iface = t.iif || t.in_interface || t.iifname || '';
    if (typeof iface === 'string' && /(^|")lo(\b|")/.test(iface)) return true;
    const raw = String(rule.raw || '');
    return /-i\s+lo\b/.test(raw) || /iifname\s+"lo"/.test(raw);
  }

  function isEstablishedRule(rule) {
    const raw = String(rule.raw || '');
    return /ctstate[\s=]+[A-Z,_]*(RELATED|ESTABLISHED)/i.test(raw) ||
           /ct\s+state\s+\{?[a-z,_\s]*(established|related)/i.test(raw);
  }

  // `ct status dnat accept` (firewalld puts it near the top of INPUT,
  // FORWARD and OUTPUT) or iptables' `--ctstate DNAT`: it takes in only the
  // connections a DNAT/REDIRECT already rewrote, so the port and the source
  // were chosen by that nat rule, not here. Measured (nftables 1.1.6, two
  // netns over a veth, input policy drop): a redirect 8080→3306 got through
  // on this accept while 3306 itself stayed refused; and of 6 SYN+FIN
  // packets — 6 INVALID, 3 of them aimed at the redirected port — none
  // carried the dnat status, so an INVALID packet cannot ride it.
  function isDnatStatusRule(rule) {
    const raw = String(rule.raw || '');
    return /--ctstate\s+[A-Z,_]*\bDNAT\b/i.test(raw) ||
           /\bct\s+status\s+\{?[a-z,_\s]*\bdnat\b/i.test(raw);
  }

  // `-o lo` / `oifname "lo"`: what the host sends to itself, OUTPUT's twin
  // of the `-i lo` accept.
  function isLoopbackOutRule(rule) {
    const raw = String(rule.raw || '');
    return /(?:^|\s)-o\s+lo\b/.test(raw) || /oifname\s+"lo"/.test(raw);
  }

  // ── missing-loopback-spoof-drop ────────────────────────────────────
  // The other half of "loopback traffic is configured" (CIS 3.4.2):
  // loopback-not-allowed demands the `-i lo ACCEPT`; this one demands its
  // companion — DROP anything claiming a 127.0.0.0/8 (or ::1) source that
  // arrives on a real interface. A spoofed loopback source rides a plain
  // `--dport 80 ACCEPT` just like a legitimate packet, and services that
  // trust "it came from localhost" believe it. The kernel normally drops
  // these as martians, but `route_localnet=1` re-opens the door — and
  // container tooling flips it (kube-proxy did, CVE-2020-8558), so the
  // firewall rule is the belt to the kernel's braces. Only raised when the
  // chain HAS the lo accept (the broken-loopback case is loopback-not-
  // allowed's job) and has an accept a spoofed packet could ride; a drop
  // placed AFTER those accepts is flagged too, pointing at the misplaced
  // rule. Skipped for ufw, whose before.rules never show in `ufw status`.
  function isLoopbackSpoofDrop(rule) {
    const a = String(rule.action || '').toUpperCase();
    if (a !== 'DROP' && a !== 'REJECT') return false;
    const src = String((rule.tokens && rule.tokens.source) || '').replace(/"/g, '');
    if (/^127\./.test(src)) return true; // 127.0.0.0/8 or narrower
    return src === '::1' || src === '::1/128';
  }

  function flagMissingLoopbackSpoofDrop(chain, table, findings, format) {
    if (format === 'ufw') return;
    const hasDenyPosture =
      isDropPolicy(chain.policy) ||
      isRejectPolicy(chain.policy) ||
      hasFinalCatchAllDrop(chain);
    if (!hasDenyPosture) return;
    const rules = chain.rules || [];
    if (!rules.some(r => isAcceptAction(r) && isLoopbackRule(r))) return;
    const firstRideableAccept = rules.findIndex(r =>
      isAcceptAction(r) && !isLoopbackRule(r) && !isEstablishedRule(r));
    if (firstRideableAccept === -1) return;
    const dropIdx = rules.findIndex(isLoopbackSpoofDrop);
    if (dropIdx !== -1 && dropIdx < firstRideableAccept) return;
    const misplaced = dropIdx !== -1;
    findings.push({
      id: 'missing-loopback-spoof-drop',
      severity: 'info',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: misplaced ? dropIdx : null,
      title: misplaced
        ? `${chain.name} drops spoofed loopback traffic only after its ACCEPT rules`
        : `${chain.name} accepts loopback but never drops spoofed loopback sources`,
      details: misplaced
        ? 'The loopback-source drop sits below ACCEPT rules, so a packet claiming a 127.0.0.0/8 (or ::1) source rides any open port before the drop is consulted. Move it up, right after the `-i lo ACCEPT`.'
        : 'Pair the `-i lo ACCEPT` with `-s 127.0.0.0/8 -j DROP` (ip6tables: `-s ::1 -j DROP`; nft: `ip saddr 127.0.0.0/8 drop`) right below it. The kernel normally drops these as martians, but `route_localnet=1` — flipped by container tooling (kube-proxy, CVE-2020-8558) — re-opens the door, and services that trust "it came from localhost" will believe a spoofed source.'
    });
  }

  // Total number of ports a rule's dport expression opens (0 if it has no
  // dport, i.e. no port restriction — that's permissive-accept's job).
  function dportSpan(rule) {
    const d = rule.tokens && rule.tokens.dport;
    if (!d) return 0;
    const iv = portIntervals(String(d));
    if (!iv) return 0;
    let n = 0;
    for (const [lo, hi] of iv) n += (hi - lo + 1);
    return n;
  }

  function matchAdminPort(rule) {
    const d = rule.tokens && rule.tokens.dport;
    if (!d) return null;
    for (const portStr of Object.keys(ADMIN_PORTS)) {
      const port = +portStr;
      if (portInDport(port, String(d))) {
        return { port, service: ADMIN_PORTS[portStr] };
      }
    }
    return null;
  }

  // Determines whether a numeric port is matched by an iptables / nft / ufw
  // dport expression. Supports single value ("22"), comma list ("22,80"), nft
  // set ("{ 22, 80, 443 }") and iptables range ("1024:65535").
  function portInDport(port, dport) {
    const v = dport.trim();
    if (v === String(port)) return true;
    const setM = v.match(/^\{([^}]+)\}$/);
    const inner = setM ? setM[1] : v;
    if (inner.includes(',')) {
      return inner.split(',').map(s => s.trim()).includes(String(port));
    }
    const range = inner.match(/^(\d+)[:-](\d+)$/);
    if (range) {
      return port >= +range[1] && port <= +range[2];
    }
    return false;
  }

  function zeroCounts() {
    return { error: 0, warning: 0, info: 0, total: 0 };
  }

  // Builds a counts breakdown and an index keyed by "table::chain::ruleIdx"
  // (or "table::chain::*" for chain-level findings) so renderers can attach a
  // pill to the right row without scanning the array.
  function summarize(findings) {
    const counts = zeroCounts();
    const byKey = {};
    for (const f of findings) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      counts.total++;
      const key = `${f.table}::${f.chain}::${f.ruleIdx == null ? '*' : f.ruleIdx}`;
      (byKey[key] = byKey[key] || []).push(f);
    }
    return { findings, counts, byKey };
  }

  // ── duplicate-rule ───────────────────────────────────────────────────
  // The same rule appearing twice in a chain is the signature of a
  // non-idempotent provisioning script — an `iptables -A …` in rc.local or
  // a deploy hook that appends on every boot / release. A duplicated
  // terminal rule at least never fires, but a duplicated side-effect rule
  // runs twice: a LOG writes two lines per packet, a jump traverses its
  // subchain again, a second MASQUERADE is dead weight hiding drift.
  // Exact textual copies are this smell's domain — detectShadowedRules
  // skips them so each duplicate is reported once, with the right cause.
  // Skipped for ufw: its CLI refuses to add an already-existing rule.
  function normalizedRaw(rule) {
    return String(rule.raw || '').trim().replace(/\s+/g, ' ');
  }

  function detectDuplicateRules(chain, table, findings, format) {
    if (format === 'ufw') return;
    const rules = chain.rules || [];
    const firstSeen = new Map();
    for (let i = 0; i < rules.length; i++) {
      const key = normalizedRaw(rules[i]);
      if (!key) continue;
      if (!firstSeen.has(key)) {
        firstSeen.set(key, i);
        continue;
      }
      const orig = firstSeen.get(key);
      findings.push({
        id: 'duplicate-rule',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: `Duplicate rule — identical to rule #${orig + 1}`,
        details: `${rules[i].raw || ''} — byte-for-byte copy of rule #${orig + 1}, usually left behind by a provisioning script that appends instead of checking (\`iptables -A\` on every boot). A duplicated LOG logs every packet twice and a duplicated jump traverses its chain again; a duplicated terminal rule never fires. Either way the copy hides drift — delete it and make the script idempotent (\`iptables -C … || iptables -A …\`).`,
        duplicateOf: orig
      });
    }
  }

  // ── shadow detection ─────────────────────────────────────────────────
  // For each terminal rule N, check whether any earlier terminal rule M in
  // the same chain already captures every packet that N matches. Strict
  // subset semantics on protocol / source / destination / dport / sport;
  // jumps are not considered terminal (they could RETURN); rules with
  // divergent ct-state markers are not comparable. Byte-identical copies
  // are excluded — those are duplicate-rule findings, not shadowing.

  function detectShadowedRules(chain, table, findings, format) {
    const rules = chain.rules || [];
    for (let j = 1; j < rules.length; j++) {
      const N = rules[j];
      if (!isTerminalAction(N)) continue;
      for (let i = 0; i < j; i++) {
        const M = rules[i];
        if (!isTerminalAction(M)) continue;
        if (normalizedRaw(M) === normalizedRaw(N)) continue; // duplicate-rule's domain
        if (!sameCtStateContext(M, N)) continue;
        if (!sameFamily(M, N, table, format)) continue;
        if (!isPacketSpaceSubset(N, M)) continue;

        const aM = String(M.action || '').toUpperCase();
        const aN = String(N.action || '').toUpperCase();
        const sameAction = aM === aN;
        findings.push({
          id: 'shadowed-rule',
          severity: 'warning',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: j,
          title: sameAction
            ? `Rule never fires — redundant after rule #${i + 1} which already accepts/drops this traffic`
            : `Rule never fires — earlier rule #${i + 1} (${aM}) intercepts this traffic before it reaches a ${aN}`,
          details: (N.raw || '') + ` — shadowed by: ${M.raw || ('rule #' + (i + 1))}`,
          shadowedBy: i
        });
        break; // first (oldest) shadower wins
      }
    }
  }

  function isTerminalAction(rule) {
    const a = String(rule.action || '').toUpperCase();
    return a === 'ACCEPT' || a === 'DROP' || a === 'REJECT' || a === 'RETURN';
  }

  // Two rules are only comparable for shadow purposes if they share the same
  // ct-state context. "Same" means both unset, or both set to the exact same
  // (order-independent) state list.
  function sameCtStateContext(m, n) {
    return ctState(m) === ctState(n);
  }
  function ctState(rule) {
    const raw = String(rule.raw || '');
    const m1 = raw.match(/-m\s+conntrack\s+--ctstate\s+([A-Z,_]+)/i) || raw.match(/--ctstate\s+([A-Z,_]+)/i);
    if (m1) return m1[1].toUpperCase().split(',').sort().join(',');
    // The anonymous-set form firewalld writes: `ct state { established, related }`.
    const mSet = raw.match(/\bct\s+state\s+\{([^}]*)\}/);
    if (mSet) return mSet[1].toLowerCase().replace(/\s+/g, '').split(',').filter(Boolean).sort().join(',');
    const m2 = raw.match(/\bct\s+state\s+([A-Za-z,_\s]+?)(?:\s+(accept|drop|reject|return|jump|goto|log|counter|$)|$)/);
    if (m2) return m2[1].toLowerCase().replace(/\s+/g, '').split(',').filter(Boolean).sort().join(',');
    return '';
  }

  function isPacketSpaceSubset(n, m) {
    // The subset check only models 5 dimensions (protocol, src, dst, dport,
    // sport). Any rule that uses a match we don't model — interface (-i/-o),
    // rate limit, recent, mac, mark, etc. — is treated as not comparable so
    // we don't claim "subset" when an unseen constraint might actually rule
    // it out.
    if (hasUnmodeledMatch(n) || hasUnmodeledMatch(m)) return false;

    const tN = n.tokens || {};
    const tM = m.tokens || {};

    // Protocol: if M doesn't constrain it, N is free. If M does, N must agree.
    const protoM = normalizeProto(tM.protocol || extractProtoFromRaw(m.raw));
    const protoN = normalizeProto(tN.protocol || extractProtoFromRaw(n.raw));
    if (protoM && protoM !== protoN) return false;

    if (!cidrSubsetOrAny(tN.source, tM.source)) return false;
    if (!cidrSubsetOrAny(tN.destination, tM.destination)) return false;
    if (!portSubsetOrAny(tN.dport, tM.dport)) return false;
    if (!portSubsetOrAny(tN.sport, tM.sport)) return false;
    return true;
  }

  function hasUnmodeledMatch(rule) {
    const raw = String(rule.raw || '');
    // Interface restrictions
    if (/(?:^|\s)-i\s+\S/.test(raw)) return true;
    if (/(?:^|\s)-o\s+\S/.test(raw)) return true;
    if (/\b(?:iifname|oifname|iif|oif)\s+/.test(raw)) return true;
    // Layer-7 / rate / per-host counters
    if (/-m\s+(?:limit|recent|hashlimit|connlimit|owner|mark|mac|string|hexstring|set|policy|conntrack(?!\s+--ctstate))/.test(raw)) return true;
    if (/\b(?:limit\s+rate|meter\s)/.test(raw)) return true;
    // Header-content matches the 5-dimension model does not see: TCP flags
    // and options, ICMP types. MEASURED on the tcp-flags sample: without
    // this line a dead `--tcp-flags SYN,ACK ...` DROP was reported as
    // shadowing six later rules it can never match - `-p tcp -j DROP` and
    // `-p tcp --tcp-flags X Y -j DROP` are not the same packet space.
    if (/(?:^|\s)(?:--tcp-flags|--syn|--tcp-option|--icmp-type|--icmpv6-type)(?=\s|$)/.test(raw)) return true;
    if (/\b(?:tcp\s+(?:flags|option)|icmp(?:v6)?\s+type)\b/.test(raw)) return true;
    // Everything else the model does not read. The lists above name the
    // matches someone thought of; a match nobody listed (firewalld's `ct
    // status dnat`, `meta pkttype`, `-m addrtype`, a `!`) read as NO match,
    // and a rule that takes in a sliver of the traffic was judged as taking
    // in all of it. So the question is turned round: what is left of the
    // rule once the parts the model reads are taken out?
    if (rule.syntax === 'nft') return nftUnmodeledResidue(rule.match) !== '';
    if (rule.syntax === 'iptables') return iptablesHasUnmodeledMatch(rule.match);
    return false;
  }

  // The nft expressions the model reads: the five dimensions (positive
  // forms — a `!=`, an `@set` or an address `{ set }` is not tokenised
  // faithfully) and the conntrack state; plus the statements, which do
  // something to a packet and select none. Whatever survives the cut —
  // `ct status dnat`, `meta pkttype multicast`, `fib saddr . iif oif
  // missing`, `ip6 daddr { … }` — is a condition the model cannot see.
  function nftUnmodeledResidue(match) {
    let s = ` ${String(match || '')} `;
    const cut = (re) => { s = s.replace(re, ' '); };
    cut(/\scounter(?:\s+packets\s+\d+\s+bytes\s+\d+)?(?=\s)/g);
    cut(/\slog(?:\s+(?:prefix\s+"[^"]*"|level\s+\w+|group\s+\d+|snaplen\s+\d+|queue-threshold\s+\d+|flags\s+(?:all|skuid|ether|(?:tcp|ip)\s+[\w,]+)))*(?=\s)/g);
    cut(/\smeta\s+nftrace\s+set\s+\d+(?=\s)/g);
    cut(/\s(?:tcp|udp|sctp|dccp)\s+[ds]port\s+(?:\{[^}]*\}|[^\s!{@]\S*)(?=\s)/g);
    cut(/\sip6?\s+[sd]addr\s+[^\s!{@]\S*(?=\s)/g);
    cut(/\s(?:meta\s+l4proto|ip\s+protocol|ip6\s+nexthdr)\s+[^\s!{@]\S*(?=\s)/g);
    cut(/\sct\s+state\s+(?:\{[^}]*\}|[^\s!{@]\S*)(?=\s)/g);
    return s.trim();
  }

  // The iptables modules the model reads: the port matches of tcp/udp-like
  // protocols, the conntrack state, and the comment (the parser drops it).
  // Any other module (addrtype, pkttype, multiport, iprange, physdev, …),
  // a negation `!`, a fragment match or a conntrack option other than
  // --ctstate is a condition the tokens do not carry.
  const MODELED_IPT_MODULES = new Set(['tcp', 'udp', 'sctp', 'dccp', 'udplite', 'state', 'conntrack', 'comment']);
  function iptablesHasUnmodeledMatch(match) {
    const s = ` ${String(match || '')} `;
    if (/\s!\s/.test(s)) return true;
    if (/\s(?:-f|--fragment)(?=\s)/.test(s)) return true;
    if (/\s--ct(?!state\s)[a-z]+\s/.test(s)) return true;
    for (const m of s.matchAll(/\s(?:-m|--match)\s+(\S+)/g)) {
      if (!MODELED_IPT_MODULES.has(m[1].toLowerCase())) return true;
    }
    return false;
  }

  function normalizeProto(p) {
    if (!p) return null;
    const s = String(p).toLowerCase().trim();
    if (s === 'all' || s === '*') return null;
    return s;
  }
  function extractProtoFromRaw(raw) {
    const s = String(raw || '');
    let m;
    if ((m = s.match(/(?:^|\s)-p\s+(\S+)/)))                return m[1].toLowerCase(); // iptables: -p tcp
    if ((m = s.match(/\bmeta\s+l4proto\s+(\S+)/)))          return m[1].toLowerCase(); // nft: meta l4proto tcp
    if ((m = s.match(/\bip6\s+nexthdr\s+(\S+)/)))           return m[1].toLowerCase(); // nft v6: ip6 nexthdr icmpv6
    if ((m = s.match(/\bip\s+protocol\s+(\S+)/)))           return m[1].toLowerCase(); // nft v4: ip protocol icmp
    return null;
  }

  // Same family (v4 vs v6) is required for two rules to shadow each other.
  // For iptables/ip6tables the format itself fixes the family. For ufw, IPv6
  // rules are tagged with "(v6)" in the To column. For nft, the address
  // family is on the table (ip, ip6, inet, …).
  function sameFamily(m, n, table, format) {
    const fM = ruleFamily(m, table, format);
    const fN = ruleFamily(n, table, format);
    if (fM === 'any' || fN === 'any') return true;
    return fM === fN;
  }
  function ruleFamily(rule, table, format) {
    if (format === 'iptables')   return 'v4';
    if (format === 'ip6tables')  return 'v6';
    if (format === 'ufw') {
      return /\(v6\)/i.test(String(rule.raw || '')) ? 'v6' : 'v4';
    }
    if (format === 'nftables') {
      const fam = String((table && table.family) || '').toLowerCase();
      if (fam === 'ip6') return 'v6';
      if (fam === 'ip')  return 'v4';
      // 'inet' / 'bridge' / 'netdev' / 'arp' carry mixed traffic; inspect rule
      // syntax for the family-specific keywords.
      const raw = String(rule.raw || '');
      if (/\bip6\s+/.test(raw))  return 'v6';
      if (/\bip\s+(?:saddr|daddr|protocol)\b/.test(raw)) return 'v4';
      return 'any';
    }
    return 'any';
  }

  // CIDR subset: is `nSrc` ⊆ `mSrc`? "any" on either side means any.
  function cidrSubsetOrAny(nSrc, mSrc) {
    if (!mSrc || isAnyCidr(mSrc)) return true;          // M unconstrained → anything fits
    if (!nSrc || isAnyCidr(nSrc)) return false;         // M restricts, N doesn't → N is wider
    const nP = parseCidr(nSrc);
    const mP = parseCidr(mSrc);
    if (!nP || !mP) return false;                       // unparseable → be safe
    if (nP.family !== mP.family) return false;
    if (nP.bits < mP.bits) return false;                // n's prefix is shorter → wider
    // N ⊆ M iff they agree on M's prefix bits. Same arithmetic for v4 (32-bit)
    // and v6 (128-bit) now that both carry a BigInt value.
    const totalBits = nP.family === 'v6' ? 128n : 32n;
    const shift = totalBits - BigInt(mP.bits);
    return (nP.value >> shift) === (mP.value >> shift);
  }
  function isAnyCidr(s) {
    const v = String(s || '').trim();
    return v === '' || v === '0.0.0.0/0' || v === '::/0' || /^any(where)?$/i.test(v);
  }
  // Parse an IPv6 address to a 128-bit BigInt, or null if malformed. Handles
  // "::" zero-compression, an optional %zone suffix, and an IPv4-mapped tail
  // (::ffff:1.2.3.4). Returns null on anything it can't represent exactly, so
  // the subset check stays conservative.
  function parseIpv6ToBigInt(addr) {
    let s = String(addr).trim();
    const pct = s.indexOf('%');
    if (pct !== -1) s = s.slice(0, pct);        // drop scope id (fe80::1%eth0)

    // IPv4-mapped suffix → two hex groups.
    const v4m = s.match(/^(.*:)((?:\d{1,3}\.){3}\d{1,3})$/);
    if (v4m) {
      const o = v4m[2].split('.').map(Number);
      if (o.some((x) => x > 255)) return null;
      s = v4m[1] + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
    }

    const halves = s.split('::');
    if (halves.length > 2) return null;         // more than one "::" is illegal
    const head = halves[0] === '' ? [] : halves[0].split(':');
    let groups;
    if (halves.length === 1) {
      if (head.length !== 8) return null;        // no "::" → must be all 8 groups
      groups = head;
    } else {
      const tail = halves[1] === '' ? [] : halves[1].split(':');
      const missing = 8 - (head.length + tail.length);
      if (missing < 1) return null;              // "::" must stand for ≥1 group
      groups = [...head, ...Array(missing).fill('0'), ...tail];
    }
    let value = 0n;
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
      value = (value << 16n) | BigInt(parseInt(g, 16));
    }
    return value & ((1n << 128n) - 1n);
  }

  function parseCidr(s) {
    const str = String(s).trim();
    if (str.includes(':')) {
      const m = str.match(/^([0-9a-f:.%]+)(?:\/(\d+))?$/i);
      if (!m) return null;
      const value = parseIpv6ToBigInt(m[1]);
      if (value === null) return null;
      const bits = m[2] !== undefined ? +m[2] : 128;
      if (bits < 0 || bits > 128) return null;
      return { family: 'v6', value, bits };
    }
    const m = str.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)(?:\/(\d+))?$/);
    if (!m) return null;
    const value =
      (BigInt(+m[1]) << 24n) |
      (BigInt(+m[2]) << 16n) |
      (BigInt(+m[3]) <<  8n) |
       BigInt(+m[4]);
    const bits = m[5] !== undefined ? +m[5] : 32;
    return { family: 'v4', value: value & 0xFFFFFFFFn, bits };
  }

  // Port subset using interval lists. A port expression is converted to a
  // list of [lo, hi] inclusive intervals; subset is established when every
  // interval on the left fits inside some interval on the right.
  function portSubsetOrAny(nPort, mPort) {
    if (!mPort) return true;
    if (!nPort) return false;
    const nIv = portIntervals(nPort);
    const mIv = portIntervals(mPort);
    if (!nIv || !mIv) return false;
    for (const [aL, aH] of nIv) {
      let covered = false;
      for (const [bL, bH] of mIv) {
        if (aL >= bL && aH <= bH) { covered = true; break; }
      }
      if (!covered) return false;
    }
    return true;
  }
  function portIntervals(p) {
    const str = String(p).trim();
    const setM = str.match(/^\{([^}]+)\}$/);
    const inner = setM ? setM[1] : str;
    const parts = inner.includes(',') ? inner.split(',').map(s => s.trim()) : [inner];
    const out = [];
    for (const part of parts) {
      const r = part.match(/^(\d+)[:-](\d+)$/);
      if (r) {
        out.push([+r[1], +r[2]]);
      } else if (/^\d+$/.test(part)) {
        const v = +part;
        out.push([v, v]);
      } else {
        return null;
      }
    }
    return out;
  }

  // Probes the chain with a battery of representative inbound packets (one
  // per admin port) by replaying them through the trace engine. Each probe
  // whose verdict comes from chain policy ACCEPT — i.e. nothing matched it
  // explicitly — contributes to a single finding for this chain. The probe
  // packet attached to the finding is the first one that fell through, so
  // clicking it reproduces a concrete failure in the Trace tab.
  function detectFallthroughAccept(result, chain, table, format, findings) {
    if (!window.FirewallScope || typeof window.FirewallScope.trace !== 'function') return;
    if (!isV4ProbeApplicable(table, format)) return;
    const direction = inboundDirection(chain, format);
    if (!direction) return;

    const fallenServices = [];
    let firstFallenProbe = null;

    for (const portStr of Object.keys(ADMIN_PORTS)) {
      const port = +portStr;
      const probe = {
        direction,
        protocol: 'tcp',
        source: '1.2.3.4',
        destination: '10.0.0.1',
        dport: port,
        state: 'NEW'
      };
      const report = window.FirewallScope.trace(result, probe);
      if (!report || report.error) continue;
      if (report.verdict !== 'ACCEPT') continue;
      if (!report.finalRule || report.finalRule.ruleIdx != null) continue;
      if (report.finalRule.chain !== chain.name) continue;

      fallenServices.push(`${ADMIN_PORTS[portStr]} (${port})`);
      if (!firstFallenProbe) firstFallenProbe = probe;
    }

    if (!firstFallenProbe) return;

    const listed = fallenServices.join(', ');
    const title = fallenServices.length === 1
      ? `${chain.name} lets a probe for ${listed} fall through to policy ACCEPT`
      : `${chain.name} lets probes for ${listed} fall through to policy ACCEPT`;
    const details =
      `Representative inbound probes landed on the chain's default policy with no rule matching. ` +
      `Click to inspect the trace for ${fallenServices[0]}.`;

    findings.push({
      id: 'fallthrough-accept',
      severity: 'warning',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: null,
      title,
      details,
      probePacket: firstFallenProbe
    });
  }

  // The probe synthesises an IPv4 packet. ip6tables rulesets and nft `ip6`
  // family tables wouldn't be probed faithfully (the trace's v6 arithmetic
  // is limited and many rules would be silently skipped), so we exclude
  // them to avoid false positives. nft `inet` and `ip` are kept — they are
  // either v4 or dual-stack and the worst-case is a missed v6-only ACCEPT,
  // which the user can spot in the trace anyway.
  function isV4ProbeApplicable(table, format) {
    if (format === 'ip6tables') return false;
    if (format === 'nftables') {
      const fam = String(table.family || '').toLowerCase();
      if (fam === 'ip6') return false;
    }
    return true;
  }

  function inboundDirection(chain, format) {
    if (format === 'nftables') {
      if (!chain.builtIn) return null;
      if (chain.hook === 'input')   return 'input';
      if (chain.hook === 'forward') return 'forward';
      return null;
    }
    if (chain.name === 'INPUT')   return 'input';
    if (chain.name === 'FORWARD') return 'forward';
    return null;
  }

  // Any rule placed after a catch-all DROP / REJECT is unreachable: the
  // catch-all sweeps every packet first. We surface one finding per dead
  // rule so the Lint tab can pinpoint each line. Overlaps intentionally
  // with `shadowed-rule` on terminal actions (each angle is descriptive
  // on its own; jumps / LOG / counter rules after the catch-all are only
  // caught here because shadowed-rule excludes non-terminals).
  function detectRuleAfterPolicyDrop(chain, table, findings) {
    const rules = chain.rules || [];
    let catchAllIdx = -1;
    for (let i = 0; i < rules.length; i++) {
      if (isCatchAllDeny(rules[i])) { catchAllIdx = i; break; }
    }
    if (catchAllIdx === -1 || catchAllIdx >= rules.length - 1) return;
    const catchAll = rules[catchAllIdx];
    const catchAllAction = String(catchAll.action || '').toUpperCase();
    for (let j = catchAllIdx + 1; j < rules.length; j++) {
      findings.push({
        id: 'rule-after-policy-drop',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: j,
        title: `Dead rule — unreachable after catch-all ${catchAllAction} at rule #${catchAllIdx + 1}`,
        details: rules[j].raw || ''
      });
    }
  }

  function isCatchAllDeny(rule) {
    const a = String(rule.action || '').toUpperCase();
    if (a !== 'DROP' && a !== 'REJECT') return false;
    return isUnconditional(rule);
  }

  // An ACCEPT with no match of any kind terminates the packet's walk through
  // the table just as surely as a DROP does — so everything below it in the
  // same chain is dead code. A rule has "no match" when none of the five
  // modeled dimensions, no interface, no ct-state and no unmodeled match is
  // present (the same test isCatchAllDeny uses).
  function isUnconditional(rule) {
    const t = rule.tokens || {};
    if (t.source || t.destination || t.dport || t.sport || t.protocol) return false;
    // nft names a bare protocol apart (`ip protocol icmp`, `meta l4proto
    // udp`): main read `ip protocol icmp accept` as accept-all.
    if (t.l4proto) return false;
    if (t.iif || t.oif || t.in_interface || t.out_interface) return false;
    if (ctState(rule)) return false;
    if (hasUnmodeledMatch(rule)) return false;
    return true;
  }

  // ── unreachable-after-accept-all ─────────────────────────────────────
  // The mirror of rule-after-policy-drop: an unconditional `-j ACCEPT`
  // (nft `accept` with no match) mid-chain accepts every packet and ends
  // its table walk, so every rule below it in the same chain never runs.
  // The classic footgun is a broad `-A INPUT -j ACCEPT` pasted above the
  // real rules "to test", with the rate-limited ssh accept, the INVALID
  // drop or the LOG sitting dead underneath it. Composes with
  // permissive-accept on the catch-all itself (that flags "opens the box",
  // this flags "and kills everything below"); RETURN is NOT terminal (it
  // just leaves the chain, the packet keeps being judged) so it never
  // triggers this. Applies to built-in and user chains alike — an
  // unconditional accept ends the walk in both.
  function detectUnreachableAfterAcceptAll(chain, table, findings) {
    const rules = chain.rules || [];
    let acceptIdx = -1;
    for (let i = 0; i < rules.length; i++) {
      if (isAcceptAction(rules[i]) && isUnconditional(rules[i])) { acceptIdx = i; break; }
    }
    if (acceptIdx === -1 || acceptIdx >= rules.length - 1) return;
    for (let j = acceptIdx + 1; j < rules.length; j++) {
      findings.push({
        id: 'unreachable-after-accept-all',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: j,
        title: `Dead rule — unreachable after catch-all ACCEPT at rule #${acceptIdx + 1}`,
        details: rules[j].raw || ''
      });
    }
  }

  // INPUT chains with a deny posture (policy DROP/REJECT, or a final
  // catch-all DROP) that omit an explicit `-i lo -j ACCEPT` rule will
  // block loopback traffic — a classic source of broken local services
  // (Postgres on 127.0.0.1, systemd-resolved, X11 sockets, etc.).
  function flagLoopbackNotAllowed(chain, table, findings) {
    const hasDenyPosture =
      isDropPolicy(chain.policy) ||
      isRejectPolicy(chain.policy) ||
      hasFinalCatchAllDrop(chain);
    if (!hasDenyPosture) return;
    const allowsLoopback = (chain.rules || []).some(r => isAcceptAction(r) && isLoopbackRule(r));
    if (allowsLoopback) return;
    findings.push({
      id: 'loopback-not-allowed',
      severity: 'warning',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: null,
      title: `${chain.name} has default-deny but does not explicitly allow loopback`,
      details: 'No `-i lo -j ACCEPT` (or nft `iifname "lo" accept`) rule found. Local services that bind to 127.0.0.1 will be blocked.'
    });
  }

  // ── drop-without-log ───────────────────────────────────────────────
  // A deny posture that never logs leaves no forensic trail: dropped
  // probes (port scans, brute-force attempts) simply vanish. Info rather
  // than warning — the ruleset is not less safe, just blind. Skipped for
  // ufw, whose backend inserts its own rate-limited LOG rules and reports
  // them only through `ufw status verbose`'s "Logging:" line.
  function flagDropWithoutLog(chain, table, findings, format) {
    if (format === 'ufw') return;
    const hasDenyPosture =
      isDropPolicy(chain.policy) ||
      isRejectPolicy(chain.policy) ||
      hasFinalCatchAllDrop(chain);
    if (!hasDenyPosture) return;
    if ((chain.rules || []).some(isLogRule)) return;
    findings.push({
      id: 'drop-without-log',
      severity: 'info',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: null,
      title: `${chain.name} drops traffic without logging any of it`,
      details: 'No LOG / NFLOG (or nft `log`) rule found before the default-deny. Dropped packets — port scans, brute-force attempts — leave no trace for later forensics. Consider a rate-limited log rule, e.g. `-m limit --limit 5/min -j LOG --log-prefix "DROP-INPUT: "` (nft: `limit rate 5/minute log prefix "DROP-INPUT: "`).'
    });
  }

  function isLogRule(rule) {
    const a = String(rule.action || '').toUpperCase();
    if (a === 'LOG' || a === 'NFLOG') return true;
    // nft: `log` is a statement inside the rule, not its verdict — the parser
    // reports the verdict (drop/accept/…) as the action, so check the raw
    // text. The leading \s keeps iptables' own `--log-prefix` from matching.
    return /(^|\s)log(\s|$)/.test(String(rule.raw || ''));
  }

  // ── missing-invalid-drop ───────────────────────────────────────────
  // Standard hardening drops conntrack INVALID before any accept: a bare
  // `--dport 80 -j ACCEPT` matches malformed / out-of-window TCP just as
  // happily as a legitimate SYN, so crafted packets ride every open port.
  // The default-deny only catches traffic that matches NO accept — this
  // gap is about traffic that does. Only worth raising when the chain
  // actually accepts something a crafted packet could ride (a non-loopback,
  // non-conntrack accept); an INVALID drop placed AFTER those accepts is
  // flagged too, pointing at the misplaced rule. Info severity, like
  // drop-without-log: a hardening gap, not an open door. Skipped for ufw,
  // whose backend drops INVALID in ufw-before-input without showing it.
  function flagMissingInvalidDrop(chain, table, findings, format) {
    if (format === 'ufw') return;
    const hasDenyPosture =
      isDropPolicy(chain.policy) ||
      isRejectPolicy(chain.policy) ||
      hasFinalCatchAllDrop(chain);
    if (!hasDenyPosture) return;
    const rules = chain.rules || [];
    const firstRideableAccept = rules.findIndex(r =>
      isAcceptAction(r) && !isLoopbackRule(r) && !isEstablishedRule(r) && !isDnatStatusRule(r));
    if (firstRideableAccept === -1) return;
    const invalidIdx = rules.findIndex(isInvalidDropRule);
    if (invalidIdx !== -1 && invalidIdx < firstRideableAccept) return;
    const misplaced = invalidIdx !== -1;
    findings.push({
      id: 'missing-invalid-drop',
      severity: 'info',
      table: table.name,
      tableFamily: table.family || null,
      chain: chain.name,
      ruleIdx: misplaced ? invalidIdx : null,
      title: misplaced
        ? `${chain.name} drops INVALID packets only after its ACCEPT rules`
        : `${chain.name} never drops INVALID packets`,
      details: misplaced
        ? 'The `ctstate INVALID` drop sits below ACCEPT rules, so malformed / out-of-window packets aimed at an open port are accepted before it is ever consulted. Move it above the first ACCEPT.'
        : 'No `-m conntrack --ctstate INVALID -j DROP` (nft: `ct state invalid drop`) rule found before the port accepts. Malformed / out-of-window packets match a plain `--dport` ACCEPT just like legitimate traffic — drop INVALID early, right after the loopback rule.'
    });
  }

  function isInvalidDropRule(rule) {
    const a = String(rule.action || '').toUpperCase();
    if (a !== 'DROP' && a !== 'REJECT') return false;
    const raw = String(rule.raw || '');
    return /ctstate[\s=]+[A-Z,_]*INVALID/i.test(raw) ||
           /ct\s+state\s+\{?[a-z,_\s]*invalid/.test(raw);
  }

  // ── unlimited-log ──────────────────────────────────────────────────
  // A LOG rule with no rate limit turns logging into an attack surface:
  // every matching packet writes a syslog line, so a port scan or a plain
  // packet flood becomes a disk-filling (and log-drowning) primitive. The
  // fix is one match away: `-m limit --limit 5/min` / nft `limit rate`.
  // Skipped for ufw — its LOG rules live in the backend and never show in
  // `ufw status`, so there is nothing to judge.
  function isRateLimited(rule) {
    const raw = String(rule.raw || '');
    return /-m\s+(limit|hashlimit)\b/.test(raw) || /\blimit\s+rate\b/.test(raw);
  }

  function detectUnlimitedLog(chain, table, findings, format) {
    if (format === 'ufw') return;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isLogRule(rule)) continue;
      if (isRateLimited(rule)) continue;
      findings.push({
        id: 'unlimited-log',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: 'LOG rule has no rate limit',
        details: 'Every matching packet writes a log line — a port scan or packet flood becomes a disk-filling attack. Add `-m limit --limit 5/min` (nft: `limit rate 5/minute`) in front of the log action.'
      });
    }
  }

  // ── log-tcp-sequence ───────────────────────────────────────────────
  // The LOG target has one flag with a documented security cost:
  // `--log-tcp-sequence` writes each packet's TCP sequence numbers into
  // syslog, and the iptables man page is blunt about it — "This is a
  // security risk if the log is readable by users". Sequence numbers are
  // the raw material for off-path injection / connection hijacking, and
  // log lines routinely travel further than root (adm-group readable
  // /var/log, log shippers, centralised collectors). nft records the
  // same detail via `log flags tcp sequence` — and via the `log flags
  // all` shorthand, which people reach for as "verbose". The LOG trio,
  // completed: drop-without-log asks that a deny-posture chain log at
  // all, unlimited-log asks that logging be bounded, this one asks that
  // it not leak. Skipped for ufw — its CLI cannot express LOG flags.
  function logsTcpSequence(rule) {
    const raw = String(rule.raw || '');
    if (/--log-tcp-sequence\b/.test(raw)) return true;
    if (/\blog\s+flags\s+all\b/.test(raw)) return true;
    return /\blog\s+flags\s+tcp\s+[a-z,]*\bsequence\b/.test(raw);
  }

  // ── log-without-prefix ─────────────────────────────────────────────
  // A LOG rule with no `--log-prefix` (iptables), `--nflog-prefix` (NFLOG)
  // or nft `log prefix "..."` writes anonymous lines into syslog: every
  // dropped-packet log looks like every other, so you can't tell an INPUT
  // drop from a FORWARD drop, grep for one chain, or route a jail's lines
  // to their own file. The prefix is the label that makes the log useful
  // after the fact — cheap to add, and the last piece of the LOG family
  // (drop-without-log demands a log exists, unlimited-log that it's rate-
  // limited, log-tcp-sequence that it doesn't leak sequence numbers, this
  // that it's identifiable). Info severity: the log works, it's just
  // harder to read. Skipped for ufw, whose backend prefixes its own logs.
  function hasLogPrefix(rule) {
    const raw = String(rule.raw || '');
    // iptables --log-prefix / NFLOG --nflog-prefix, or nft `log ... prefix`.
    return /--(?:log|nflog)-prefix[\s=]/.test(raw) ||
           /(^|\s)log\b[^\n]*\bprefix\b/.test(raw);
  }

  function detectLogWithoutPrefix(chain, table, findings, format) {
    if (format === 'ufw') return;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isLogRule(rule)) continue;
      if (hasLogPrefix(rule)) continue;
      findings.push({
        id: 'log-without-prefix',
        severity: 'info',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: 'LOG rule has no prefix',
        details: 'This LOG rule writes anonymous lines to syslog — with no `--log-prefix` (nft: `log prefix "..."`) every dropped-packet entry looks alike, so you can\'t tell which chain or rule produced it, grep for one, or route it to its own file. Add a prefix, e.g. `--log-prefix "DROP-FORWARD: "` (nft: `log prefix "DROP-FORWARD: "`).'
      });
    }
  }

  function detectLogTcpSequence(chain, table, findings, format) {
    if (format === 'ufw') return;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isLogRule(rule)) continue;
      if (!logsTcpSequence(rule)) continue;
      findings.push({
        id: 'log-tcp-sequence',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: 'LOG rule records TCP sequence numbers',
        details: '`--log-tcp-sequence` (nft: `log flags tcp sequence`, included in `log flags all`) writes TCP sequence numbers to syslog — the iptables man page calls it "a security risk if the log is readable by users". Sequence numbers are the raw material for connection injection / hijacking, and logs routinely reach log shippers and readers beyond root. Drop the flag — source, destination and ports are logged either way.'
      });
    }
  }

  // ── unlimited-icmp-echo ────────────────────────────────────────────
  // Answering ping from anywhere with no rate limit hands out a free
  // packet-reflection primitive: every echo-request costs the host an
  // echo-reply, so a spoofed-source flood turns it into an amplifier and
  // a direct one burns its CPU/bandwidth for free. The fix is the same
  // one unlimited-log teaches: `-m limit --limit 10/sec` / nft `limit
  // rate`. For IPv4 a blanket `-p icmp -j ACCEPT` counts (echo-request
  // is included); an explicit non-echo --icmp-type does not answer ping
  // and is skipped — but a NEGATED non-echo type does (`! --icmp-type
  // destination-unreachable -j ACCEPT` answered 3 of 3 pings, measured)
  // and a negated echo-request does not (0 of 3), and an nft set answers
  // when echo-request is in it. For IPv6 only an EXPLICIT echo-request (type 128)
  // match counts — blanket ICMPv6 accepts are required hygiene (Neighbor
  // Discovery, PMTUD; icmpv6-blocked exists to demand them) and must not
  // be punished here. Skipped for ufw, whose ICMP handling lives in
  // before.rules and never shows in `ufw status`.
  function acceptsIcmpEcho(rule) {
    const text = `${rule.raw || ''} ${rule.match || ''}`;
    if (isIcmpv6Rule(rule)) {
      return /--icmpv6-type[\s=]+(echo-request|128)(\/|\s|$)/.test(text) ||
             /(^|\s)icmpv6\s+type\s+(echo-request|128)(\s|$)/.test(text);
    }
    const proto = String((rule.tokens && rule.tokens.protocol) || '').toLowerCase();
    // nft spellings never land in tokens.protocol: `ip protocol icmp`,
    // `meta l4proto icmp`, `icmp type echo-request`. The (^|\s)…(\s|$)
    // guards keep `icmpv6` / `ipv6-icmp` / `icmp6` from matching.
    if (proto !== 'icmp' && !/(^|\s)icmp(\s|$)/.test(text)) return false;
    return icmpMatchCovers(rule, 8, 0); // echo-request
  }

  function detectUnlimitedIcmpEcho(chain, table, findings, format) {
    if (format === 'ufw') return;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isAcceptAction(rule)) continue;
      if (!isSourceAny(rule)) continue;
      if (!acceptsIcmpEcho(rule)) continue;
      if (isRateLimited(rule)) continue;
      findings.push({
        id: 'unlimited-icmp-echo',
        severity: 'info',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: 'Answers ping from anywhere with no rate limit',
        details: 'An unthrottled echo-request ACCEPT makes the host a free reflector: every ping costs it a reply, so a spoofed-source flood uses it as an amplifier. Add `-m limit --limit 10/sec` (nft: `limit rate 10/second`) to the rule — legitimate diagnostics never need more.'
      });
    }
  }

  // ── admin-port-no-rate-limit ───────────────────────────────────────
  // An ACCEPT to an admin port (SSH, RDP, database consoles…) with no
  // per-source rate limit lets brute-force login attempts arrive at full
  // speed — a botnet can try thousands of passwords a second against sshd.
  // A netfilter throttle caps new connections per source *before* they
  // reach the service, and complements Fail2Ban (which reacts after the
  // fact, from the log). Recognises the connection-limiting matches
  // (`-m recent`, `-m hashlimit`, `-m connlimit`, plain `-m limit`) and the
  // nft spellings (`limit rate`, `ct count`). Info severity: defense in
  // depth, not an open door — and it composes with exposed-admin-port
  // (that one is about *who* can reach the port; this one about *how fast*
  // they can hammer it), so an unthrottled any-source SSH draws both.
  function hasBruteForceLimit(rule) {
    const raw = String(rule.raw || '');
    return /-m\s+(limit|hashlimit|connlimit|recent)\b/.test(raw) ||
           /\blimit\s+rate\b/.test(raw) ||
           /\bct\s+count\b/.test(raw);
  }

  function detectAdminPortNoRateLimit(chain, table, findings, format) {
    if (format === 'ufw') return; // ufw's own `limit` verb lives in the backend view
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isAcceptAction(rule)) continue;
      const admin = matchAdminPort(rule);
      if (!admin) continue;
      if (hasBruteForceLimit(rule)) continue;
      findings.push({
        id: 'admin-port-no-rate-limit',
        severity: 'info',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: `${admin.service} accepts new connections with no rate limit`,
        details: `An ACCEPT for ${admin.service} (port ${admin.port}) has no per-source throttle, so brute-force attempts hit it at full speed. Add a netfilter limit — \`-m recent\` / \`-m hashlimit\` / \`-m connlimit\` (nft: \`limit rate\` / \`ct count\`) — to cap attempts per source before they reach the service, and pair it with Fail2Ban. Independent of who can reach the port: even a source-restricted admin port is worth throttling.`
      });
    }
  }

  // ── rate-limit-not-per-source ──────────────────────────────────────
  // The follow-up question to admin-port-no-rate-limit: that smell asks
  // whether a throttle EXISTS, this one asks whether it is keyed right.
  // Plain `-m limit`, `-m hashlimit` without a srcip mode, and a bare nft
  // `limit rate` all keep ONE token bucket that every client drains
  // together — so an attacker holding the bucket empty with a trickle of
  // SYNs makes the rule drop everyone else's connections too, and the
  // "brute-force throttle" doubles as a remote off-switch for the service
  // (the classic flaw of the tutorial SYN-flood recipe). Per-source
  // limiters keep a bucket per client: `-m hashlimit --hashlimit-mode
  // srcip`, `-m recent`, `-m connlimit` (nft: a meter / dynamic set keyed
  // on `ip saddr`, or `ct count`). Scoped to TCP on purpose — a global
  // cap is the right tool where TOTAL volume is the concern, and our own
  // smells prescribe exactly that for ICMP echo (unlimited-icmp-echo) and
  // it is a legitimate amplification ceiling for UDP services. Mutually
  // exclusive with admin-port-no-rate-limit by construction: that one
  // fires when no throttle exists, this one when the throttle is shared.
  // Skipped for ufw: its `limit` verb compiles to a per-source `-m recent`
  // pair in the backend, and `ufw status` cannot express raw matches.
  function isTcpRule(rule) {
    const proto = String((rule.tokens && rule.tokens.protocol) || '').toLowerCase();
    if (proto) return proto === 'tcp';
    const text = `${rule.raw || ''} ${rule.match || ''}`;
    return /(^|\s)-p\s+tcp\b/.test(text) ||
           /(^|\s)tcp\s+(dport|sport|flags)\b/.test(text) ||
           /\bmeta\s+l4proto\s+tcp\b/.test(text) ||
           /\bip6?\s+(protocol|nexthdr)\s+tcp\b/.test(text);
  }

  // Returns a human-readable name for the shared-bucket limiter on the
  // rule, or null when the rule has no limiter / a per-source one.
  function sharedBucketLimit(rule) {
    const raw = String(rule.raw || '');
    if (/-m\s+limit\b/.test(raw)) return '`-m limit`';
    if (/-m\s+hashlimit\b/.test(raw)) {
      const mode = raw.match(/--hashlimit-mode[\s=]+(\S+)/);
      if (mode && mode[1].split(',').includes('srcip')) return null;
      return mode ? `\`-m hashlimit --hashlimit-mode ${mode[1]}\``
                  : '`-m hashlimit` with no `--hashlimit-mode`';
    }
    // nft: a bare `limit rate` is one bucket; inside braces it is a meter /
    // dynamic-set element, keyed per entry (`{ ip saddr limit rate … }`).
    if (/\blimit\s+rate\b/.test(raw) && !/\{[^}]*\blimit\s+rate\b[^}]*\}/.test(raw)) {
      return '`limit rate`';
    }
    return null;
  }

  function detectRateLimitNotPerSource(chain, table, findings, format) {
    if (format === 'ufw') return;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      const action = String(rule.action || '').toUpperCase();
      const isDrop = action === 'DROP' || action === 'REJECT';
      if (!isDrop && !isAcceptAction(rule)) continue;
      if (!isTcpRule(rule)) continue;
      // An under-limit matcher on a DROP is a different bug entirely — the
      // bucket points the wrong way (rate-limit-drop-inverted's job) — and
      // on a REJECT it is the legitimate reflector-avoidance pattern (cap
      // the TOTAL cost of sending rejections; the excess falls through to
      // a silent drop), where a global bucket is exactly right. Only a
      // drop-the-excess rule is judged for bucket sharing here.
      if (isDrop && underLimitMatch(rule)) continue;
      // Same courtesy in the other direction: an over-limit matcher on an
      // ACCEPT admits only the excess — inverted regardless of how the
      // bucket is keyed (rate-limit-accept-inverted's job). Judging it for
      // bucket sharing would prescribe `--hashlimit-mode srcip` as the fix
      // for a rule whose real problem is the verdict.
      if (!isDrop && overLimitMatch(rule)) continue;
      const how = sharedBucketLimit(rule);
      if (!how) continue;
      const details = isDrop
        ? `This ${action} discards the excess over ${how}: ONE bucket whose rate is summed across every client. An attacker supplying the volume keeps the aggregate above the limit, which pushes legitimate packets into the excess and drops them alongside the flood — the flood protection doubles as a remote off-switch for the service. Key the bucket per client instead: \`-m hashlimit --hashlimit-above … --hashlimit-mode srcip\` (nft: a meter — \`meter flood { ip saddr limit rate over 25/second } drop\`) or \`-m connlimit\`. A global excess-drop belongs where total volume is the concern (ICMP echo, UDP amplification ceilings), not on a TCP service.`
        : `This ACCEPT is throttled with ${how}: a single token bucket that every client drains together. An attacker keeping it empty with a trickle of packets makes the rule drop everyone else's connections too — the brute-force throttle doubles as a remote off-switch for the service. Key the limit per client instead: \`-m hashlimit --hashlimit-mode srcip\`, \`-m recent --update --seconds 60 --hitcount 4\`, or \`-m connlimit\` (nft: a meter — \`meter ssh { ip saddr limit rate 3/minute }\` — or \`ct count\`). Global caps belong where total volume is the concern (ICMP echo, UDP amplification ceilings), not on a TCP service.`;
      findings.push({
        id: 'rate-limit-not-per-source',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: 'Throttle is one shared bucket for all sources',
        details
      });
    }
  }

  // ── rate-limit-drop-inverted ───────────────────────────────────────
  // The DROP side of the rate-limit story, part one: the bucket points
  // the wrong way. `-m limit` (always), `-m hashlimit` without
  // `--hashlimit-above`, and nft `limit rate` without `over` all match
  // traffic while it is UNDER the rate — the right direction for an
  // ACCEPT ("let this much through"), exactly backwards on a DROP: the
  // rule discards the first packets of every interval (calm, legitimate
  // traffic) and once the bucket runs dry the flood sails past it to the
  // rules below. The tutorial SYN-flood recipe with `-j DROP` on the
  // limit line degrades the service on a quiet day and protects nothing
  // under attack. Judged for every protocol — the inversion is wrong
  // regardless — and per-source keying does not save it (a meter
  // `{ ip saddr limit rate 3/minute } drop` just inverts per client), so
  // this probe, unlike sharedBucketLimit, does not exempt braces.
  // DROP only, on purpose: an under-limit REJECT is the classic
  // reflector-avoidance recipe — send at most N polite rejections per
  // second (each one costs a packet), let the excess fall through to a
  // silent drop — the same global-cost cap our own smells prescribe for
  // ICMP echo. A rejection cap is deliberate; a drop cap cannot be.
  // Mutually exclusive with rate-limit-not-per-source by construction:
  // under-limit direction lands here, drop-the-excess lands there.
  // Skipped for ufw, whose `limit` verb compiles to a correct recipe.
  function underLimitMatch(rule) {
    const raw = String(rule.raw || '');
    if (/-m\s+limit\b/.test(raw)) return '`-m limit`';
    if (/-m\s+hashlimit\b/.test(raw) && !/--hashlimit-above\b/.test(raw)) {
      return /--hashlimit-upto\b/.test(raw)
        ? '`-m hashlimit --hashlimit-upto`'
        : '`-m hashlimit` (whose default is `--hashlimit-upto`)';
    }
    if (/\blimit\s+rate\b/.test(raw) && !/\blimit\s+rate\s+over\b/.test(raw)) {
      return '`limit rate` without `over`';
    }
    return null;
  }

  // The opposite direction: matchers that fire on the traffic ABOVE the
  // rate. `-m limit` has no over form, so only hashlimit-above and nft's
  // `limit rate over` land here.
  function overLimitMatch(rule) {
    const raw = String(rule.raw || '');
    if (/-m\s+hashlimit\b/.test(raw) && /--hashlimit-above\b/.test(raw)) {
      return '`-m hashlimit --hashlimit-above`';
    }
    if (/\blimit\s+rate\s+over\b/.test(raw)) return '`limit rate over`';
    return null;
  }

  function detectRateLimitDropInverted(chain, table, findings, format) {
    if (format === 'ufw') return;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (String(rule.action || '').toUpperCase() !== 'DROP') continue;
      const how = underLimitMatch(rule);
      if (!how) continue;
      findings.push({
        id: 'rate-limit-drop-inverted',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: 'Rate-limited DROP points the bucket the wrong way',
        details: `This DROP is gated by ${how}, which matches traffic while it is UNDER the rate — so the rule discards the first packets of every interval (calm, legitimate traffic) and once the bucket runs dry the flood sails past it to the rules below. The service degrades on a quiet day and nothing is dropped under attack. Match the excess instead — nft \`limit rate over 25/second drop\` (per source: \`meter flood { ip saddr limit rate over 25/second } drop\`), iptables \`-m hashlimit --hashlimit-above 25/sec --hashlimit-mode srcip -j DROP\` — or keep the under-limit match on an ACCEPT followed by a catch-all DROP.`
      });
    }
  }

  // ── rate-limit-accept-inverted ─────────────────────────────────────
  // The fourth quadrant of the rate-limit matrix, and the only one that
  // was still unjudged. Under-limit ACCEPT = a correct throttle (judged
  // only for bucket sharing); under-limit DROP = rate-limit-drop-inverted;
  // over-limit DROP = the correct drop-the-excess recipe (judged for
  // sharing); over-limit ACCEPT = THIS: the rule admits only the traffic
  // ABOVE the rate. Calm, legitimate traffic never matches and falls
  // through to whatever sits below — usually the default deny — so the
  // service is dead on a quiet day and springs to life only under flood.
  // Typically born of a half-fix: someone flips the tutorial recipe's
  // matcher to `over` / `--hashlimit-above` but forgets to flip the
  // verdict (or swaps verdicts while refactoring). Per-source keying does
  // not save it — a meter `{ ip saddr limit rate over 3/minute } accept`
  // just inverts per client — and the protocol doesn't matter (admitting
  // only excess ICMP is equally backwards), so like its DROP sibling this
  // judges every protocol and never exempts braces. Mutually exclusive
  // with rate-limit-not-per-source by construction: an over-limit ACCEPT
  // lands here and only here (the verdict is the bug, not the keying).
  // Skipped for ufw, whose `limit` verb compiles to a correct recipe.
  function detectRateLimitAcceptInverted(chain, table, findings, format) {
    if (format === 'ufw') return;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isAcceptAction(rule)) continue;
      const how = overLimitMatch(rule);
      if (!how) continue;
      findings.push({
        id: 'rate-limit-accept-inverted',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: 'Rate-limited ACCEPT admits only the excess',
        details: `This ACCEPT is gated by ${how}, which matches traffic only while it is ABOVE the rate — calm, legitimate traffic never matches and falls through to the rules below (usually the default deny), so the service is dead on a quiet day and answers only under flood. Flip the direction, not the keying: accept under the limit (\`-m hashlimit --hashlimit-upto … --hashlimit-mode srcip -j ACCEPT\`, nft \`limit rate 10/second accept\`) — or keep the over-limit match but make it a DROP that sheds the excess above a plain ACCEPT.`
      });
    }
  }

  // ── limit-default-rate ─────────────────────────────────────────────
  // `-m limit` with no `--limit` is not "no limit": the match falls back
  // to 3/hour with a burst of 5, and says nothing. Measured (iptables
  // 1.8.13, both backends): `-m limit -j ACCEPT` and `-m limit
  // --limit-burst 50 -j ACCEPT` load with rc 0 and come back from
  // `iptables -S` / `iptables-save` as `--limit 3/hour`; with the first
  // rule in front of a DROP, 5 of 12 pings were answered and the other 7
  // dropped (with `--limit 10/s`, 12 of 12). So an ACCEPT admits the
  // burst and then one packet every 20 minutes — the service looks fine
  // for the first few connections of a test and is dead afterwards — and
  // a LOG rule goes quiet after five lines. The dump prints `3/hour`
  // whether or not it was written, so a deliberate 3/hour and a forgotten
  // `--limit` look the same: both are judged, and the text says so.
  // iptables only — nft's `limit rate` and hashlimit's `--hashlimit-upto`
  // have no default (the rate is mandatory). DROP is left to
  // rate-limit-drop-inverted, whose verdict is the bigger bug.
  const LIMIT_UNIT_SECONDS = { s: 1, sec: 1, second: 1, m: 60, min: 60, minute: 60, h: 3600, hour: 3600, d: 86400, day: 86400 };

  function limitDefaultRate(rule) {
    const raw = String(rule.raw || '');
    if (!/(^|\s)-m\s+limit\b/.test(raw)) return null;
    const burstM = raw.match(/--limit-burst[\s=]+(\d+)/);
    const burst = burstM ? Number(burstM[1]) : 5;
    const rateM = raw.match(/--limit[\s=]+(\d+)\/([a-z]+)/i);
    if (!rateM) return { burst, written: false };
    const unit = LIMIT_UNIT_SECONDS[rateM[2].toLowerCase()];
    if (!unit || Number(rateM[1]) * 3600 !== 3 * unit) return null;
    return { burst, written: true };
  }

  function detectLimitDefaultRate(result, findings) {
    if (result.format !== 'iptables' && result.format !== 'ip6tables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const accept = isAcceptAction(rule);
      if (!accept && !isLogRule(rule)) return;
      const hit = limitDefaultRate(rule);
      if (!hit) return;
      const spelled = hit.written
        ? '`iptables-save` prints `--limit 3/hour` whether or not it was written, so this cannot tell a deliberate 3/hour from a forgotten `--limit`; if it is deliberate, ignore this'
        : 'no `--limit` is given, so the match uses its default';
      findings.push({
        id: 'limit-default-rate',
        severity: accept ? 'warning' : 'info',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: idx,
        title: accept
          ? `\`-m limit\` at 3/hour: this ACCEPT lets ${hit.burst} packets through, then one every 20 minutes`
          : `\`-m limit\` at 3/hour: this rule logs ${hit.burst} lines, then one every 20 minutes`,
        details: `\`-m limit\` without \`--limit\` is not unlimited: it falls back to 3/hour with a burst of 5, silently (measured: rc 0, and the dump shows \`--limit 3/hour\`). Here ${spelled}. ${accept
          ? `After the first ${hit.burst} packets the rule matches about one packet every 20 minutes and the rest fall through to the rules below — measured in front of a DROP, 5 of 12 pings answered. A quick test passes and the service dies afterwards.`
          : `After the first ${hit.burst} lines the log goes almost silent, so the attack you wanted a record of leaves one line every 20 minutes.`} Write the rate you mean: \`-m limit --limit 10/sec --limit-burst 20\` (nft: \`limit rate 10/second burst 20 packets\`).`
      });
    });
  }

  // ── limit-rate-invalid ─────────────────────────────────────────────
  // A rate is a number and a unit, and the two front-ends disagree about the
  // unit - each refuses spellings the other takes. Measured (iptables 1.8.11
  // nf_tables + legacy, ip6tables, nftables 1.1.3 and 1.1.6, real loads):
  //   - iptables `--limit`, `--hashlimit-upto`, `--hashlimit-above`: the unit
  //     is ANY prefix of second, minute, hour or day, any case (`5/s`,
  //     `5/minut`, `5/Sec`, a bare `5` = per second all load). A plural
  //     (`5/minutes`, `5/hours`, `5/seconds`), `5/hr`, `5/week`, `5/`, `0/s`
  //     and `five/min` are refused: 'bad rate "5/minutes"' (hashlimit: 'Bad
  //     value for "--hashlimit-upto" option'), rc 2. Above a ceiling it is
  //     'Rate too fast': 10000/s for -m limit (600000/m loads, 600001/m does
  //     not), 1000000/s for hashlimit. hashlimit also takes bytes (`10kb/s`).
  //   - nft `limit rate [over] N/unit`: the unit is second, minute, hour, day
  //     or week - spelled out, lower case. `5/min`, `5/s`, `5/Minute` and
  //     `5/minutes` are a syntax error (rc 1); `0/second` parses and the
  //     kernel refuses it ("Invalid argument", rc 1).
  // So `5/min` copied from iptables into nft, `5/week` the other way, or a
  // natural plural in either, is a file that does not load. A dump always
  // shows a valid spelling: like log-level-unknown, it lives in hand-written
  // files.
  const IPT_RATE_UNITS = [['second', 1], ['minute', 60], ['hour', 3600], ['day', 86400]];
  const NFT_RATE_UNITS = ['second', 'minute', 'hour', 'day', 'week'];
  const RATE_UNIT_FIX = { s: 'second', sec: 'second', secs: 'second', m: 'minute', min: 'minute', mins: 'minute', h: 'hour', hr: 'hour', hrs: 'hour', d: 'day', w: 'week', wk: 'week', wks: 'week' };

  function rateUnitFix(unit, valid) {
    const l = unit.toLowerCase();
    const singular = l.endsWith('s') ? l.slice(0, -1) : l;
    const named = valid.includes(l) ? l : valid.includes(singular) ? singular : RATE_UNIT_FIX[l];
    if (named && valid.includes(named)) return named;
    return l ? valid.find((u) => u.startsWith(l)) || null : null;
  }

  function iptRateProblem(option, value) {
    const hashlimit = option !== '--limit';
    const m = (hashlimit ? /^(\d+)(b|kb|mb)?(?:\/(.*))?$/i : /^(\d+)(?:\/(.*))?$/).exec(value);
    if (!m) return { why: 'not-a-number' };
    const n = Number(m[1]);
    const bytes = hashlimit && Boolean(m[2]);
    const unit = hashlimit ? m[3] : m[2];
    let secs = 1;
    if (unit !== undefined) {
      const hit = unit && IPT_RATE_UNITS.find(([name]) => name.startsWith(unit.toLowerCase()));
      if (!hit) return { why: 'unit', unit, fix: rateUnitFix(unit, IPT_RATE_UNITS.map(([name]) => name)) };
      secs = hit[1];
    }
    if (n === 0) return { why: 'zero' };
    const ceiling = hashlimit ? 1000000 : 10000;
    if (!bytes && n > ceiling * secs) return { why: 'too-fast', ceiling };
    return null;
  }

  function detectLimitRateInvalid(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      // Quoted text (a comment, a log prefix) can say anything.
      const raw = String(rule.raw || '').replace(/"(?:[^"\\]|\\.)*"/g, '""');
      const push = (title, details) => findings.push({
        id: 'limit-rate-invalid',
        severity: 'error',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: idx,
        title,
        details
      });
      if (ipt) {
        for (const m of raw.matchAll(/(?:^|\s)(--limit|--hashlimit-upto|--hashlimit-above)[\s=]+"?([^\s"]+)"?/g)) {
          const [, option, value] = m;
          const p = iptRateProblem(option, value);
          if (!p) continue;
          const refused = option === '--limit' ? `'bad rate "${value}"'` : `'Bad value for "${option}" option'`;
          const head = `\`${option} ${value}\``;
          if (p.why === 'too-fast') {
            push(`${head} is above the ${p.ceiling.toLocaleString('en-US')}/second ceiling — iptables-restore refuses the file`,
              `${option === '--limit' ? '`-m limit`' : 'hashlimit'} stops at ${p.ceiling.toLocaleString('en-US')} packets per second, in whatever unit it is written (measured: 'Rate too fast "${value}"', rc 2${option === '--limit' ? '; 600000/m loads, 600001/m does not' : ''}). ${RESTORE_REFUSED}. ${option === '--limit' ? 'For a higher rate use `-m hashlimit`, which goes up to 1,000,000/s; if no limit is meant, drop the match.' : 'If no limit is meant, drop the match.'}`);
          } else if (p.why === 'unit') {
            const week = /^weeks?$/i.test(p.unit);
            push(`${head}: \`/${p.unit}\` is not a unit iptables reads — iptables-restore refuses the file`,
              `iptables takes any prefix of second, minute, hour or day, in any case — \`/s\`, \`/min\`, \`/hour\` — and nothing else: no plurals, no \`/hr\`, no \`/week\` (measured, both backends: ${refused}, rc 2).${week ? ' `/week` is nft\'s unit; iptables stops at `/day`.' : ''} ${RESTORE_REFUSED}. ${p.fix ? `Write \`${option} ${value.replace(/\/.*$/, '')}/${p.fix}\`.` : week ? 'Convert to a per-day rate.' : 'Use /second, /minute, /hour or /day.'}`);
          } else {
            push(`${head} is not a rate — iptables-restore refuses the file`,
              `${p.why === 'zero' ? 'Zero is not a rate: there is no way to write "never" with a limit match' : 'The rate must start with a number'} (measured: ${refused}, rc 2). ${RESTORE_REFUSED}. ${p.why === 'zero' ? 'A rule meant never to match should not be there.' : 'Write it as N/unit, e.g. `5/minute`.'}`);
          }
        }
        return;
      }
      for (const m of raw.matchAll(/\blimit\s+rate\s+(?:over\s+)?(\d+)\s*(?:[a-z]+\s*)?\/\s*([^\s;}]+)/gi)) {
        const [text, n, unit] = m;
        if (NFT_RATE_UNITS.includes(unit)) {
          if (Number(n) !== 0) continue;
          push(`\`${text.trim()}\`: zero is not a rate — the ruleset will not load`,
            `It parses; the kernel refuses it on load (measured: "Could not process rule: Invalid argument", rc 1). ${NFT_REFUSED}. A rule meant never to match should not be there.`);
          continue;
        }
        const fix = rateUnitFix(unit, NFT_RATE_UNITS);
        const caseOnly = NFT_RATE_UNITS.includes(unit.toLowerCase());
        const iptSpelling = !caseOnly && IPT_RATE_UNITS.some(([name]) => name.startsWith(unit.toLowerCase()));
        push(`\`${text.trim()}\`: nft has no unit \`${unit}\` — the ruleset will not load`,
          `nft takes second, minute, hour, day or week, spelled out in lower case (measured: \`5/min\`, \`5/s\`, \`5/Minute\` and \`5/minutes\` are all a syntax error, rc 1).${caseOnly ? ' nft is case-sensitive here; iptables is not, which is how this spelling gets copied in.' : iptSpelling ? ` \`${unit}\` is how iptables abbreviates it; nft wants the whole word.` : ''} ${NFT_REFUSED}. ${fix ? `Write \`${text.trim().replace(/\/\s*[^\s;}]+$/, `/${fix}`)}\`.` : 'Use one of the units above.'}`);
      }
    });
  }

  // ── limit-burst-invalid ────────────────────────────────────────────
  // The burst has a range, and its edges are not where people expect them.
  // Measured (iptables 1.8.11 nf_tables + legacy, nftables 1.1.3, real loads
  // with pings over loopback at 1/hour):
  //   - `--limit-burst` takes 0-10000 and `--hashlimit-burst` 1-1000000; past
  //     either edge the parser refuses the file ('bad value for option
  //     "--limit-burst", or out of range (0-10000)'), rc 2.
  //   - `--limit-burst 0` is the trap: the parser lets it through and the two
  //     backends part ways. legacy refuses the table at COMMIT (rc 1);
  //     nf_tables loads it with rc 0 and behaves as the DEFAULT burst of 5 -
  //     5 of 6 pings passed where `--limit-burst 1` let exactly 1 through,
  //     and the dump does not even print the option. Someone who wrote 0 for
  //     "no burst at all" got five.
  //   - nft `burst 0 packets` is refused outright ("packet limit burst must
  //     be > 0", rc 1). A byte limit's burst was not measured and is left
  //     alone.
  function detectLimitBurstInvalid(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw || '').replace(/"(?:[^"\\]|\\.)*"/g, '""');
      const push = (title, details) => findings.push({
        id: 'limit-burst-invalid', severity: 'error', table: table.name, tableFamily: table.family || null,
        chain: chain.name, ruleIdx: idx, title, details
      });
      if (ipt) {
        for (const m of raw.matchAll(/(?:^|\s)(--limit-burst|--hashlimit-burst)[\s=]+(\d+)(?=\s|$)/g)) {
          const [, option, value] = m;
          const n = Number(value);
          const hashlimit = option === '--hashlimit-burst';
          const [lo, hi] = hashlimit ? [1, 1000000] : [0, 10000];
          if (!hashlimit && n === 0) {
            push('`--limit-burst 0` means "no burst" to nobody: legacy refuses the file, nf_tables quietly uses 5',
              `The two backends disagree about this one (measured): iptables-legacy refuses the table at COMMIT (rc 1), and iptables-nft loads it with rc 0 and applies the DEFAULT burst of 5 — 5 of 6 pings went through a 1/hour limit, where \`--limit-burst 1\` let exactly one through — and \`iptables -S\` no longer shows the option at all. On legacy: ${RESTORE_REFUSED}. Write \`--limit-burst 1\` for the strictest bucket.`);
          } else if (n < lo || n > hi) {
            push(`\`${option} ${value}\` is outside ${lo}-${hi.toLocaleString('en-US')} — iptables-restore refuses the file`,
              `${hashlimit ? 'hashlimit' : '`-m limit`'} takes a burst from ${lo} to ${hi.toLocaleString('en-US')} (measured: 'bad value for option "${option}", or out of range (${lo}-${hi})', rc 2). ${RESTORE_REFUSED}. ${n > hi ? (hashlimit ? 'Lower it to 1000000 at most.' : 'Lower it to 10000 at most, or move to `-m hashlimit`, whose burst goes to 1,000,000.') : 'Write `--hashlimit-burst 1` for the strictest bucket.'}`);
          }
        }
        return;
      }
      for (const m of raw.matchAll(/\blimit\s+rate\s+[^;}]*?\bburst\s+0\s+(packets)\b/gi)) {
        push(`\`burst 0 ${m[1]}\` — nft refuses a zero burst: the ruleset will not load`,
          `nft wants a burst of at least 1 (measured: "packet limit burst must be > 0", rc 1). ${NFT_REFUSED}. Write \`burst 1 ${m[1]}\` for the strictest bucket, or drop \`burst\` to take the default.`);
      }
    });
  }

  // ── cidr-host-bits-set ─────────────────────────────────────────────
  // `-s 192.168.1.10/24` reads like "this host, in that subnet". The kernel
  // reads a prefix: the host bits are dropped and the rule matches the whole
  // /24. Measured (iptables 1.8.13 nf_tables + legacy, ip6tables, nftables
  // 1.1.x, real loads): every one loads with rc 0, no warning, and comes back
  // as 192.168.1.0/24 (2001:db8::10/64 as 2001:db8::/64). An ACCEPT meant for
  // one admin workstation now trusts its 253 neighbours. A dump taken with
  // iptables-save / nft list is already normalised - the smell lives in the
  // files people write by hand (rules.v4, nft -f sources, scripts), which is
  // exactly where the mistake is made. A reversed port range, by contrast, is
  // refused by both tools ("invalid portrange (min > max)", "Range negative
  // size") and needs no smell.
  function cidrNetwork(c) {
    const width = c.family === 'v6' ? 128n : 32n;
    const host = (1n << (width - BigInt(c.bits))) - 1n;
    return { net: c.value & ~host & ((1n << width) - 1n), hostBits: c.value & host };
  }

  function formatAddr(family, v) {
    if (family === 'v4') return [24n, 16n, 8n, 0n].map((sh) => String((v >> sh) & 255n)).join('.');
    const h = [];
    for (let i = 7; i >= 0; i--) h.push(((v >> BigInt(i * 16)) & 0xffffn).toString(16));
    let best = -1, bestLen = 0;
    for (let i = 0; i < 8;) {
      if (h[i] !== '0') { i++; continue; }
      let j = i;
      while (j < 8 && h[j] === '0') j++;
      if (j - i > bestLen && j - i > 1) { best = i; bestLen = j - i; }
      i = j;
    }
    if (best < 0) return h.join(':');
    return `${h.slice(0, best).join(':')}::${h.slice(best + bestLen).join(':')}`;
  }

  // Every address literal in an address position of the rule's text.
  function addressLiterals(raw, format) {
    const out = [];
    if (format === 'nftables') {
      const re = /\b(?:saddr|daddr)\s+(!=\s*)?(\{[^}]*\}|\S+)/g;
      let m;
      while ((m = re.exec(raw)) !== null) {
        for (const v of m[2].replace(/[{}]/g, ' ').split(/[\s,]+/)) if (v) out.push(v);
      }
      return out;
    }
    const re = /(?:^|\s)(?:-s|-d|--source|--destination)\s+(\S+)/g;
    let m;
    while ((m = re.exec(raw)) !== null) for (const v of m[1].split(',')) if (v) out.push(v);
    return out;
  }

  function detectCidrHostBitsSet(result, findings) {
    const format = result.format;
    if (format !== 'iptables' && format !== 'ip6tables' && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const seen = new Set();
      for (const lit of addressLiterals(String(rule.raw || ''), format)) {
        if (!lit.includes('/') || seen.has(lit)) continue;
        seen.add(lit);
        const c = parseCidr(lit);
        if (!c) continue;
        const { net, hostBits } = cidrNetwork(c);
        if (hostBits === 0n) continue;
        const kept = `${formatAddr(c.family, net)}/${c.bits}`;
        const width = c.family === 'v6' ? 128 : 32;
        const size = width - c.bits;
        const span = c.family === 'v4' ? `${(2 ** size).toLocaleString('en-US')} addresses` : `a /${c.bits}`;
        const accept = isAcceptAction(rule);
        findings.push({
          id: 'cidr-host-bits-set',
          severity: accept ? 'warning' : 'info',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: idx,
          title: `\`${lit}\` has host bits set: the kernel keeps \`${kept}\``,
          details: `A prefix length means a network, so the address part is cut to its first ${c.bits} bits: this rule matches all of ${kept} (${span}), not the single host ${lit.split('/')[0]}. Loaded silently - rc 0, no warning, and the dump shows ${kept} (measured: iptables, ip6tables and nft alike).${accept ? ' On an ACCEPT that widens the trust from one machine to every neighbour in the block.' : ''} Write the host as a /${width} (or no prefix at all), or the network as ${kept} if the whole block is meant.`
        });
      }
    });
  }

  // ── log-level-unknown ──────────────────────────────────────────────
  // The two front-ends spell syslog levels differently, and each refuses the
  // other's spelling. Measured (iptables 1.8.13 nf_tables + legacy,
  // ip6tables, nftables 1.1.x, real loads):
  //   - iptables `--log-level` takes emerg panic alert crit error warning
  //     notice info debug, or 0-7. `warn`, `err`, `audit`, `8` and upper case
  //     are refused: 'log level "warn" unknown', rc 2.
  //   - nft `log level` takes emerg alert crit err warn notice info debug
  //     audit. `warning`, `error` and any number are refused, rc 1.
  // So a level copied from one syntax into the other is a file that does not
  // load. A dump never shows it (iptables-save prints the number, nft list
  // the name) - like cidr-host-bits-set, it lives in hand-written files.
  const IPT_LOG_LEVELS = new Set(['emerg', 'panic', 'alert', 'crit', 'error', 'warning', 'notice', 'info', 'debug', '0', '1', '2', '3', '4', '5', '6', '7']);
  const NFT_LOG_LEVELS = new Set(['emerg', 'alert', 'crit', 'err', 'warn', 'notice', 'info', 'debug', 'audit']);
  const IPT_LEVEL_FIX = { warn: 'warning', err: 'error' };
  const NFT_LEVEL_FIX = { warning: 'warn', error: 'err', panic: 'emerg', 0: 'emerg', 1: 'alert', 2: 'crit', 3: 'err', 4: 'warn', 5: 'notice', 6: 'info', 7: 'debug' };

  function detectLogLevelUnknown(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw || '');
      const m = ipt
        ? /(?:^|\s)--log-level\s+"?([^\s"]+)"?/.exec(raw)
        : /(?:^|\s)log\b(?:\s+(?!level\b)(?:"(?:[^"\\]|\\.)*"|\S+))*?\s+level\s+(\S+)/.exec(raw);
      if (!m) return;
      const level = m[1];
      if ((ipt ? IPT_LOG_LEVELS : NFT_LOG_LEVELS).has(level)) return;
      const fix = (ipt ? IPT_LEVEL_FIX : NFT_LEVEL_FIX)[level.toLowerCase()] ||
        ((ipt ? IPT_LOG_LEVELS : NFT_LOG_LEVELS).has(level.toLowerCase()) ? level.toLowerCase() : null);
      const other = ipt ? NFT_LOG_LEVELS.has(level) : IPT_LOG_LEVELS.has(level);
      findings.push({
        id: 'log-level-unknown',
        severity: 'error',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: idx,
        title: ipt
          ? `\`--log-level ${level}\` is not an iptables level — iptables-restore refuses the file`
          : `\`log level ${level}\` is not an nft level — the ruleset will not load`,
        details: ipt
          ? `iptables takes emerg, panic, alert, crit, error, warning, notice, info, debug or 0-7 — and nothing else (measured, both backends: 'log level "${level}" unknown', rc 2).${other ? ` \`${level}\` is how nft spells it; the two syntaxes disagree on exactly this word.` : ''} ${RESTORE_REFUSED}. ${fix ? `Write \`--log-level ${fix}\`.` : 'Use one of the names above, or a number 0-7.'}`
          : `nft takes emerg, alert, crit, err, warn, notice, info, debug or audit — no numbers, and not iptables' spellings (measured: \`warning\`, \`error\` and \`4\` are all refused).${other ? ` \`${level}\` is how iptables spells it.` : ''} ${NFT_REFUSED}. ${fix ? `Write \`level ${fix}\`${fix === 'warn' ? ' — or drop it: warn is the default, which is why `nft list` never prints it' : ''}.` : 'Use one of the names above.'}`
      });
    });
  }

  // ── ct-state-unknown ───────────────────────────────────────────────
  // A conntrack state or status the tool does not know stops the file from
  // loading - and the typo usually sits on the ESTABLISHED,RELATED line the
  // whole ruleset leans on. Measured (iptables 1.8.13 nf_tables + legacy,
  // nftables 1.1.x, real loads):
  //   - `-m conntrack --ctstate` takes NEW ESTABLISHED RELATED INVALID
  //     UNTRACKED SNAT DNAT, any case. `RELATD`, a trailing comma
  //     (`ESTABLISHED,`) or an empty item (`NEW,,ESTABLISHED`): 'Bad ctstate',
  //     rc 2 - negated too.
  //   - `-m state --state` takes the first five only: `SNAT` / `DNAT` are
  //     conntrack-only ('Bad state "SNAT"').
  //   - `--ctstatus` takes NONE EXPECTED SEEN_REPLY ASSURED CONFIRMED, any case.
  //   - nft `ct state` takes invalid established related new untracked,
  //     LOWER CASE ONLY (`ESTABLISHED` is refused); `ct status` takes the ten
  //     words below - seen-reply with a hyphen, while iptables wants SEEN_REPLY with an underscore: each
  //     front-end refuses the other's spelling (the log-level-unknown trap).
  const IPT_CTSTATES = new Set(['NEW', 'ESTABLISHED', 'RELATED', 'INVALID', 'UNTRACKED', 'SNAT', 'DNAT']);
  const IPT_STATES = new Set(['NEW', 'ESTABLISHED', 'RELATED', 'INVALID', 'UNTRACKED']);
  const IPT_CTSTATUS = new Set(['NONE', 'EXPECTED', 'SEEN_REPLY', 'ASSURED', 'CONFIRMED']);
  const NFT_CTSTATES = new Set(['invalid', 'established', 'related', 'new', 'untracked']);
  // nft's status words, each one loaded for real; `src-nat-done`,
  // `dst-nat-done`, `nat-done`, `offload`, `helper-assigned`, `template` and
  // `untracked` are all refused by `ct status` (measured, rc 1).
  const NFT_CTSTATUS = new Set(['expected', 'seen-reply', 'assured', 'confirmed', 'snat', 'dnat',
    'dying', 'hw-offload', 'seq-adjust', 'fixed-timeout']);

  function editDistance(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
    }
    return d[a.length][b.length];
  }

  // The closest known word (distance <= 2), or null.
  function closestWord(word, vocab) {
    let best = null; let bestD = 3;
    for (const v of vocab) {
      const dist = editDistance(word, v);
      if (dist < bestD) { best = v; bestD = dist; }
    }
    return best;
  }

  // Items of an nft ct state/status operand: `x`, `x,y`, `{ x, y }`, or the
  // keys of `vmap { x : verdict, ... }`. Null for forms it does not read.
  function nftCtItems(rest) {
    let s = rest.replace(/^\s*(?:==|!=)\s*/, '');
    const vmap = /^vmap\s*\{([^}]*)\}/.exec(s);
    if (vmap) return vmap[1].split(',').map((kv) => kv.split(':')[0].trim()).filter(Boolean);
    const set = /^\{([^}]*)\}/.exec(s);
    if (set) return set[1].split(',').map((x) => x.trim()).filter(Boolean);
    const tok = /^([A-Za-z_][\w,-]*)/.exec(s);
    if (!tok) return null;
    s = tok[1];
    return s.split(',').map((x) => x.trim());
  }

  function detectCtStateUnknown(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw || '');
      const checks = [];
      if (ipt) {
        const re = /(?:^|\s)--(ctstate|state|ctstatus)\s+"?([^\s"]*)"?/g;
        let m;
        while ((m = re.exec(raw))) {
          const opt = m[1];
          const vocab = opt === 'ctstate' ? IPT_CTSTATES : opt === 'state' ? IPT_STATES : IPT_CTSTATUS;
          const items = m[2].split(',');
          const bad = items.filter((x) => !vocab.has(x.toUpperCase()));
          if (bad.length) checks.push({ spelled: `--${opt} ${m[2]}`, opt, bad, items, vocab });
        }
      } else {
        const re = /(?:^|\s)ct\s+(state|status)\s+/g;
        let m;
        while ((m = re.exec(raw))) {
          const opt = m[1];
          const items = nftCtItems(raw.slice(re.lastIndex));
          if (!items) continue;
          const vocab = opt === 'state' ? NFT_CTSTATES : NFT_CTSTATUS;
          const bad = items.filter((x) => !vocab.has(x));
          if (bad.length) checks.push({ spelled: `ct ${opt} ${items.join(',')}`, opt, bad, items, vocab });
        }
      }
      for (const c of checks) {
        const hints = c.bad.map((b) => {
          if (b === '') return 'an empty item (a stray or doubled comma)';
          let fix = null; let why = '';
          if (ipt) {
            const up = b.toUpperCase();
            if (c.opt === 'state' && IPT_CTSTATES.has(up)) { why = ` — ${up} is a conntrack-only state: use \`-m conntrack --ctstate\``; }
            else if (c.opt === 'ctstatus' && IPT_CTSTATUS.has(up.replace(/-/g, '_'))) { fix = up.replace(/-/g, '_'); why = ' — nft spells it with a hyphen, iptables with an underscore'; }
            else fix = closestWord(up, c.vocab);
          } else {
            const low = b.toLowerCase().replace(/_/g, '-');
            if (c.vocab.has(low)) { fix = low; why = b !== b.toLowerCase() ? ' — nft only takes lower case' : ' — iptables spells it with an underscore, nft with a hyphen'; }
            else fix = closestWord(b.toLowerCase(), c.vocab);
          }
          return `\`${b}\`${fix ? ` (did you mean \`${fix}\`?)` : ''}${why}`;
        });
        const known = ipt ? [...c.vocab].join(', ') : [...c.vocab].join(', ');
        findings.push({
          id: 'ct-state-unknown',
          severity: 'error',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: idx,
          title: ipt
            ? `\`${c.spelled}\` names a ${c.opt === 'ctstatus' ? 'status' : 'state'} iptables does not know — iptables-restore refuses the file`
            : `\`${c.spelled}\` names a ${c.opt} nft does not know — the ruleset will not load`,
          details: `Unknown: ${hints.join('; ')}. ${ipt ? `\`--${c.opt}\` takes ${known} (any case)` : `\`ct ${c.opt}\` takes ${known} (lower case only)`} — measured, ${ipt ? `both backends refuse anything else ('Bad ${c.opt}', rc 2), negated or not` : 'nft refuses anything else (rc 1)'}. ${ipt ? RESTORE_REFUSED : NFT_REFUSED} — and a state match is usually the ESTABLISHED,RELATED accept the rest of the ruleset relies on.`
        });
      }
    });
  }

  // ── ct-state-never-matches ─────────────────────────────────────────
  // A connection is in exactly one of NEW, ESTABLISHED, RELATED, INVALID or
  // UNTRACKED, and every match on a rule must hold at once - so two state
  // lists with nothing in common make a rule that never matches. It loads
  // with rc 0 and its counter stays at 0. Measured with real connections
  // (iptables 1.8.11 nf_tables, nftables 1.1.3): `-m state --state NEW -m
  // conntrack --ctstate ESTABLISHED`, `--ctstate NEW` twice-with-ESTABLISHED,
  // `--state INVALID` + `--ctstate NEW,RELATED` and nft `ct state new ct
  // state established` all counted 0 of 3; overlapping lists (`NEW,
  // ESTABLISHED` + `NEW`, nft `{ new, established }` + `new`) counted 3. The
  // usual origin is a rule edited from both ends: one person narrows the
  // conntrack list, another adds a -m state in front. Only positive lists of
  // the five real states are judged - SNAT/DNAT are a second axis and a
  // negation needs a universe this does not assume.
  function detectCtStateNeverMatches(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw || '').replace(/"(?:[^"\\]|\\.)*"/g, '""');
      const lists = [];
      if (ipt) {
        for (const m of raw.matchAll(/(?:^|\s)(!\s+)?--(ctstate|state)\s+(!\s+)?([^\s"]+)/g)) {
          if (m[1] || m[3]) return;
          const items = m[4].split(',').map((x) => x.toUpperCase());
          if (!items.every((x) => IPT_STATES.has(x))) return;
          lists.push({ spelled: `--${m[2]} ${m[4]}`, items: new Set(items) });
        }
      } else {
        const re = /(?:^|\s)ct\s+state\s+/g;
        while (re.exec(raw)) {
          const rest = raw.slice(re.lastIndex);
          if (/^\s*!=/.test(rest) || /^\s*vmap\b/.test(rest)) return;
          const items = nftCtItems(rest);
          if (!items || !items.every((x) => NFT_CTSTATES.has(x))) return;
          lists.push({ spelled: `ct state ${items.join(',')}`, items: new Set(items) });
        }
      }
      if (lists.length < 2) return;
      const common = [...lists[0].items].filter((x) => lists.every((l) => l.items.has(x)));
      if (common.length) return;
      const accept = isAcceptAction(rule);
      findings.push({
        id: 'ct-state-never-matches',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: idx,
        title: `${lists.map((l) => `\`${l.spelled}\``).join(' and ')} share no state — this rule never matches`,
        details: `A connection is in exactly one state at a time and every match on a rule must hold together, so these lists leave nothing that could match: the rule loads (rc 0) and its counter stays at 0 (measured with real connections, iptables and nft alike).${accept ? ' The traffic it was written to accept falls through to the rules below — usually the default drop.' : ''} Keep one list with the states you mean.`
      });
    });
  }

  // ── comment-match-without-text ─────────────────────────────────────
  // `-m comment` loads the match; `--comment "..."` is its one mandatory
  // option. Leave it out - a comment edited away, a variable that expanded to
  // nothing in a template - and the line is refused. Measured (iptables
  // 1.8.13, both backends): 'comment: option "--comment" must be specified',
  // rc 2. An explicitly empty `--comment ""` loads.
  function detectCommentMatchWithoutText(result, findings) {
    if (result.format !== 'iptables' && result.format !== 'ip6tables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw || '');
      const re = /(?:^|\s)-m\s+comment\b([\s\S]*?)(?=\s-m\s|\s-[jg]\s|$)/g;
      let m;
      while ((m = re.exec(raw))) {
        if (/(?:^|\s)--comment(?:\s|$)/.test(m[1])) continue;
        findings.push({
          id: 'comment-match-without-text',
          severity: 'error',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: idx,
          title: '`-m comment` without `--comment` — iptables-restore refuses the file',
          details: `\`--comment "text"\` is the comment match's one mandatory option. Measured (iptables 1.8.13, both backends): 'comment: option "--comment" must be specified', rc 2 — ${RESTORE_REFUSED}. Usually a comment edited away, or a template variable that expanded to nothing. Put the text back, or drop \`-m comment\` (an explicitly empty \`--comment ""\` also loads).`
        });
      }
    });
  }

  // ── chain-not-in-table / target-not-valid-here ─────────────────────
  // Each iptables table has its own fixed set of built-in chains, and many
  // targets are bound to one table - NAT ones even to the hooks they may run
  // in. Get either wrong in a hand-written file and the line is refused.
  // Measured (iptables 1.8.13, nf_tables and legacy, ip6tables; real loads):
  //   - built-ins per table: filter INPUT/FORWARD/OUTPUT; nat PREROUTING/
  //     INPUT/OUTPUT/POSTROUTING; mangle all five; raw PREROUTING/OUTPUT;
  //     security INPUT/FORWARD/OUTPUT. `-A PREROUTING` in *filter, `-A FORWARD`
  //     in *nat: "No chain/target/match by that name".
  //   - a jump or goto to a built-in chain (`-j OUTPUT`, `-g FORWARD`) is
  //     refused: built-ins are entered by the kernel, never jumped to.
  //   - DNAT / SNAT / MASQUERADE / REDIRECT only in nat; REJECT only in filter
  //     (mangle, raw, security and nat refuse it); NOTRACK and CT only in raw;
  //     DROP in nat: "The nat table is not intended for filtering".
  //   - inside nat: DNAT and REDIRECT run in PREROUTING/OUTPUT, SNAT in
  //     POSTROUTING/INPUT, MASQUERADE in POSTROUTING only. A user chain is
  //     judged by the built-ins that reach it: DNAT in a chain jumped from
  //     POSTROUTING is refused (also through a second chain), DNAT in an
  //     unreferenced chain loads.
  // A dump never shows any of it (the kernel never held such a rule), so,
  // like log-level-unknown, it lives in files people write by hand.
  const IPT_TABLE_BUILTINS = {
    filter: ['INPUT', 'FORWARD', 'OUTPUT'],
    nat: ['PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING'],
    mangle: ['PREROUTING', 'INPUT', 'FORWARD', 'OUTPUT', 'POSTROUTING'],
    raw: ['PREROUTING', 'OUTPUT'],
    security: ['INPUT', 'FORWARD', 'OUTPUT']
  };
  const IPT_TARGET_PLACE = {
    DNAT: { table: 'nat', hooks: ['PREROUTING', 'OUTPUT'] },
    REDIRECT: { table: 'nat', hooks: ['PREROUTING', 'OUTPUT'] },
    SNAT: { table: 'nat', hooks: ['POSTROUTING', 'INPUT'] },
    MASQUERADE: { table: 'nat', hooks: ['POSTROUTING'] },
    REJECT: { table: 'filter', hooks: null },
    NOTRACK: { table: 'raw', hooks: null },
    CT: { table: 'raw', hooks: null }
  };

  function detectChainNotInTable(result, findings) {
    if (result.format !== 'iptables' && result.format !== 'ip6tables') return;
    for (const table of result.tables) {
      const builtins = IPT_TABLE_BUILTINS[table.name];
      if (!builtins) continue;
      for (const chain of table.chains) {
        // Only an undeclared chain: the backends disagree on a declared
        // `:PREROUTING ACCEPT` in *filter (legacy refuses, nf_tables loads).
        if (chain.declared || !IPT_BUILTIN_CHAINS.has(chain.name) || builtins.includes(chain.name)) continue;
        if (!chain.rules.length) continue;
        const homes = Object.keys(IPT_TABLE_BUILTINS).filter((t) => IPT_TABLE_BUILTINS[t].includes(chain.name));
        findings.push({
          id: 'chain-not-in-table',
          severity: 'error',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: null,
          title: `*${table.name} has no ${chain.name} chain — \`-A ${chain.name}\` is refused and the file does not load`,
          details: `The ${table.name} table's built-in chains are ${builtins.join(', ')}; ${chain.name} exists only in ${homes.join(', ')}. Measured (iptables 1.8.13, both backends): \`-A ${chain.name}\` under *${table.name} fails with "No chain/target/match by that name" — ${RESTORE_REFUSED}. Move the rules under the right *table section (often *${homes.includes('nat') && table.name === 'filter' ? 'nat' : homes[0]}), or into ${builtins.join('/')} if they belong here.`
        });
      }
    }
  }

  // Built-ins of the table that reach `name` through jumps/gotos. `isRoot`
  // says what a built-in is: iptables by table, nft by base chain.
  function builtinRootsOf(table, name, isRoot) {
    const builtins = IPT_TABLE_BUILTINS[table.name] || [];
    const rootTest = isRoot || ((n) => builtins.includes(n));
    const callers = new Map();
    for (const chain of table.chains) {
      for (const rule of chain.rules) {
        if (!rule.isJumpToChain || !rule.action) continue;
        if (!callers.has(rule.action)) callers.set(rule.action, new Set());
        callers.get(rule.action).add(chain.name);
      }
    }
    const roots = new Set();
    const seen = new Set([name]);
    const queue = [name];
    while (queue.length) {
      const cur = queue.shift();
      if (rootTest(cur)) { roots.add(cur); continue; }
      for (const from of callers.get(cur) || []) {
        if (!seen.has(from)) { seen.add(from); queue.push(from); }
      }
    }
    return roots;
  }

  function detectTargetNotValidHere(result, findings) {
    if (result.format !== 'iptables' && result.format !== 'ip6tables') return;
    for (const table of result.tables) {
      const builtins = IPT_TABLE_BUILTINS[table.name];
      if (!builtins) continue;
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const target = rule.action;
          if (!target) return;
          const push = (title, details) => findings.push({
            id: 'target-not-valid-here', severity: 'error', table: table.name,
            tableFamily: table.family || null, chain: chain.name, ruleIdx: idx, title, details
          });
          const verb = rule.isGoto ? '-g' : '-j';
          if (IPT_BUILTIN_CHAINS.has(target)) {
            const userChain = table.chains.find((c) => c.name === target && c.declared && !c.policy && !builtins.includes(target));
            if (userChain) return;
            push(`\`${verb} ${target}\` jumps to a built-in chain — refused, and the file does not load`,
              `Built-in chains are entered by the kernel at their hook, never jumped to. Measured (iptables 1.8.13, both backends): \`${verb} ${target}\` is refused ("RULE_APPEND failed (No such file or directory)" on nf_tables, "line N failed" on legacy) — ${RESTORE_REFUSED}. To share rules between ${chain.name} and ${target}, put them in a user chain and jump to it from both.`);
            return;
          }
          if (target === 'DROP' && table.name === 'nat') {
            push('`-j DROP` in the nat table — refused ("not intended for filtering"), the file does not load',
              `Measured (iptables 1.8.13, both backends): "The \\"nat\\" table is not intended for filtering, the use of DROP is therefore inhibited", rc 2 — ${RESTORE_REFUSED}. Only the FIRST packet of a connection traverses nat anyway; drop in *filter (or *raw / *mangle PREROUTING to drop before conntrack).`);
            return;
          }
          const place = IPT_TARGET_PLACE[target];
          if (!place) return;
          if (table.name !== place.table) {
            push(`\`-j ${target}\` in *${table.name} — ${target} only exists in the ${place.table} table, so the file does not load`,
              `Measured (iptables 1.8.13, both backends): ${target} outside *${place.table} is refused ("RULE_APPEND failed (Invalid argument)" on nf_tables, "line N failed" on legacy) — ${RESTORE_REFUSED}. Move the rule under *${place.table}${place.hooks ? ` (${place.hooks.join(' or ')})` : ''}.`);
            return;
          }
          if (!place.hooks) return;
          const roots = builtins.includes(chain.name) ? new Set([chain.name]) : builtinRootsOf(table, chain.name);
          const bad = [...roots].filter((h) => !place.hooks.includes(h));
          if (!bad.length) return;
          const via = builtins.includes(chain.name) ? '' : ` (${chain.name} is reached from ${bad.join(', ')})`;
          push(`\`-j ${target}\` runs in nat/${bad.join(', nat/')}${via} — ${target} is only valid in ${place.hooks.join('/')}, so the file does not load`,
            `${target} rewrites the ${target === 'SNAT' || target === 'MASQUERADE' ? 'source on the way out' : 'destination on the way in'}, so the kernel only allows it in nat ${place.hooks.join(' and ')}. Measured (iptables 1.8.13, both backends): placed in ${bad.join('/')} it is refused ("RULE_APPEND failed (Invalid argument)"), and a user chain is judged by the built-ins that jump to it — DNAT in a chain reached from POSTROUTING is refused even two jumps deep, while the same chain reached only from PREROUTING loads. ${RESTORE_REFUSED}.`);
        });
      }
    }
  }

  // The same rule for nftables, measured (nftables 1.1.3 on a 6.18 kernel,
  // ip/ip6/inet tables alike, real loads): the NAT statements only run in a
  // `type nat` base chain - in a filter or route chain every one is refused -
  // and inside nat only at their hooks: dnat and redirect in prerouting/
  // output, snat in input/postrouting, masquerade in postrouting ("Could not
  // process rule: Operation not supported", rc 1). A regular chain is judged
  // by the base chains that jump to it: reached from nat prerouting a dnat
  // loads, from nat postrouting or a filter chain it is refused, unreferenced
  // it loads. Unlike iptables, `drop` and `reject` in a nat chain load, so
  // they are not flagged here. And `nft -c` is no guard: it returned 0 for
  // most of the refused placements.
  const NFT_NAT_HOOKS = {
    dnat: ['prerouting', 'output'],
    redirect: ['prerouting', 'output'],
    snat: ['input', 'postrouting'],
    masquerade: ['postrouting']
  };

  // The NAT statement a rule carries, or null. Read from the text, not only
  // the parsed verb: `dnat ip to ...` (inet) and `masquerade random` end in
  // words the verb regex does not take. Quoted strings are blanked, and
  // `icmp type redirect` / `ct status dnat` name a packet, not the statement.
  function nftNatKind(rule) {
    const text = ' ' + String(rule.raw || '').replace(/"[^"]*"/g, '""').trim();
    const m = text.match(/\s(dnat|snat)(?:\s+(?:ip|ip6))?\s+to\s/) ||
      text.match(/\s(masquerade|redirect)(?=\s*(?:;|$|to\s|random\b|persistent\b|fully-random\b|comment\b))/);
    return m ? m[1] : null;
  }

  function detectNftNatPlacement(result, findings) {
    if (result.format !== 'nftables') return;
    for (const table of result.tables) {
      if (!['ip', 'ip6', 'inet'].includes(table.family)) continue;
      const byName = new Map(table.chains.map((c) => [c.name, c]));
      const isBase = (n) => !!(byName.get(n) && byName.get(n).builtIn);
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          const kind = nftNatKind(rule);
          if (!kind) return;
          const hooks = NFT_NAT_HOOKS[kind];
          const roots = chain.builtIn ? [chain] : [...builtinRootsOf(table, chain.name, isBase)].map((n) => byName.get(n));
          const bad = roots.filter((c) => c.type && (c.type !== 'nat' || !hooks.includes(c.hook)));
          if (!bad.length) return;
          const via = chain.builtIn ? '' : ` (${chain.name} is reached from ${bad.map((c) => c.name).join(', ')})`;
          findings.push({
            id: 'target-not-valid-here', severity: 'error', table: table.name,
            tableFamily: table.family || null, chain: chain.name, ruleIdx: idx,
            title: `\`${kind}\` runs in ${bad.map((c) => `${c.type}/${c.hook}`).join(', ')}${via} — it is only valid in a type nat chain at ${hooks.join('/')}, so the ruleset does not load`,
            details: `${kind === 'snat' || kind === 'masquerade' ? 'Source NAT is decided on the way out' : 'Destination NAT is decided on the way in'}, so the kernel only takes ${kind} in a \`type nat\` chain hooked at ${hooks.join(' or ')}. Measured (nftables 1.1.3, kernel 6.18, ip/ip6/inet tables, real loads): anywhere else \`nft -f\` fails with "Could not process rule: Operation not supported", rc 1, and a regular chain is judged by the base chains that jump to it. \`nft -c\` does not catch it: it returned 0 for dnat in nat input/postrouting, masquerade in nat prerouting and dnat in a filter prerouting chain, all refused by the real load. ${NFT_REFUSED}.`
          });
        });
      }
    }
  }

  // ── owner-match-not-valid-here ─────────────────────────────────────
  // `-m owner` matches the local socket that SENT a packet, so the kernel only
  // allows it where such a socket exists: the OUTPUT and POSTROUTING hooks.
  // Measured (iptables 1.8.10, nf_tables and legacy, ip6tables nf_tables;
  // real loads in a scratch netns): `--uid-owner`, `--gid-owner`,
  // `--socket-exists` and the negated forms are refused in filter INPUT/FORWARD,
  // mangle PREROUTING/INPUT/FORWARD, nat PREROUTING and raw PREROUTING
  // ("RULE_APPEND failed (Invalid argument)" / "line N failed"); OUTPUT and
  // POSTROUTING load in every table that has them. A user chain is judged by
  // the built-ins that reach it: jumped from INPUT and OUTPUT it is refused,
  // unreferenced it loads. The usual slip is "only root may reach port X"
  // written as an INPUT rule - and the whole file goes with it.
  const OWNER_HOOKS = ['OUTPUT', 'POSTROUTING'];

  function detectOwnerMatchNotValidHere(result, findings) {
    if (result.format !== 'iptables' && result.format !== 'ip6tables') return;
    for (const table of result.tables) {
      const builtins = IPT_TABLE_BUILTINS[table.name];
      if (!builtins) continue;
      for (const chain of table.chains) {
        chain.rules.forEach((rule, idx) => {
          if (!/(?:^|\s)-m\s+owner\b/.test(String(rule.raw || ''))) return;
          const roots = builtins.includes(chain.name) ? new Set([chain.name]) : builtinRootsOf(table, chain.name);
          const bad = [...roots].filter((h) => !OWNER_HOOKS.includes(h));
          if (!bad.length) return;
          const via = builtins.includes(chain.name) ? '' : ` (${chain.name} is reached from ${bad.join(', ')})`;
          findings.push({
            id: 'owner-match-not-valid-here',
            severity: 'error',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: idx,
            title: `\`-m owner\` runs in ${table.name}/${bad.join(`, ${table.name}/`)}${via} — it is only valid in OUTPUT/POSTROUTING, so the file does not load`,
            details: `The owner match looks at the local socket that SENT the packet; an incoming or forwarded packet has none, so the kernel refuses the match outside OUTPUT and POSTROUTING. Measured (iptables 1.8.10, both backends, and ip6tables): "RULE_APPEND failed (Invalid argument)" on nf_tables, "line N failed" on legacy — ${RESTORE_REFUSED}. To limit who may open outgoing connections, keep the rule in OUTPUT. To limit who may reach a local service, filter on the port in INPUT and let the service check the user (or bind it to 127.0.0.1 / a Unix socket).`
          });
        });
      }
    }
  }

  // ── string-match-incomplete ────────────────────────────────────────
  // The string match has two mandatory pieces: a pattern (`--string` or
  // `--hex-string`) and an `--algo` of `bm` or `kmp`. Measured (iptables
  // 1.8.10, both backends, ip6tables): no --algo -> 'string: option "--algo"
  // must be specified', no pattern -> "STRING match: You must specify
  // `--string' or `--hex-string'", both rc 2; `--algo BM` or any other word
  // -> "RULE_APPEND failed (No such file or directory)" (the kernel has no
  // such textsearch module; the name is lower case). A blocklist that never
  // loads takes the rest of the firewall with it.
  function detectStringMatchIncomplete(result, findings) {
    if (result.format !== 'iptables' && result.format !== 'ip6tables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const raw = String(rule.raw || '');
      const re = /(?:^|\s)-m\s+string\b([\s\S]*?)(?=\s-m\s|\s-[jg]\s|$)/g;
      let m;
      while ((m = re.exec(raw))) {
        const opts = m[1];
        const problems = [];
        if (!/(?:^|\s)--(?:hex-)?string\s/.test(opts)) problems.push('no `--string` / `--hex-string` ("STRING match: You must specify `--string\' or `--hex-string\'")');
        const algo = opts.match(/(?:^|\s)--algo\s+(\S+)/);
        if (!algo) problems.push('no `--algo` (\'string: option "--algo" must be specified\')');
        else if (!['bm', 'kmp'].includes(algo[1])) problems.push(`\`--algo ${algo[1]}\` is not a search algorithm the kernel has ("RULE_APPEND failed (No such file or directory)")${['bm', 'kmp'].includes(algo[1].toLowerCase()) ? ` — it is case-sensitive: \`${algo[1].toLowerCase()}\`` : ''}`);
        if (!problems.length) continue;
        findings.push({
          id: 'string-match-incomplete',
          severity: 'error',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: idx,
          title: '`-m string` is missing a required piece — iptables-restore refuses the file',
          details: `${problems.join('; ')}. The string match needs a pattern and \`--algo bm\` or \`--algo kmp\` (lower case) — measured, iptables 1.8.10, both backends, and ip6tables. ${RESTORE_REFUSED}. And even loaded, a payload string match is a weak filter: it sees one packet at a time (a pattern split across segments slips by), is case-sensitive unless \`--icase\`, and is blind to TLS.`
        });
      }
    });
  }

  // ── interface-name-too-long ────────────────────────────────────────
  // An interface name is IFNAMSIZ (16) bytes including the NUL, so 15 is the
  // most a name can be - and the matchers enforce it before any device is
  // looked up. Measured (iptables 1.8.13 nf_tables + legacy, ip6tables,
  // nftables 1.1.x): a 16-character name is refused for -i, -o, the long
  // forms, negated, and with the wildcard counted in (`abcdefghijklmno+`);
  // nft refuses iifname/oifname/iif, sets and `!=` alike ("String exceeds
  // maximum length of 16"). 15 characters load. The usual victims are long
  // bridge / VLAN / WireGuard names (`br-guest-vlan100`, `wg-office-madrid`)
  // that the kernel itself would never have accepted either.
  const IFNAME_MAX = 15;

  function interfaceLiterals(raw, format) {
    const out = [];
    if (format === 'nftables') {
      const re = /\b(?:iifname|oifname|iif|oif)\s+(?:!=\s*)?(\{[^}]*\}|"[^"]*"|\S+)/g;
      let m;
      while ((m = re.exec(raw)) !== null) {
        for (const v of m[1].replace(/[{}]/g, ' ').split(/[\s,]+/)) {
          const name = v.replace(/^"|"$/g, '');
          if (name && !name.startsWith('$')) out.push(name);
        }
      }
      return out;
    }
    const re = /(?:^|\s)(?:-i|-o|--in-interface|--out-interface)\s+(\S+)/g;
    let m;
    while ((m = re.exec(raw)) !== null) out.push(m[1].replace(/^"|"$/g, ''));
    return out;
  }

  function detectInterfaceNameTooLong(result, findings) {
    const format = result.format;
    const ipt = format === 'iptables' || format === 'ip6tables';
    if (!ipt && format !== 'nftables') return;
    eachRule(result, (rule, idx, chain, table) => {
      const seen = new Set();
      for (const name of interfaceLiterals(String(rule.raw || ''), format)) {
        const len = utf8Length(name);
        if (len <= IFNAME_MAX || seen.has(name)) continue;
        seen.add(name);
        findings.push({
          id: 'interface-name-too-long',
          severity: 'error',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: idx,
          title: `Interface \`${name}\` is ${len} characters; names stop at ${IFNAME_MAX} — ${ipt ? 'iptables-restore refuses the file' : 'the ruleset will not load'}`,
          details: `An interface name is at most ${IFNAME_MAX} bytes (IFNAMSIZ is 16 with the terminating NUL), so no device can carry this name and the matcher refuses it outright — ${ipt ? `measured, both backends: "interface name \`${name}' must be shorter than 16 characters", rc 2, for -i/-o, the long forms and a negated match alike; a trailing \`+\` wildcard counts. ${RESTORE_REFUSED}` : `measured: "String exceeds maximum length of 16" for iifname/oifname/iif, inside a set or after \`!=\` alike; a trailing \`*\` wildcard counts. ${NFT_REFUSED}`}. Check the real name with \`ip -br link\` — the kernel would have refused to create the long one too, so the device is probably called something shorter.`
        });
      }
    });
  }

  // ── mac-based-trust ────────────────────────────────────────────────
  // A MAC address is identification, not authentication: it is broadcast
  // to the whole local segment (ARP/NDP) and forged with one `ip link set
  // address` — so an ACCEPT keyed on the sender's MAC hands every LAN
  // neighbor a skeleton key. It also never survives routing (L2 only),
  // which makes the rule look scoped while restricting nothing an attacker
  // on the segment can't copy. Blocking by MAC stays unflagged — broad
  // caution is fine, borrowed trust is the smell (the same philosophy as
  // overbroad-source-trust and the DROP/REJECT exemption there).
  function detectMacBasedTrust(chain, table, findings, format) {
    if (format === 'ufw') return; // ufw's rule syntax has no MAC match
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (!isAcceptAction(rule)) continue;
      const raw = String(rule.raw || '');
      const mac = raw.match(/--mac-source\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})/) ||
                  raw.match(/\bether\s+saddr\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})/);
      if (!mac) continue;
      findings.push({
        id: 'mac-based-trust',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: `Trusts a spoofable MAC address (${mac[1]})`,
        details: 'A MAC is identification, not authentication: every device on the segment sees it (ARP/NDP) and can wear it with one `ip link set address` command. Note the IP-level smells still judge this rule as unrestricted — a MAC match is not a source restriction. Scope the rule to an IP/subnet (or authenticate for real: keys, 802.1X); blocking a known-bad MAC is fine, trusting one is not.'
      });
    }
  }

  // ── source-port-trust ──────────────────────────────────────────────
  // The source port is the cheapest field in the packet to forge: it is
  // whatever socket the sender binds, so "from port 53" costs an attacker
  // one option (nmap ships -g/--source-port precisely to walk through
  // rules like this). An inbound ACCEPT keyed on --sport with no
  // destination port is the pre-conntrack idiom for admitting replies
  // (DNS answers, active-FTP data) — and it opens every local port to
  // anyone who remembers to set their source port. Judged only on chains
  // reachable from INPUT / FORWARD (BFS over jumps, same as unused-chain):
  // on the OUTPUT side the sport is the host's OWN port and matching it is
  // how stateless egress rules are legitimately written. A rule that also
  // pins the destination port is spared (the service scopes it — the sport
  // is then decoration, not the gate), and so is an ESTABLISHED/RELATED
  // rule (conntrack is the gate). Blocking by sport stays unflagged: the
  // usual wide-caution-ok, borrowed-trust-not rule shared with
  // mac-based-trust and bogon-source-accept. Skipped for ufw (its status
  // output has no source-port match).
  function detectSourcePortTrust(table, findings, format) {
    if (format === 'ufw') return;
    const chains = table.chains || [];
    const byName = new Map(chains.map(c => [c.name, c]));
    const inbound = new Set();
    const queue = [];
    for (const chain of chains) {
      if (isBuiltInInputChain(chain, format) || isBuiltInForwardChain(chain, format)) {
        inbound.add(chain.name);
        queue.push(chain);
      }
    }
    while (queue.length) {
      const chain = queue.shift();
      for (const rule of chain.rules || []) {
        if (!rule.isJumpToChain || !rule.action) continue;
        const target = byName.get(rule.action);
        if (target && !inbound.has(target.name)) {
          inbound.add(target.name);
          queue.push(target);
        }
      }
    }
    for (const chain of chains) {
      if (!inbound.has(chain.name)) continue;
      const rules = chain.rules || [];
      for (let i = 0; i < rules.length; i++) {
        const rule = rules[i];
        if (!isAcceptAction(rule)) continue;
        const t = rule.tokens || {};
        if (!t.sport || t.dport) continue;
        if (isEstablishedOnlyRule(rule)) continue;
        findings.push({
          id: 'source-port-trust',
          severity: 'warning',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: i,
          title: `Trusts a spoofable source port (sport ${t.sport})`,
          details: `The source port is whatever socket the sender binds — any client can claim port ${t.sport} (nmap's -g/--source-port exists precisely to walk through rules like this), and with no destination port pinned this accept opens every local port to whoever does. It is the pre-conntrack idiom for admitting replies; the modern spelling is \`-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\` (nft: \`ct state established,related accept\`). If a stateless match is truly required, pin the destination port and the source address too — a source port is a hint, never an identity.`
        });
      }
    }
  }

  // ── udp-amplifier-exposed ──────────────────────────────────────────
  // Every other smell here asks "who gets INTO this host?". This one asks
  // the opposite: who does this host ATTACK? UDP needs no handshake, so a
  // reflector answers a forged source address — the attacker sends a small
  // query claiming the victim's IP and the host mails the victim a much
  // bigger answer. That is how a home NAS becomes a DDoS weapon: the 1.35
  // Tbps GitHub flood (2018) came off open memcached, and the 400 Gbps
  // Spamhaus/OVH floods off open NTP and DNS. The cost is not "someone
  // reads your cache" (exposed-admin-port's axis, which composes here for
  // memcached) — it is your uplink saturated and your provider's abuse
  // desk on the phone about traffic you never sent.
  //
  // Ports carry their documented amplification factor (US-CERT TA14-017A
  // and the memcached / WS-Discovery advisories) so the finding states the
  // real multiplier. Deliberately limited to factors around 25x and above:
  // SNMP (6.3x), NetBIOS (3.8x) and mDNS (10x) are left out — they reflect
  // too, but a smell that fires on every LAN service earns nothing.
  //
  // Exemptions that keep it honest:
  //  - a restricted source (any -s that is not "any") is spared: a resolver
  //    or NTP server for your own subnet is the normal, correct setup;
  //  - ESTABLISHED/RELATED-gated accepts are spared (those are replies to
  //    the host's own queries, not a service);
  //  - ANY rate limit is spared, per-source or global — unlike the TCP
  //    brute-force case, a TOTAL ceiling is exactly the right control for
  //    amplification (it caps what the host can emit), which is what
  //    rate-limit-not-per-source already says by scoping itself to TCP;
  //  - OUTPUT-side rules are never judged (BFS from INPUT/FORWARD, the
  //    unused-chain machinery): there the port is the host's own client
  //    socket, not a service anyone can reach;
  //  - DROP/REJECT rules obviously never fire.
  // ufw IS covered (its status prints the protocol), with one wrinkle worth
  // knowing: `ufw allow 53` with no protocol opens TCP *and* UDP, so a
  // protocol-less ufw allow counts as UDP here — that spelling is exactly
  // how an accidental open resolver usually gets created.
  const AMPLIFIER_PORTS = {
    19:    { service: 'chargen',       factor: '358x' },
    53:    { service: 'dns',           factor: 'up to 54x' },
    111:   { service: 'rpcbind',       factor: 'up to 28x' },
    123:   { service: 'ntp',           factor: '556x' },
    389:   { service: 'cldap',         factor: 'up to 70x' },
    1900:  { service: 'ssdp',          factor: '30x' },
    3702:  { service: 'ws-discovery',  factor: 'up to 500x' },
    11211: { service: 'memcached',    factor: 'up to 51,000x' }
  };

  function isUdpRule(rule, format) {
    const proto = String((rule.tokens && rule.tokens.protocol) || '').toLowerCase();
    if (proto) return proto === 'udp';
    // A ufw allow with no protocol opens both transports — UDP included.
    if (format === 'ufw') return true;
    const text = `${rule.raw || ''} ${rule.match || ''}`;
    return /(^|\s)-p\s+udp\b/.test(text) ||
           /(^|\s)udp\s+(dport|sport)\b/.test(text) ||
           /\bmeta\s+l4proto\s+udp\b/.test(text) ||
           /\bip6?\s+(protocol|nexthdr)\s+udp\b/.test(text);
  }

  function matchAmplifierPort(rule) {
    const d = rule.tokens && rule.tokens.dport;
    if (!d) return null;
    for (const portStr of Object.keys(AMPLIFIER_PORTS)) {
      const port = +portStr;
      if (portInDport(port, String(d))) {
        return Object.assign({ port }, AMPLIFIER_PORTS[portStr]);
      }
    }
    return null;
  }

  function detectUdpAmplifierExposed(table, findings, format) {
    const chains = table.chains || [];
    const byName = new Map(chains.map(c => [c.name, c]));
    const inbound = new Set();
    const queue = [];
    for (const chain of chains) {
      if (isBuiltInInputChain(chain, format) || isBuiltInForwardChain(chain, format)) {
        inbound.add(chain.name);
        queue.push(chain);
      }
    }
    while (queue.length) {
      const chain = queue.shift();
      for (const rule of chain.rules || []) {
        if (!rule.isJumpToChain || !rule.action) continue;
        const target = byName.get(rule.action);
        if (target && !inbound.has(target.name)) {
          inbound.add(target.name);
          queue.push(target);
        }
      }
    }
    for (const chain of chains) {
      if (!inbound.has(chain.name)) continue;
      const rules = chain.rules || [];
      for (let i = 0; i < rules.length; i++) {
        const rule = rules[i];
        if (!isAcceptAction(rule)) continue;
        if (!isSourceAny(rule)) continue;
        if (!isUdpRule(rule, format)) continue;
        if (isEstablishedRule(rule)) continue;
        if (isRateLimited(rule)) continue;
        const hit = matchAmplifierPort(rule);
        if (!hit) continue;
        findings.push({
          id: 'udp-amplifier-exposed',
          severity: 'warning',
          table: table.name,
          tableFamily: table.family || null,
          chain: chain.name,
          ruleIdx: i,
          title: `Open UDP reflector: ${hit.service} (port ${hit.port}, ${hit.factor} amplification) accepted from any source`,
          details: `UDP takes no handshake, so this service answers forged source addresses: an attacker sends a small ${hit.service} query claiming the victim's IP and the host mails the victim a reply ${hit.factor} the size. The damage lands on someone else — your uplink saturated, your provider's abuse desk calling about traffic you never sent (open memcached carried the 1.35 Tbps GitHub flood; open NTP and DNS carried the 400 Gbps Spamhaus/OVH ones). Restrict the source to the subnet that actually needs it (\`-s 192.168.1.0/24\`), or cap what the host can emit with a rate limit (\`-m limit --limit 10/sec\`; nft: \`limit rate 10/second\`) — either one clears this finding. If the service is not meant to be public at all, close the port: for memcached, bind it to localhost and disable UDP (\`-U 0\`).`
        });
      }
    }
  }

  // ── masquerade-any-source ──────────────────────────────────────────
  // A POSTROUTING MASQUERADE / SNAT with no source restriction rewrites
  // every packet the host forwards, not just the LAN / VPN subnet it was
  // meant for. Combined with a permissive FORWARD chain this turns the
  // host into an anonymizing relay: anything routed through it leaves
  // wearing its address. Restricting the source is nearly free and
  // self-documents which network the NAT is for.
  function detectMasqueradeAnySource(table, chain, findings) {
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      const action = String(rule.action || '').toUpperCase();
      if (action !== 'MASQUERADE' && action !== 'SNAT') continue;
      if (!isSourceAny(rule)) continue;
      findings.push({
        id: 'masquerade-any-source',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: `${action} without a source restriction NATs anything the host forwards`,
        details: `${rule.raw || ''} — with no \`-s\` (or nft \`ip saddr\`) every forwarded packet is source-rewritten to this host's address. Restrict it to the subnet it is meant to serve (e.g. \`-s 10.8.0.0/24\`).`
      });
    }
  }

  function isNatPostroutingChain(table, chain, format) {
    if (format === 'nftables') {
      return chain.builtIn && chain.hook === 'postrouting';
    }
    return String(table.name || '').toLowerCase() === 'nat'
        && String(chain.name || '').toUpperCase() === 'POSTROUTING';
  }

  // ── exposed-via-dnat ───────────────────────────────────────────────
  // A port-forward from the public side to an admin port (ssh, mysql,
  // rdp, postgres, redis, mongodb) is a NAT rule like:
  //   -A PREROUTING -p tcp --dport 2222 -j DNAT --to-destination 10.0.0.5:22
  // If the rule has no source restriction (`-s` / nft `ip saddr`), the
  // admin service ends up reachable from anyone who can hit the public
  // interface — the DNAT silently bypasses any default-deny intuition
  // the operator may have for the filter chain. The rewritten dport is
  // what we care about, not the externally-visible dport, so we reuse
  // the trace engine's extractDnatRewrite to discover the real target.
  function detectExposedViaDnat(table, chain, findings) {
    if (!window.FirewallScope || typeof window.FirewallScope.extractDnatRewrite !== 'function') return;
    const extract = window.FirewallScope.extractDnatRewrite;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      const action = String(rule.action || '').toUpperCase();
      if (action !== 'DNAT' && action !== 'REDIRECT') continue;
      const rewrite = extract(rule);
      if (!rewrite || rewrite.dport == null) continue;
      const service = ADMIN_PORTS[rewrite.dport];
      if (!service) continue;
      if (!isSourceAny(rule)) continue;
      const targetLabel = rewrite.destination
        ? `${rewrite.destination}:${rewrite.dport}`
        : `:${rewrite.dport}`;
      findings.push({
        id: 'exposed-via-dnat',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: `Port-forward exposes ${service} (port ${rewrite.dport}) without source restriction`,
        details: `Rewrites to ${targetLabel}. With no \`-s\` (or nft \`ip saddr\`) the admin port is reachable from any source that can hit this interface. Consider restricting the source to your management network.`
      });
    }
  }

  function isNatPreroutingChain(table, chain, format) {
    if (format === 'nftables') {
      return chain.builtIn && chain.hook === 'prerouting';
    }
    return String(table.name || '').toLowerCase() === 'nat'
        && String(chain.name || '').toUpperCase() === 'PREROUTING';
  }

  // ── dnat-unscoped ──────────────────────────────────────────────────
  // A DNAT that names neither a destination address (`-d` / nft `ip daddr`)
  // nor an input interface (`-i` / nft `iifname`) matches that port on
  // EVERY packet entering the router — not just what arrives on the public
  // side. A LAN client talking to *any* host on that port is silently
  // hijacked into the forward too (and so is traffic between internal
  // segments). A port-forward should say where it applies: the public
  // address or the outside interface. REDIRECT is exempt on purpose — it
  // rewrites to the local host, and transparent-proxy REDIRECTs
  // legitimately match any destination.
  function detectDnatUnscoped(table, chain, findings) {
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (String(rule.action || '').toUpperCase() !== 'DNAT') continue;
      const t = rule.tokens || {};
      if (t.destination || t.iface_in) continue;
      findings.push({
        id: 'dnat-unscoped',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: 'DNAT with no destination address or input interface hijacks the port everywhere',
        details: `${rule.raw || ''} — with neither \`-d <public-ip>\` nor \`-i <wan-iface>\` (nft \`ip daddr\` / \`iifname\`) this rewrite applies to every packet entering any interface: LAN clients talking to any host on this port get forwarded too. Scope it to the public address or the outside interface.`
      });
    }
  }

  // ── dnat-to-loopback ───────────────────────────────────────────────
  // The fifth side of the DNAT family: exposed-via-dnat asks who can reach
  // the target, dnat-forward-blocked whether the forward works, dnat-unscoped
  // what else it swallows, dnat-no-hairpin whether it works from the inside —
  // this one asks where the rewrite SENDS the packet. A PREROUTING DNAT to
  // 127.0.0.1 (or any 127/8 address — 127.0.0.53 is systemd-resolved) is the
  // classic "publish the localhost-only admin panel" recipe, and it is broken
  // both ways:
  // - by default it does nothing: the kernel refuses to route a packet from
  //   the wire to a loopback address (a martian destination), so the forward
  //   is silently dark;
  // - the fix every forum thread offers — `sysctl route_localnet=1` — works
  //   by removing the kernel's own guarantee that 127/8 is unreachable from
  //   outside. Every service bound to 127.0.0.1 is then one spoofed packet
  //   away from any on-link sender: exactly the hole kube-proxy opened
  //   (CVE-2020-8558) and the hole missing-loopback-spoof-drop exists to
  //   close from the firewall side.
  // The honest fixes never touch loopback routing: bind the service on an
  // address the filter table can scope (that is what the firewall is FOR),
  // front it with a reverse proxy — or, when the service listens on the
  // router's own address, REDIRECT. REDIRECT itself is exempt on purpose:
  // its "127.0.0.1" in the trace model is shorthand, the kernel rewrites to
  // the incoming interface's address and no loopback routing is involved.
  // An `-i lo`-scoped DNAT is exempt too — traffic already on loopback
  // stays there. nat/OUTPUT rewrites are never judged (the dispatch is
  // PREROUTING-only): DNAT-ing the host's OWN traffic to 127.0.0.1 is how
  // transparent local proxies are legitimately written.
  function detectDnatToLoopback(table, chain, findings) {
    if (!window.FirewallScope || typeof window.FirewallScope.extractDnatRewrite !== 'function') return;
    const extract = window.FirewallScope.extractDnatRewrite;
    const rules = chain.rules || [];
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      if (String(rule.action || '').toUpperCase() !== 'DNAT') continue;
      const t = rule.tokens || {};
      if (t.iface_in === 'lo') continue;
      const rw = extract(rule);
      const v4Loopback = !!(rw && rw.destination && cidrSubsetOrAny(rw.destination, '127.0.0.0/8'));
      // parseDnatTarget only models dotted-quad targets, so the v6 loopback
      // (`--to-destination [::1]:8080`, nft `dnat to [::1]:8080`) is read
      // from the raw rewrite target directly.
      const v6Loopback = !v4Loopback
        && /(?:--to(?:-destination)?|\bto)\s+\[?::1\]?(?::\d+)?(?:\s|$)/.test(String(rule.raw || ''));
      if (!v4Loopback && !v6Loopback) continue;
      const target = v4Loopback
        ? (rw.dport != null ? `${rw.destination}:${rw.dport}` : rw.destination)
        : '::1';
      const port = rw && rw.dport != null ? rw.dport : '<port>';
      findings.push({
        id: 'dnat-to-loopback',
        severity: 'warning',
        table: table.name,
        tableFamily: table.family || null,
        chain: chain.name,
        ruleIdx: i,
        title: `DNAT rewrites inbound traffic to loopback (${target}) — dark by default, dangerous when "fixed"`,
        details: `${rule.raw || ''} — the kernel refuses to route packets from the wire to a loopback address, so this forward silently delivers nothing; and the usual fix (\`sysctl route_localnet=1\`) removes that refusal wholesale, leaving every 127.0.0.1-bound service one spoofed packet away from any on-link sender (CVE-2020-8558). Bind the service on an address the filter table can scope, front it with a proxy — or, if it listens on the router's own address, use REDIRECT (\`-j REDIRECT --to-ports ${port}\` / nft \`redirect to :${port}\`).`
      });
    }
  }

  // ── dnat-no-hairpin ────────────────────────────────────────────────
  // The fourth side of the DNAT family: exposed-via-dnat asks who can
  // reach the target, dnat-forward-blocked whether the forward works at
  // all, dnat-unscoped what else the rewrite swallows — this one asks
  // whether it works FROM THE INSIDE. A LAN client connecting to the
  // router's public address rides the same DNAT to the internal server,
  // but the server sees the client's own on-link source and replies
  // DIRECTLY, bypassing the router — the client expected the reply from
  // the public address and drops the half-open connection. The forward
  // works from the internet and silently fails from the LAN: the classic
  // "works from my phone on 4G, not from my desk" mystery.
  //
  // The fix is the hairpin (NAT-loopback) leg: a POSTROUTING MASQUERADE /
  // SNAT scoped to the DNAT target as *destination*, so hairpinned flows
  // leave wearing the router's address and the reply returns through it.
  // Split-horizon DNS is the other legitimate fix — hence info severity.
  //
  // Never cries wolf:
  // - only when POSTROUTING already SNATs / MASQUERADEs something (the
  //   box is provably a NAT router, not a partial paste);
  // - only DNATs to RFC1918 targets (a public target doesn't hairpin)
  //   that a LAN packet can actually match — an `-i <wan>`-scoped DNAT
  //   never sees LAN traffic, so no SNAT leg could help it (that setup
  //   needs split DNS, a different conversation);
  // - suppressed by any SNAT / MASQUERADE whose destination covers the
  //   target (the hairpin leg, however else it is scoped), or by one
  //   with neither destination nor out-interface (it masquerades the
  //   hairpinned flow incidentally). An `-o <wan>`-only masquerade — the
  //   classic outbound rule — does NOT cover it: hairpinned replies
  //   leave through the LAN interface.
  const RFC1918_NETS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'];
  function isRfc1918(ip) {
    return RFC1918_NETS.some((net) => cidrSubsetOrAny(ip, net));
  }

  function detectDnatNoHairpin(result, findings) {
    if (!window.FirewallScope || typeof window.FirewallScope.extractDnatRewrite !== 'function') return;
    const extract = window.FirewallScope.extractDnatRewrite;
    const format = result.format;
    const tables = result.tables || [];

    const snats = [];
    for (const table of tables) {
      for (const chain of table.chains || []) {
        if (!isNatPostroutingChain(table, chain, format)) continue;
        for (const rule of chain.rules || []) {
          const action = String(rule.action || '').toUpperCase();
          if (action === 'MASQUERADE' || action === 'SNAT') snats.push(rule);
        }
      }
    }
    if (snats.length === 0) return; // not provably a NAT router

    const hairpinCovered = (targetIp) => snats.some((rule) => {
      const t = rule.tokens || {};
      if (t.destination && !isAnyCidr(t.destination)) {
        return cidrSubsetOrAny(targetIp, t.destination);
      }
      return !t.iface_out;
    });

    for (const table of tables) {
      for (const chain of table.chains || []) {
        if (!isNatPreroutingChain(table, chain, format)) continue;
        const rules = chain.rules || [];
        for (let i = 0; i < rules.length; i++) {
          const rule = rules[i];
          if (String(rule.action || '').toUpperCase() !== 'DNAT') continue;
          const t = rule.tokens || {};
          if (t.iface_in) continue;
          const rw = extract(rule);
          if (!rw || !rw.destination) continue;
          if (!isRfc1918(rw.destination)) continue;
          if (hairpinCovered(rw.destination)) continue;
          const target = rw.dport != null ? `${rw.destination}:${rw.dport}` : rw.destination;
          findings.push({
            id: 'dnat-no-hairpin',
            severity: 'info',
            table: table.name,
            tableFamily: table.family || null,
            chain: chain.name,
            ruleIdx: i,
            title: `Port-forward to ${target} has no hairpin NAT — LAN clients can't use the public address`,
            details: `A LAN client connecting to the public address rides this DNAT to ${rw.destination}, but the server replies directly to the client (they share the network), bypassing the router — the client expected the reply from the public address and drops the connection. Add the hairpin leg: \`-A POSTROUTING -s <lan-subnet> -d ${rw.destination}${rw.dport != null ? ` -p tcp --dport ${rw.dport}` : ''} -j MASQUERADE\` (nft: \`ip saddr <lan-subnet> ip daddr ${rw.destination} masquerade\`) — or point LAN clients at the internal address via split-horizon DNS.`
          });
        }
      }
    }
  }

  window.FirewallScope = window.FirewallScope || {};
  window.FirewallScope.lint = lint;
})();
