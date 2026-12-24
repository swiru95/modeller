'use strict';
// The native side bar views. Every builder turns the loaded review into TreeItems.
const vscode = require('vscode');

const COLOR = { Critical: 'charts.red', High: 'charts.orange', Medium: 'charts.yellow', Low: 'terminal.ansiCyan', Info: 'descriptionForeground' };
const BANDS = ['Info', 'Low', 'Medium', 'High', 'Critical'];
const ICON = {
  actor: 'person', identity: 'key', process: 'gear', compute: 'server-process', data_store: 'database', integration: 'mail',
  network: 'type-hierarchy', security_service: 'shield', external_system: 'cloud',
};
const STATE_ICON = {
  open: 'flame', conditional: 'warning', assumed: 'debug-breakpoint-unverified', reopened: 'history', planned: 'calendar',
  accepted: 'law', covered: 'pass', verified: 'verified-filled', rejected: 'circle-slash',
};
/** The groups of the threat view, in order; the last flag says whether a group starts open. */
const STATES = [
  ['open', 'Open: shown by the facts', true], ['reopened', 'Reopened: look again', true], ['conditional', 'Conditional: needs answers', true],
  ['assumed', 'Assumed: confirm the drawing', false], ['planned', 'Planned: has an owner and a date', false],
  ['accepted', 'Accepted risk', false], ['covered', 'Covered by a control', false], ['verified', 'Verified by evidence', false],
  ['rejected', 'Dismissed', false],
];

/** Which actions a threat offers, as words the menu conditions look for. */
function threatContext(t) {
  if (t.state === 'rejected') return 'dismissed onMap source';
  return ['threat', t.status !== 'mitigated' && 'undecided',
    t.status !== 'mitigated' && t.decision && t.decision.decision === 'mitigate' && 'planned',
    t.status === 'mitigated' && t.state !== 'verified' && 'verifiable', (t.decision || t.state === 'verified') && 'decided',
    'onMap source'].filter(Boolean).join(' ');
}

const icon = (name, band) => new vscode.ThemeIcon(name, band ? new vscode.ThemeColor(COLOR[band]) : undefined);
const span = (lo, hi) => (lo === hi ? hi : `${lo}–${hi}`);
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
/** What the known facts prove (sure), and what the missing ones still allow (risk). */
const verdict = (sure, risk) => (!risk ? '' : sure === risk ? risk : sure ? `${sure}, could be ${risk}` : `could be ${risk}`);

function item(label, { children, open, ...fields } = {}) {
  const state = !children || !children.length ? vscode.TreeItemCollapsibleState.None
    : open ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.Collapsed;
  const node = Object.assign(new vscode.TreeItem(label, state), fields, { children });
  (children || []).forEach((child) => { child.parent = node; });
  return node;
}

/** Text from the architecture is appended as text, never parsed as Markdown. */
function tooltip(title, lines, links = []) {
  const md = new vscode.MarkdownString();
  md.appendMarkdown('**').appendText(title).appendMarkdown('**\n\n');
  lines.filter(Boolean).forEach((line) => md.appendText(line).appendMarkdown('\n\n'));
  for (const link of links.filter((l) => /^https:\/\//.test(l.url || ''))) {
    md.appendMarkdown(`[${link.label.replace(/[^A-Za-z0-9 .\-]/g, '')}](${encodeURI(link.url).replace(/\)/g, '%29')}) `);
  }
  return md;
}

const command = (id, ...args) => ({ command: `threatModel.${id}`, title: id, arguments: args });

function factItem(id, fact, editable) {
  const unknown = fact.value === '?';
  return item(fact.label, {
    id: `${id}/${fact.key}`, description: `${fact.value}${fact.inferred ? ' (to confirm)' : ''}`,
    iconPath: icon(unknown ? 'question' : fact.inferred ? 'debug-breakpoint-unverified' : 'check', unknown ? 'Info' : fact.inferred ? 'Medium' : 'Low'),
    contextValue: `editable${editable[fact.key] && editable[fact.key].source === 'user' ? ' answered' : ''} source`,
    key: fact.key, command: command('answer', fact.key),
  });
}

function components(view) {
  const { zones, nodes } = view.map;
  const element = (n) => item(n.name, {
    id: `node:${n.id}`, iconPath: icon(ICON[n.cls] || 'symbol-misc', n.sure || n.risk),
    description: [verdict(n.sure, n.risk), n.unknown && `${n.unknown} unknown`].filter(Boolean).join(' · '),
    contextValue: 'component onMap source', target: n.id, key: n.id, command: command('reveal', { target: n.id }),
    children: [...n.facts, ...n.incoming, ...n.assets].map((f) => factItem(n.id, f, view.editable)),
  });
  const zone = (z) => item(z.name, {
    id: `zone:${z.id}`, iconPath: icon('symbol-namespace', z.sure || z.risk), description: z.type.replace('_', ' '), open: true,
    contextValue: 'component onMap source', target: z.id, key: z.id,
    children: [
      ...z.facts.map((f) => factItem(z.id, f, view.editable)),
      ...zones.filter((c) => c.parent === z.id).map(zone),
      ...nodes.filter((n) => n.zone === z.id).map(element),
    ],
  });
  return zones.filter((z) => !z.parent).map(zone);
}

function questions(view) {
  const fact = (q) => item(q.text, {
    id: q.id, iconPath: icon(q.waiting ? 'watch' : q.type === 'confirm' ? 'verified' : 'question', q.worst),
    description: q.waiting ? `waiting: ${q.waiting}` : q.threats.length ? `${span(q.best, q.worst)} · ${plural(q.threats.length, 'threat')}` : '',
    tooltip: tooltip(q.text, [q.why, `Ask: ${q.ask}`, q.similar.length ? `The same question applies to ${q.similar.length} more.` : '']),
    contextValue: 'editable onMap source', key: q.id, target: view.owner[q.object] || q.object, command: command('answer', q.id),
  });
  const design = view.questions.filter((q) => q.type === 'design').map((q) => item(q.text, {
    id: q.id, iconPath: icon('comment-discussion'), tooltip: tooltip(q.text, [q.why, `Ask: ${q.ask}`, 'Click to record the answer.']),
    contextValue: 'design', key: q.id, question: q.text, command: command('resolve', { key: q.id, question: q.text }),
  }));
  const open = view.questions.filter((q) => q.type !== 'design' && !q.waiting);
  const rounds = [[1, 'Round 1: decides the Criticals'], [2, 'Round 2: decides the Highs'], [3, 'Round 3: everything else']]
    .map(([tier, label]) => [tier, label, open.filter((q) => q.tier === tier)])
    .filter(([, , list]) => list.length)
    .map(([tier, label, list], i) => item(label, { id: `round${tier}`, description: `${list.length}`, children: list.map(fact), open: i === 0, iconPath: icon('list-ordered') }));
  const parked = view.questions.filter((q) => q.waiting).map(fact);
  const done = view.resolved.map((q) => item(q.text, {
    id: `done:${q.id}`, iconPath: icon('pass', 'Low'), description: q.note, tooltip: tooltip(q.text, [q.note]), contextValue: 'resolved', key: q.id,
  }));
  return [
    item('About the design', { id: 'design', description: `${design.length}`, children: design, open: true, iconPath: icon('comment-discussion') }),
    ...rounds,
    ...(parked.length ? [item('Waiting for an answer', { id: 'waiting', description: `${parked.length}`, children: parked, iconPath: icon('watch') })] : []),
    ...(done.length ? [item('Resolved', { id: 'resolved', description: `${done.length}`, children: done, iconPath: icon('pass') })] : []),
  ];
}

function threats(view) {
  const entry = (t) => {
    const on = view.names[t.on] || t.on;
    const risk = t.status === 'mitigated' ? `${t.range[1]} left` : t.status === 'dismissed' ? '' : verdict(t.floor, t.range[1]);
    return item(t.title, {
      id: t.id, iconPath: icon(STATE_ICON[t.state], t.floor || t.range[1]),
      description: [risk, t.stride.join(''), t.proposed && 'proposed'].filter(Boolean).join(' · '),
      tooltip: tooltip(t.title, [
        [t.state, risk, `on ${on}`].filter(Boolean).join(' · '), t.state_note, t.why,
        t.proposed ? t.detail : `${t.control}: ${t.value || 'unknown'}`,
        `To close it: ${t.mitigation} (effort ${t.effort})`, t.needs.length ? `Depends on: ${t.needs.join(', ')}` : '',
        t.decision ? `${t.decision.decision}: ${t.decision.reason}` : '',
        ...t.suggestions.map((s) => `Suggested by ${s.model}: ${s.title}`),
      ], [...t.refs, ...t.checks].map((r) => ({ label: r.id || (r.ref && !r.ref.includes(':') ? r.ref : 'Kubernetes'), url: r.url }))),
      contextValue: threatContext(t), threat: t.id, key: t.on,
      target: view.owner[t.on] || t.on, command: command('reveal', { target: view.owner[t.on] || t.on }),
    });
  };
  return STATES
    // what is proven comes first; the sort is stable, so the rest keeps the engine's order
    .map(([state, label, open]) => [label, open, view.threats.filter((t) => t.state === state)
      .sort((a, b) => BANDS.indexOf(b.floor) - BANDS.indexOf(a.floor)), state])
    .filter(([, , list]) => list.length)
    .map(([label, open, list, status]) => item(label, { id: status, description: `${list.length}`, open, children: list.map(entry) }));
}

function paths(view) {
  return view.attack_paths.map((p) => item(p.names.join(' → '), {
    id: p.id, iconPath: icon('git-merge', p.sure || p.rating), description: verdict(p.sure, p.rating),
    tooltip: tooltip(p.names.join(' → '), [`Data at the end: ${p.data}`, `${p.confirmed_steps} of ${p.exploit_steps} weaknesses confirmed by known facts`]),
    command: command('reveal', { path: p.nodes.join('~') }),
    children: p.steps.map((s, i) => item(`${p.names[i]} → ${p.names[i + 1]}`, {
      id: `${p.id}#${i}`, iconPath: icon(s.band ? 'warning' : 'arrow-right', s.sure || s.band), description: s.how,
    })),
  }));
}

function controls(view) {
  return view.controls.map((c) => {
    const evidence = c.evidence || {};
    const unsure = c.type === 'declared' || c.type === 'assumed';
    return item(c.control, {
      id: c.id, iconPath: icon(unsure ? 'circle-outline' : 'pass', unsure ? 'Medium' : 'Low'),
      description: `${view.names[c.on] || c.on} · ${c.type === 'mitigated' ? 'primary' : c.type}`,
      tooltip: tooltip(c.control, [evidence.quote || evidence.note, `Source: ${c.source}`,
        unsure ? 'Not counted until confirmed.' : `Covers ${plural(c.covers.length, 'threat')}.`]),
      contextValue: 'control onMap source', key: c.on, target: view.owner[c.on] || c.on, command: command('reveal', { target: view.owner[c.on] || c.on }),
    });
  });
}

function mitigations(view) {
  return view.mitigations.map((m) => item(m.control, {
    id: m.id, iconPath: icon('tools', m.before),
    description: `${m.before} → ${m.after} · ${m.targets.map((t) => t.name).join(', ')}`,
    tooltip: tooltip(m.control, [...m.steps, `${m.action} · effort ${m.effort} · closes ${plural(m.closes.length, 'threat')}`]),
    contextValue: 'mitigation',
    children: [
      ...m.targets.map((t, i) => (view.editable[t.key] ? item(m.steps[i], {
        id: `${m.id}#t${i}`, iconPath: icon('edit'), description: 'record what is in place', contextValue: 'editable onMap source',
        key: t.key, target: view.owner[t.on] || t.on, command: command('answer', t.key),
      }) : item(m.steps[i], { id: `${m.id}#t${i}`, iconPath: icon('lightbulb') }))),
      ...[...m.checks, ...m.related].map((c, i) => item(c.title, {
        id: `${m.id}#c${i}`, iconPath: icon('book'),
        description: [c.ref && !c.ref.includes(':') ? c.ref : 'Kubernetes', c.severity, c.provenance && 'AI-suggested, unverified'].filter(Boolean).join(' · '),
        command: /^https:\/\//.test(c.url || '') ? { command: 'vscode.open', title: 'Open', arguments: [vscode.Uri.parse(c.url)] } : undefined,
      })),
    ],
  }));
}

/** Gates, exit criteria, proposals to decide and what moved since the risk owner signed. */
function process(view) {
  const { gates, criteria, changes, proposals } = view.process;
  const gate = (g) => item(`${g.gate}. ${g.title}`, {
    id: `gate${g.gate}`, iconPath: g.state === 'signed' ? icon('pass', 'Low') : icon(g.state === 'lapsed' ? 'history' : 'circle-large-outline', g.state === 'lapsed' ? 'High' : undefined),
    description: g.state === 'signed' ? `${g.by}, ${g.at}` : g.state === 'lapsed' ? `lapsed: ${g.why}` : g.who,
    tooltip: tooltip(g.title, [`Signed by the ${g.who}`, g.why, ...g.blockers.slice(0, 8), g.blockers.length > 8 ? `and ${g.blockers.length - 8} more` : '']),
    contextValue: g.state !== 'signed' && !g.blockers.length ? 'signable' : 'gate', gate: g.gate,
  });
  const criterion = (c) => item(c.text, {
    id: `criterion${c.id}`, iconPath: icon(c.met ? 'pass' : 'error', c.met ? 'Low' : 'High'),
    tooltip: tooltip(c.text, c.met ? ['Met.'] : c.detail.slice(0, 12)), description: c.met || !c.detail.length ? '' : `${c.detail.length} left`,
  });
  const proposal = (p) => item(p.title, {
    id: p.id, iconPath: icon(p.kind === 'challenge' ? 'comment-discussion' : p.kind === 'mitigation' ? 'tools' : 'lightbulb'),
    description: [p.kind, p.model || p.author].filter(Boolean).join(' · '),
    tooltip: tooltip(p.title, [p.detail, p.rationale && `Why: ${p.rationale}`, p.threat || p.target]),
    contextValue: p.kind === 'threat' ? 'proposal threatProposal' : 'proposal', proposal: p.id,
  });
  const waiting = proposals.filter((p) => p.state === 'proposed');
  const moved = Object.entries(changes || {}).filter(([, ids]) => ids.length);
  return [
    item('Sign-offs', { id: 'gates', iconPath: icon('law'), open: true, children: gates.map(gate), description: `${gates.filter((g) => g.state === 'signed').length} of ${gates.length}` }),
    item('Good enough when', { id: 'criteria', iconPath: icon('checklist'), children: criteria.map(criterion), description: `${criteria.filter((c) => c.met).length} of ${criteria.length} met` }),
    ...(waiting.length ? [item('Proposals to decide', { id: 'proposals', iconPath: icon('lightbulb'), open: true, description: `${waiting.length}`, children: waiting.map(proposal) })] : []),
    ...(moved.length ? [item('Changed since gate 4', {
      id: 'changes', iconPath: icon('diff'), children: moved.map(([kind, ids]) => item(kind, {
        id: `changes:${kind}`, description: `${ids.length}`, children: ids.map((i) => item(i, { id: `changes:${kind}:${i}` })),
      })),
    })] : []),
  ];
}

function overview(view) {
  const { status, facts, headline, worst_by_band: worst } = view.summary;
  const met = view.process.criteria.filter((c) => c.met).length;
  const top = BANDS.slice().reverse().find((b) => worst[b]);
  const critical = headline.confirmed_critical ? 'Critical' : headline.possible_critical ? 'High' : 'Low';
  return [
    item(view.review.name, { id: 'name', iconPath: icon('shield', top), tooltip: tooltip(view.review.name, [view.objectives.business_purpose]), command: command('openSource', {}) }),
    item('Open map', { id: 'map', iconPath: icon('globe'), command: command('openMap') }),
    item('Critical risk', { id: 'critical', iconPath: icon('flame', critical), description: `${headline.confirmed_critical} confirmed · ${headline.possible_critical} possible`, command: command('table.threats') }),
    item('Interview me', { id: 'interview', iconPath: icon('comment-discussion'), description: headline.settle ? `${plural(headline.settle, 'answer')} settle the possible Criticals` : 'one question at a time', command: command('interview') }),
    item('Threats', { id: 'threats', iconPath: icon('warning', top), description: `${status.open} open · ${status.conditional} conditional · ${status.assumed} assumed · ${status.mitigated} covered`, command: command('table.threats') }),
    item('Review progress', { id: 'progress', iconPath: icon('law'), description: `${met} of ${view.process.criteria.length} exit criteria met`, command: command('table.process') }),
    item('Facts known', { id: 'facts', iconPath: icon('checklist'), description: `${facts.known} of ${facts.total}`, command: command('table.components') }),
    item('Questions', { id: 'questions', iconPath: icon('question'), description: `${view.questions.length}`, command: command('table.questions') }),
    item('Objectives and limits', { id: 'scope', iconPath: icon('info'), command: command('table.scope') }),
  ];
}

class Tree {
  constructor(build, state) {
    this.changed = new vscode.EventEmitter();
    Object.assign(this, { build, state, roots: [], onDidChangeTreeData: this.changed.event });
  }

  refresh() {
    this.roots = this.state.view ? this.build(this.state.view) : [];
    this.changed.fire();
  }

  getTreeItem(node) { return node; }
  getParent(node) { return node.parent; }
  getChildren(node) { return node ? node.children || [] : this.roots; }

  find(id, nodes = this.roots) {
    for (const node of nodes) {
      const hit = node.id === id ? node : this.find(id, node.children || []);
      if (hit) return hit;
    }
    return undefined;
  }
}

module.exports = { Tree, builders: { overview, process, components, questions, threats, paths, controls, mitigations } };
