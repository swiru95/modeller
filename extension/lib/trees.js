'use strict';
// The native side bar views. Every builder turns the loaded review into TreeItems.
const vscode = require('vscode');

const COLOR = { Critical: 'charts.red', High: 'charts.orange', Medium: 'charts.yellow', Low: 'charts.green', Info: 'charts.blue' };
const BANDS = ['Info', 'Low', 'Medium', 'High', 'Critical'];
const ICON = {
  actor: 'person', identity: 'key', process: 'gear', compute: 'server-process', data_store: 'database', integration: 'mail',
  network: 'type-hierarchy', security_service: 'shield', external_system: 'cloud',
};

const icon = (name, band) => new vscode.ThemeIcon(name, band ? new vscode.ThemeColor(COLOR[band]) : undefined);
const span = (range) => (range[0] === range[1] ? range[1] : `${range[0]} → ${range[1]}`);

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
    id: `${id}/${fact.key}`, description: `${fact.value}${fact.inferred ? ' (inferred)' : ''}`,
    iconPath: icon(unknown ? 'question' : fact.inferred ? 'debug-breakpoint-unverified' : 'check', unknown ? 'Info' : fact.inferred ? 'Medium' : 'Low'),
    contextValue: `editable${editable[fact.key] && editable[fact.key].source === 'user' ? ' answered' : ''} source`,
    key: fact.key, command: command('answer', fact.key),
  });
}

function components(view) {
  const { zones, nodes } = view.map;
  const element = (n) => item(n.name, {
    id: `node:${n.id}`, iconPath: icon(ICON[n.cls] || 'symbol-misc', n.risk),
    description: [n.risk && `up to ${n.risk}`, n.unknown && `${n.unknown} unknown`].filter(Boolean).join(' · '),
    contextValue: 'component onMap source', target: n.id, key: n.id, command: command('reveal', { target: n.id }),
    children: [...n.facts, ...n.incoming, ...n.assets].map((f) => factItem(n.id, f, view.editable)),
  });
  const zone = (z) => item(z.name, {
    id: `zone:${z.id}`, iconPath: icon('symbol-namespace', z.risk), description: z.type.replace('_', ' '), open: true,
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
  const entry = (q) => item(q.text, {
    id: q.id, iconPath: icon(q.type === 'design' ? 'comment-discussion' : q.type === 'confirm' ? 'verified' : 'question', q.worst),
    description: q.threats.length ? `${span([q.best, q.worst])} · ${q.threats.length} threat${q.threats.length === 1 ? '' : 's'}` : '',
    tooltip: tooltip(q.text, [q.why, `Ask: ${q.ask}`]),
    ...(q.type === 'design' ? {} : { contextValue: `editable onMap source`, key: q.id, target: view.owner[q.object] || q.object, command: command('answer', q.id) }),
  });
  const design = view.questions.filter((q) => q.type === 'design').map(entry);
  const facts = view.questions.filter((q) => q.type !== 'design').map(entry);
  return [
    item('About the design', { id: 'design', description: `${design.length}`, children: design, open: true, iconPath: icon('comment-discussion') }),
    item('Facts, most important first', { id: 'facts', description: `${facts.length}`, children: facts, open: true, iconPath: icon('list-ordered') }),
  ];
}

function threats(view) {
  const entry = (t) => {
    const on = view.names[t.on] || t.on;
    return item(t.title, {
      id: t.id, iconPath: icon(t.status === 'mitigated' ? 'pass' : t.status === 'dismissed' ? 'circle-slash' : t.status === 'open' ? 'flame' : 'warning', t.range[1]),
      description: `${span(t.range)} · ${t.stride.join('')}`,
      tooltip: tooltip(t.title, [
        `${t.status} · ${span(t.range)} · on ${on}`, `${t.control}: ${t.value || 'unknown'}`, `Mitigation: ${t.mitigation} (effort ${t.effort})`,
        t.needs.length ? `Depends on: ${t.needs.join(', ')}` : '', t.decision ? `Dismissed: ${t.decision.reason}` : '',
      ], [...t.refs, ...t.checks].map((r) => ({ label: r.id || (r.ref && !r.ref.includes(':') ? r.ref : 'Kubernetes'), url: r.url }))),
      contextValue: `${t.status === 'dismissed' ? 'dismissed' : 'threat'} onMap source`, threat: t.id, key: t.on,
      target: view.owner[t.on] || t.on, command: command('reveal', { target: view.owner[t.on] || t.on }),
    });
  };
  return [['open', 'Open: shown by the design', true], ['conditional', 'Conditional: needs answers', true], ['mitigated', 'Covered by a control', false], ['dismissed', 'Dismissed', false]]
    .map(([status, label, open]) => [label, open, view.threats.filter((t) => t.status === status), status])
    .filter(([, , list]) => list.length)
    .map(([label, open, list, status]) => item(label, { id: status, description: `${list.length}`, open, children: list.map(entry) }));
}

function paths(view) {
  return view.attack_paths.map((p) => item(p.names.join(' → '), {
    id: p.id, iconPath: icon('git-merge', p.rating), description: p.rating,
    tooltip: tooltip(p.names.join(' → '), [`Data at the end: ${p.data}`, `${p.confirmed_steps} of ${p.steps.length} steps confirmed by known facts`]),
    command: command('reveal', { path: p.nodes.join('~') }),
    children: p.steps.map((s, i) => {
      const threat = view.threats.find((t) => t.id === s.threat);
      return item(`${view.names[s.from]} → ${view.names[s.to]}`, { id: `${p.id}#${i}`, iconPath: icon('arrow-right', s.band), description: threat ? threat.title : '' });
    }),
  }));
}

function controls(view) {
  return view.controls.map((c) => {
    const evidence = c.evidence || {};
    return item(c.control, {
      id: c.id, iconPath: icon(c.type === 'declared' ? 'circle-outline' : 'pass', c.type === 'declared' || c.inferred ? 'Medium' : 'Low'),
      description: `${view.names[c.on] || c.on} · ${c.type}`,
      tooltip: tooltip(c.control, [evidence.quote || evidence.note, `Source: ${c.source}${c.inferred ? ' (inferred, please confirm)' : ''}`,
        c.type === 'declared' ? 'Not counted until its effect is confirmed.' : `Covers ${c.covers.length} threat(s).`]),
      contextValue: 'control onMap source', key: c.on, target: view.owner[c.on] || c.on, command: command('reveal', { target: view.owner[c.on] || c.on }),
    });
  });
}

function mitigations(view) {
  return [...view.mitigations].sort((a, b) => BANDS.indexOf(b.before) - BANDS.indexOf(a.before)).map((m) => item(m.title, {
    id: m.id, iconPath: icon('tools', m.before), description: `${m.before} → ${m.after} · effort ${m.effort}`,
    tooltip: tooltip(m.title, [`${m.action}: ${m.property} = ${m.set}`, `Closes ${m.closes.length} threat(s).`]),
    contextValue: 'mitigation editable onMap source', key: `${m.on}.${m.property}`, target: view.owner[m.on] || m.on,
    children: [...m.checks, ...m.related].map((c, i) => item(c.title, {
      id: `${m.id}#${i}`, iconPath: icon('book'),
      description: [c.ref && !c.ref.includes(':') ? c.ref : 'Kubernetes', c.severity, c.provenance && 'link not verified'].filter(Boolean).join(' · '),
      command: /^https:\/\//.test(c.url || '') ? { command: 'vscode.open', title: 'Open', arguments: [vscode.Uri.parse(c.url)] } : undefined,
    })),
  }));
}

function overview(view) {
  const { status, facts, worst_by_band: worst } = view.summary;
  const top = BANDS.slice().reverse().find((b) => worst[b]);
  return [
    item(view.review.name, { id: 'name', iconPath: icon('shield', top), tooltip: tooltip(view.review.name, [view.objectives.business_purpose]), command: command('openSource', {}) }),
    item('Open map', { id: 'map', iconPath: icon('globe'), command: command('openMap') }),
    item('Open map in new window', { id: 'window', iconPath: icon('multiple-windows'), command: command('openMapWindow') }),
    item('Threats', { id: 'threats', iconPath: icon('warning', top), description: `${status.open} open · ${status.conditional} conditional · ${status.mitigated} covered` }),
    item('Facts known', { id: 'facts', iconPath: icon('checklist'), description: `${facts.known} of ${facts.total}` }),
    item('Questions', { id: 'questions', iconPath: icon('question'), description: `${view.questions.length}` }),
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

module.exports = { Tree, builders: { overview, components, questions, threats, paths, controls, mitigations } };
