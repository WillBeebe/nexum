'use strict';
(() => {
  // =========================================================
  // 01 · HERO DYNAMIC GRAPH (TD DEFAULT + LR + DAG SURGERY)
  // =========================================================
  let heroMode = 'live';
  let heroOrient = 'TD';
  let selectedNodeId = null;

  const STATUS_COLOR = {
    settled: '#22c55e',
    active: '#4f8cff',
    review: '#f59e0b',
    gate: '#a855f7',
    superseded: '#4b8a8e',
    root: '#9aa0a6'
  };

  const PLASMA_TONE = {
    H: { bg: '#251a2e', stroke: '#f43f5e', ink: '#fda4af' },
    Ne: { bg: '#2c1b12', stroke: '#ff5722', ink: '#fdba74' },
    '⚡': { bg: '#272010', stroke: '#fb923c', ink: '#fde047' },
    '✦': { bg: '#261833', stroke: '#a855f7', ink: '#e9d5ff' }
  };

  const HERO_GRAPHS = {
    live: {
      bars: [36, 32, 18, 14],
      nodes: [
        { id: 'goal', layer: 0, slot: 1, title: 'GoalPlan · Rev #1', sub: '3 ready @ t=0', badge: 'Ne', status: 'root', host: 'coord', tok: 'plan · 0 tok', paths: 'root coordinator', detail: 'Pinned goal spec dispatching 3 parallel tracks with exclusive owned_paths.' },
        { id: 'auth', layer: 1, slot: 0, title: 'auth_tokens', sub: 'SETTLED · Gen 1', badge: 'H', status: 'settled', host: 'local', tok: '14.2k · g1', paths: 'internal/auth/**', detail: 'Approved by @ver-claude + @ver-google; write lease auto-downgraded to read.' },
        { id: 'shards', layer: 1, slot: 1, title: 'shard_index', sub: 'RUNNING · 84%', badge: '⚡', status: 'active', host: 'local', tok: '8.7k · g1', paths: 'internal/store/**', detail: 'Active worker editing sharded index in shared checkout (zero worktrees).' },
        { id: 'mesh', layer: 1, slot: 2, title: 'mesh_bridge', sub: 'REVIEWING 1/2', badge: 'H', status: 'review', host: 'linux-64c', tok: '11.4k · g1', paths: 'internal/comlink/**', detail: 'Reported on remote Linux Build Box; dual-family witnesses verifying diff.' },
        { id: 'tests', layer: 2, slot: 0.4, title: 'integ_auth_db', sub: 'RUNNING · UNBLOCKED', badge: '⚡', status: 'active', host: 'local', tok: '6.1k · g1', paths: 'tests/integration/**', detail: 'Unblocked immediately when auth_tokens downgraded its path lease on report.' },
        { id: 'gate', layer: 2, slot: 1.6, title: 'Witness Gate', sub: 'Cross-Family 2/2', badge: '✦', status: 'gate', shape: 'hex', host: 'accord', tok: '0 tok', paths: 'read-only witnesses', detail: 'Independent Anthropic + Google witnesses enforce workers ∩ witnesses = ∅.' },
        { id: 'ship', layer: 3, slot: 1, title: 'release_bundle', sub: 'QUEUED · AUTO-DISPATCH', badge: 'Ne', status: 'settled', host: 'local', tok: 'ready · g1', paths: 'dist/**', detail: 'Auto-dispatches <5ms after upstream witnesses settle — Verified by Nexum v3.1.0.' }
      ],
      edges: [
        { from: 'goal', to: 'auth', state: 'settled' },
        { from: 'goal', to: 'shards', state: 'active' },
        { from: 'goal', to: 'mesh', state: 'review' },
        { from: 'auth', to: 'tests', state: 'active' },
        { from: 'shards', to: 'tests', state: 'active', dash: true },
        { from: 'shards', to: 'gate', state: 'active' },
        { from: 'mesh', to: 'gate', state: 'review' },
        { from: 'tests', to: 'ship', state: 'active' },
        { from: 'gate', to: 'ship', state: 'gate', dash: true }
      ]
    },
    split: {
      bars: [28, 44, 14, 14],
      nodes: [
        { id: 'goal', layer: 0, slot: 1, title: 'GoalPlan · Rev #2', sub: 'SURGERY · SPLIT', badge: 'Ne', status: 'active', host: 'coord', tok: 'rev #2 · <4ms', paths: 'PlanRevision #2', detail: 'Atomic nex_task_mutate(action="split") re-anchored without pausing running peers.' },
        { id: 'old', layer: 1, slot: 0, title: 'shard_index', sub: '↩ SUPERSEDED', badge: '⚡', status: 'superseded', host: 'local', tok: '0 tok · split', paths: 'superseded_by:[2]', detail: 'Original coarse task replaced mid-flight; omitted from active EffectiveTotal.' },
        { id: 'sub1', layer: 1, slot: 1, title: '✂ shard_idx_read', sub: 'NEW · ACTIVE', badge: 'H', status: 'active', host: 'local', tok: '5.2k · g1', paths: 'internal/store/read.go', detail: 'Replacement subtask #1 targeting zero-lock snapshot reads (Nexum v3.1.0 readDB).' },
        { id: 'sub2', layer: 1, slot: 2, title: '✂ shard_idx_wal', sub: 'NEW · REMOTE 64c', badge: '⚡', status: 'active', host: 'linux-64c', tok: '4.9k · g1', paths: 'internal/store/wal.go', detail: 'Replacement subtask #2 flagged heavy_compute=true → Mode A routed to 64c box.' },
        { id: 'tests', layer: 2, slot: 0.65, title: 'integ_auth_db', sub: 'AUTO-REWIRED ↗', badge: 'H', status: 'review', host: 'local', tok: '7.3k · g1', paths: 'tests/integration/**', detail: 'PendingDeps automatically rewired from shard_index → [shard_idx_read, shard_idx_wal].' },
        { id: 'broker', layer: 2, slot: 1.75, title: 'nex_verify_run', sub: 'SINGLE-FLIGHT ✓', badge: '✦', status: 'settled', host: 'local', tok: '0 tok · cached', paths: 'ExecutionReceipt Ed25519', detail: 'Coalesced race test receipt shared by workers + witnesses on tree_sha256.' },
        { id: 'ship', layer: 3, slot: 1, title: 'release_bundle', sub: 'DFS ACYCLIC ✓', badge: 'Ne', status: 'settled', host: 'local', tok: 'ready · g1', paths: 'dist/**', detail: 'Re-anchored PlanRevision verifies DFS acyclicity before dispatching downstream.' }
      ],
      edges: [
        { from: 'goal', to: 'old', state: 'superseded', dash: true },
        { from: 'goal', to: 'sub1', state: 'active' },
        { from: 'goal', to: 'sub2', state: 'active' },
        { from: 'old', to: 'sub1', state: 'superseded', dash: true },
        { from: 'sub1', to: 'tests', state: 'active' },
        { from: 'sub2', to: 'tests', state: 'active' },
        { from: 'sub2', to: 'broker', state: 'settled' },
        { from: 'tests', to: 'ship', state: 'review' },
        { from: 'broker', to: 'ship', state: 'settled' }
      ]
    },
    gate: {
      bars: [50, 34, 16, 0],
      nodes: [
        { id: 'goal', layer: 0, slot: 1, title: 'GoalPlan · Gated', sub: 'Evidence-Guarded', badge: 'Ne', status: 'root', host: 'coord', tok: 'plan · 0 tok', paths: 'root coordinator', detail: 'Policy-gated rollout with evidence preconditions.' },
        { id: 'bench', layer: 1, slot: 0.3, title: 'perf_benchmarks', sub: 'SETTLED · p99 4.2ms', badge: '⚡', status: 'settled', host: 'linux-64c', tok: '9.8k · g1', paths: 'bench/**', detail: 'SHA-256 benchmark report attached as AccordGate evidence.' },
        { id: 'audit', layer: 1, slot: 1.7, title: 'security_audit', sub: 'SETTLED · 0 FINDINGS', badge: '✦', status: 'settled', host: 'local', tok: '12.1k · g1', paths: 'read-only audit', detail: 'Red-team audit signed off with zero blocking advisories.' },
        { id: 'accord', layer: 2, slot: 1, title: 'AccordGate', sub: 'EvaluateGuards PASS', badge: '✦', status: 'gate', shape: 'hex', host: 'accord', tok: '0 tok', paths: 'auto_actuate_binding', detail: 'Sealed Accord passed; automatically spawns gated successor tasks.' },
        { id: 'canary', layer: 3, slot: 0.4, title: 'canary_deploy', sub: 'AUTO-ACTUATED', badge: 'H', status: 'active', host: 'local', tok: '3.4k · g1', paths: 'deploy/canary/**', detail: 'Spawned automatically when AccordGate reached decided state.' },
        { id: 'docs', layer: 3, slot: 1.6, title: 'release_notes', sub: 'AUTO-ACTUATED', badge: '⚡', status: 'active', host: 'local', tok: '2.9k · g1', paths: 'CHANGELOG.md', detail: 'Drafts release notes grounded in verified benchmark + audit receipts.' }
      ],
      edges: [
        { from: 'goal', to: 'bench', state: 'settled' },
        { from: 'goal', to: 'audit', state: 'settled' },
        { from: 'bench', to: 'accord', state: 'settled' },
        { from: 'audit', to: 'accord', state: 'settled' },
        { from: 'accord', to: 'canary', state: 'active' },
        { from: 'accord', to: 'docs', state: 'active' }
      ]
    },
    tournament: {
      bars: [42, 30, 8, 20],
      cluster: { ids: ['childA', 'childB'], label: 'NESTED CHILD SWARMS · SURGICAL WORKTREES · BOUNDED BUDGET' },
      nodes: [
        { id: 'goal', layer: 0, slot: 1, title: 'perf_architecture', sub: 'SPROUTED 2 CHILDREN', badge: 'Ne', status: 'active', host: 'coord', tok: 'root · 2 sub', paths: 'internal/codec/**', detail: 'Competing child swarms racing on surgical scoped worktrees.' },
        { id: 'childA', layer: 1, slot: 0.3, title: 'child: zero_copy', sub: 'WINNER · 3.8× FASTER', badge: 'H', status: 'settled', stack: true, host: 'linux-64c', tok: '18.4k · won', paths: 'codec/zerocopy/**', detail: 'Passed benchmark + witness review first; merged via merge_child.' },
        { id: 'childB', layer: 1, slot: 1.7, title: 'child: pool_v2', sub: 'PRUNED · SAVED 62%', badge: '⚡', status: 'superseded', stack: true, host: 'local', tok: 'pruned early', paths: 'tournament_eliminated', detail: 'Pruned early cleanly; partial artifacts archived, budget returned.' },
        { id: 'verify', layer: 2, slot: 0.3, title: 'fuzz_regression', sub: 'RUNNING ON WINNER', badge: '⚡', status: 'active', host: 'linux-64c', tok: '6.4k · g1', paths: 'codec/*_test.go', detail: 'Fuzzing winning branch over Mode A remote build box.' },
        { id: 'ship', layer: 3, slot: 1, title: 'merge_codec_v3', sub: 'READY', badge: 'Ne', status: 'settled', host: 'local', tok: 'ready · g1', paths: 'internal/codec/**', detail: 'Lands winning architecture cleanly onto base checkout.' }
      ],
      edges: [
        { from: 'goal', to: 'childA', state: 'settled' },
        { from: 'goal', to: 'childB', state: 'superseded', dash: true },
        { from: 'childA', to: 'verify', state: 'active' },
        { from: 'verify', to: 'ship', state: 'active' }
      ]
    },
    hold: {
      bars: [30, 26, 22, 22],
      nodes: [
        { id: 'goal', layer: 0, slot: 1, title: 'GoalPlan · PAUSED', sub: 'swarm_wide=true', badge: 'Ne', status: 'active', host: 'coord', tok: 'hold · 0 tok', paths: 'auto_dispatch=HOLD', detail: 'nex_task_mutate(action="hold", swarm_wide=true) freezes new claims cleanly.' },
        { id: 'auth', layer: 1, slot: 0, title: 'auth_tokens', sub: 'SETTLED ✓', badge: 'H', status: 'settled', host: 'local', tok: '14.2k · g1', paths: 'internal/auth/**', detail: 'Already settled — unaffected by swarm hold.' },
        { id: 'rem', layer: 1, slot: 1, title: 'remote_fuzz_v1', sub: '✕ CANCELLED · REMOTE', badge: '⚡', status: 'superseded', host: 'linux-64c', tok: 'freed <20ms', paths: 'lease freed <20ms', detail: 'Mode A RemoteTaskCanceler stopped remote worker over Comlink & freed owned_paths.' },
        { id: 'held', layer: 1, slot: 2, title: 'db_migration', sub: '⏸ WAITING_HOLD', badge: 'H', status: 'gate', host: 'local', tok: 'held · 0 tok', paths: 'migrations/** (free)', detail: 'Held safely before claim; call resume to re-evaluate live deps & gates.' },
        { id: 'cont', layer: 2, slot: 1, title: 'integ_smoke', sub: 'on_skip="continue"', badge: '⚡', status: 'active', host: 'local', tok: '5.5k · g1', paths: 'tests/smoke/**', detail: 'Rewired with on_skip="continue" so cancelled optional fuzz never stalls the DAG.' },
        { id: 'ship', layer: 3, slot: 1, title: 'release_bundle', sub: 'READY ON RESUME', badge: 'Ne', status: 'settled', host: 'local', tok: 'queued', paths: 'dist/**', detail: 'Cancelled & superseded tasks omitted cleanly from EffectiveTotal progress.' }
      ],
      edges: [
        { from: 'goal', to: 'auth', state: 'settled' },
        { from: 'goal', to: 'rem', state: 'superseded', dash: true },
        { from: 'goal', to: 'held', state: 'gate', dash: true },
        { from: 'auth', to: 'cont', state: 'settled' },
        { from: 'rem', to: 'cont', state: 'superseded', dash: true },
        { from: 'held', to: 'ship', state: 'gate', dash: true },
        { from: 'cont', to: 'ship', state: 'active' }
      ]
    },
    recover: {
      bars: [44, 28, 0, 28],
      nodes: [
        { id: 'goal', layer: 0, slot: 1, title: 'GoalPlan · Recovery', sub: 'Immutable Lineage', badge: 'Ne', status: 'root', host: 'coord', tok: 'lineage · v3', paths: 'root coordinator', detail: 'Superseded branches dim into ghost-teal while replacement tracks turn green.' },
        { id: 'old1', layer: 1, slot: 0.25, title: 'parser_v1', sub: '↩ SUPERSEDED', badge: '⚡', status: 'superseded', host: 'local', tok: '0 tok · closed', paths: 'parser/v1 (closed)', detail: 'Spec defect reported; cleanly superseded by parser_v2_fix.' },
        { id: 'fix1', layer: 1, slot: 1.75, title: 'parser_v2_fix', sub: 'ACCEPTED · GEN 2', badge: 'H', status: 'settled', host: 'local', tok: '12.6k · g2', paths: 'internal/parser/**', detail: 'Clean replacement track approved by both witness families.' },
        { id: 'old2', layer: 2, slot: 0.25, title: 'old_downstream', sub: 'BYPASSED', badge: '⚡', status: 'superseded', host: 'local', tok: 'bypassed', paths: 'skipped cleanly', detail: 'Automatically marked bypassed in recovery lineage (omitted from active errors).' },
        { id: 'integ', layer: 2, slot: 1.75, title: 'integ_verify', sub: 'RUNNING · ACTIVE', badge: '⚡', status: 'active', host: 'linux-64c', tok: '7.1k · g1', paths: 'tests/parser/**', detail: 'Consumes verified replacement artifact pinned by SHA-256.' },
        { id: 'ship', layer: 3, slot: 1, title: 'final_build', sub: 'UNBLOCKED ✓', badge: 'Ne', status: 'settled', host: 'local', tok: 'ready · g1', paths: 'bin/**', detail: 'Green path converges cleanly with full offline audit lineage.' }
      ],
      edges: [
        { from: 'goal', to: 'old1', state: 'superseded', dash: true },
        { from: 'goal', to: 'fix1', state: 'settled' },
        { from: 'old1', to: 'old2', state: 'superseded', dash: true },
        { from: 'old1', to: 'fix1', state: 'superseded', dash: true },
        { from: 'fix1', to: 'integ', state: 'active' },
        { from: 'integ', to: 'ship', state: 'active' }
      ]
    }
  };

  function computeCoords(graph, orient) {
    const pos = new Map();
    if (orient === 'TD') {
      const W = 960, H = 560, nodeW = 228, nodeH = 74;
      const layerY = [30, 174, 318, 456];
      graph.nodes.forEach(n => pos.set(n.id, { x: 52 + n.slot * 304, y: layerY[n.layer], w: nodeW, h: nodeH }));
      return { W, H, pos };
    }
    const W = 1080, H = 430, nodeW = 212, nodeH = 74;
    const layerX = [24, 294, 566, 838];
    graph.nodes.forEach(n => pos.set(n.id, { x: layerX[n.layer], y: 36 + n.slot * 130, w: nodeW, h: nodeH }));
    return { W, H, pos };
  }

  function renderHeroGraph() {
    const graph = HERO_GRAPHS[heroMode];
    const { W, H, pos } = computeCoords(graph, heroOrient);
    const svg = document.getElementById('hero-dag-svg');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.style.minWidth = heroOrient === 'LR' ? '780px' : '660px';

    // Update Breakout progress segments
    const [bSettled, bActive, bReview, bSup] = graph.bars;
    document.getElementById('seg-settled').style.width = `${bSettled}%`;
    document.getElementById('seg-active').style.width = `${bActive}%`;
    document.getElementById('seg-review').style.width = `${bReview}%`;
    document.getElementById('seg-sup').style.width = `${bSup}%`;

    if (!selectedNodeId || !graph.nodes.find(n => n.id === selectedNodeId)) {
      selectedNodeId = (graph.nodes.find(n => n.status === 'active') || graph.nodes[0]).id;
    }

    let html = `
      <defs>
        <marker id="arr-settled" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto" markerUnits="userSpaceOnUse"><path d="M0.5 1 L7.2 4 L0.5 7 Z" fill="#22c55e"/></marker>
        <marker id="arr-active" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto" markerUnits="userSpaceOnUse"><path d="M0.5 1 L7.2 4 L0.5 7 Z" fill="#4f8cff"/></marker>
        <marker id="arr-review" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto" markerUnits="userSpaceOnUse"><path d="M0.5 1 L7.2 4 L0.5 7 Z" fill="#f59e0b"/></marker>
        <marker id="arr-gate" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto" markerUnits="userSpaceOnUse"><path d="M0.5 1 L7.2 4 L0.5 7 Z" fill="#a855f7"/></marker>
        <marker id="arr-superseded" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto" markerUnits="userSpaceOnUse"><path d="M0.5 1 L7.2 4 L0.5 7 Z" fill="#4b8a8e"/></marker>
        <filter id="node-shadow" x="-10%" y="-10%" width="120%" height="130%">
          <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#000000" flood-opacity="0.38"/>
        </filter>
      </defs>
    `;

    if (graph.cluster) {
      const boxes = graph.cluster.ids.map(id => pos.get(id)).filter(Boolean);
      const minX = Math.min(...boxes.map(b => b.x)) - 22;
      const minY = Math.min(...boxes.map(b => b.y)) - 30;
      const maxX = Math.max(...boxes.map(b => b.x + b.w)) + 22;
      const maxY = Math.max(...boxes.map(b => b.y + b.h)) + 18;
      html += `
        <rect x="${minX}" y="${minY}" width="${maxX - minX}" height="${maxY - minY}" rx="12"
          fill="rgba(79,140,255,0.05)" stroke="rgba(79,140,255,0.42)" stroke-width="1.25" stroke-dasharray="6 5"/>
        <text x="${minX + 12}" y="${minY + 18}" fill="#7cb0ff" font-size="12" font-family="ui-monospace,monospace" font-weight="600">${graph.cluster.label}</text>
      `;
    }

    graph.edges.forEach(e => {
      const a = pos.get(e.from);
      const b = pos.get(e.to);
      if (!a || !b) return;
      const col = STATUS_COLOR[e.state] || '#9aa0a6';
      let d;
      if (heroOrient === 'TD') {
        if (Math.abs(a.y - b.y) < 10) {
          const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2, mx = (x1 + x2) / 2;
          d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2 - 4} ${y2}`;
        } else {
          const x1 = a.x + a.w / 2, y1 = a.y + a.h, x2 = b.x + b.w / 2, y2 = b.y, my = (y1 + y2) / 2;
          d = `M ${x1} ${y1} C ${x1} ${my}, ${x2} ${my}, ${x2} ${y2 - 4}`;
        }
      } else {
        if (Math.abs(a.x - b.x) < 10) {
          const x1 = a.x + a.w / 2, y1 = a.y + a.h, x2 = b.x + b.w / 2, y2 = b.y, my = (y1 + y2) / 2;
          d = `M ${x1} ${y1} C ${x1} ${my}, ${x2} ${my}, ${x2} ${y2 - 4}`;
        } else {
          const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2, mx = (x1 + x2) / 2;
          d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2 - 4} ${y2}`;
        }
      }
      const cls = e.state === 'active' && !e.dash ? 'edge-flow' : '';
      const dashAttr = e.dash ? 'stroke-dasharray="5 5"' : '';
      const op = e.state === 'superseded' ? '0.58' : '0.88';
      html += `<path d="${d}" fill="none" stroke="${col}" stroke-width="${e.state === 'active' ? 2.1 : 1.6}" stroke-opacity="${op}" ${dashAttr} class="${cls}" marker-end="url(#arr-${e.state})"/>`;
    });

    graph.nodes.forEach(n => {
      const b = pos.get(n.id);
      const col = STATUS_COLOR[n.status] || '#9aa0a6';
      const isSel = n.id === selectedNodeId;
      const isSup = n.status === 'superseded';
      const fill = isSel ? '#202531' : (isSup ? '#151921' : '#191d26');
      const borderCol = isSel ? col : '#2a303d';
      const strokeW = isSel ? 2 : 1.25;
      const opacity = isSup ? '0.68' : '1';
      const pt = PLASMA_TONE[n.badge] || { bg: '#202531', stroke: '#4f8cff', ink: '#e8eaed' };
      const isRemote = n.host === 'linux-64c';

      html += `<g class="dag-node-g" data-node-id="${n.id}" opacity="${opacity}" filter="url(#node-shadow)">`;
      if (isSel) {
        html += `<rect x="${b.x - 4}" y="${b.y - 4}" width="${b.w + 8}" height="${b.h + 8}" rx="12" fill="none" stroke="${col}" stroke-opacity="0.35" stroke-width="2"/>`;
      }
      if (n.shape === 'hex') {
        const cut = 18;
        const pts = `${b.x + cut},${b.y} ${b.x + b.w - cut},${b.y} ${b.x + b.w},${b.y + b.h / 2} ${b.x + b.w - cut},${b.y + b.h} ${b.x + cut},${b.y + b.h} ${b.x},${b.y + b.h / 2}`;
        html += `<polygon class="dag-node-rect" points="${pts}" fill="${fill}" stroke="${col}" stroke-width="${isSel ? 2 : 1.5}"/>`;
        html += `<text x="${b.x + b.w / 2}" y="${b.y + 30}" text-anchor="middle" fill="#e8eaed" font-size="13" font-family="ui-monospace,monospace" font-weight="700">✦ ${n.title}</text>`;
        html += `<text x="${b.x + b.w / 2}" y="${b.y + 50}" text-anchor="middle" fill="${col}" font-size="12" font-family="ui-monospace,monospace">${n.sub}</text>`;
      } else {
        if (n.stack) {
          html += `<rect x="${b.x + 4}" y="${b.y + 4}" width="${b.w - 8}" height="${b.h}" rx="9" fill="#141821" stroke="#2a303d" stroke-width="1"/>`;
        }
        html += `<rect class="dag-node-rect" x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="9" fill="${fill}" stroke="${borderCol}" stroke-width="${strokeW}" ${isSup ? 'stroke-dasharray="4 3"' : ''}/>`;
        html += `<rect x="${b.x}" y="${b.y + 6}" width="3.5" height="${b.h - 12}" rx="1.75" fill="${col}"/>`;
        html += `<circle cx="${b.x + 16}" cy="${b.y + 20}" r="4" fill="${col}"/>`;
        html += `<text x="${b.x + 26}" y="${b.y + 24}" fill="#e8eaed" font-size="12.5" font-family="ui-monospace,monospace" font-weight="600">${n.title}</text>`;
        html += `<rect x="${b.x + b.w - 30}" y="${b.y + 10}" width="22" height="20" rx="5" fill="${pt.bg}" stroke="${pt.stroke}" stroke-width="1"/>`;
        html += `<text x="${b.x + b.w - 19}" y="${b.y + 24}" text-anchor="middle" fill="${pt.ink}" font-size="11.5" font-family="ui-monospace,monospace" font-weight="700">${n.badge}</text>`;
        html += `<text x="${b.x + 12}" y="${b.y + 42}" fill="${col}" font-size="12" font-family="ui-monospace,monospace">${n.sub}</text>`;
        html += `<line x1="${b.x + 10}" y1="${b.y + 50}" x2="${b.x + b.w - 10}" y2="${b.y + 50}" stroke="#2a303d" stroke-width="1"/>`;
        const pillW = isRemote ? 72 : 48;
        html += `<rect x="${b.x + 10}" y="${b.y + 54}" width="${pillW}" height="15" rx="4" fill="${isRemote ? 'rgba(34,197,94,0.14)' : '#202531'}" stroke="${isRemote ? 'rgba(34,197,94,0.45)' : '#2a303d'}" stroke-width="0.9"/>`;
        html += `<text x="${b.x + 15}" y="${b.y + 65}" fill="${isRemote ? '#4ade80' : '#9aa0a6'}" font-size="10.5" font-family="ui-monospace,monospace">${n.host}</text>`;
        html += `<text x="${b.x + b.w - 10}" y="${b.y + 65}" text-anchor="end" fill="#9aa0a6" font-size="11" font-family="ui-monospace,monospace">${n.tok}</text>`;
      }
      html += '</g>';
    });

    svg.innerHTML = html;
    svg.querySelectorAll('[data-node-id]').forEach(el => {
      el.addEventListener('click', () => {
        selectedNodeId = el.getAttribute('data-node-id');
        renderHeroGraph();
      });
    });

    const sel = graph.nodes.find(n => n.id === selectedNodeId) || graph.nodes[0];
    document.getElementById('hero-dag-inspector').innerHTML = `
      <span class="pill" style="background:${STATUS_COLOR[sel.status]};color:#0b1116">${sel.title}</span>
      <span style="color:var(--fg-muted)">paths: <span style="color:var(--fg)">${sel.paths}</span></span>
      <span style="color:var(--fg-soft)">${sel.detail}</span>
    `;

    document.querySelectorAll('[data-hero-mode]').forEach(b => b.classList.toggle('active', b.dataset.heroMode === heroMode));
    const btnTD = document.getElementById('btn-orient-td');
    const btnLR = document.getElementById('btn-orient-lr');
    btnTD.classList.toggle('active', heroOrient === 'TD');
    btnTD.setAttribute('aria-pressed', heroOrient === 'TD' ? 'true' : 'false');
    btnLR.classList.toggle('active', heroOrient === 'LR');
    btnLR.setAttribute('aria-pressed', heroOrient === 'LR' ? 'true' : 'false');
  }

  document.querySelectorAll('[data-hero-mode]').forEach(b => b.addEventListener('click', () => {
    heroMode = b.dataset.heroMode;
    selectedNodeId = null;
    renderHeroGraph();
  }));
  document.getElementById('btn-orient-td').addEventListener('click', () => { heroOrient = 'TD'; renderHeroGraph(); });
  document.getElementById('btn-orient-lr').addEventListener('click', () => { heroOrient = 'LR'; renderHeroGraph(); });
  renderHeroGraph();

  // =========================================================
  // 02 · HYBRID WORKSPACE ENGINE
  // =========================================================
  let nc3Mode = 'shared';
  let nc3Step = 1;

  function renderNc3() {
    const stage = document.getElementById('nc3-stage');
    const ctrls = document.getElementById('nc3-controls');
    document.getElementById('nc3-mode-shared').classList.toggle('active', nc3Mode === 'shared');
    document.getElementById('nc3-mode-wt').classList.toggle('active-err', nc3Mode === 'wt');
    ctrls.classList.toggle('hidden', nc3Mode === 'wt');

    if (nc3Mode === 'wt') {
      stage.innerHTML = `
        <div class="surface col-7 stack-sm mono" style="font-size:12px">
          <div style="color:#ef4444;font-weight:600">BLANKET WORKTREE-PER-AGENT (12 FULL CLONES BY DEFAULT)</div>
          <div class="grid-2" style="gap:10px">
            <div class="tray" style="border-left:3px solid #ef4444">../wt-agent-1/ <span style="color:var(--fg-muted)">· 1.8 GB cold build cache</span></div>
            <div class="tray" style="border-left:3px solid #ef4444">../wt-agent-2/ <span style="color:var(--fg-muted)">· blind to types changed in wt-1</span></div>
            <div class="tray" style="border-left:3px solid #ef4444">../wt-agent-3/ <span style="color:var(--fg-muted)">· duplicate go test thrashes CPU</span></div>
            <div class="tray" style="border-left:3px solid #ef4444">../wt-swarm-B/ <span style="color:var(--fg-muted)">· zero awareness of Swarm A edits</span></div>
          </div>
        </div>
        <div class="surface col-5 stack-sm" style="font-size:13px">
          <div class="mono" style="color:#ef4444;font-weight:600;font-size:12px">WHY BLANKET WORKTREES DON'T SCALE</div>
          <ul style="margin:0;padding-left:18px;color:var(--fg-muted);display:flex;flex-direction:column;gap:6px">
            <li>Every agent rebuilds cold Go / Rust / TS caches from scratch.</li>
            <li>Workers can’t see sibling interface changes until a serial merge wall.</li>
            <li>Use worktrees surgically when files collide — not blindly for every agent.</li>
          </ul>
        </div>
      `;
      return;
    }

    const rowsByStep = {
      1: [
        { path: 'internal/auth/**', owner: 'Swarm A · @coder-1 (workspace: "inherit")', badge: 'WRITE LEASE', col: '#4f8cff', fg: '#fff' },
        { path: 'internal/store/**', owner: 'Swarm A · @coder-2 (workspace: "inherit")', badge: 'WRITE LEASE', col: '#4f8cff', fg: '#fff' },
        { path: 'cmd/server/**', owner: 'Swarm B · @api-1 (Peer Workspace Bus)', badge: 'SIBLING SWARM', col: '#22c55e', fg: '#0b1116' },
        { path: 'web/components/**', owner: 'Solo Chat · you (soft claim)', badge: 'SOLO SESSION', col: '#a855f7', fg: '#fff' }
      ],
      2: [
        { path: 'internal/auth/**', owner: 'Swarm A · @coder-1 reported → @integ-1 UNLOCKED', badge: 'READ DOWNGRADE ✓', col: '#4b8a8e', fg: '#fff' },
        { path: 'internal/store/**', owner: 'Swarm A · @coder-2 still editing', badge: 'WRITE LEASE', col: '#4f8cff', fg: '#fff' },
        { path: 'cmd/server/**', owner: 'Swarm B · @api-1 reads fresh auth types live', badge: 'LIVE VISIBILITY', col: '#22c55e', fg: '#0b1116' },
        { path: 'web/components/**', owner: 'Solo Chat · PostToolUse keeps paths disjoint', badge: 'ZERO CONFLICTS', col: '#22c55e', fg: '#0b1116' }
      ],
      3: [
        { path: 'go test -race ./... (6 concurrent callers)', owner: 'Swarm A + Swarm B + @ver-claude + @ver-google + Solo', badge: '1 COALESCED BUILD', col: '#22c55e', fg: '#0b1116' },
        { path: 'CPU Semaphore · GOMAXPROCS=4 -p 2', owner: 'Host BuildBroker prevents laptop thermal meltdown', badge: 'GOCACHE SHARED', col: '#4f8cff', fg: '#fff' },
        { path: 'tree_sha256: 9a4e…c102 (LRU + SQLite WAL)', owner: 'Read-only witnesses verify receipt in 1.2ms', badge: 'ED25519 RECEIPT ✓', col: '#f59e0b', fg: '#0b1116' },
        { path: 'Fail-Closed Command Guard', owner: 'Rejects -exec/-toolexec, path traversal & unsafe env', badge: 'FAIL-CLOSED', col: '#a855f7', fg: '#fff' }
      ],
      4: [
        { path: 'internal/codec/frame.go (COLLISION DETECTED)', owner: 'Swarm A + Tournament Child B both need same file', badge: 'FALLBACK TRIGGERED', col: '#f59e0b', fg: '#0b1116' },
        { path: 'workspace: "worktree" · scoped_paths: ["internal/codec/**"]', owner: 'include_dirty_paths snapshots ONLY matching dirty files', badge: 'SURGICAL WORKTREE', col: '#a855f7', fg: '#fff' },
        { path: 'Base repo HEAD & .git/index', owner: 'Untouched (temporary GIT_INDEX_FILE snapshot only)', badge: 'DIRTY BASE SAFE', col: '#4f8cff', fg: '#fff' },
        { path: 'merge_child(allow_disjoint_dirty=true)', owner: 'Lands winner cleanly; ErrUnmergedChanges blocks accidental kill', badge: 'SAFE LANDING ✓', col: '#22c55e', fg: '#0b1116' }
      ]
    };

    const notesByStep = {
      1: '90% of swarm work touches disjoint files. Nectere keeps Swarm A, Swarm B, and your solo Antigravity chat in ONE working tree — zero duplicate build caches, instant visibility.',
      2: 'downgrade_to_read_on_report immediately drops @coder-1’s write lock to read-only on report, waking queued integrators while witnesses review. Zero branch merges needed.',
      3: 'Phase 0B BuildBroker (nex_verify_run) is callable by BOTH workers and read-only verifiers: identical builds single-flight coalesce into 1 run and return an Ed25519-signed ExecutionReceipt.',
      4: 'When two agents genuinely must edit the exact same file (or race competing implementations), Nectere spawns a surgical scoped worktree only for those colliding paths, preserves disjoint dirty work, and lands cleanly via merge_child.'
    };

    const rightTitle = nc3Step === 4 ? 'SURGICAL WORKTREE FALLBACK' : (nc3Step === 3 ? 'PHASE 0B SINGLE-FLIGHT BUILD BROKER' : 'SHARED TREE + PEER WORKSPACE BUS');
    stage.innerHTML = `
      <div class="surface col-7 stack-sm">
        <div class="surface-head" style="margin-bottom:0">
          <span style="color:var(--fg-muted)">${nc3Step === 4 ? 'HYBRID · MAIN TREE + 1 SCOPED WORKTREE' : 'ONE WORKING TREE · /repos/app (0 extra worktrees)'}</span>
          <span style="color:var(--ok);font-weight:600">${nc3Step === 4 ? 'SCOPED ISOLATION' : 'WARM CACHE'}</span>
        </div>
        ${rowsByStep[nc3Step].map(r => `
          <div class="row-card" style="border-left:3.5px solid ${r.col}">
            <div>
              <div style="color:var(--fg);font-weight:600">${r.path}</div>
              <div style="color:var(--fg-muted);margin-top:2px">${r.owner}</div>
            </div>
            <span class="pill" style="background:${r.col};color:${r.fg}">${r.badge}</span>
          </div>
        `).join('')}
      </div>
      <div class="surface col-5 stack-md" style="justify-content:space-between">
        <div class="stack-sm">
          <div class="mono" style="color:var(--primary-soft);font-size:12px;font-weight:600">${rightTitle}</div>
          <p style="margin:0;font-size:13.5px;color:var(--fg-soft);line-height:1.6">${notesByStep[nc3Step]}</p>
        </div>
        <div class="tray mono" style="font-size:12px;color:var(--fg-muted)">
          <div style="color:var(--fg);font-weight:600;margin-bottom:4px">Best of both worlds:</div>
          Shared tree by default · surgical <span style="color:#c084fc">worktree</span> fallback on same-file collision · <span style="color:#4ade80">ErrUnmergedChanges</span> kill guard.
        </div>
      </div>
    `;

    document.querySelectorAll('[data-nc3-step]').forEach(b => {
      b.classList.toggle('active-ok', parseInt(b.dataset.nc3Step, 10) === nc3Step);
    });
  }

  document.getElementById('nc3-mode-shared').addEventListener('click', () => { nc3Mode = 'shared'; renderNc3(); });
  document.getElementById('nc3-mode-wt').addEventListener('click', () => { nc3Mode = 'wt'; renderNc3(); });
  document.querySelectorAll('[data-nc3-step]').forEach(b => b.addEventListener('click', () => {
    nc3Step = parseInt(b.dataset.nc3Step, 10);
    renderNc3();
  }));
  renderNc3();

  // =========================================================
  // 03 · MODE A MESH-FIRST ROUTING & SCOREHOST
  // =========================================================
  let nc4Live = true;
  let nc4Policy = 'auto_resource';
  let nc4HeavySim = false;

  function renderNc4() {
    const isDormant = !nc4Live || nc4Policy === 'local_only';
    const lbl = document.getElementById('nc4-toggle-lbl');
    lbl.textContent = isDormant ? 'DORMANT (0 EGRESS)' : `MODE A · ${nc4Policy.toUpperCase()}`;
    lbl.style.color = isDormant ? '#9aa0a6' : '#22c55e';

    const heavyTarget = isDormant ? 0 : 1;
    const hosts = [
      {
        name: 'MacBook Pro · Local (8c)',
        role: isDormant ? 'All local tasks (0 network egress)' : (nc4Policy === 'auto_resource' ? 'Coordinator + light UX / doc tasks' : (nc4Policy === 'mesh_only' ? 'Coordinator only (fail-closed remote)' : 'Coordinator + fallback only')),
        score: isDormant ? 'LOCAL' : (nc4HeavySim ? 'ScoreHost: 41' : 'ScoreHost: 68'),
        cpuIdle: nc4HeavySim && heavyTarget === 0 ? '12% idle (HOT)' : (isDormant ? '58% idle' : '89% idle · cool'),
        mem: '25 GiB avail',
        ping: '0ms local',
        sync: 'fp: e60a5c23 · GoCache warm',
        activeTask: nc4HeavySim && heavyTarget === 0 ? '⚡ go test -race ./... (throttling laptop)' : (isDormant ? '6 / 8 slots local' : '2 / 8 slots (UX + coord)')
      },
      {
        name: 'Linux Build Box · 64c',
        role: 'Heavy Compute: Race Tests, Fuzz, Benchmarks',
        score: isDormant ? 'OFFLINE' : 'ScoreHost: 97 ★',
        cpuIdle: isDormant ? 'dormant' : (nc4HeavySim && heavyTarget === 1 ? '74% idle · running race' : '95% idle'),
        mem: '96 GiB avail',
        ping: isDormant ? 'dormant' : '11ms E2EE',
        sync: isDormant ? 'sandbox: {}' : 'fp: e60a5c23 · GoCache warm',
        activeTask: isDormant ? 'offline (opt-in)' : (nc4HeavySim && heavyTarget === 1 ? '⚡ AUTO-ROUTED: heavy_compute race test ✓' : '14 / 64 slots · ready')
      },
      {
        name: 'Remote Cloudtop · GPU (16c)',
        role: 'Verifier Farm + Parallel Integration Pool',
        score: isDormant ? 'OFFLINE' : 'ScoreHost: 84',
        cpuIdle: isDormant ? 'dormant' : '88% idle',
        mem: '48 GiB avail',
        ping: isDormant ? 'dormant' : '19ms E2EE',
        sync: isDormant ? 'sandbox: {}' : 'OpWorkspaceLeaseDelta ✓',
        activeTask: isDormant ? 'offline (opt-in)' : (nc4Policy === 'prefer_mesh' || nc4Policy === 'mesh_only' ? '8 / 16 slots · witnesses + integ' : '4 / 16 slots · standby')
      }
    ];

    document.getElementById('nc4-rack').innerHTML = hosts.map((h, i) => {
      const lit = i === 0 || !isDormant;
      const isWinner = !isDormant && nc4HeavySim && i === heavyTarget;
      const borderCol = isWinner ? '#22c55e' : (lit ? (i === 0 ? '#4f8cff' : '#22c55e') : '#2a303d');
      return `
        <div class="surface stack-sm" style="border-color:${borderCol};opacity:${lit ? '1' : '0.58'};${isWinner ? 'box-shadow:0 0 22px rgba(34,197,94,0.24);' : ''}">
          <div class="space-between mono" style="font-size:12px">
            <span style="font-weight:600;color:var(--fg)">${h.name}</span>
            <span class="pill" style="background:${lit ? 'rgba(34,197,94,0.14)' : 'rgba(255,255,255,0.04)'};color:${lit ? '#4ade80' : '#9aa0a6'}">${h.score}</span>
          </div>
          <div style="font-size:12.5px;color:var(--fg-muted)">${h.role}</div>
          <div class="grid-2 mono" style="gap:8px;font-size:11.5px">
            <div class="tray" style="padding:6px 8px;color:var(--fg-soft)">${h.cpuIdle}</div>
            <div class="tray" style="padding:6px 8px;color:var(--fg-muted);text-align:right">${h.mem} · ${h.ping}</div>
          </div>
          <div class="tray space-between mono" style="padding:7px 9px;font-size:11.5px">
            <span style="color:${isWinner ? '#4ade80' : 'var(--fg)'};font-weight:${isWinner ? '600' : '400'}">${h.activeTask}</span>
            <span style="color:${lit ? '#7cb0ff' : 'var(--fg-muted)'}">${h.sync}</span>
          </div>
        </div>
      `;
    }).join('');

    document.getElementById('nc4-bar').innerHTML = isDormant
      ? `<span style="color:var(--fg-muted)">○ Default sidecar ships with sandbox: {} and zero outbound network egress. Flip toggle or pick auto_resource to preview Mode A ScoreHost routing.</span>
         <span style="color:var(--primary-soft)">100% Opt-In</span>`
      : `<span style="color:var(--ok)">● MODE A (${nc4Policy}) · 16 OS telemetry signals live · RemoteTaskCanceler &amp; block_fast supersede synced over Comlink v3</span>
         <span class="pill" style="background:#a855f7;color:#ffffff">ActionCard (&lt;3.5 KB Ed25519): Approve Prod Cut ✓</span>`;

    document.querySelectorAll('[data-nc4-policy]').forEach(b => b.classList.toggle('active', b.dataset.nc4Policy === nc4Policy));
    const heavyBtn = document.getElementById('nc4-heavy-btn');
    heavyBtn.classList.toggle('active-ok', nc4HeavySim);
    heavyBtn.textContent = nc4HeavySim ? '✓ Heavy Race Test Offloaded (Reset)' : '⚡ Simulate heavy_compute Race Test';
  }

  document.getElementById('nc4-toggle').addEventListener('click', () => {
    nc4Live = !nc4Live;
    if (nc4Live && nc4Policy === 'local_only') nc4Policy = 'auto_resource';
    renderNc4();
  });
  document.querySelectorAll('[data-nc4-policy]').forEach(b => b.addEventListener('click', () => {
    nc4Policy = b.dataset.nc4Policy;
    nc4Live = nc4Policy !== 'local_only';
    renderNc4();
  }));
  document.getElementById('nc4-heavy-btn').addEventListener('click', () => { nc4HeavySim = !nc4HeavySim; renderNc4(); });
  renderNc4();

  // =========================================================
  // 04 · TWO-PLANE CONVERGENCE COCKPIT
  // =========================================================
  const nc1Scenarios = {
    clean: {
      btnCls: 'active-ok', status: 'SETTLED <5ms', statusBg: '#22c55e', statusFg: '#0b1116',
      disc: [
        '<div class="tray"><span style="color:#7cb0ff">@coder-1</span> [#task:auth] Patched token refresh race; unit tests green via nex_verify_run.</div>',
        '<div class="tray"><span style="color:#e07a5f">@ver-claude</span> Verified edge cases + Ed25519 ExecutionReceipt — clean.</div>',
        '<div class="tray"><span style="color:#4ade80">@ver-google</span> Verified diff &amp; race test output — approved.</div>'
      ],
      comm: [
        '<div class="tray" style="border-left:3px solid #22c55e">WorkReport sha256:9f4c…e81 · Gen 1</div>',
        '<div class="tray" style="border-left:3px solid #22c55e">2/2 Cross-Family Witnesses APPROVED (Opus 5.5 + Hydrogen)</div>',
        '<div class="tray" style="border-left:3px solid #22c55e">auto_settle → TaskAccepted · downstream unblocked</div>'
      ]
    },
    dissent: {
      btnCls: 'active-err', status: 'BLOCK_FAST → GEN 2', statusBg: '#ef4444', statusFg: '#ffffff',
      disc: [
        '<div class="tray"><span style="color:#7cb0ff">@coder-2</span> [#task:cache] Submitted LRU eviction rewrite.</div>',
        '<div class="tray"><span style="color:#ef4444">@ver-claude</span> BLOCKING: mutex released before pointer swap on line 84.</div>',
        '<div class="tray"><span style="color:#9aa0a6">engine</span> Cancelled idle sibling witness; injected calibration into Gen 2.</div>'
      ],
      comm: [
        '<div class="tray" style="border-left:3px solid #ef4444">block_fast tripped on 1st dissent — zero wasted 2nd review tokens</div>',
        '<div class="tray" style="border-left:3px solid #4f8cff">Auto-rework Gen 2 dispatched with exact line-84 fix brief</div>',
        '<div class="tray" style="border-left:3px solid #22c55e">Gen-2 approved by both families → settled cleanly</div>'
      ]
    },
    spec: {
      btnCls: 'active', status: 'SPEC RENEGOTIATED', statusBg: '#4f8cff', statusFg: '#ffffff',
      disc: [
        '<div class="tray"><span style="color:#7cb0ff">@coder-3</span> [#hazards] Acceptance criteria contradict live API schema.</div>',
        '<div class="tray"><span style="color:#c084fc">@coordinator</span> Updated PlanRevision #2 via nex_task_mutate.</div>'
      ],
      comm: [
        '<div class="tray" style="border-left:3px solid #4f8cff">outcome: specification_defect_reported (no blind retry loop)</div>',
        '<div class="tray" style="border-left:3px solid #4b8a8e">Prior task marked ↩ superseded; replacement task leased cleanly</div>'
      ]
    }
  };

  function renderNc1(key) {
    const s = nc1Scenarios[key];
    document.getElementById('nc1-discussion').innerHTML = s.disc.join('');
    document.getElementById('nc1-commitment').innerHTML = s.comm.join('');
    const st = document.getElementById('nc1-status');
    st.textContent = s.status;
    st.style.background = s.statusBg;
    st.style.color = s.statusFg;
    document.querySelectorAll('[data-nc1]').forEach(b => {
      b.classList.remove('active', 'active-ok', 'active-err');
      if (b.dataset.nc1 === key) b.classList.add(s.btnCls);
    });
  }
  document.querySelectorAll('[data-nc1]').forEach(b => b.addEventListener('click', () => renderNc1(b.dataset.nc1)));
  renderNc1('clean');

  // =========================================================
  // 05 · ANTIGRAVITY DROP-IN BAY
  // =========================================================
  let nc5Pack = 'elements';
  let nc5Card = 'swarm';

  function renderNc5Badges() {
    const el = document.getElementById('nc5-badges');
    if (nc5Pack === 'elements') {
      el.innerHTML = `
        <div class="tray" style="display:flex;align-items:center;gap:10px"><div class="badge-chip" style="background:linear-gradient(135deg,#f43f5e,#38bdf8);color:#fff">H</div><div style="font-size:12px"><div style="font-weight:600;color:var(--fg)">Hydrogen</div><div style="color:var(--fg-muted)">Z=1 · Complex</div></div></div>
        <div class="tray" style="display:flex;align-items:center;gap:10px"><div class="badge-chip" style="background:linear-gradient(135deg,#ff5722,#ff9800);color:#fff">Ne</div><div style="font-size:12px"><div style="font-weight:600;color:var(--fg)">Neon</div><div style="color:var(--fg-muted)">Z=10 · Critical</div></div></div>
        <div class="tray" style="display:flex;align-items:center;gap:10px"><div class="badge-chip" style="background:linear-gradient(135deg,#fb923c,#fde047);color:#111318">⚡</div><div style="font-size:12px"><div style="font-weight:600;color:var(--fg)">Flash-Next</div><div style="color:var(--fg-muted)">Wide / Verifier</div></div></div>
        <div class="tray" style="display:flex;align-items:center;gap:10px"><div class="badge-chip" style="background:linear-gradient(135deg,#e07a5f,#f4a261);color:#fff">3p</div><div style="font-size:12px"><div style="font-weight:600;color:var(--fg)">Opus 5.5</div><div style="color:var(--fg-muted)">Cross-Family Witness</div></div></div>`;
    } else if (nc5Pack === 'nerd') {
      el.innerHTML = `
        <div class="tray" style="display:flex;align-items:center;gap:10px"><svg viewBox="0 0 36 36" width="36" height="36" aria-hidden="true"><circle cx="18" cy="18" r="13" fill="none" stroke="#f43f5e" stroke-width="1.5"/><circle cx="18" cy="18" r="4" fill="#38bdf8"/><circle cx="31" cy="18" r="2.5" fill="#ffe4e6"/></svg><div style="font-size:12px"><div style="font-weight:600;color:var(--fg)">1e⁻ Plasma</div><div style="color:var(--fg-muted)">Hydrogen (Z=1)</div></div></div>
        <div class="tray" style="display:flex;align-items:center;gap:10px"><svg viewBox="0 0 36 36" width="36" height="36" aria-hidden="true"><circle cx="18" cy="18" r="8" fill="none" stroke="#ff5722" stroke-width="1.3"/><circle cx="18" cy="18" r="14" fill="none" stroke="#ff9800" stroke-width="1.3"/><circle cx="18" cy="18" r="3.5" fill="#fff3c4"/></svg><div style="font-size:12px"><div style="font-weight:600;color:var(--fg)">2·8 Gyro</div><div style="color:var(--fg-muted)">Neon (Z=10)</div></div></div>
        <div class="tray" style="display:flex;align-items:center;gap:10px"><svg viewBox="0 0 36 36" width="36" height="36" aria-hidden="true"><path d="M20 4 L9 20 H18 L15 32 L27 16 H18 Z" fill="#fde047"/></svg><div style="font-size:12px"><div style="font-weight:600;color:var(--fg)">Photon Bolt</div><div style="color:var(--fg-muted)">Flash-Next</div></div></div>
        <div class="tray" style="display:flex;align-items:center;gap:10px"><svg viewBox="0 0 36 36" width="36" height="36" aria-hidden="true"><polygon points="18,4 30,18 18,32 6,18" fill="none" stroke="#e07a5f" stroke-width="2"/><circle cx="18" cy="18" r="3" fill="#f4a261"/></svg><div style="font-size:12px"><div style="font-weight:600;color:var(--fg)">3p Orbital</div><div style="color:var(--fg-muted)">Opus Verifier</div></div></div>`;
    } else {
      el.innerHTML = `
        <div class="tray mono" style="font-size:12px;color:#7cb0ff">hydrogen-xhigh</div>
        <div class="tray mono" style="font-size:12px;color:#fb923c">neon-xhigh</div>
        <div class="tray mono" style="font-size:12px;color:#22c55e">flash-next</div>
        <div class="tray mono" style="font-size:12px;color:#e07a5f">opus-high</div>`;
    }
    document.querySelectorAll('[data-nc5-pack]').forEach(b => b.classList.toggle('active', b.dataset.nc5Pack === nc5Pack));
  }

  const nc5Cards = {
    swarm: `<div class="space-between"><span style="color:#7cb0ff;font-weight:600">ui://nectere/swarm-card.html</span><span style="color:#22c55e">3/3 SETTLED · v1.2.0</span></div>
      <div style="color:var(--fg-muted)">Graph TD · DAG Surgery live · BuildBroker single-flight · cross_family witnesses</div>
      <div class="grid-3" style="gap:8px;padding-top:4px"><div class="tray" style="background:#191d26;border-color:rgba(34,197,94,0.55);color:var(--fg)">api_routes ✓</div><div class="tray" style="background:#191d26;border-color:rgba(34,197,94,0.55);color:var(--fg)">nex_verify_run ✓</div><div class="tray" style="background:#191d26;border-color:#4f8cff;color:var(--fg)">integ_e2e ●</div></div>`,
    mesh: `<div class="space-between"><span style="color:#22c55e;font-weight:600">ui://nectere/mesh-card.html</span><span style="color:#7cb0ff">MODE A · 3 HOSTS · E2EE</span></div>
      <div style="color:var(--fg-muted)">Comlink v3 · ScoreHost 16 OS metrics · heavy_compute auto-offloaded to 64c box</div>
      <div class="tray" style="background:#191d26;color:var(--fg)">MacBook (coord) ⇄ Linux-64c (Score 97 · race tests) ⇄ Cloudtop-16c (verifiers)</div>`,
    proof: `<div class="space-between"><span style="color:#a855f7;font-weight:600">ui://nectere/proof-card.html</span><span style="color:#22c55e">OFFLINE VERIFIED ✓</span></div>
      <div style="color:var(--fg-muted)">Embedded Nexum v3.1.0 · VerifiedProofCache (64 MiB LRU) · 0 private keys</div>
      <div class="tray" style="background:#191d26;color:var(--fg)">dag-ctl swarm verify --recursive swm-20261211 → PASS (3072-bit + Ed25519)</div>`
  };

  function renderNc5Card() {
    document.getElementById('nc5-card-preview').innerHTML = nc5Cards[nc5Card];
    document.querySelectorAll('[data-nc5-card]').forEach(b => b.classList.toggle('active', b.dataset.nc5Card === nc5Card));
  }

  document.querySelectorAll('[data-nc5-pack]').forEach(b => b.addEventListener('click', () => { nc5Pack = b.dataset.nc5Pack; renderNc5Badges(); }));
  document.querySelectorAll('[data-nc5-card]').forEach(b => b.addEventListener('click', () => { nc5Card = b.dataset.nc5Card; renderNc5Card(); }));
  renderNc5Badges();
  renderNc5Card();

  const copyBtn = document.getElementById('copy-install-btn');
  const copyStatus = document.getElementById('copy-install-status');
  copyBtn.addEventListener('click', async () => {
    const cmd = document.getElementById('install-cmd').textContent;
    try {
      await navigator.clipboard.writeText(cmd);
      copyBtn.textContent = 'Copied ✓';
      copyStatus.textContent = 'Command copied — extract into ~/.gemini/config/plugins, enable Nectere, and type /nectere.';
      setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1800);
    } catch {
      copyStatus.textContent = 'Clipboard blocked — select and copy the tar command above.';
    }
  });
})();
