import React, { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { FlaskConical, Globe, Link2, MailWarning, Network, ShieldAlert, Zap } from 'lucide-react';
import {
  Card,
  Input,
  SectionHeader,
  Select,
  SeverityBadge,
  StatusBadge,
  SyntheticBadge,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import { formatDateTime } from '@/lib/utils';

interface ThreatNodeData extends Record<string, unknown> {
  label: string;
  fullValue: string;
  indicatorType: string;
  reputation: string;
  severity: string;
  confidence?: number | null;
  source: string;
  tags: string[];
  isSynthetic: boolean;
  firstSeenAt?: string | null;
  lastSeenAt?: string | null;
}

const NODE_COLORS: Record<string, string> = {
  incident: '#EF4444',
  email: '#8B5CF6',
  url: '#22D3EE',
  domain: '#0EA5E9',
  ip: '#F59E0B',
  event: '#22C55E',
};

function ThreatIcon({ type }: { type: string }) {
  switch (type) {
    case 'incident':
      return <ShieldAlert className="h-3.5 w-3.5 text-red-400" />;
    case 'email':
      return <MailWarning className="h-3.5 w-3.5 text-violet-400" />;
    case 'url':
      return <Link2 className="h-3.5 w-3.5 text-cyan-400" />;
    case 'domain':
      return <Globe className="h-3.5 w-3.5 text-sky-400" />;
    case 'ip':
      return <Network className="h-3.5 w-3.5 text-amber-400" />;
    default:
      return <Zap className="h-3.5 w-3.5 text-emerald-400" />;
  }
}

function CustomThreatNode({ data, selected }: NodeProps<Node<ThreatNodeData>>) {
  const accent = NODE_COLORS[data.indicatorType] || '#64748B';
  return (
    <div
      className={`w-48 rounded-xl border bg-[#0D1220]/95 px-3 py-2.5 shadow-xl transition ${
        selected ? 'ring-2 ring-cyan-400' : ''
      }`}
      style={{ borderColor: selected ? '#22D3EE' : `${accent}80` }}
    >
      <Handle type="target" position={Position.Left} className="!bg-cyan-400" />
      <div className="flex items-center justify-between gap-1">
        <div className="flex items-center gap-1.5">
          <ThreatIcon type={data.indicatorType} />
          <span className="font-mono text-[10px] font-semibold uppercase text-slate-300">
            {data.indicatorType}
          </span>
        </div>
        {data.isSynthetic && (
          <span className="rounded bg-amber-500/20 px-1 py-0.5 text-[9px] font-semibold text-amber-300">
            DEMO
          </span>
        )}
      </div>
      <div className="mt-1 truncate font-mono text-[11px] font-medium text-slate-100">
        {data.label}
      </div>
      <div className="mt-1.5 flex items-center justify-between text-[10px]">
        <span className="capitalize text-slate-400">{data.reputation}</span>
        <span className="uppercase font-semibold" style={{ color: accent }}>
          {data.severity}
        </span>
      </div>
      <Handle type="source" position={Position.Right} className="!bg-violet-400" />
    </div>
  );
}

const nodeTypes = { threatNode: CustomThreatNode };

export function ThreatGraphPage() {
  const [typeFilter, setTypeFilter] = useState('');
  const [search, setSearch] = useState('');
  const [includeSynthetic, setIncludeSynthetic] = useState(true);
  const [selectedNode, setSelectedNode] = useState<ThreatNodeData | null>(null);

  const graphQuery = useQuery({
    queryKey: ['threat-graph', typeFilter, search, includeSynthetic],
    queryFn: () => {
      const sp = new URLSearchParams();
      sp.set('include_synthetic', String(includeSynthetic));
      if (typeFilter) sp.set('indicator_type', typeFilter);
      if (search.trim()) sp.set('search', search.trim());
      return apiRequest<{
        nodes: Node<ThreatNodeData>[];
        edges: Edge[];
        contains_synthetic_data: boolean;
        counts: { nodes: number; edges: number };
      }>(`/api/v1/graph?${sp.toString()}`);
    },
  });

  const styledEdges = useMemo(
    () =>
      (graphQuery.data?.edges || []).map((e) => ({
        ...e,
        style: { stroke: e.animated ? '#22D3EE' : '#64748B', strokeWidth: 1.8 },
        labelBgStyle: { fill: '#0D1220', fillOpacity: 0.9 },
        labelStyle: { fill: '#CBD5E1', fontSize: 10 },
      })),
    [graphQuery.data?.edges],
  );

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Threat Relationship Graph"
        subtitle="Interactive visualization of stored links between domains, URLs, emails, IPs, events, and incidents."
        action={
          <button
            onClick={() => setIncludeSynthetic((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium ${
              includeSynthetic
                ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                : 'border-slate-700 bg-slate-900 text-slate-400'
            }`}
          >
            <FlaskConical className="h-3.5 w-3.5" />
            {includeSynthetic ? 'Demo Nodes Included' : 'Real Graph Only'}
          </button>
        }
      />

      <Card className="flex flex-col gap-3 p-3.5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            placeholder="Search node indicator..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-56"
          />
          <Select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="w-40">
            <option value="">All types</option>
            <option value="incident">Incidents</option>
            <option value="email">Emails</option>
            <option value="url">URLs</option>
            <option value="domain">Domains</option>
            <option value="ip">IPs</option>
            <option value="event">Events</option>
          </Select>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
          <span>
            <strong className="text-slate-100">{graphQuery.data?.counts.nodes ?? 0}</strong> nodes
          </span>
          <span>
            <strong className="text-slate-100">{graphQuery.data?.counts.edges ?? 0}</strong> edges
          </span>
          {Object.entries(NODE_COLORS).map(([k, col]) => (
            <span key={k} className="inline-flex items-center gap-1 capitalize">
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: col }} />
              {k}
            </span>
          ))}
        </div>
      </Card>

      <div className="grid gap-4 lg:grid-cols-4">
        <div className="h-[520px] overflow-hidden rounded-xl border border-slate-800 bg-[#080B14] lg:col-span-3">
          <ReactFlow
            nodes={graphQuery.data?.nodes || []}
            edges={styledEdges}
            nodeTypes={nodeTypes}
            fitView
            onNodeClick={(_evt, node) => setSelectedNode(node.data)}
            colorMode="dark"
          >
            <Background color="#1E293B" gap={24} />
            <Controls />
            <MiniMap nodeColor={(n) => NODE_COLORS[(n.data as ThreatNodeData)?.indicatorType] || '#64748B'} />
          </ReactFlow>
        </div>

        <Card className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Node Details
          </h3>
          {selectedNode ? (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <StatusBadge status={selectedNode.indicatorType} />
                <SeverityBadge severity={selectedNode.severity} />
                {selectedNode.isSynthetic && <SyntheticBadge />}
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Indicator Value</div>
                <div className="mt-0.5 break-all font-mono text-slate-100">
                  {selectedNode.fullValue}
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-2">
                  <div className="text-[10px] text-slate-500">Reputation</div>
                  <div className="capitalize font-medium text-slate-200">{selectedNode.reputation}</div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-2">
                  <div className="text-[10px] text-slate-500">Confidence</div>
                  <div className="font-medium text-slate-200">
                    {selectedNode.confidence ? `${Math.round(selectedNode.confidence * 100)}%` : '—'}
                  </div>
                </div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Source</div>
                <div className="text-slate-300">{selectedNode.source}</div>
              </div>
              <div className="text-[11px] text-slate-400">
                <div>First seen: {formatDateTime(selectedNode.firstSeenAt)}</div>
                <div>Last seen: {formatDateTime(selectedNode.lastSeenAt)}</div>
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-400">
              Click any node in the graph to inspect its indicator value, reputation, provenance, and timestamps.
            </p>
          )}
          <div className="border-t border-slate-800 pt-3 text-[11px] text-slate-500">
            Nodes tagged <span className="text-amber-300">DEMO</span> represent clearly labeled synthetic walkthrough relationships using RFC 2606 / RFC 5737 test values.
          </div>
        </Card>
      </div>
    </div>
  );
}
