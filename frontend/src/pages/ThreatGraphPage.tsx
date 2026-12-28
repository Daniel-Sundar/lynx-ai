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
  incident: '#B3202A',
  email: '#5B625D',
  url: '#0F6B3F',
  domain: '#1F2421',
  ip: '#A9AFA8',
  event: '#DDDFDA',
};

function ThreatIcon({ type }: { type: string }) {
  switch (type) {
    case 'incident':
      return <ShieldAlert className="h-3.5 w-3.5 text-red" />;
    case 'email':
      return <MailWarning className="h-3.5 w-3.5 text-green" />;
    case 'url':
      return <Link2 className="h-3.5 w-3.5 text-green" />;
    case 'domain':
      return <Globe className="h-3.5 w-3.5 text-green" />;
    case 'ip':
      return <Network className="h-3.5 w-3.5 text-ink" />;
    default:
      return <Zap className="h-3.5 w-3.5 text-green" />;
  }
}

function CustomThreatNode({ data, selected }: NodeProps<Node<ThreatNodeData>>) {
  const accent = NODE_COLORS[data.indicatorType] || '#5B625D';
  return (
    <div
      className={`w-48 rounded-xl border bg-white px-3 py-2.5 transition ${
        selected ? 'ring-2 ring-green' : ''
      }`}
      style={{ borderColor: selected ? '#0F6B3F' : accent }}
    >
      <Handle type="target" position={Position.Left} className="!bg-ink" />
      <div className="flex items-center justify-between gap-1">
        <div className="flex items-center gap-1.5">
          <ThreatIcon type={data.indicatorType} />
          <span className="font-mono text-xs font-semibold uppercase text-muted">
            {data.indicatorType}
          </span>
        </div>
        {data.isSynthetic && (
          <span className="rounded bg-white px-1 py-0.5 text-[9px] font-semibold text-ink">
            DEMO
          </span>
        )}
      </div>
      <div className="mt-1 truncate font-mono text-xs font-medium text-ink">
        {data.label}
      </div>
      <div className="mt-1.5 flex items-center justify-between text-xs">
        <span className="capitalize text-muted">{data.reputation}</span>
        <span className="font-semibold uppercase text-ink">
          {data.severity}
        </span>
      </div>
      <Handle type="source" position={Position.Right} className="!bg-green" />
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
        style: { stroke: e.animated ? '#0F6B3F' : '#5B625D', strokeWidth: 1.8 },
        labelBgStyle: { fill: '#FFFFFF', fillOpacity: 0.9 },
        labelStyle: { fill: '#1F2421', fontSize: 10 },
      })),
    [graphQuery.data?.edges],
  );

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Connections"
        subtitle="How websites, senders and cases are linked to each other."
        action={
          <button
            onClick={() => setIncludeSynthetic((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium ${
              includeSynthetic
                ? 'border-white bg-white text-ink'
                : 'border-line bg-white text-muted'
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
        <div className="flex flex-wrap items-center gap-3 text-xs text-muted">
          <span>
            <strong className="text-ink">{graphQuery.data?.counts.nodes ?? 0}</strong> nodes
          </span>
          <span>
            <strong className="text-ink">{graphQuery.data?.counts.edges ?? 0}</strong> edges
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
        <div className="h-[520px] overflow-hidden rounded-xl border border-line bg-white lg:col-span-3">
          <ReactFlow
            nodes={graphQuery.data?.nodes || []}
            edges={styledEdges}
            nodeTypes={nodeTypes}
            fitView
            onNodeClick={(_evt, node) => setSelectedNode(node.data)}
            colorMode="light"
          >
            <Background color="#DDDFDA" gap={24} />
            <Controls />
            <MiniMap nodeColor={(n) => NODE_COLORS[(n.data as ThreatNodeData)?.indicatorType] || '#5B625D'} />
          </ReactFlow>
        </div>

        <Card className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-muted">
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
                <div className="text-xs uppercase text-muted">Indicator Value</div>
                <div className="mt-0.5 break-all font-mono text-ink">
                  {selectedNode.fullValue}
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded-lg border border-line bg-white p-2">
                  <div className="text-xs text-muted">Reputation</div>
                  <div className="capitalize font-medium text-ink">{selectedNode.reputation}</div>
                </div>
                <div className="rounded-lg border border-line bg-white p-2">
                  <div className="text-xs text-muted">Confidence</div>
                  <div className="font-medium text-ink">
                    {selectedNode.confidence ? `${Math.round(selectedNode.confidence * 100)}%` : '—'}
                  </div>
                </div>
              </div>
              <div>
                <div className="text-xs uppercase text-muted">Source</div>
                <div className="text-muted">{selectedNode.source}</div>
              </div>
              <div className="text-xs text-muted">
                <div>First seen: {formatDateTime(selectedNode.firstSeenAt)}</div>
                <div>Last seen: {formatDateTime(selectedNode.lastSeenAt)}</div>
              </div>
            </div>
          ) : (
            <p className="text-xs text-muted">
              Click any node in the graph to inspect its indicator value, reputation, provenance, and timestamps.
            </p>
          )}
          <div className="border-t border-line pt-3 text-xs text-muted">
            Nodes tagged <span className="text-ink">DEMO</span> represent clearly labeled synthetic walkthrough relationships using RFC 2606 / RFC 5737 test values.
          </div>
        </Card>
      </div>
    </div>
  );
}
