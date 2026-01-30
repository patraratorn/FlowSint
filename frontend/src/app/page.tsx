'use client';

import { useState, useEffect } from 'react';
import Sidebar from './components/Sidebar';
import Inspector from './components/Inspector';
import GraphView from './components/GraphView';
import { Terminal, Maximize2, Trash2, X, Plus } from 'lucide-react';

export default function Home() {
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [consoleOpen, setConsoleOpen] = useState(true);
  const [graphData, setGraphData] = useState<{ nodes: any[], edges: any[] }>({ nodes: [], edges: [] });
  const [refreshKey, setRefreshKey] = useState(0);

  const fetchGraphData = async () => {
    try {
      const res = await fetch('http://localhost:8000/api/graph-data');
      const data = await res.json();
      if (data.elements) {
        setGraphData({
          nodes: data.elements.nodes,
          edges: data.elements.edges
        });
      }
    } catch (e) {
      console.error("Failed to fetch graph data", e);
    }
  };

  useEffect(() => {
    fetchGraphData();
  }, [refreshKey]);

  const triggerRefresh = () => {
    setRefreshKey(prev => prev + 1);
  };

  const handleBatchDelete = async () => {
    if (selectedIds.length === 0) return;
    if (!confirm(`Are you sure you want to delete ${selectedIds.length} nodes?`)) return;

    try {
      const res = await fetch('http://localhost:8000/api/delete-nodes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_ids: selectedIds })
      });

      if (res.ok) {
        // Optimistic UI update
        setGraphData(prev => ({
          nodes: prev.nodes.filter(n => !selectedIds.includes(n.data.id)),
          edges: prev.edges.filter(e => !selectedIds.includes(e.data.source) && !selectedIds.includes(e.data.target))
        }));
        setSelectedIds([]);
        setSelectedNode(null);
        triggerRefresh();
      }
    } catch (e) {
      console.error("Batch delete failed", e);
    }
  };

  return (
    <div className="flex h-screen w-screen bg-slate-950 text-slate-200 overflow-hidden font-sans">
      {/* Left Sidebar */}
      <Sidebar onRefresh={triggerRefresh} />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col relative min-w-0">

        {/* Graph Canvas */}
        <div className="flex-1 relative bg-slate-900 overflow-hidden">
          <div className="absolute top-4 left-4 z-10 pointer-events-none">
            <div className="bg-slate-900/80 backdrop-blur px-3 py-1 rounded-full border border-slate-700/50 shadow-sm flex items-center gap-2">
              <span className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse"></span>
              <h2 className="text-[10px] font-bold text-teal-500 uppercase tracking-widest">
                Live Investigation
              </h2>
              {selectedIds.length > 0 && (
                <div className="ml-2 px-2 py-0.5 bg-indigo-500 text-white text-[9px] font-bold rounded-full">
                  {selectedIds.length} SELECTED
                </div>
              )}
            </div>
          </div>

          <div className="absolute top-4 right-4 z-10 flex gap-2">
            <button className="p-2 bg-slate-800 text-slate-400 rounded hover:text-white hover:bg-slate-700 border border-slate-700 shadow-lg">
              <Maximize2 className="w-4 h-4" />
            </button>
          </div>

          <GraphView
            elements={[...graphData.nodes, ...graphData.edges]}
            onNodeClick={setSelectedNode}
            onSelectionChange={setSelectedIds}
          />

          {/* Selection Box Visualizer Info (Instructions) */}
          <div className="absolute bottom-4 left-4 z-10 text-[9px] text-slate-500 font-mono bg-black/40 px-2 py-1 rounded border border-slate-800">
            SHIFT + DRAG TO SELECT MULTIPLE
          </div>

          {/* Batch Action Bar */}
          {selectedIds.length > 0 && (
            <div className="absolute bottom-10 left-1/2 -translate-x-1/2 z-30 flex items-center gap-4 bg-slate-800/90 backdrop-blur-md px-6 py-3 rounded-xl border border-indigo-500/50 shadow-2xl animate-in slide-in-from-bottom-5">
              <div className="flex flex-col">
                <span className="text-indigo-400 text-[10px] font-bold uppercase tracking-wider">Multi-Selection</span>
                <span className="text-white text-sm font-bold">{selectedIds.length} nodes selected</span>
              </div>
              <div className="h-8 w-px bg-slate-700 mx-2"></div>
              <div className="flex gap-2">
                <button
                  onClick={() => { setSelectedIds([]); setSelectedNode(null); }}
                  className="flex items-center gap-2 px-3 py-1.5 bg-slate-700 hover:bg-slate-600 text-slate-200 text-xs font-bold rounded-lg border border-slate-600 transition-all"
                >
                  <X className="w-3.5 h-3.5" /> Cancel
                </button>
                <button
                  onClick={handleBatchDelete}
                  className="flex items-center gap-2 px-4 py-1.5 bg-red-600 hover:bg-red-500 text-white text-xs font-bold rounded-lg shadow-lg shadow-red-900/20 transition-all"
                >
                  <Trash2 className="w-3.5 h-3.5" /> Delete All
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Bottom Console Panel */}
        <div className={`bg-slate-950 border-t border-slate-800 transition-all duration-300 ease-in-out flex flex-col z-20 ${consoleOpen ? 'h-48' : 'h-8'}`}>
          <div
            className="bg-slate-900 border-b border-slate-800 flex items-center justify-between px-4 py-1.5 cursor-pointer hover:bg-slate-800 select-none"
            onClick={() => setConsoleOpen(!consoleOpen)}
          >
            <div className="flex items-center gap-2 text-xs text-slate-400 font-mono">
              <Terminal className="w-3 h-3 text-teal-500" />
              <span className="font-semibold tracking-wide">SYSTEM CONSOLE</span>
            </div>
            <div className="text-xs text-slate-600 hover:text-slate-300">
              {consoleOpen ? 'Minimize' : 'Expand'}
            </div>
          </div>

          {consoleOpen && (
            <div className="flex-1 p-3 font-mono text-xs overflow-y-auto bg-black/40 text-slate-400 space-y-1.5 scrollbar-thin scrollbar-thumb-slate-700 scrollbar-track-transparent">
              <div className="opacity-50 text-[10px]">-- Session Started 2026-01-31 --</div>
              {selectedNode && (
                <div className="border-l-2 border-purple-500 pl-2 text-purple-300 bg-purple-500/10 py-1">
                  [USER] Inspecting node: <span className="text-white">{selectedNode.label}</span> ({selectedNode.id})
                </div>
              )}
              {selectedIds.length > 1 && (
                <div className="border-l-2 border-indigo-500 pl-2 text-indigo-300 bg-indigo-500/10 py-1">
                  [SYSTEM] Batch selecting {selectedIds.length} entities...
                </div>
              )}
              <div className="animate-pulse text-teal-500">_</div>
            </div>
          )}
        </div>
      </div>

      {/* Right Sidebar */}
      <Inspector
        data={selectedNode}
        onRefresh={triggerRefresh}
        setGraphData={setGraphData}
      />
    </div>
  );
}
