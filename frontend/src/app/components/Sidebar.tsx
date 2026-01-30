'use client';

import React, { useState } from 'react';
import { Search, Server, Globe, ShieldAlert, Plus, Loader2, Zap } from 'lucide-react';

export default function Sidebar({ onRefresh }: { onRefresh: () => void }) {
    const [val, setVal] = useState('');
    const [type, setType] = useState('domain');
    const [loading, setLoading] = useState(false);
    const [searchVal, setSearchVal] = useState('');

    const handleAdd = async () => {
        if (!val) return;
        setLoading(true);
        try {
            const res = await fetch('http://localhost:8000/api/nodes', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ label: val, type: type })
            });
            if (res.ok) {
                onRefresh();
                setVal('');
            }
        } catch (e) {
            console.error('Network error');
        } finally {
            setLoading(false);
        }
    };

    const handleInvestigate = async (domain: string) => {
        if (!domain) return;
        setLoading(true);
        try {
            const res = await fetch('http://localhost:8000/api/investigate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain })
            });
            if (res.ok) {
                onRefresh();
                setSearchVal('');
            } else {
                const err = await res.json();
                alert(`Investigation failed: ${err.detail}`);
            }
        } catch (e) {
            alert('Network error during investigation');
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="w-64 bg-slate-900 border-r border-slate-700 flex flex-col h-full shadow-xl z-10 font-sans">
            <div className="p-4 border-b border-slate-700 flex items-center gap-2">
                <div className="w-8 h-8 rounded bg-teal-500 flex items-center justify-center font-bold text-slate-900 shadow-teal-500/20 shadow-lg">
                    F
                </div>
                <h1 className="text-xl font-bold tracking-wider text-teal-400">FLOWSINT</h1>
            </div>

            <div className="p-3 border-b border-slate-700 bg-slate-800/10">
                <div className="text-xs font-semibold text-slate-500 mb-2 uppercase tracking-wider">Investigate (Real OSINT)</div>
                <div className="relative">
                    <Search className="absolute left-2 top-2.5 w-4 h-4 text-slate-500" />
                    <input
                        value={searchVal}
                        onChange={(e) => setSearchVal(e.target.value)}
                        onKeyDown={(e) => {
                            if (e.key === 'Enter') handleInvestigate(searchVal);
                        }}
                        type="text"
                        placeholder="Type domain & Enter..."
                        className="w-full bg-slate-800 border border-slate-700 rounded-md pl-8 pr-2 py-2 text-sm text-slate-200 focus:outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500 transition-all"
                        disabled={loading}
                    />
                    {loading && (
                        <Loader2 className="absolute right-2 top-2.5 w-4 h-4 text-teal-500 animate-spin" />
                    )}
                </div>
            </div>

            <div className="p-3 border-b border-slate-700 bg-slate-800/5">
                <div className="text-xs font-semibold text-slate-500 mb-2 uppercase tracking-wider">Quick Add Node</div>
                <div className="flex flex-col gap-2">
                    <div className="flex gap-1">
                        <select
                            value={type}
                            onChange={(e) => setType(e.target.value)}
                            className="bg-slate-800 text-[10px] text-slate-300 border border-slate-700 rounded px-1 py-1 focus:border-teal-500 outline-none"
                        >
                            <option value="domain">Domain</option>
                            <option value="ip">IP</option>
                            <option value="threat_actor">Threat</option>
                        </select>
                        <input
                            value={val}
                            onChange={(e) => setVal(e.target.value)}
                            onKeyDown={(e) => e.key === 'Enter' && handleAdd()}
                            type="text"
                            placeholder="Label..."
                            className="flex-1 bg-slate-800 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-teal-500"
                        />
                    </div>
                    <button
                        onClick={handleAdd}
                        disabled={loading}
                        className="bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-[10px] py-1 rounded transition-colors uppercase font-semibold flex items-center justify-center gap-2"
                    >
                        <Plus className="w-3 h-3" />
                        Manual Add
                    </button>
                </div>
            </div>

            <div className="flex-1 overflow-y-auto px-2 py-2">
                <h2 className="text-[10px] uppercase text-slate-500 font-bold mb-2 px-2">Legend</h2>
                <div className="space-y-1 text-xs text-slate-400">
                    <div className="flex items-center gap-2 px-2 py-1"><div className="w-2 h-2 rounded-full bg-amber-500"></div> Domain</div>
                    <div className="flex items-center gap-2 px-2 py-1"><div className="w-2 h-2 rounded bg-cyan-500"></div> IP Address</div>
                    <div className="flex items-center gap-2 px-2 py-1"><div className="w-2 h-2 rounded-full bg-red-500"></div> Threat Actor</div>
                </div>
            </div>

            <div className="p-4 border-t border-slate-700 bg-slate-900/50 mt-auto">
                <div className="flex items-center gap-2 text-xs text-slate-400">
                    <div className={`w-2 h-2 rounded-full ${loading ? 'bg-amber-500 animate-pulse' : 'bg-teal-500'}`}></div>
                    {loading ? 'Processing...' : 'System Ready'}
                </div>
            </div>
        </div>
    );
}
