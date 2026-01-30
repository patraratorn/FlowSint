'use client';

import React, { useState, useEffect } from 'react';
import { MapPin, Globe, Activity, Shield, Zap, Loader2, AlertCircle, Calendar, Server, Info, Building2, Mail, Clock, Search, ShieldAlert, Cpu, Share2, Map as MapIcon, HelpCircle, Trash2, Rocket, ExternalLink, Bug, Terminal, Monitor } from 'lucide-react';

export default function Inspector({ data, onRefresh, setGraphData }: { data: any, onRefresh: () => void, setGraphData: (fn: any) => void }) {
    const [loading, setLoading] = useState(false);
    const [scanning, setScanning] = useState(false);
    const [discovering, setDiscovering] = useState(false);
    const [mapping, setMapping] = useState(false);
    const [deleting, setDeleting] = useState(false);
    const [errorMsg, setErrorMsg] = useState<string | null>(null);
    const [warningMsg, setWarningMsg] = useState<string | null>(null);
    const [scanResults, setScanResults] = useState<any[]>([]);
    const [hoveredPort, setHoveredPort] = useState<number | null>(null);
    const [reconSubdomains, setReconSubdomains] = useState<string[]>([]);
    const [scanningCT, setScanningCT] = useState(false);

    useEffect(() => {
        if (data && data.open_ports) {
            try {
                setScanResults(JSON.parse(data.open_ports));
            } catch (e) {
                setScanResults([]);
            }
        } else {
            setScanResults([]);
        }
        setErrorMsg(null);
        setWarningMsg(null);
        setReconSubdomains([]);
    }, [data?.id, data?.open_ports]);

    if (!data) {
        return (
            <div className="w-80 bg-slate-900 border-l border-slate-700 p-6 flex flex-col items-center justify-center text-slate-500 text-sm italic font-sans gap-4">
                <div className="w-12 h-12 rounded-full border-2 border-slate-800 border-dashed animate-spin-slow flex items-center justify-center">
                    <Search className="w-5 h-5 opacity-20" />
                </div>
                Select an entity to inspect
            </div>
        );
    }

    const isIP = data.type === 'ip';
    const isDomain = data.type === 'domain';
    const isThreat = data.type === 'threat_actor';

    const handleInvestigate = async () => {
        if (!isDomain) return;
        setLoading(true);
        setErrorMsg(null);
        setWarningMsg(null);
        try {
            const res = await fetch('http://localhost:8000/api/investigate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: data.id })
            });
            if (res.ok) {
                onRefresh();
            } else {
                const err = await res.json();
                setErrorMsg(err.detail || 'Investigation failed');
            }
        } catch (e) {
            setErrorMsg('Network connectivity error');
        } finally {
            setLoading(false);
        }
    };

    const handlePortScan = async () => {
        if (!isIP) return;
        setScanning(true);
        setErrorMsg(null);
        setWarningMsg(null);
        try {
            const res = await fetch('http://localhost:8000/api/scan-ports', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ip: data.id })
            });
            if (res.ok) {
                const result = await res.json();
                setScanResults(result.open_ports);
                if (result.open_ports.length === 0) {
                    setWarningMsg("No open ports detected in common ranges.");
                }
                onRefresh();
            } else {
                setErrorMsg('Port scan request failed');
            }
        } catch (e) {
            setErrorMsg('Scanner network error');
        } finally {
            setScanning(false);
        }
    };

    const handleDiscoverSubdomains = async () => {
        if (!isDomain) return;
        setDiscovering(true);
        setErrorMsg(null);
        setWarningMsg(null);
        try {
            const res = await fetch('http://localhost:8000/api/discover-subdomains', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: data.id })
            });
            if (res.ok) {
                const result = await res.json();
                if (result.count > 0) {
                    onRefresh();
                } else {
                    setWarningMsg(result.message || "No subdomains found.");
                }
            } else {
                const err = await res.json();
                setErrorMsg(err.detail || 'Subdomain discovery failed');
            }
        } catch (e) {
            setErrorMsg('Discovery network error');
        } finally {
            setDiscovering(false);
        }
    };

    const handleMapInfrastructure = async () => {
        if (!isDomain) return;
        setMapping(true);
        setErrorMsg(null);
        setWarningMsg(null);
        try {
            const res = await fetch('http://localhost:8000/api/map-infrastructure', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: data.id })
            });

            if (res.ok) {
                const result = await res.json();
                if (result.elements && result.elements.nodes.length > 0) {
                    setGraphData((prev: any) => {
                        const existingNodeIds = new Set(prev.nodes.map((n: any) => n.data.id));
                        const filteredNewNodes = result.elements.nodes.filter((n: any) => !existingNodeIds.has(n.data.id));
                        const filteredNewEdges = result.elements.edges.filter((e: any) => {
                            return !prev.edges.some((pe: any) => pe.data.source === e.data.source && pe.data.target === e.data.target && pe.data.label === e.data.label);
                        });

                        return {
                            nodes: [...prev.nodes, ...filteredNewNodes],
                            edges: [...prev.edges, ...filteredNewEdges]
                        };
                    });
                } else {
                    setWarningMsg(result.message || "No infrastructure found.");
                }
            } else {
                const err = await res.json();
                setErrorMsg(err.detail || 'Mapping failed');
            }
        } catch (e) {
            setErrorMsg('Mapping network error');
        } finally {
            setMapping(false);
        }
    };

    const handleDeleteNode = async () => {
        if (!confirm(`Permanently remove "${data.label || data.id}"?`)) return;
        setDeleting(true);
        try {
            const res = await fetch('http://localhost:8000/api/delete-node', {
                method: 'DELETE',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ node_id: data.id })
            });
            if (res.ok) {
                setGraphData((prev: any) => ({
                    nodes: prev.nodes.filter((n: any) => n.data.id !== data.id),
                    edges: prev.edges.filter((e: any) => e.data.source !== data.id && e.data.target !== data.id)
                }));
                onRefresh();
            }
        } catch (e) { console.error(e); } finally { setDeleting(false); }
    };

    const handleFindExploits = (p: any) => {
        const query = p.banner && p.banner !== "No response" ? p.banner : `${p.service} port ${p.port}`;
        const url = `https://www.google.com/search?q=exploit+vulnerability+"${encodeURIComponent(query)}"`;
        window.open(url, '_blank');
    };

    const handleHackOS = (osName: string, version: string) => {
        const query = `exploit vulnerability "${osName} ${version}"`;
        const url = `https://www.google.com/search?q=${encodeURIComponent(query)}`;
        window.open(url, '_blank');
    };

    const handleScanCTLogs = async () => {
        if (!isDomain) return;
        setScanningCT(true);
        setErrorMsg(null);
        try {
            const res = await fetch('http://localhost:8000/api/recon/subdomains', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: data.id })
            });
            if (res.ok) {
                const result = await res.json();
                setReconSubdomains(result.subdomains);
            } else {
                setErrorMsg('CT Log scan failed');
            }
        } catch (e) {
            setErrorMsg('CT Log network error');
        } finally {
            setScanningCT(false);
        }
    };

    return (
        <div className="w-80 bg-slate-900 border-l border-slate-700 flex flex-col h-full shadow-2xl z-20 font-sans border-t-[3px] border-t-teal-600/50">

            {/* HEADER */}
            <div className="p-4 border-b border-slate-700 bg-slate-800/10 backdrop-blur-sm">
                <div className="flex justify-between items-start mb-2">
                    <h2 className="text-[10px] uppercase text-slate-500 font-bold tracking-widest flex items-center gap-1.5">
                        <Shield className="w-3 h-3 text-teal-400" /> Entity Intel
                    </h2>
                    <div className="flex gap-1">
                        <div className="w-1.5 h-1.5 rounded-full bg-green-500 animate-pulse"></div>
                    </div>
                </div>
                <div className="text-xl font-mono text-slate-100 break-all leading-tight font-black tracking-tight drop-shadow-sm">
                    {data.label || data.id}
                </div>
                <div className="mt-4 flex items-center gap-2">
                    <span className={`px-2.5 py-0.5 rounded-full text-[9px] font-black uppercase tracking-tighter border
                ${isThreat ? 'bg-red-500/10 text-red-500 border-red-500/20' :
                            isIP ? 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20' :
                                isDomain ? 'bg-amber-500/10 text-amber-500 border-amber-500/20' :
                                    'bg-slate-700 text-slate-300 border-slate-600'}`}>
                        {data.type || 'Object'}
                    </span>
                    {data.last_scanned && (
                        <span className="text-[9px] text-slate-500 font-mono italic">Scanned {new Date(data.last_scanned).toLocaleTimeString()}</span>
                    )}
                </div>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-6 scrollbar-thin scrollbar-thumb-slate-800">

                {/* DOMAIN SECTION */}
                {isDomain && (
                    <section className="space-y-4">
                        <div className="space-y-3">
                            <h3 className="text-[10px] uppercase text-slate-400 font-black tracking-widest flex items-center gap-2">
                                <Globe className="w-3 h-3 text-amber-500" /> Identity Matrix
                            </h3>
                            <div className="bg-slate-950/40 rounded-xl p-4 text-[11px] space-y-4 border border-slate-800/60 shadow-inner">
                                <div className="flex flex-col gap-1.5">
                                    <span className="text-slate-500 font-bold uppercase text-[9px]">Registrar Entity</span>
                                    <div className="flex items-center gap-2 text-slate-200 truncate">
                                        <Building2 className="w-3.5 h-3.5 text-slate-600" />
                                        <span className="font-mono font-bold">{data.registrar || 'Redacted / Private'}</span>
                                    </div>
                                </div>
                            </div>
                        </div>

                        <div className="space-y-3">
                            <h3 className="text-[10px] uppercase text-slate-400 font-black tracking-widest flex items-center gap-2">
                                <Zap className="w-3 h-3 text-yellow-500" /> Digital Recon
                            </h3>

                            <div className="flex flex-col gap-2">
                                <button
                                    onClick={handleInvestigate}
                                    disabled={loading || discovering || mapping || deleting}
                                    className="group relative flex items-center justify-center gap-2 bg-teal-600/10 hover:bg-teal-600 hover:text-white text-teal-400 text-[10px] py-2.5 rounded-lg border border-teal-500/20 transition-all font-black uppercase tracking-widest"
                                >
                                    {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Activity className="w-3.5 h-3.5" />}
                                    Resolve Intel
                                </button>

                                <div className="grid grid-cols-2 gap-2">
                                    <button
                                        onClick={handleDiscoverSubdomains}
                                        disabled={discovering || loading || mapping || deleting}
                                        className="flex items-center justify-center gap-2 bg-amber-500/10 hover:bg-amber-500 hover:text-white text-amber-500 text-[9px] py-2.5 rounded-lg border border-amber-500/20 transition-all font-black uppercase"
                                    >
                                        {discovering ? <Loader2 className="w-3 h-3 animate-spin" /> : <Share2 className="w-3 h-3" />}
                                        Enumerate
                                    </button>

                                    <button
                                        onClick={handleMapInfrastructure}
                                        disabled={mapping || loading || discovering || deleting}
                                        className="flex items-center justify-center gap-2 bg-indigo-600/10 hover:bg-indigo-600 hover:text-white text-indigo-400 text-[9px] py-2.5 rounded-lg border border-indigo-500/20 transition-all font-black uppercase shadow-sm"
                                    >
                                        {mapping ? <Loader2 className="w-3 h-3 animate-spin" /> : <MapIcon className="w-3 h-3" />}
                                        Map Infra
                                    </button>
                                </div>
                            </div>
                        </div>

                        {/* RECON TRANSFORMS */}
                        <div className="space-y-3 pt-2">
                            <h3 className="text-[10px] uppercase text-slate-400 font-black tracking-widest flex items-center gap-2">
                                <Search className="w-3 h-3 text-cyan-500" /> Recon Transforms
                            </h3>
                            <button
                                onClick={handleScanCTLogs}
                                disabled={scanningCT || loading || discovering || mapping || deleting}
                                className="w-full flex items-center justify-center gap-2 bg-slate-800/20 hover:bg-slate-700/50 text-slate-400 hover:text-slate-100 text-[10px] py-2.5 rounded-lg border border-slate-700 transition-all font-black uppercase tracking-wider shadow-sm"
                            >
                                {scanningCT ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
                                Scan CT Logs (crt.sh)
                            </button>

                            {reconSubdomains.length > 0 && (
                                <div className="mt-3 space-y-3 border-t border-slate-800/40 pt-3">
                                    <div className="flex items-center justify-between">
                                        <span className="text-[9px] font-black text-slate-500 uppercase flex items-center gap-1.5">
                                            Found Subdomains
                                        </span>
                                        <span className="px-1.5 py-0.5 bg-teal-500/10 text-teal-400 text-[9px] font-black rounded border border-teal-500/20 shadow-[0_0_10px_rgba(20,184,166,0.1)]">
                                            {reconSubdomains.length} Results
                                        </span>
                                    </div>
                                    <div className="bg-black/40 rounded-xl p-2.5 max-h-48 overflow-y-auto scrollbar-thin scrollbar-thumb-slate-800 flex flex-wrap gap-1.5 shadow-inner border border-slate-800/50">
                                        {reconSubdomains.map(sub => (
                                            <div key={sub} className="group relative flex items-center gap-2 px-2 py-1 bg-slate-900 border border-slate-800 hover:border-teal-500/40 rounded-lg text-[10px] text-slate-300 hover:text-white transition-all">
                                                <span className="font-mono truncate max-w-[160px]">{sub}</span>
                                                <button
                                                    onClick={() => console.log('Add to graph selected:', sub)}
                                                    className="opacity-0 group-hover:opacity-100 p-0.5 hover:bg-teal-500/20 rounded text-teal-400 transition-all"
                                                    title="Add to graph"
                                                >
                                                    <Rocket className="w-3 h-3" />
                                                </button>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            )}
                        </div>
                    </section>
                )}

                {/* IP SECTION & PORT SCANNER */}
                {isIP && (
                    <section className="space-y-6">
                        <div className="space-y-3">
                            <h3 className="text-[10px] uppercase text-slate-400 font-black tracking-widest flex items-center gap-2">
                                <MapPin className="w-3 h-3 text-cyan-400" /> Geo Location
                            </h3>
                            <div className="bg-slate-950/40 rounded-xl p-4 border border-slate-800/60 flex justify-between items-center group">
                                <span className="text-slate-500 font-bold uppercase text-[9px]">Territory</span>
                                <div className="flex items-center gap-2">
                                    <span className="text-slate-100 font-mono font-bold text-xs">{data.country || 'International'}</span>
                                </div>
                            </div>
                        </div>

                        <div className="space-y-4">
                            <h3 className="text-[10px] uppercase text-slate-400 font-black tracking-widest flex items-center gap-2">
                                <Search className="w-3 h-3 text-teal-400" /> Service Matrix
                            </h3>

                            <button
                                onClick={handlePortScan}
                                disabled={scanning || deleting}
                                className="w-full flex items-center justify-center gap-2 bg-teal-600 hover:bg-teal-500 disabled:bg-slate-800 text-white text-[10px] py-3 rounded-lg border border-teal-400/30 transition-all font-black uppercase tracking-widest shadow-lg shadow-teal-950/20 ring-1 ring-teal-500/20 active:scale-95"
                            >
                                {scanning ? <Loader2 className="w-4 h-4 animate-spin text-white" /> : <ShieldAlert className="w-4 h-4" />}
                                {scanning ? 'Auditing Ports...' : '🛡️ Scan Open Ports'}
                            </button>

                            <div className="bg-black/30 rounded-xl p-2 border border-slate-800/50 min-h-[100px] shadow-inner space-y-2">
                                {scanResults.length > 0 ? (
                                    <div className="grid grid-cols-1 gap-1.5">
                                        {scanResults.map((p: any) => {
                                            console.log('DEBUG Port Data:', p);
                                            return (
                                                <div
                                                    key={p.port}
                                                    onMouseEnter={() => setHoveredPort(p.port)}
                                                    onMouseLeave={() => setHoveredPort(null)}
                                                    className="flex flex-col gap-1.5 p-2.5 bg-slate-900/60 border border-slate-800/80 hover:border-teal-500/40 rounded-xl transition-all group overflow-hidden"
                                                >
                                                    <div className="flex items-center justify-between">
                                                        <div className="flex items-center gap-2">
                                                            <div className="w-2 h-2 rounded-full bg-green-500 shadow-[0_0_8px_rgba(34,197,94,0.4)]"></div>
                                                            <span className="text-slate-100 text-[11px] font-black font-mono tracking-tighter">{p.port}</span>
                                                            <span className="text-teal-500 text-[9px] font-black uppercase bg-teal-500/5 px-1.5 py-0.5 rounded border border-teal-500/10">{p.service}</span>
                                                        </div>
                                                        <div className="flex items-center gap-2 opacity-40 group-hover:opacity-100 transition-opacity">
                                                            <button
                                                                onClick={(e) => { e.stopPropagation(); handleFindExploits(p); }}
                                                                title="Find Exploits"
                                                                className="p-1 px-1.5 hover:bg-red-500/20 rounded-md text-slate-500 hover:text-red-400 transition-all flex items-center gap-1 text-[8px] font-bold"
                                                            >
                                                                <Bug className="w-3 h-3" />
                                                            </button>
                                                            <ExternalLink className="w-3 h-3 text-slate-700 group-hover:text-teal-500 transition-colors" />
                                                        </div>
                                                    </div>

                                                    {/* OS FINGERPRINT CARD */}
                                                    {p.os_info && (
                                                        <div className={`mt-2 p-3 rounded-lg border flex flex-col gap-2 relative overflow-hidden group/os transition-all
                                            ${p.os_info.icon === 'ubuntu' ? 'bg-orange-500/5 border-orange-500/20' :
                                                                p.os_info.icon === 'debian' ? 'bg-rose-500/5 border-rose-500/20' :
                                                                    'bg-indigo-500/5 border-indigo-500/20'}`}>

                                                            <div className="flex items-center justify-between">
                                                                <div className="flex items-center gap-2">
                                                                    <span className="text-lg">
                                                                        {p.os_info.icon === 'ubuntu' ? '🟠' : p.os_info.icon === 'debian' ? '🌀' : p.os_info.icon === 'freebsd' ? '😈' : '🛠️'}
                                                                    </span>
                                                                    <div className="flex flex-col">
                                                                        <span className="text-[8px] font-black uppercase tracking-widest text-slate-500">OS Intelligence</span>
                                                                        <span className="text-[10px] text-slate-200 font-bold leading-tight">{p.os_info.full_name}</span>
                                                                    </div>
                                                                </div>
                                                            </div>

                                                            <div className="flex gap-2 mt-1">
                                                                <button
                                                                    onClick={() => window.open(`https://www.exploit-db.com/search?q=${encodeURIComponent(p.os_info.full_name)}`, '_blank')}
                                                                    title="Search for exploit scripts"
                                                                    className="flex-1 flex items-center justify-center gap-1 py-1.5 border border-red-500/30 hover:bg-red-500/20 text-red-400 hover:text-red-300 text-[10px] font-black uppercase tracking-tighter rounded-md transition-all shadow-sm"
                                                                >
                                                                    <Bug className="w-3 h-3" /> Exploit-DB
                                                                </button>
                                                                <button
                                                                    onClick={() => window.open(`https://www.google.com/search?q=site:cvedetails.com "${encodeURIComponent(p.os_info.full_name)}" vulnerabilities`, '_blank')}
                                                                    title="View known vulnerabilities & CVSS scores"
                                                                    className="flex-1 flex items-center justify-center gap-1 py-1.5 border border-indigo-500/30 hover:bg-indigo-500/20 text-indigo-400 hover:text-indigo-300 text-[10px] font-black uppercase tracking-tighter rounded-md transition-all shadow-sm"
                                                                >
                                                                    <ShieldAlert className="w-3 h-3" /> CVE Details
                                                                </button>
                                                            </div>

                                                            {/* Subtle background decoration */}
                                                            <Monitor className={`absolute -bottom-2 -right-2 w-12 h-12 opacity-5 rotate-12 transition-transform group-hover/os:scale-110
                                                ${p.os_info.icon === 'ubuntu' ? 'text-orange-500' : 'text-indigo-500'}`} />
                                                        </div>
                                                    )}

                                                    {/* WEB TECH STACK CARD */}
                                                    {p.tech_stack && p.tech_stack.length > 0 && (
                                                        <div className="mt-2 p-3 bg-cyan-500/5 border border-cyan-500/20 rounded-lg flex flex-col gap-2 relative overflow-hidden group/tech transition-all">
                                                            <div className="flex items-center gap-2">
                                                                <div className="p-1 bg-cyan-500/10 rounded">
                                                                    <Rocket className="w-3 h-3 text-cyan-400" />
                                                                </div>
                                                                <span className="text-[8px] font-black uppercase tracking-widest text-slate-500">Tech Stack</span>
                                                            </div>
                                                            <div className="flex flex-wrap gap-1">
                                                                {p.tech_stack.map((tech: string) => (
                                                                    <span key={tech} className="px-2 py-0.5 bg-cyan-500/10 text-cyan-300 text-[9px] font-bold rounded-full border border-cyan-500/20 shadow-[0_0_10px_rgba(6,182,212,0.1)]">
                                                                        {tech}
                                                                    </span>
                                                                ))}
                                                            </div>
                                                            <Cpu className="absolute -bottom-1 -right-1 w-8 h-8 opacity-5 -rotate-12 group-hover/tech:scale-110 transition-transform text-cyan-500" />
                                                        </div>
                                                    )}

                                                    {/* SSL CERTIFICATE CARD */}
                                                    {p.ssl_info && (
                                                        <div className="mt-2 p-3 bg-purple-500/5 border border-purple-500/20 rounded-lg flex flex-col gap-2 relative overflow-hidden group/ssl transition-all">
                                                            <div className="flex justify-between items-start mb-1">
                                                                <div className="flex items-center gap-2">
                                                                    <div className="p-1 bg-purple-500/10 rounded">
                                                                        <Shield className="w-3 h-3 text-purple-400" />
                                                                    </div>
                                                                    <div className="flex flex-col">
                                                                        <span className="text-[8px] font-black uppercase tracking-widest text-slate-500">Secured via SSL</span>
                                                                        <span className="text-[10px] text-slate-100 font-black">{p.ssl_info.issuer}</span>
                                                                    </div>
                                                                </div>
                                                                <span className={`px-1.5 py-0.5 rounded text-[8px] font-black uppercase ${p.ssl_info.status === 'Valid' ? 'bg-green-500/10 text-green-500 border border-green-500/20' : 'bg-red-500/10 text-red-500 border border-red-500/20'}`}>
                                                                    {p.ssl_info.status}
                                                                </span>
                                                            </div>

                                                            <div className="bg-black/20 rounded-md p-2 space-y-1 text-[9px] font-mono">
                                                                <div className="flex justify-between">
                                                                    <span className="text-slate-500">Subject:</span>
                                                                    <span className="text-slate-300 truncate max-w-[140px]">{p.ssl_info.subject}</span>
                                                                </div>
                                                                <div className="flex justify-between border-t border-slate-800/50 pt-1 mt-1">
                                                                    <span className="text-slate-500">Expires:</span>
                                                                    <span className={`font-bold ${p.ssl_info.days_remaining < 30 ? 'text-amber-400' : 'text-slate-400'}`}>
                                                                        {p.ssl_info.days_remaining} Days Left
                                                                    </span>
                                                                </div>
                                                            </div>

                                                            {p.ssl_info.sans && p.ssl_info.sans.length > 0 && (
                                                                <div className="space-y-1.5 mt-1">
                                                                    <span className="text-[8px] font-black uppercase text-slate-500 tracking-widest">Linked Entities (SANs)</span>
                                                                    <div className="flex flex-wrap gap-1">
                                                                        {p.ssl_info.sans.slice(0, 8).map((san: string) => (
                                                                            <span key={san} className="px-1.5 py-0.5 bg-purple-500/10 text-purple-400 text-[8px] font-bold rounded border border-purple-500/20 truncate max-w-[100px]">
                                                                                {san}
                                                                            </span>
                                                                        ))}
                                                                        {p.ssl_info.sans.length > 8 && (
                                                                            <span className="text-[8px] text-slate-600 font-bold">+{p.ssl_info.sans.length - 8} MORE</span>
                                                                        )}
                                                                    </div>
                                                                </div>
                                                            )}
                                                            <Monitor className="absolute -bottom-2 -right-2 w-10 h-10 opacity-5 -rotate-12 group-hover/ssl:scale-110 transition-transform text-purple-500" />
                                                        </div>
                                                    )}

                                                    {p.banner && p.banner !== "No response" && (
                                                        <div className="flex items-start gap-2 pl-2 border-l-2 border-slate-800/60 mt-1 py-1.5 bg-black/20 rounded-r">
                                                            <Cpu className="w-2.5 h-2.5 text-slate-600 mt-0.5" />
                                                            <span className="text-[9px] text-slate-400 font-mono break-all leading-relaxed italic pr-2">
                                                                {p.banner}
                                                            </span>
                                                        </div>
                                                    )}
                                                </div>
                                            )
                                        })}
                                    </div>
                                ) : (
                                    <div className="flex flex-col items-center justify-center py-10 opacity-20 select-none grayscale">
                                        <Shield className="w-10 h-10 mb-2" />
                                        <div className="text-[10px] text-slate-500 font-mono uppercase font-bold tracking-[0.3em]">No Target Data</div>
                                    </div>
                                )}
                            </div>
                        </div>
                    </section>
                )}

                {/* Metadata */}
                <section className="space-y-2">
                    <h3 className="text-[10px] uppercase text-slate-500 font-black tracking-widest flex items-center gap-2 opacity-50">
                        <Info className="w-3 h-3" /> Raw Metadata
                    </h3>
                    <div className="p-3 bg-black/40 rounded-xl border border-slate-800/40 text-[9px] font-mono text-slate-500 max-h-40 overflow-y-auto scrollbar-none shadow-inner group">
                        <pre className="group-hover:text-slate-400 transition-colors">{JSON.stringify(data, null, 2)}</pre>
                    </div>
                </section>

                {/* DELETE ACTION */}
                <section className="pt-6">
                    <button
                        onClick={handleDeleteNode}
                        disabled={deleting || loading || scanning || discovering || mapping}
                        className="w-full flex items-center justify-center gap-2 bg-slate-900 border border-red-900/10 hover:border-red-600/50 hover:bg-red-950/20 text-red-500/40 hover:text-red-500 text-[10px] py-4 rounded-xl transition-all font-black uppercase tracking-[0.2em] group shadow-inner"
                    >
                        {deleting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Trash2 className="w-3.5 h-3.5 group-hover:rotate-12 transition-transform" />}
                        {deleting ? 'Discarding...' : 'Purge Entity'}
                    </button>
                </section>

            </div>

            {/* ALERTS */}
            <div className="absolute bottom-4 left-4 right-4 pointer-events-none flex flex-col gap-2 z-50">
                {warningMsg && (
                    <div className="p-3 bg-amber-950/95 backdrop-blur-md border border-amber-500/30 rounded-xl flex items-start gap-3 text-[10px] text-amber-200 shadow-2xl animate-in fade-in slide-in-from-bottom-2 duration-300 pointer-events-auto">
                        <HelpCircle className="w-4 h-4 mt-0.5 flex-shrink-0 text-amber-400 drop-shadow-[0_0_8px_rgba(245,158,11,0.5)]" />
                        <div className="flex flex-col gap-0.5">
                            <span className="font-bold uppercase tracking-tight text-amber-100">Warning Advisory</span>
                            <span className="opacity-80 leading-relaxed font-mono">{warningMsg}</span>
                        </div>
                    </div>
                )}

                {errorMsg && (
                    <div className="p-3 bg-red-950/95 backdrop-blur-md border border-red-500/30 rounded-xl flex items-start gap-3 text-[10px] text-red-100 shadow-2xl animate-in fade-in slide-in-from-bottom-2 duration-300 pointer-events-auto">
                        <AlertCircle className="w-4 h-4 mt-0.5 flex-shrink-0 text-red-400 drop-shadow-[0_0_8px_rgba(239,68,68,0.5)]" />
                        <div className="flex flex-col gap-0.5">
                            <span className="font-bold uppercase tracking-tight text-red-50">System Violation</span>
                            <span className="opacity-80 font-mono italic">{errorMsg}</span>
                        </div>
                    </div>
                )}
            </div>

        </div>
    );
}
