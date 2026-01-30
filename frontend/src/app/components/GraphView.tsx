'use client';

import React, { useEffect, useState, useRef } from 'react';
import cytoscape from 'cytoscape';
import dynamic from 'next/dynamic';

const CytoscapeComponent = dynamic(() => import('react-cytoscapejs'), {
    ssr: false,
    loading: () => <div className="w-full h-full bg-slate-950 flex items-center justify-center text-slate-500 font-mono text-xs">INITIALIZING GRAPH ENGINE...</div>
});

const GRAPH_STYLES: any[] = [
    {
        selector: 'node',
        style: {
            'background-color': 'data(color)',
            'label': 'data(label)',
            'color': '#cbd5e1',
            'font-size': '10px',
            'text-valign': 'bottom',
            'text-halign': 'center',
            'text-margin-y': 4,
            'width': 18,
            'height': 18,
            'text-outline-color': '#0f172a',
            'text-outline-width': 2,
        }
    },
    {
        selector: 'node[type="threat_actor"]',
        style: { 'width': 40, 'height': 40, 'font-size': '12px', 'font-weight': 'bold', 'border-width': 2, 'border-color': '#fff' }
    },
    {
        selector: 'node[type="ip"]',
        style: { 'shape': 'square' }
    },
    {
        selector: 'edge',
        style: {
            'width': 1,
            'line-color': '#334155',
            'target-arrow-color': '#334155',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            'label': 'data(label)',
            'font-size': '8px',
            'color': '#475569',
            'text-rotation': 'autorotate'
        }
    },
    {
        selector: ':selected',
        style: {
            'border-width': 2,
            'border-color': '#22d3ee',
            'line-color': '#22d3ee',
            'background-color': '#22d3ee'
        }
    }
];

const LAYOUT_CONFIG = {
    name: 'cose',
    animate: true,
    idealEdgeLength: 80,
    nodeOverlap: 20,
    refresh: 20,
    fit: true,
    padding: 30,
    randomize: false,
    componentSpacing: 60,
    nodeRepulsion: 400000,
    edgeElasticity: 100,
    nestingFactor: 5,
};

export default function GraphView({ elements, onNodeClick, onSelectionChange }: { elements: any[], onNodeClick: (data: any) => void, onSelectionChange: (ids: string[]) => void }) {
    const [isClient, setIsClient] = useState(false);
    const cyRef = useRef<cytoscape.Core | null>(null);

    useEffect(() => {
        setIsClient(true);
    }, []);

    if (!isClient) return <div className="w-full h-full bg-slate-950" />;

    return (
        <div className="w-full h-full bg-slate-950 relative">
            <CytoscapeComponent
                elements={elements}
                style={{ width: '100%', height: '100%' }}
                stylesheet={GRAPH_STYLES}
                boxSelectionEnabled={true}
                cy={(cy) => {
                    if (cyRef.current !== cy) {
                        cyRef.current = cy;

                        cy.on('tap', 'node', (event) => {
                            onNodeClick(event.target.data());
                        });

                        cy.on('select unselect', 'node', () => {
                            const selectedNodes = cy.nodes(':selected').map(n => n.data().id);
                            onSelectionChange(selectedNodes);
                        });

                        // Clear selection when clicking background
                        cy.on('tap', (event) => {
                            if (event.target === cy) {
                                onSelectionChange([]);
                                onNodeClick(null);
                            }
                        });
                    }
                }}
                layout={LAYOUT_CONFIG}
                minZoom={0.2}
                maxZoom={3}
            />
        </div>
    );
}
