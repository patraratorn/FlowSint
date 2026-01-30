from pydantic import BaseModel
from typing import List, Optional

class GraphNode(BaseModel):
    id: str
    label: str
    type: str

class GraphEdge(BaseModel):
    source: str
    target: str
    label: str

class GraphData(BaseModel):
    nodes: List[GraphNode]
    edges: List[GraphEdge]

class CreateNodeRequest(BaseModel):
    label: str
    type: str

class InvestigateRequest(BaseModel):
    domain: str

class ScanRequest(BaseModel):
    ip: str
    ports: Optional[List[int]] = None

class DeleteNodeRequest(BaseModel):
    node_id: str

class DeleteNodesRequest(BaseModel):
    node_ids: List[str]
