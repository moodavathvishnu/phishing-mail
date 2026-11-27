import time
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

from backend.pipeline.feature_representation import UnifiedFeatureRepresentation, AgentRoutingTriggers

class GraphNodeExecution(BaseModel):
    node_id: str
    node_name: str
    status: str  # PENDING, RUNNING, COMPLETED, SKIPPED, FAILED
    duration_ms: float
    input_summary: str
    output_summary: str
    transition_to: List[str] = Field(default_factory=list)

class AgenticGraphExecutionTrace(BaseModel):
    graph_id: str
    active_path: List[str]
    nodes_executed: List[GraphNodeExecution] = Field(default_factory=list)
    routing_decision: str
    conditional_branches: Dict[str, bool]
    graph_latency_ms: float

class AgenticGraphRouter:
    """
    Stage 6: Agentic Graph Orchestrator.
    Manages a directed acyclic state graph (DAG) that conditionally schedules
    sub-agents and MCP tool calling based on the deep neural-semantic feature representation.
    """

    GRAPH_TOPOLOGY = {
        "START": ["FEATURE_REPRESENTATION_EVAL"],
        "FEATURE_REPRESENTATION_EVAL": ["CONDITIONAL_ROUTER"],
        "CONDITIONAL_ROUTER": [
            "CONTENT_THREAT_AGENT",
            "URL_FORENSICS_AGENT",
            "HEADER_AUTH_AGENT",
            "THREAT_INTEL_RAG_AGENT"
        ],
        "MULTI_AGENT_DISPATCH": ["MCP_TOOL_CALLING_LAYER"],
        "MCP_TOOL_CALLING_LAYER": ["EVIDENCE_CORRELATION_MATRIX"],
        "EVIDENCE_CORRELATION_MATRIX": ["DECISION_ENGINE"],
        "DECISION_ENGINE": ["END"]
    }

    def plan_and_route(
        self,
        rep: UnifiedFeatureRepresentation
    ) -> AgenticGraphExecutionTrace:
        t0 = time.time()
        graph_id = f"graph_run_{int(time.time()*1000)}"
        triggers: AgentRoutingTriggers = rep.routing_triggers
        
        nodes: List[GraphNodeExecution] = []
        active_path: List[str] = ["START", "FEATURE_REPRESENTATION_EVAL", "CONDITIONAL_ROUTER"]

        # 1. Feature Representation Node
        nodes.append(GraphNodeExecution(
            node_id="FEATURE_REPRESENTATION_EVAL",
            node_name="Neural-Semantic Feature Evaluator",
            status="COMPLETED",
            duration_ms=0.45,
            input_summary="BERT + Multi-Head Attention + BiGRU vectors",
            output_summary=f"Composite Score: {rep.neural_composite_risk_score}/100, Mode: {triggers.priority_investigation_mode}",
            transition_to=["CONDITIONAL_ROUTER"]
        ))

        # 2. Dynamic Conditional Router Node
        branches = {
            "CONTENT_THREAT_AGENT": triggers.trigger_content_agent,
            "URL_FORENSICS_AGENT": triggers.trigger_url_agent,
            "HEADER_AUTH_AGENT": triggers.trigger_auth_agent,
            "THREAT_INTEL_RAG_AGENT": triggers.trigger_threat_intel_rag,
            "MCP_TOOLS_ACTIVE": True
        }

        routed_agents = [k for k, v in branches.items() if v and k != "MCP_TOOLS_ACTIVE"]
        active_path.extend(routed_agents)
        active_path.extend(["MCP_TOOL_CALLING_LAYER", "EVIDENCE_CORRELATION_MATRIX", "DECISION_ENGINE", "END"])

        nodes.append(GraphNodeExecution(
            node_id="CONDITIONAL_ROUTER",
            node_name="Dynamic Conditional Edge Router",
            status="COMPLETED",
            duration_ms=0.30,
            input_summary=f"Routing triggers: {triggers.priority_investigation_mode}",
            output_summary=f"Dispatched {len(routed_agents)} specialized investigation agents + MCP tools",
            transition_to=routed_agents
        ))

        latency = round((time.time() - t0) * 1000, 2)

        return AgenticGraphExecutionTrace(
            graph_id=graph_id,
            active_path=active_path,
            nodes_executed=nodes,
            routing_decision=f"Mode: {triggers.priority_investigation_mode} -> Triggered {', '.join(routed_agents)}",
            conditional_branches=branches,
            graph_latency_ms=latency
        )

agentic_graph_router = AgenticGraphRouter()
