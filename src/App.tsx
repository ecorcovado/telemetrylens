import { useState, useCallback, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { 
  ReactFlow, Background, Controls, 
  applyNodeChanges, applyEdgeChanges,
  NodeChange, EdgeChange, Edge, Node,
  Handle, Position
} from "@xyflow/react";
import { Terminal, FileText, Globe, Database, Layers } from "lucide-react";
import dagre from "dagre";
import "@xyflow/react/dist/style.css";
import "./App.css";

const dagreGraph = new dagre.graphlib.Graph();
dagreGraph.setDefaultEdgeLabel(() => ({}));

const getLayoutedElements = (nodes: Node[], edges: Edge[], direction = 'TB') => {
  const isHorizontal = direction === 'LR';
  dagreGraph.setGraph({ rankdir: direction });

  nodes.forEach((node) => {
    dagreGraph.setNode(node.id, { width: 300, height: 60 });
  });

  edges.forEach((edge) => {
    dagreGraph.setEdge(edge.source, edge.target);
  });

  dagre.layout(dagreGraph);

  nodes.forEach((node) => {
    const nodeWithPosition = dagreGraph.node(node.id);
    node.targetPosition = isHorizontal ? Position.Left : Position.Top;
    node.sourcePosition = isHorizontal ? Position.Right : Position.Bottom;

    node.position = {
      x: nodeWithPosition.x - 300 / 2,
      y: nodeWithPosition.y - 60 / 2,
    };
    return node;
  });

  return { nodes, edges };
};

const AnomalyWrapper = ({ is_anomaly, children }: { is_anomaly: boolean, children: React.ReactNode }) => {
  if (!is_anomaly) return <>{children}</>;
  return (
    <div className="relative">
      <div className="absolute -inset-1 bg-amber-500 rounded-lg blur opacity-75 animate-pulse"></div>
      <div className="absolute -top-3 -left-2 bg-amber-500 text-black text-[10px] font-bold px-2 py-0.5 rounded-sm shadow-md z-10">
        ⚠️ ANOMALY
      </div>
      <div className="relative z-0">
        {children}
      </div>
    </div>
  );
};

// Custom Nodes
const ProcessNode = ({ data }: any) => {
  const isSuspicious = data.threat_score > 0;
  const bgClass = isSuspicious ? "bg-red-950" : "bg-blue-950";
  const borderClass = isSuspicious ? "border-red-500" : "border-blue-500";
  const textClass = isSuspicious ? "text-red-100" : "text-blue-100";
  const iconClass = isSuspicious ? "text-red-400" : "text-blue-300";
  const handleClass = isSuspicious ? "!bg-red-500" : "!bg-blue-400";
  
  return (
    <AnomalyWrapper is_anomaly={data.is_anomaly}>
      <div className={`px-4 py-3 shadow-lg rounded-lg ${bgClass} border-2 ${borderClass} flex flex-col justify-center gap-1 w-72 h-16 relative`}>
        <Handle type="target" position={Position.Top} className={`!w-3 !h-3 ${handleClass}`} />
        <div className="flex items-center gap-3">
          <Terminal className={`${iconClass} w-6 h-6 shrink-0`} />
          <div className="overflow-hidden flex-1">
            <div className={`text-sm font-bold ${textClass} truncate`}>{data.label}</div>
          </div>
        </div>
        {isSuspicious && (
          <div className="absolute -top-3 -right-2 bg-red-600 text-white text-[10px] font-bold px-2 py-0.5 rounded-full border border-red-400 shadow-md">
            🔥 {data.threat_score}
          </div>
        )}
        <Handle type="source" position={Position.Bottom} className={`!w-3 !h-3 ${handleClass}`} />
      </div>
    </AnomalyWrapper>
  );
};

const FileNode = ({ data }: any) => (
  <AnomalyWrapper is_anomaly={data.is_anomaly}>
    <div className="px-4 py-3 shadow-lg rounded-lg bg-green-950 border-2 border-green-500 flex items-center gap-3 w-72 h-16">
      <Handle type="target" position={Position.Top} className="!w-3 !h-3 !bg-green-400" />
      <FileText className="text-green-300 w-6 h-6 shrink-0" />
      <div className="overflow-hidden">
        <div className="text-sm font-bold text-green-100 truncate">{data.label}</div>
      </div>
      <Handle type="source" position={Position.Bottom} className="!w-3 !h-3 !bg-green-400" />
    </div>
  </AnomalyWrapper>
);

const NetworkNode = ({ data }: any) => (
  <AnomalyWrapper is_anomaly={data.is_anomaly}>
    <div className="px-4 py-3 shadow-lg rounded-lg bg-purple-950 border-2 border-purple-500 flex items-center gap-3 w-72 h-16">
      <Handle type="target" position={Position.Top} className="!w-3 !h-3 !bg-purple-400" />
      <Globe className="text-purple-300 w-6 h-6 shrink-0" />
      <div className="overflow-hidden">
        <div className="text-sm font-bold text-purple-100 truncate">{data.label}</div>
      </div>
      <Handle type="source" position={Position.Bottom} className="!w-3 !h-3 !bg-purple-400" />
    </div>
  </AnomalyWrapper>
);

const RegistryNode = ({ data }: any) => (
  <AnomalyWrapper is_anomaly={data.is_anomaly}>
    <div className="px-4 py-3 shadow-lg rounded-lg bg-amber-950 border-2 border-amber-500 flex items-center gap-3 w-72 h-16">
      <Handle type="target" position={Position.Top} className="!w-3 !h-3 !bg-amber-400" />
      <Database className="text-amber-300 w-6 h-6 shrink-0" />
      <div className="overflow-hidden">
        <div className="text-sm font-bold text-amber-100 truncate">{data.label}</div>
      </div>
      <Handle type="source" position={Position.Bottom} className="!w-3 !h-3 !bg-amber-400" />
    </div>
  </AnomalyWrapper>
);

const GroupNode = ({ data }: any) => (
  <AnomalyWrapper is_anomaly={data.is_anomaly}>
    <div className="px-4 py-3 shadow-lg rounded-lg bg-neutral-900 border-2 border-neutral-600 flex items-center gap-3 w-72 h-16">
      <Handle type="target" position={Position.Top} className="!w-3 !h-3 !bg-neutral-500" />
      <Layers className="text-neutral-400 w-6 h-6 shrink-0" />
      <div className="overflow-hidden">
        <div className="text-sm font-bold text-neutral-200 truncate">{data.label}</div>
      </div>
      <Handle type="source" position={Position.Bottom} className="!w-3 !h-3 !bg-neutral-500" />
    </div>
  </AnomalyWrapper>
);

const nodeTypes = {
  Process: ProcessNode,
  File: FileNode,
  Network: NetworkNode,
  Registry: RegistryNode,
  Group: GroupNode,
};

const PROCESS_GLOSSARY: Record<string, string> = {
  "ping.exe": "A standard network diagnostic tool used to test the reachability of a host on an IP network.",
  "mmc.exe": "Microsoft Management Console. Provides a framework for system management tools. Can be abused to bypass execution controls.",
  "cmd.exe": "Windows Command Prompt. Often leveraged by attackers for direct execution and living-off-the-land techniques.",
  "powershell.exe": "A powerful task automation framework. Heavily targeted by attackers to execute scripts dynamically in memory.",
  "svchost.exe": "A generic host process for services that run from DLLs. Attackers often inject malicious code into it to hide in plain sight.",
  "explorer.exe": "The Windows graphical shell. Manages the desktop, taskbar, and file management.",
  "lsass.exe": "Local Security Authority Subsystem Service. High value target for credential dumping (e.g. Mimikatz).",
  "conhost.exe": "Console Window Host. Runs alongside command-line applications to provide the actual window frame.",
  "rundll32.exe": "Executes code inside a DLL file. Frequently abused by malware to execute malicious payloads masked as normal DLLs."
};

const getEdgeStyle = (relType: string) => {
  switch (relType) {
    case 'Spawned': return { stroke: '#3b82f6', labelBgFill: '#1e3a8a', labelColor: '#bfdbfe' };
    case 'Read': 
    case 'Wrote': return { stroke: '#22c55e', labelBgFill: '#14532d', labelColor: '#bbf7d0' };
    case 'Connected': return { stroke: '#a855f7', labelBgFill: '#581c87', labelColor: '#e9d5ff' };
    case 'Modified': return { stroke: '#f59e0b', labelBgFill: '#78350f', labelColor: '#fde68a' };
    default: return { stroke: '#888', labelBgFill: '#333', labelColor: '#ccc' };
  }
};

function App() {
  const [nodes, setNodes] = useState<Node[]>([]);
  const [edges, setEdges] = useState<Edge[]>([]);
  
  const [fullNodes, setFullNodes] = useState<Node[]>([]);
  const [fullEdges, setFullEdges] = useState<Edge[]>([]);
  const [timestamps, setTimestamps] = useState<number[]>([]);
  const [currentTimeIndex, setCurrentTimeIndex] = useState<number>(0);
  const [deviationMode, setDeviationMode] = useState(false);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [activeRuleCount, setActiveRuleCount] = useState<number>(6);
  const [baselineRuleCount, setBaselineRuleCount] = useState<number | null>(null);

  const onNodesChange = useCallback(
    (changes: NodeChange[]) => setNodes((nds) => applyNodeChanges(changes, nds)),
    []
  );
  const onEdgesChange = useCallback(
    (changes: EdgeChange[]) => setEdges((eds) => applyEdgeChanges(changes, eds)),
    []
  );
  
  const onNodeClick = useCallback((_: any, node: Node) => {
    setSelectedNode(node);
    setDeviationMode(false);
  }, []);
  
  const onPaneClick = useCallback(() => {
    setSelectedNode(null);
    setDeviationMode(false);
  }, []);

  useEffect(() => {
    if (timestamps.length === 0) return;
    const currentTs = timestamps[currentTimeIndex];
    
    let visibleNodes = fullNodes.filter((n: any) => n.data.timestamp <= currentTs);
    let visibleEdges = fullEdges.filter((e: any) => e.data.timestamp <= currentTs);
    
    if (selectedNode) {
       const connectedIds = new Set([selectedNode.id]);
       
       if (deviationMode) {
         visibleEdges.forEach((e: any) => {
           if (e.data.is_anomaly && (e.source === selectedNode.id || e.target === selectedNode.id)) {
             connectedIds.add(e.target);
             connectedIds.add(e.source);
           }
         });
       } else {
         visibleEdges.forEach((e: any) => {
           if (e.source === selectedNode.id) connectedIds.add(e.target);
           if (e.target === selectedNode.id) connectedIds.add(e.source);
         });
       }
       
       visibleNodes = visibleNodes.map((n: any) => ({
         ...n,
         style: {
           ...n.style,
           opacity: connectedIds.has(n.id) ? 1 : (deviationMode ? 0.05 : 0.2),
           transition: 'opacity 0.3s ease',
         }
       }));
       
       visibleEdges = visibleEdges.map((e: any) => ({
         ...e,
         style: {
           ...e.style,
           opacity: (deviationMode ? 
                      (e.data.is_anomaly && (e.source === selectedNode.id || e.target === selectedNode.id) ? 1 : 0.05) : 
                      (e.source === selectedNode.id || e.target === selectedNode.id ? 1 : 0.1)
                    ),
           transition: 'opacity 0.3s ease',
         }
       }));
    } else {
       visibleNodes = visibleNodes.map((n: any) => ({ ...n, style: { ...n.style, opacity: 1 }}));
       visibleEdges = visibleEdges.map((e: any) => ({ ...e, style: { ...e.style, opacity: 1 }}));
    }
    
    setNodes(visibleNodes);
    setEdges(visibleEdges);
  }, [currentTimeIndex, timestamps, fullNodes, fullEdges, selectedNode, deviationMode]);

  const handleImport = async () => {
    try {
      const file = await open({
        multiple: false,
        filters: [{ name: "Event Logs", extensions: ["evtx"] }],
      });

      if (!file) return;

      const path = typeof file === 'string' ? file : (file as any).path;
      if (!path) return;

      const result: any = await invoke("parse_evtx", { path });
      
      const newNodes = result.nodes.map((n: any) => {
        return {
          id: n.id,
          type: n.node_type,
          position: { x: 0, y: 0 },
          data: { 
            label: n.label, 
            details: n.details,
            timestamp: n.timestamp ? Date.parse(n.timestamp) : 0,
            threat_score: n.threat_score || 0,
            score_reasons: n.score_reasons || [],
            is_anomaly: n.is_anomaly || false,
            anomaly_reasons: n.anomaly_reasons || [],
          },
        };
      });
      
      const newEdges = result.edges.map((e: any) => {
        const styleData = getEdgeStyle(e.rel_type);
        const strokeColor = e.is_anomaly ? '#f59e0b' : styleData.stroke;
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          animated: true,
          label: e.rel_type,
          data: { timestamp: e.timestamp ? Date.parse(e.timestamp) : 0, is_anomaly: e.is_anomaly || false },
          style: { stroke: strokeColor, strokeWidth: e.is_anomaly ? 4 : 2, strokeDasharray: e.is_anomaly ? '5,5' : 'none' },
          labelStyle: { fill: styleData.labelColor, fontWeight: 700 },
          labelBgStyle: { fill: styleData.labelBgFill },
          labelBgPadding: [6, 4],
          labelBgBorderRadius: 4,
        };
      });

      const { nodes: layoutedNodes, edges: layoutedEdges } = getLayoutedElements(
        newNodes,
        newEdges,
        'TB'
      );
      
      const tsSet = new Set<number>();
      layoutedNodes.forEach((n: any) => tsSet.add(n.data.timestamp));
      layoutedEdges.forEach((e: any) => tsSet.add(e.data.timestamp));
      let uniqueTs = Array.from(tsSet).filter(t => !isNaN(t) && t > 0).sort((a, b) => a - b);
      if (uniqueTs.length === 0) uniqueTs = [0];

      setTimestamps(uniqueTs);
      setFullNodes(layoutedNodes);
      setFullEdges(layoutedEdges);
      setCurrentTimeIndex(uniqueTs.length - 1);
    } catch (error) {
      console.error("Failed to parse EVTX:", error);
      alert("Error: " + error);
    }
  };

  const handleLoadBaseline = async () => {
    try {
      const file = await open({
        multiple: false,
        filters: [{ name: "JSON Baseline", extensions: ["json"] }],
      });
      if (!file) return;
      const path = typeof file === 'string' ? file : (file as any).path;
      if (!path) return;
      const count: number = await invoke("load_baseline", { path });
      setBaselineRuleCount(count);
    } catch (error) {
      console.error("Failed to load baseline:", error);
      alert("Error: " + error);
    }
  };

  const handleLoadRules = async () => {
    try {
      const file = await open({
        multiple: false,
        filters: [{ name: "JSON Detection Rules", extensions: ["json"] }],
      });
      if (!file) return;
      const path = typeof file === 'string' ? file : (file as any).path;
      if (!path) return;
      const count: number = await invoke("load_rules", { path });
      setActiveRuleCount(count);
    } catch (error) {
      console.error("Failed to load rules:", error);
      alert("Error: " + error);
    }
  };

  return (
    <div className="w-screen h-screen flex flex-col bg-neutral-900 text-neutral-100 font-sans">
      <div className="h-14 border-b border-neutral-800 flex items-center px-6 justify-between bg-neutral-950/80 backdrop-blur-md z-10">
        <div className="flex items-center gap-3">
          <h1 className="text-xl font-bold tracking-wide text-neutral-100">TelemetryLens</h1>
          <span className="text-xs px-2.5 py-0.5 rounded-full bg-red-950/70 border border-red-800/60 text-red-300 font-medium">
            {activeRuleCount} Rules Active
          </span>
          {baselineRuleCount !== null && (
            <span className="text-xs px-2.5 py-0.5 rounded-full bg-amber-950/70 border border-amber-700/60 text-amber-300 font-medium">
              Baseline ({baselineRuleCount})
            </span>
          )}
        </div>
        <div className="flex items-center gap-3">
          <button 
            onClick={handleLoadRules}
            className="px-4 py-2 bg-neutral-800 hover:bg-neutral-700 border border-neutral-700 rounded-lg text-sm font-medium transition-all shadow-sm cursor-pointer text-red-400"
          >
            Load Rules
          </button>
          <button 
            onClick={handleLoadBaseline}
            className="px-4 py-2 bg-neutral-800 hover:bg-neutral-700 border border-neutral-700 rounded-lg text-sm font-medium transition-all shadow-sm cursor-pointer text-amber-500"
          >
            Load Baseline
          </button>
          <button 
            onClick={handleImport}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-500 border border-blue-500 rounded-lg text-sm font-semibold transition-all shadow-sm cursor-pointer text-white"
          >
            Import EVTX
          </button>
        </div>
      </div>

      <div className="flex-1 w-full h-full relative flex">
        <div className="flex-1 h-full relative">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={onNodeClick}
            onPaneClick={onPaneClick}
            nodeTypes={nodeTypes}
            fitView
            colorMode="dark"
          >
            <Background color="#333" gap={20} size={2} />
            <Controls className="bg-neutral-800 border-neutral-700 fill-neutral-300" />
            
            {/* Visual Legend */}
            <div className="absolute bottom-6 left-6 bg-neutral-900/90 border border-neutral-700/50 p-4 rounded-xl shadow-2xl z-10 backdrop-blur-md">
              <h3 className="text-xs font-bold uppercase tracking-widest text-neutral-400 mb-3">Node Types</h3>
              <div className="flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <div className="w-4 h-4 rounded bg-blue-950 border border-blue-500 flex items-center justify-center"><Terminal className="w-2.5 h-2.5 text-blue-400"/></div>
                  <span className="text-sm text-neutral-300 font-medium">Process</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-4 h-4 rounded bg-green-950 border border-green-500 flex items-center justify-center"><FileText className="w-2.5 h-2.5 text-green-400"/></div>
                  <span className="text-sm text-neutral-300 font-medium">File</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-4 h-4 rounded bg-purple-950 border border-purple-500 flex items-center justify-center"><Globe className="w-2.5 h-2.5 text-purple-400"/></div>
                  <span className="text-sm text-neutral-300 font-medium">Network</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-4 h-4 rounded bg-amber-950 border border-amber-500 flex items-center justify-center"><Database className="w-2.5 h-2.5 text-amber-400"/></div>
                  <span className="text-sm text-neutral-300 font-medium">Registry</span>
                </div>
              </div>
            </div>
          </ReactFlow>
          
          {/* Chronological Replay Slider */}
          {timestamps.length > 0 && (
            <div className="absolute bottom-6 left-1/2 -translate-x-1/2 bg-neutral-900/90 border border-neutral-700/50 px-6 py-4 rounded-xl shadow-2xl z-20 backdrop-blur-md w-[500px] flex flex-col gap-2">
              <div className="flex justify-between items-center text-xs text-neutral-400 font-bold uppercase tracking-widest">
                <span>Chronological Replay</span>
                <span>{currentTimeIndex + 1} / {timestamps.length} Events</span>
              </div>
              <input 
                type="range" 
                min={0} 
                max={timestamps.length - 1} 
                value={currentTimeIndex}
                onChange={(e) => setCurrentTimeIndex(Number(e.target.value))}
                className="w-full accent-blue-500 cursor-pointer"
              />
              <div className="text-center text-xs text-neutral-500 mt-1 font-mono">
                {new Date(timestamps[currentTimeIndex]).toLocaleString()}
              </div>
            </div>
          )}
        </div>
        {selectedNode && (
          <div className="w-80 h-full bg-neutral-900 border-l border-neutral-800 p-6 flex flex-col gap-4 shadow-xl z-20 overflow-y-auto">
            <h2 className="text-lg font-bold text-neutral-100 flex items-center gap-2 break-all">
              {selectedNode.type === 'Process' && <Terminal className="w-5 h-5 text-blue-400 shrink-0" />}
              {selectedNode.type === 'File' && <FileText className="w-5 h-5 text-green-400 shrink-0" />}
              {selectedNode.type === 'Network' && <Globe className="w-5 h-5 text-purple-400 shrink-0" />}
              {selectedNode.type === 'Registry' && <Database className="w-5 h-5 text-amber-400 shrink-0" />}
              {selectedNode.data.label}
            </h2>
            <div className="text-xs font-semibold uppercase tracking-wider text-neutral-500">
              {selectedNode.type} Details
            </div>
            
            <div className="flex flex-col gap-3 mt-2">
              {selectedNode.data.is_anomaly && (
                <div className="bg-amber-950/40 border border-amber-500/50 p-4 rounded-lg mb-2 shadow-inner">
                  <h3 className="text-xs font-bold text-amber-500 uppercase tracking-widest mb-2 flex items-center gap-2">
                     ⚠️ Anomaly Detected
                  </h3>
                  <ul className="text-xs text-amber-200/90 leading-relaxed list-disc list-inside space-y-1 mb-4">
                    {selectedNode.data.anomaly_reasons?.map((r: string, i: number) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                  <button 
                    onClick={() => setDeviationMode(!deviationMode)}
                    className="w-full py-2 bg-amber-500 hover:bg-amber-400 text-black font-bold text-xs rounded transition-colors"
                  >
                    {deviationMode ? "Show Full Context" : "View Deviation Path"}
                  </button>
                </div>
              )}

              {selectedNode.data.threat_score > 0 && (
                <div className="bg-red-950/40 border border-red-900/50 p-4 rounded-lg mb-2 shadow-inner">
                  <h3 className="text-xs font-bold text-red-400 uppercase tracking-widest mb-2 flex items-center gap-2">
                     🔥 Threat Score: {selectedNode.data.threat_score}
                  </h3>
                  <ul className="text-xs text-red-200/90 leading-relaxed list-disc list-inside space-y-1">
                    {selectedNode.data.score_reasons?.map((r: string, i: number) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                </div>
              )}

              {selectedNode.type === 'Process' && PROCESS_GLOSSARY[selectedNode.data.label.toLowerCase()] && (
                <div className="bg-blue-950/40 border border-blue-900/50 p-4 rounded-lg mb-2">
                  <h3 className="text-xs font-bold text-blue-400 uppercase tracking-widest mb-2 flex items-center gap-2">
                     Explainability
                  </h3>
                  <p className="text-sm text-blue-100/90 leading-relaxed">
                    {PROCESS_GLOSSARY[selectedNode.data.label.toLowerCase()]}
                  </p>
                </div>
              )}
              
              {Object.entries(selectedNode.data.details || {}).map(([key, value]) => (
                <div key={key} className="flex flex-col gap-1">
                  <span className="text-xs text-neutral-400 font-medium">{key}</span>
                  <span className="text-sm text-neutral-200 bg-neutral-950 p-2 rounded border border-neutral-800 break-all select-text font-mono">
                    {String(value)}
                  </span>
                </div>
              ))}
            </div>
            
            <div className="mt-auto pt-6">
               <p className="text-xs text-neutral-500 italic">
                  This entity was extracted from the raw EVTX logs.
               </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;
