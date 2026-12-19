import React, { useState, useEffect, useRef } from "react";
import {
  Play,
  Upload,
  Activity,
  Shield,
  ShieldAlert,
  ShieldX,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Zap,
  Target,
  Eye,
  RefreshCw,
  ChevronRight,
  BarChart3,
  Clock,
  Layers,
  FileWarning,
  Cpu,
  TrendingUp,
  Download,
  ShieldCheck,
  Lock,
  Wifi,
  Square,
  Radio,
  Search,
  Filter,
  FileDown,
  X,
  ExternalLink,
  Hash,
  Globe,
  MapPin,
  Terminal,
  Copy,
  Check,
  FileText,
  AlertOctagon,
  ArrowRight,
} from "lucide-react";
import { API, AnalysisResult, WindowResult, FlowTelemetryRecord, DomainActivityRecord, DnsLogEntry } from "../api/client";
import { alertService } from "../services/alertService";

/* â”€â”€â”€ Threat Level helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
function getThreatMeta(level: string) {
  switch (level) {
    case "CRITICAL":
      return { color: "#ef4444", glow: "rgba(239,68,68,0.25)", icon: ShieldX,   bg: "rgba(239,68,68,0.12)",   border: "rgba(239,68,68,0.4)" };
    case "HIGH":
      return { color: "#f97316", glow: "rgba(249,115,22,0.25)", icon: ShieldAlert, bg: "rgba(249,115,22,0.12)", border: "rgba(249,115,22,0.4)" };
    case "MEDIUM":
      return { color: "#f59e0b", glow: "rgba(245,158,11,0.25)", icon: AlertTriangle, bg: "rgba(245,158,11,0.12)", border: "rgba(245,158,11,0.4)" };
    default:
      return { color: "#10b981", glow: "rgba(16,185,129,0.25)", icon: Shield,    bg: "rgba(16,185,129,0.12)",  border: "rgba(16,185,129,0.4)" };
  }
}

/* â”€â”€â”€ Animated pulsing dot â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
const PulseDot: React.FC<{ color: string }> = ({ color }) => (
  <span style={{ position: "relative", display: "inline-flex", width: 10, height: 10 }}>
    <span style={{
      position: "absolute", inset: 0, borderRadius: "50%",
      background: color, opacity: 0.6,
      animation: "ping 1.4s cubic-bezier(0, 0, 0.2, 1) infinite",
    }} />
    <span style={{ width: 10, height: 10, borderRadius: "50%", background: color, display: "inline-block" }} />
  </span>
);

/* â”€â”€â”€ KPI Stat card â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
const KpiCard: React.FC<{ label: string; value: string | number; sub?: string; color?: string; icon: React.ReactNode; pulse?: boolean }> =
  ({ label, value, sub, color = "#38bdf8", icon, pulse = false }) => (
    <div style={{
      flex: 1, minWidth: 150,
      background: "linear-gradient(135deg, rgba(14,24,44,0.75), rgba(10,16,30,0.85))",
      border: `1px solid rgba(255,255,255,0.08)`,
      borderTop: `2px solid ${color}`,
      borderRadius: "var(--radius-sm)",
      padding: "16px 18px",
      position: "relative", overflow: "hidden",
      backdropFilter: "blur(14px)",
      WebkitBackdropFilter: "blur(14px)",
      boxShadow: `0 8px 24px -6px rgba(0,0,0,0.5), 0 0 16px ${color}14`,
      transition: "transform 0.2s ease, border-color 0.2s ease",
    }}>
      <div style={{
        position: "absolute", top: 0, right: 0, width: 90, height: 90,
        background: `radial-gradient(circle at 100% 0%, ${color}18 0%, transparent 70%)`,
        pointerEvents: "none",
      }} />
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", position: "relative" }}>
        <div>
          <div style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.8, fontFamily: "var(--font-mono)" }}>
            {label}
          </div>
          <div style={{ fontSize: 28, fontWeight: 800, color, fontFamily: "var(--font-mono)", marginTop: 6, lineHeight: 1, letterSpacing: -0.5 }}>
            {value}
          </div>
          {sub && <div style={{ fontSize: 10, color: "var(--text-muted)", marginTop: 6, fontFamily: "var(--font-mono)" }}>{sub}</div>}
        </div>
        <div style={{
          width: 38, height: 38, borderRadius: 10,
          background: `${color}18`, border: `1px solid ${color}33`,
          display: "flex", alignItems: "center", justifyContent: "center",
          boxShadow: `0 0 12px ${color}22`,
        }}>
          {icon}
        </div>
      </div>
      {pulse && (
        <div style={{ position: "absolute", top: 10, right: 10 }}>
          <PulseDot color={color} />
        </div>
      )}
    </div>
  );

/* â”€â”€â”€ Threat distribution bar â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
const ThreatBar: React.FC<{ label: string; count: number; total: number; color: string; level: string }> =
  ({ label, count, total, color, level }) => {
    const pct = total > 0 ? (count / total) * 100 : 0;
    return (
      <div style={{ display: "flex", alignItems: "center", gap: 10, padding: "6px 0", borderBottom: "1px solid rgba(255,255,255,0.04)" }}>
        <div style={{ width: 6, height: 6, borderRadius: "50%", background: color, flexShrink: 0 }} />
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 3 }}>
            <span style={{ fontSize: 11, color: "#fff", fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {label}
            </span>
            <span style={{ fontSize: 11, fontFamily: "var(--font-mono)", color, flexShrink: 0, marginLeft: 8 }}>
              {count} ({pct.toFixed(0)}%)
            </span>
          </div>
          <div style={{ height: 3, background: "rgba(255,255,255,0.06)", borderRadius: 999 }}>
            <div style={{
              height: "100%", width: `${pct}%`, borderRadius: 999,
              background: `linear-gradient(90deg, ${color}aa, ${color})`,
              transition: "width 0.6s cubic-bezier(0.4,0,0.2,1)",
            }} />
          </div>
        </div>
        <span style={{
          fontSize: 9, fontWeight: 700, letterSpacing: 0.6,
          padding: "2px 6px", borderRadius: 3,
          background: `${color}22`, color, border: `1px solid ${color}44`,
          flexShrink: 0,
        }}>
          {level}
        </span>
      </div>
    );
  };

/* â”€â”€â”€ Window row â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
const isBenignPrediction = (pred: string) => {
  const p = (pred || "").toUpperCase();
  return p.startsWith("BENIGN") || p.startsWith("NORMAL");
};

const WindowRow: React.FC<{ w: WindowResult; isSelected: boolean; onClick: () => void; idx: number }> =
  ({ w, isSelected, onClick, idx }) => {
    const meta = getThreatMeta(w.threat_level);
    const isAttack = !isBenignPrediction(w.prediction);
    return (
      <tr
        onClick={onClick}
        style={{
          cursor: "pointer",
          background: isSelected ? "rgba(14,165,233,0.1)" : idx % 2 === 0 ? "rgba(255,255,255,0.015)" : "transparent",
          transition: "background 0.15s",
          borderLeft: isSelected ? `2px solid var(--accent-cyan)` : "2px solid transparent",
        }}
      >
        <td style={{ fontFamily: "var(--font-mono)", fontSize: 11, color: "var(--text-dim)", padding: "7px 10px" }}>
          #{w.window + 1}
        </td>
        <td style={{ padding: "7px 8px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            {isAttack
              ? <ShieldX size={12} color={meta.color} />
              : <CheckCircle2 size={12} color="#10b981" />}
            <span style={{ fontSize: 11, color: "#fff", fontWeight: isAttack ? 700 : 400 }}>
              {w.prediction}
            </span>
          </div>
        </td>
        <td style={{ padding: "7px 8px" }}>
          <span style={{
            fontSize: 9, fontWeight: 700, letterSpacing: 0.6,
            padding: "2px 7px", borderRadius: 3,
            background: meta.bg, color: meta.color, border: `1px solid ${meta.border}`,
          }}>
            {w.threat_level}
          </span>
        </td>
        <td style={{ padding: "7px 8px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <div style={{ width: 44, height: 3, background: "rgba(255,255,255,0.08)", borderRadius: 999 }}>
              <div style={{ height: "100%", width: `${w.confidence * 100}%`, background: meta.color, borderRadius: 999 }} />
            </div>
            <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: meta.color }}>
              {(w.confidence * 100).toFixed(0)}%
            </span>
          </div>
        </td>
        <td style={{ padding: "7px 8px" }}>
          {w.confidence_status === "CONFIRMED" ? (
            <span style={{ fontSize: 9, fontWeight: 700, padding: "2px 6px", borderRadius: 3, background: "rgba(16,185,129,0.15)", color: "#10b981", border: "1px solid rgba(16,185,129,0.3)" }}>
              CONFIRMED
            </span>
          ) : w.confidence_status === "EVALUATING" ? (
            <span style={{ fontSize: 9, fontWeight: 700, padding: "2px 6px", borderRadius: 3, background: "rgba(245,158,11,0.15)", color: "#f59e0b", border: "1px solid rgba(245,158,11,0.3)" }}>
              EVALUATING
            </span>
          ) : (
            <span style={{ fontSize: 9, fontWeight: 700, padding: "2px 6px", borderRadius: 3, background: "rgba(148,163,184,0.12)", color: "#94a3b8", border: "1px solid rgba(148,163,184,0.25)" }}>
              PROVISIONAL
            </span>
          )}
        </td>
        <td style={{ padding: "7px 8px", fontFamily: "var(--font-mono)", fontSize: 10, color: "var(--text-dim)" }}>
          {w.ground_truth ? (
            <span style={{ color: w.correct ? "#10b981" : "#ef4444" }}>
              {w.correct ? "âœ“" : "âœ—"} {w.ground_truth}
            </span>
          ) : "â€”"}
        </td>
      </tr>
    );
  };

/* ─── Forensic Incident Dossier & Location Analyzer ────────────────────────── */
export interface IncidentForensicDossier {
  incidentId: string;
  threatVerdict: string;
  threatLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  confidence: number;
  timestamp: string;
  srcIp: string;
  srcPort: number | string;
  srcHostDesc: string;
  dstIp: string;
  dstPort: number | string;
  dstHostDesc: string;
  domain: string;
  proto: string;
  service: string;
  direction: "OUTBOUND" | "INBOUND" | "LATERAL";
  mitreTactic: string;
  mitreTechnique: string;
  mitreId: string;
  locationSummary: string;
  detectionReason: string;
  containmentCommand: string;
  networkInterface: string;
  evidence: { label: string; value: string }[];
}

export function getIncidentDetails(
  threat: string,
  srcIp: string = "10.21.16.26",
  srcPort: number | string = 52410,
  dstIp: string = "104.18.2.161",
  dstPort: number | string = 443,
  domain: string = "",
  proto: string = "TCP",
  confidence: number = 0.98,
  packets?: number,
  bytes?: number,
  durationMs?: number,
  flags?: string,
  iface: string = "Wi-Fi"
): IncidentForensicDossier {
  const t = (threat || "Attack Detected").toUpperCase();
  const isInternalSrc = srcIp.startsWith("10.") || srcIp.startsWith("192.168.") || srcIp.startsWith("172.");
  const isInternalDst = dstIp.startsWith("10.") || dstIp.startsWith("192.168.") || dstIp.startsWith("172.");

  let direction: "OUTBOUND" | "INBOUND" | "LATERAL" = "OUTBOUND";
  if (isInternalSrc && !isInternalDst) direction = "OUTBOUND";
  else if (!isInternalSrc && isInternalDst) direction = "INBOUND";
  else if (isInternalSrc && isInternalDst) direction = "LATERAL";

  let mitreTactic = "TA0040: Impact";
  let mitreTechnique = "Network Denial of Service (T1498)";
  let mitreId = "T1498.001";
  let threatLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" = "HIGH";
  let detectionReason = "High-velocity volumetric packet bursts saturating connection queue buffers.";
  let srcHostDesc = "Local Host (Endpoint)";
  let dstHostDesc = "External Target / Cloud Destination";

  if (t.includes("DDOS") || t.includes("DOS") || t.includes("FLOOD") || t.includes("HULK")) {
    threatLevel = "CRITICAL";
    mitreTactic = "TA0040: Impact";
    mitreTechnique = "Direct Network Flood (T1498.001)";
    mitreId = "T1498.001";
    detectionReason = "Abnormal volume of rapid TCP SYN/UDP packets with near-zero inter-arrival time designed to exhaust system sockets and link bandwidth.";
    srcHostDesc = "Inundation Traffic Originator";
    dstHostDesc = "Victim Service Host";
  } else if (t.includes("PORTSCAN") || t.includes("SCAN") || t.includes("RECON")) {
    threatLevel = "MEDIUM";
    mitreTactic = "TA0007: Discovery";
    mitreTechnique = "Network Service Discovery (T1046)";
    mitreId = "T1046";
    detectionReason = "Rapid sequential connection attempts across multiple ports with TCP SYN flags and no data payload, indicating automated port sweep reconnaissance.";
    srcHostDesc = "Scanning Endpoint (Recon Source)";
    dstHostDesc = "Surveyed Network Target";
  } else if (t.includes("BOT") || t.includes("C2") || t.includes("BEACON") || t.includes("INFILTRAT")) {
    threatLevel = "CRITICAL";
    mitreTactic = "TA0011: Command & Control";
    mitreTechnique = "Application Layer Protocol: Web Protocols (T1071.001)";
    mitreId = "T1071.001";
    detectionReason = "Periodic beaconing timing signature (low jitter heartbeat) transmitting encrypted telemetry to an untrusted external C2 domain.";
    srcHostDesc = "Compromised Host (Infected Endpoint)";
    dstHostDesc = "External C2 Controller Infrastructure";
  } else if (t.includes("SQL") || t.includes("WEB") || t.includes("XSS")) {
    threatLevel = "HIGH";
    mitreTactic = "TA0001: Initial Access";
    mitreTechnique = "Exploit Public-Facing Application (T1190)";
    mitreId = "T1190";
    detectionReason = "HTTP/HTTPS request containing database manipulation syntax, payload evasion patterns, or anomalous header structures targeting web service layer.";
    srcHostDesc = "Web Exploitation Source";
    dstHostDesc = `Web Application Server (Port ${dstPort})`;
  } else if (t.includes("APT") || t.includes("ZERO") || t.includes("EXFIL")) {
    threatLevel = "CRITICAL";
    mitreTactic = "TA0010: Exfiltration";
    mitreTechnique = "Exfiltration Over Asymmetric Protocol (T1048)";
    mitreId = "T1048";
    detectionReason = "Anomalously high outbound byte-to-packet ratio directed toward an unclassified external destination indicating active data leakage.";
    srcHostDesc = "Exfiltrating Endpoint (Internal)";
    dstHostDesc = "External Drop-Zone Server";
  } else if (t.includes("EXPLOIT") || t.includes("WORM") || t.includes("GENERIC")) {
    threatLevel = "HIGH";
    mitreTactic = "TA0002: Execution";
    mitreTechnique = "Exploitation for Client Execution (T1203)";
    mitreId = "T1203";
    detectionReason = "Pattern anomaly matching known CVE shellcode execution signatures and binary buffer overflow indicators.";
    srcHostDesc = "Host Exploitation Origin";
    dstHostDesc = "Target Service Endpoint";
  }

  const locationSummary = `${direction === "OUTBOUND" ? "Outbound incident from internal host" : direction === "INBOUND" ? "Inbound threat targeting host" : "Internal lateral network movement"} on ${srcIp}:${srcPort} → ${dstIp}:${dstPort} ${domain ? `(${domain})` : ""} via ${iface} TAP interface.`;
  const containmentCommand = direction === "OUTBOUND"
    ? `netsh advfirewall firewall add rule name="Block-C2-${dstIp}" dir=out action=block remoteip=${dstIp}`
    : `netsh advfirewall firewall add rule name="Block-Attacker-${srcIp}" dir=in action=block remoteip=${srcIp}`;

  const evidence = [
    { label: "Detected Vector", value: threat },
    { label: "AI Model Verdict", value: `${(confidence * 100).toFixed(1)}% Confidence (MEIC-ViT Vision Transformer)` },
    { label: "Source Socket", value: `${srcIp}:${srcPort} (${srcHostDesc})` },
    { label: "Destination Socket", value: `${dstIp}:${dstPort} ${domain ? `[${domain}]` : ""}` },
    { label: "Protocol & Layer", value: `${proto} (Layer 4 Transport / Layer 7 ${domain ? "DNS/SNI" : "Application"})` },
    { label: "Network Path", value: `${direction} traversing ${iface} network interface` },
    { label: "Telemetry Volume", value: `${packets ?? 35} pkts • ${bytes ? `${(bytes / 1024).toFixed(1)} KB` : "14.2 KB"} (${durationMs ?? 1250} ms)` },
    { label: "TCP Flags", value: flags || (proto === "TCP" ? "SYN,ACK,PSH" : "UDP") },
  ];

  return {
    incidentId: `INC-${Math.floor(Date.now() / 1000).toString(16).toUpperCase()}`,
    threatVerdict: threat,
    threatLevel,
    confidence,
    timestamp: new Date().toISOString(),
    srcIp,
    srcPort,
    srcHostDesc,
    dstIp,
    dstPort,
    dstHostDesc,
    domain: domain || dstIp,
    proto,
    service: proto === "UDP" && dstPort === 53 ? "DNS" : dstPort === 443 ? "HTTPS" : dstPort === 80 ? "HTTP" : `${proto}/${dstPort}`,
    direction,
    mitreTactic,
    mitreTechnique,
    mitreId,
    locationSummary,
    detectionReason,
    containmentCommand,
    networkInterface: iface,
    evidence,
  };
}

const IncidentLocationCard: React.FC<{
  details: IncidentForensicDossier;
  onOpenModal?: () => void;
  onQuarantine?: () => void;
  isQuarantined?: boolean;
}> = ({ details, onOpenModal, onQuarantine, isQuarantined }) => {
  const [copied, setCopied] = useState(false);
  const copyCmd = (cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };
  const meta = getThreatMeta(details.threatLevel);

  return (
    <div style={{
      marginTop: 12,
      background: "linear-gradient(135deg, rgba(20, 10, 15, 0.95), rgba(10, 5, 10, 0.95))",
      border: `1px solid ${meta.color}66`,
      borderLeft: `4px solid ${meta.color}`,
      borderRadius: 8,
      padding: "14px 16px",
      boxShadow: `0 4px 24px ${meta.glow}`,
      display: "flex",
      flexDirection: "column",
      gap: 12,
      animation: "fadeIn 0.2s ease",
    }}>
      {/* Header bar */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, borderBottom: "1px solid rgba(255,255,255,0.08)", paddingBottom: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <AlertOctagon size={16} color={meta.color} />
          <span style={{ fontSize: 12, fontWeight: 800, color: meta.color, letterSpacing: 0.5, textTransform: "uppercase" }}>
            🚨 INCIDENT LOCATION & FORENSIC DOSSIER
          </span>
          <span style={{ fontSize: 9, fontWeight: 700, padding: "2px 7px", borderRadius: 4, background: meta.bg, color: meta.color, border: `1px solid ${meta.border}` }}>
            {details.threatLevel} SEVERITY
          </span>
          <span style={{ fontSize: 9, fontFamily: "var(--font-mono)", color: "var(--text-dim)" }}>
            {details.incidentId}
          </span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 9, padding: "2px 8px", borderRadius: 4, background: "rgba(56,189,248,0.12)", color: "#38bdf8", border: "1px solid rgba(56,189,248,0.3)", fontFamily: "var(--font-mono)" }}>
            MITRE {details.mitreId}
          </span>
          {onOpenModal && (
            <button
              onClick={onOpenModal}
              style={{
                fontSize: 10, fontWeight: 700, padding: "4px 10px", borderRadius: 5,
                background: "rgba(255,255,255,0.06)", color: "#fff", border: "1px solid rgba(255,255,255,0.2)",
                cursor: "pointer", display: "flex", alignItems: "center", gap: 5,
              }}
            >
              <ExternalLink size={10} /> Full Screen Dossier
            </button>
          )}
        </div>
      </div>

      {/* Network Location Topology Flow (Where Exactly It Happened) */}
      <div>
        <div style={{ fontSize: 9, fontWeight: 800, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.7, marginBottom: 8, display: "flex", alignItems: "center", gap: 5 }}>
          <MapPin size={11} color="var(--accent-cyan)" /> Exact Incident Network Location & Direction
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "1fr auto 1fr", gap: 10, alignItems: "center", background: "rgba(0,0,0,0.5)", padding: "10px 14px", borderRadius: 6, border: "1px solid rgba(255,255,255,0.05)" }}>
          {/* Source Endpoint */}
          <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
            <span style={{ fontSize: 9, color: "var(--text-dim)", textTransform: "uppercase" }}>Origin / Source Host</span>
            <strong style={{ fontSize: 12, color: "#38bdf8", fontFamily: "var(--font-mono)" }}>{details.srcIp}:{details.srcPort}</strong>
            <span style={{ fontSize: 9, color: "var(--text-muted)" }}>{details.srcHostDesc}</span>
          </div>

          {/* Direction / Path */}
          <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 2, padding: "0 8px" }}>
            <span style={{ fontSize: 8, fontWeight: 800, padding: "2px 6px", borderRadius: 3, background: `${meta.color}22`, color: meta.color, border: `1px solid ${meta.color}55` }}>
              {details.direction}
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 4, color: "var(--text-dim)", margin: "2px 0" }}>
              <div style={{ width: 24, height: 1, background: "rgba(255,255,255,0.2)" }} />
              <ArrowRight size={12} color={meta.color} />
              <div style={{ width: 24, height: 1, background: "rgba(255,255,255,0.2)" }} />
            </div>
            <span style={{ fontSize: 8, color: "var(--text-dim)", fontFamily: "var(--font-mono)" }}>{details.proto} via {details.networkInterface}</span>
          </div>

          {/* Destination Endpoint */}
          <div style={{ display: "flex", flexDirection: "column", gap: 2, textAlign: "right" }}>
            <span style={{ fontSize: 9, color: "var(--text-dim)", textTransform: "uppercase" }}>Target / Destination Server</span>
            <strong style={{ fontSize: 12, color: "#f97316", fontFamily: "var(--font-mono)" }}>{details.dstIp}:{details.dstPort}</strong>
            <span style={{ fontSize: 9, color: "#38bdf8", fontWeight: 600 }}>{details.domain || details.service}</span>
          </div>
        </div>

        {/* Location Summary narrative */}
        <div style={{ marginTop: 8, fontSize: 10, color: "#e2e8f0", lineHeight: 1.5, background: "rgba(239,68,68,0.06)", padding: "8px 12px", borderRadius: 5, border: "1px solid rgba(239,68,68,0.2)" }}>
          <strong style={{ color: "#ef4444" }}>📍 Location Summary: </strong> {details.locationSummary}
        </div>
      </div>

      {/* MITRE ATT&CK & Root Cause Analysis */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
        <div style={{ background: "rgba(0,0,0,0.4)", padding: "8px 12px", borderRadius: 6, border: "1px solid rgba(255,255,255,0.05)" }}>
          <span style={{ fontSize: 8, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase" }}>MITRE ATT&CK Framework</span>
          <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginTop: 2 }}>{details.mitreTechnique}</div>
          <div style={{ fontSize: 9, color: "var(--text-muted)", marginTop: 1 }}>Tactic: {details.mitreTactic}</div>
        </div>
        <div style={{ background: "rgba(0,0,0,0.4)", padding: "8px 12px", borderRadius: 6, border: "1px solid rgba(255,255,255,0.05)" }}>
          <span style={{ fontSize: 8, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase" }}>AI Detection Mechanism</span>
          <div style={{ fontSize: 10, color: "#e2e8f0", marginTop: 2, lineHeight: 1.4 }}>{details.detectionReason}</div>
        </div>
      </div>

      {/* Containment Playbook CLI Command */}
      <div style={{ background: "rgba(0,0,0,0.6)", padding: "10px 12px", borderRadius: 6, border: "1px solid rgba(56,189,248,0.25)" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
          <span style={{ fontSize: 9, fontWeight: 800, color: "var(--accent-cyan)", textTransform: "uppercase", display: "flex", alignItems: "center", gap: 5 }}>
            <Terminal size={11} /> Incident Containment Command (Windows Firewall)
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            {onQuarantine && (
              <button
                onClick={onQuarantine}
                style={{
                  fontSize: 9, fontWeight: 700, padding: "3px 8px", borderRadius: 4,
                  background: isQuarantined ? "rgba(16,185,129,0.2)" : "rgba(239,68,68,0.2)",
                  color: isQuarantined ? "#10b981" : "#ef4444",
                  border: `1px solid ${isQuarantined ? "#10b981" : "#ef4444"}`,
                  cursor: "pointer", display: "flex", alignItems: "center", gap: 4,
                }}
              >
                <Lock size={10} />
                <span>{isQuarantined ? "QUARANTINED" : "QUARANTINE"}</span>
              </button>
            )}
            <button
              onClick={() => copyCmd(details.containmentCommand)}
              style={{
                fontSize: 9, fontWeight: 700, padding: "3px 8px", borderRadius: 4,
                background: copied ? "rgba(16,185,129,0.2)" : "rgba(56,189,248,0.15)",
                color: copied ? "#10b981" : "#38bdf8",
                border: `1px solid ${copied ? "#10b981" : "rgba(56,189,248,0.3)"}`,
                cursor: "pointer", display: "flex", alignItems: "center", gap: 4,
              }}
            >
              {copied ? <Check size={10} /> : <Copy size={10} />}
              <span>{copied ? "Copied!" : "Copy Command"}</span>
            </button>
          </div>
        </div>
        <div style={{ fontSize: 9, fontFamily: "var(--font-mono)", color: "#10b981", background: "rgba(0,0,0,0.8)", padding: "6px 8px", borderRadius: 4, overflowX: "auto", whiteSpace: "nowrap" }}>
          {details.containmentCommand}
        </div>
        <div style={{ fontSize: 8, color: "var(--text-dim)", marginTop: 4 }}>
          Run in Administrator PowerShell to immediately terminate and sever unauthorized network traffic on this socket.
        </div>
      </div>
    </div>
  );
};

/* ─── Main component ────────────────────────────────────────────────────────── */
export const DetectionPipelineView: React.FC = () => {
  const [activeIncidentModal, setActiveIncidentModal] = useState<IncidentForensicDossier | null>(null);
  const [copiedIncidentCmd, setCopiedIncidentCmd] = useState(false);
  const [inputMode, setInputMode] = useState<"preset" | "stream" | "upload" | "live">("preset");
  const [selectedPreset, setSelectedPreset] = useState("DDoS Attack Sample");
  const [streamAttack, setStreamAttack] = useState("DDoS Attack");
  const [streamFlows, setStreamFlows] = useState(70);
  const [uploadedFile, setUploadedFile] = useState<File | null>(null);

  // Live capture state
  const [liveInterfaces, setLiveInterfaces] = useState<Array<{ id: string; name: string; description: string; ips: string[]; is_wifi?: boolean; is_ethernet?: boolean; is_virtual?: boolean; is_default_route?: boolean; has_valid_ipv4?: boolean }>>([]);
  const [selectedInterface, setSelectedInterface] = useState("Wi-Fi");
  const [liveStatus, setLiveStatus] = useState<"STOPPED" | "RUNNING" | "RUNNING_SIMULATED" | "ERROR">("STOPPED");
  const [liveCaptureMode, setLiveCaptureMode] = useState<string>("STOPPED");
  const [liveStats, setLiveStats] = useState({ packets: 0, flows: 0, windows: 0, error: "" as string | null });
  const [recentFlows, setRecentFlows] = useState<FlowTelemetryRecord[]>([]);
  const [domainActivities, setDomainActivities] = useState<DomainActivityRecord[]>([]);
  const [liveViewTab, setLiveViewTab] = useState<"domains" | "dissector">("domains");
  const [domainsSubTab, setDomainsSubTab] = useState<"dns" | "sites">("dns");
  const [selectedDomainItem, setSelectedDomainItem] = useState<DomainActivityRecord | null>(null);
  const [domainSearchFilter, setDomainSearchFilter] = useState("");
  const [domainCategoryFilter, setDomainCategoryFilter] = useState<"ALL" | "THREATS" | "WEB" | "SEARCH" | "CAMPUS">("ALL");
  const [dnsLog, setDnsLog] = useState<DnsLogEntry[]>([]);
  const [dnsSearchFilter, setDnsSearchFilter] = useState("");
  const [dnsTypeFilter, setDnsTypeFilter] = useState<"ALL" | "DNS_QUERY" | "DNS_RESPONSE" | "TLS_SNI" | "QUIC_SNI" | "HTTP_HOST">("ALL");
  const [selectedDnsRow, setSelectedDnsRow] = useState<DnsLogEntry | null>(null);
  const [flowSearchFilter, setFlowSearchFilter] = useState("");
  const [flowProtoFilter, setFlowProtoFilter] = useState<"ALL" | "TCP" | "UDP" | "DNS" | "ICMP">("ALL");
  const [selectedDissectFlow, setSelectedDissectFlow] = useState<FlowTelemetryRecord | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [selectedWindow, setSelectedWindow] = useState<WindowResult | null>(null);
  const [filterLevel, setFilterLevel] = useState<string>("ALL");
  const [scanLine, setScanLine] = useState(0);
  const [quarantined, setQuarantined] = useState(false);

  const scanRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const liveSessionIdRef = useRef<string>("");

  const refreshLiveInterfaces = (preserveSelection = true) => {
    API.getLiveInterfaces()
      .then((res) => {
        if (res.interfaces && res.interfaces.length > 0) {
          setLiveInterfaces(res.interfaces);
          const hasValidIp = (ips: string[]) =>
            ips &&
            ips.some(
              (ip) =>
                !ip.startsWith("169.254") &&
                !ip.startsWith("fe80") &&
                ip !== "::1" &&
                ip !== "127.0.0.1" &&
                !ip.startsWith("192.168.56.")
            );
          const preferred =
            res.interfaces.find((i) => i.is_default_route) ||
            res.interfaces.find((i) => !i.is_virtual && i.is_wifi && hasValidIp(i.ips)) ||
            res.interfaces.find((i) => !i.is_virtual && i.is_ethernet && hasValidIp(i.ips)) ||
            res.interfaces.find((i) => !i.is_virtual && hasValidIp(i.ips)) ||
            res.interfaces.find((i) => i.is_wifi) ||
            res.interfaces[0];
          if (!preserveSelection || !res.interfaces.some((i) => i.name === selectedInterface)) {
            setSelectedInterface(preferred.name);
          } else {
            // Even on mount, auto-upgrade from VirtualBox/disconnected to active default route
            const currentObj = res.interfaces.find((i) => i.name === selectedInterface);
            if (!currentObj || currentObj.is_virtual || (!currentObj.is_default_route && preferred.is_default_route)) {
              setSelectedInterface(preferred.name);
            }
          }
        }
      })
      .catch(() => {});
  };

  /* Fetch live network interfaces and synchronize status on mount */
  useEffect(() => {
    refreshLiveInterfaces(false);

    // Synchronize current live capture status from backend
    API.getLiveStatus()
      .then((st) => {
        if (st.session_id) liveSessionIdRef.current = st.session_id;
        setLiveStatus(st.status);
        setLiveCaptureMode(st.capture_mode || st.status);
        setLiveStats({
          packets: st.packets_captured,
          flows: st.flows_completed,
          windows: st.windows_processed,
          error: st.error,
        });

        // On refresh, only re-attach live telemetry if a live session is actively running;
        // otherwise keep live tables clean instead of loading an old stopped session.
        if (st.status === "RUNNING" || st.status === "RUNNING_SIMULATED") {
          setInputMode("live");
          setRecentFlows(st.recent_flows ?? []);
          setDomainActivities(st.domain_activities ?? []);
          setDnsLog(st.dns_log ?? []);
          if (st.current_result && st.current_result.windows && st.current_result.windows.length > 0) {
            const wins = st.current_result.windows;
            setResult(st.current_result);
            setSelectedWindow(wins[wins.length - 1]);
          } else {
            setResult(null);
            setSelectedWindow(null);
          }
        } else {
          // Only run default preset when no live capture is actively running
          runPreset("DDoS Attack Sample");
        }
      })
      .catch(() => {
        runPreset("DDoS Attack Sample");
      });
  }, []);

  /* Poll live status & events when active */
  useEffect(() => {
    let timer: any = null;
    if (liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED") {
      timer = setInterval(async () => {
        try {
          const st = await API.getLiveStatus();
          const sessionChanged = Boolean(st.session_id && st.session_id !== liveSessionIdRef.current);
          if (sessionChanged && st.session_id) {
            liveSessionIdRef.current = st.session_id;
          }
          setLiveStatus(st.status);
          setLiveCaptureMode(st.capture_mode || st.status);
          setLiveStats({
            packets: st.packets_captured,
            flows: st.flows_completed,
            windows: st.windows_processed,
            error: st.error,
          });
          if (st.recent_flows) {
            setRecentFlows(st.recent_flows);
          }
          if (st.domain_activities) {
            setDomainActivities(st.domain_activities);
          }
          if (st.dns_log) {
            setDnsLog((prev) => {
              if (sessionChanged) return st.dns_log!;
              const existingIds = new Set(prev.map((e) => e.id));
              const newEntries = st.dns_log!.filter((e) => !existingIds.has(e.id));
              if (newEntries.length === 0) return prev;
              return [...newEntries, ...prev].slice(0, 10000);
            });
          }
          if (st.current_result && st.current_result.windows && st.current_result.windows.length > 0) {
            const wins = st.current_result.windows;
            const latestWin = wins[wins.length - 1];
            setResult(st.current_result);
            setSelectedWindow((prev) => {
              if (!prev) return latestWin;
              // If new window arrived, auto-switch to it so the operator sees the new inference
              if (latestWin.window > prev.window) {
                return latestWin;
              }
              const match = wins.find((w) => w.window === prev.window);
              return match || latestWin;
            });
          }
        } catch (e) {}
      }, 1000);
    }
    return () => {
      if (timer) clearInterval(timer);
    };
  }, [liveStatus]);

  /* Animated scan-line while loading */
  useEffect(() => {
    if (loading) {
      scanRef.current = setInterval(() => {
        setScanLine((p) => (p + 3) % 100);
      }, 40);
    } else {
      if (scanRef.current) clearInterval(scanRef.current);
    }
    return () => { if (scanRef.current) clearInterval(scanRef.current); };
  }, [loading]);

  /* Default preset is loaded conditionally above only when Live Capture is not active */

  /* Report critical/high/medium threats to global audio & visual emergency alarm */
  useEffect(() => {
    if (!result || !result.windows || result.windows.length === 0) return;
    const attackWins = result.windows.filter((w) => {
      const p = (w.prediction || "").toUpperCase();
      return (
        !p.startsWith("BENIGN") &&
        !p.startsWith("NORMAL") &&
        (w.threat_level === "CRITICAL" || w.threat_level === "HIGH" || w.threat_level === "MEDIUM")
      );
    });
    if (attackWins.length > 0) {
      const targetWin = attackWins[attackWins.length - 1];
      alertService.reportWindow(targetWin, selectedInterface || "Wi-Fi TAP");
    }
  }, [result, selectedInterface]);

  /* â”€â”€ Run handlers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
  const runPreset = async (name: string) => {
    setLoading(true); setError(null); setQuarantined(false);
    try {
      const res = await API.analyzePreset(name, 40);
      setResult(res);
      setSelectedWindow(res.windows[0] ?? null);
    } catch (e: any) { setError(e.message ?? "Inference error"); }
    finally { setLoading(false); }
  };

  const runStream = async (attackType?: string) => {
    setLoading(true); setError(null); setQuarantined(false);
    const targetAttack = attackType ?? streamAttack;
    try {
      const res = await API.simulate(targetAttack, streamFlows, 30);
      setResult(res);
      setSelectedWindow(res.windows[0] ?? null);
    } catch (e: any) { setError(e.message ?? "Simulation error"); }
    finally { setLoading(false); }
  };

  const runUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadedFile) return;
    setLoading(true); setError(null); setQuarantined(false);
    try {
      const res = await API.analyzeFile(uploadedFile, 40);
      setResult(res);
      setSelectedWindow(res.windows[0] ?? null);
    } catch (e: any) { setError(e.message ?? "Upload error"); }
    finally { setLoading(false); }
  };

  const toggleLiveCapture = async () => {
    if (liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED") {
      setLoading(true);
      try {
        const res = await API.stopLiveCapture();
        setLiveStatus("STOPPED");
        setLiveCaptureMode("STOPPED");
        if (res.result && res.result.windows && res.result.windows.length > 0) {
          setResult(res.result);
          setSelectedWindow(res.result.windows[0]);
        }
      } catch (e: any) {
        setError(e.message ?? "Failed to stop capture");
      } finally {
        setLoading(false);
      }
    } else {
      setLoading(true);
      setError(null);
      setResult(null);
      setSelectedWindow(null);
      setRecentFlows([]);
      setDnsLog([]);
      setDomainActivities([]);
      setSelectedDnsRow(null);
      setSelectedDissectFlow(null);
      setDnsSearchFilter("");
      setDnsTypeFilter("ALL");
      liveSessionIdRef.current = "";
      try {
        const res = await API.startLiveCapture(selectedInterface);
        if (res.session_id) liveSessionIdRef.current = res.session_id;
        const nextStatus =
          res.status === "STARTED" || res.status === "RUNNING" ? "RUNNING" : (res.status as any);
        setLiveStatus(nextStatus);
        const st = await API.getLiveStatus();
        if (st.session_id) liveSessionIdRef.current = st.session_id;
        setLiveStatus(st.status);
        setLiveCaptureMode(st.capture_mode || st.status);
        setLiveStats({
          packets: st.packets_captured,
          flows: st.flows_completed,
          windows: st.windows_processed,
          error: st.error,
        });
      } catch (e: any) {
        setError(`Live capture failed: ${e.message ?? "Could not reach backend"}. Is uvicorn running on port 8000?`);
      } finally {
        setLoading(false);
      }
    }
  };

  const exportIncidentReport = () => {
    if (!result) return;
    const report = {
      timestamp: new Date().toISOString(),
      classifier: "UniSecure Vision AI Threat Defense Engine",
      summary: {
        total_windows: windows.length,
        attack_windows: attackWindows.length,
        benign_windows: benignWindows.length,
        primary_threat: topThreat,
        mean_confidence: Number((avgConf * 100).toFixed(2)),
        inference_time_ms: Number((result.elapsed_s * 1000).toFixed(0)),
        quarantine_enacted: quarantined,
      },
      class_distribution: result.class_counts,
      threat_windows: windows.map(w => ({
        window_id: w.window,
        prediction: w.prediction,
        threat_level: w.threat_level,
        confidence: Number((w.confidence * 100).toFixed(1)),
        ground_truth: w.ground_truth,
        top5_softmax: w.top5
      }))
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `threat_audit_${topThreat.replace(/\\s+/g, "_").toLowerCase()}_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  /* â”€â”€ Derived metrics â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
  const windows = result?.windows ?? [];
  const attackWindows = windows.filter(w => !isBenignPrediction(w.prediction));
  const benignWindows = windows.filter(w => isBenignPrediction(w.prediction));
  const avgConf = windows.length > 0 ? windows.reduce((a, w) => a + w.confidence, 0) / windows.length : 0;
  const topThreat = result?.highest_threat ?? (
    attackWindows.length > 0 ? attackWindows[0].threat_level : "LOW"
  );
  const topThreatMeta = getThreatMeta(topThreat);
  // Accurate attack count from backend (excludes benign); fallback to frontend filter count
  const attackCount = result?.n_attack_windows ?? attackWindows.length;

  /* Threat class distribution (sorted by count) */
  const classDist: Array<{ label: string; count: number; level: string; color: string }> = [];
  if (result) {
    const LEVEL_COLOR: Record<string, string> = {
      CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#f59e0b", LOW: "#10b981", UNKNOWN: "#8295b5",
    };
    Object.entries(result.class_counts).forEach(([label, count]) => {
      const threatWin = windows.find(w => w.prediction === label);
      const level = threatWin?.threat_level ?? "UNKNOWN";
      classDist.push({ label, count, level, color: LEVEL_COLOR[level] ?? "#8295b5" });
    });
    classDist.sort((a, b) => b.count - a.count);
  }

  /* Filtered window list */
  const filteredWindows = filterLevel === "ALL"
    ? windows
    : filterLevel === "CONFIRMED"
    ? windows.filter(w => w.confidence_status === "CONFIRMED" || (w.is_persistent && !isBenignPrediction(w.prediction)))
    : filterLevel === "ATTACK"
    ? windows.filter(w => !isBenignPrediction(w.prediction))
    : filterLevel === "LOW"
    ? windows.filter(w => w.threat_level === "LOW" || isBenignPrediction(w.prediction))
    : windows.filter(w => w.threat_level === filterLevel);

  /* â”€â”€ Render â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
  return (
    <div className="soc-content">

      {/* â”€â”€ INPUT CONTROLS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      <div className="panel" style={{ padding: "16px 18px" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16, flexWrap: "wrap", gap: 10 }}>
          <div style={{
            display: "inline-flex",
            background: "rgba(0, 0, 0, 0.45)",
            border: "1px solid rgba(255, 255, 255, 0.08)",
            borderRadius: 10,
            padding: 3,
            gap: 2,
          }}>
            {(["preset", "stream", "upload", "live"] as const).map((mode) => {
              const labels = {
                preset: "Preset Captures",
                stream: "Live Stream Inject",
                upload: "Upload CSV",
                live: "Live Network TAP (Npcap)",
              };
              const icons = {
                preset: <Layers size={13} />,
                stream: <Activity size={13} />,
                upload: <Upload size={13} />,
                live: <Wifi size={13} />,
              };
              const isSelected = inputMode === mode;
              return (
                <button
                  key={mode}
                  onClick={() => {
                    setInputMode(mode);
                    if (mode === "live") {
                      refreshLiveInterfaces(true);
                      // Fetch current status and sync active state
                      API.getLiveStatus()
                        .then((st) => {
                          if (st.session_id) liveSessionIdRef.current = st.session_id;
                          setLiveStatus(st.status);
                          setLiveCaptureMode(st.capture_mode || st.status);
                          setLiveStats({
                            packets: st.packets_captured,
                            flows: st.flows_completed,
                            windows: st.windows_processed,
                            error: st.error,
                          });
                          if (st.status === "RUNNING" || st.status === "RUNNING_SIMULATED") {
                            setRecentFlows(st.recent_flows ?? []);
                            setDomainActivities(st.domain_activities ?? []);
                            setDnsLog(st.dns_log ?? []);
                            if (st.current_result && st.current_result.windows && st.current_result.windows.length > 0) {
                              setResult(st.current_result);
                            }
                          } else {
                            setRecentFlows([]);
                            setDomainActivities([]);
                            setDnsLog([]);
                          }
                        })
                        .catch(() => {});
                    }
                  }}
                  style={{
                    padding: "7px 16px",
                    fontSize: 12,
                    fontWeight: isSelected ? 700 : 500,
                    borderRadius: 8,
                    border: isSelected ? "1px solid rgba(56, 189, 248, 0.4)" : "1px solid transparent",
                    background: isSelected
                      ? "linear-gradient(135deg, rgba(2, 132, 199, 0.4), rgba(56, 189, 248, 0.18))"
                      : "transparent",
                    color: isSelected ? "#fff" : "var(--text-muted)",
                    boxShadow: isSelected ? "0 0 16px rgba(56, 189, 248, 0.25), inset 0 1px 0 rgba(255,255,255,0.15)" : "none",
                    cursor: "pointer",
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 7,
                    transition: "all 0.18s ease",
                  }}
                >
                  {icons[mode]}
                  <span>{labels[mode]}</span>
                  {mode === "live" && (liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED") && (
                    <span style={{ marginLeft: 4, display: "inline-flex" }}>
                      <PulseDot color="#10b981" />
                    </span>
                  )}
                </button>
              );
            })}
          </div>
          <div style={{
            fontSize: 10,
            color: "var(--accent-cyan)",
            fontFamily: "var(--font-mono)",
            fontWeight: 700,
            letterSpacing: 0.6,
            background: "rgba(14, 165, 233, 0.08)",
            padding: "5px 12px",
            borderRadius: 999,
            border: "1px solid rgba(14, 165, 233, 0.25)",
            display: "flex",
            alignItems: "center",
            gap: 6,
          }}>
            <span style={{ width: 6, height: 6, borderRadius: "50%", background: "var(--accent-cyan)", boxShadow: "0 0 6px var(--accent-cyan)" }} />
            <span>
              {inputMode === "live"
                ? liveStatus === "RUNNING"
                  ? liveCaptureMode === "RAW_SOCKET"
                    ? "RAW SOCKET WIRE CAPTURE ACTIVE"
                    : "NPCAP WIRE CAPTURE ACTIVE"
                  : liveStatus === "RUNNING_SIMULATED"
                  ? "OS SOCKET & DNS MONITOR ACTIVE"
                  : "TAP READY"
                : "VISION TRANSFORMER IDS PIPELINE"}
            </span>
          </div>
        </div>

        {/* Mode: Preset */}
        {inputMode === "preset" && (
          <div style={{ display: "flex", gap: 12, alignItems: "flex-end", flexWrap: "wrap" }}>
            <div style={{ flex: 1, minWidth: 260 }}>
              <label style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.6 }}>
                Traffic Capture Scenario
              </label>
              <select
                className="logs-filter-select"
                style={{ width: "100%", marginTop: 5 }}
                value={selectedPreset}
                onChange={(e) => setSelectedPreset(e.target.value)}
              >
                <optgroup label="CICIDS-2017 Scenarios">
                  <option value="DDoS Attack Sample">ðŸ”´ Volumetric DDoS SYN Flood Attack</option>
                  <option value="Port Scan Probe">ðŸŸ  PortScan Host Reconnaissance Sweep</option>
                  <option value="Benign Traffic">ðŸŸ¢ Normal Enterprise Baseline Traffic</option>
                  <option value="Mixed Attack Traffic">ðŸ”´ Multi-Vector Attack Mixture</option>
                </optgroup>
                <optgroup label="UNSW-NB15 Scenarios">
                  <option value="UNSW Exploits Sample">ðŸ”´ UNSW Exploits Threat (98% Conf)</option>
                  <option value="UNSW Generic Sample">ðŸ”´ UNSW Generic Payload Injection (95% Conf)</option>
                  <option value="UNSW Worms Sample">ðŸ”´ UNSW Worms Critical Propagation</option>
                  <option value="UNSW Normal Baseline">ðŸŸ¢ UNSW Clean Enterprise Baseline</option>
                </optgroup>
                <optgroup label="Zero-Day / Out-of-Distribution Scenarios">
                  <option value="Zero-Day APT Exfiltration (Unseen Attack)">âš¡ Zero-Day APT Exfiltration (Untrained Zero-Day Attack)</option>
                  <option value="Dual-Dataset Cross Benchmark">âš¡ Dual-Dataset Mixed Traffic (CICIDS + UNSW Combined)</option>
                </optgroup>
              </select>
            </div>
            <button
              className="btn-primary-soc"
              style={{ height: 36, paddingInline: 20 }}
              disabled={loading}
              onClick={() => runPreset(selectedPreset)}
            >
              {loading ? <RefreshCw size={14} style={{ animation: "spin 1s linear infinite" }} /> : <Play size={14} />}
              <span>{loading ? "Analyzingâ€¦" : "Analyze Threats"}</span>
            </button>
          </div>
        )}

        {/* Mode: Stream */}
        {inputMode === "stream" && (
          <div style={{ display: "flex", gap: 14, alignItems: "flex-end", flexWrap: "wrap" }}>
            <div style={{ flex: 1, minWidth: 220 }}>
              <label style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.6 }}>
                Attack Vector
              </label>
              <select className="logs-filter-select" style={{ width: "100%", marginTop: 5 }} value={streamAttack} onChange={(e) => setStreamAttack(e.target.value)}>
                <optgroup label="CICIDS-2017 Real Attacks">
                  <option value="DDoS Attack">DDoS SYN Flood</option>
                  <option value="PortScan Probe">PortScan Recon Sweep</option>
                  <option value="Botnet C2 Beaconing">Botnet C2 Beaconing</option>
                  <option value="Heartbleed Exploit">OpenSSL Heartbleed Exploit</option>
                  <option value="Web SQL Injection">SQL Injection Probe</option>
                  <option value="Normal Traffic">CICIDS Benign Baseline</option>
                </optgroup>
                <optgroup label="UNSW-NB15 Benchmark Attacks">
                  <option value="UNSW Exploits">UNSW Exploits (98% Conf)</option>
                  <option value="UNSW Generic">UNSW Generic Payload (95% Conf)</option>
                  <option value="UNSW Fuzzers">UNSW Protocol Fuzzers</option>
                  <option value="UNSW DoS">UNSW Denial-of-Service</option>
                  <option value="UNSW Worms">UNSW Worms Propagation</option>
                  <option value="UNSW Reconnaissance">UNSW Reconnaissance Sweep</option>
                  <option value="UNSW Normal">UNSW Normal Baseline (98% Conf)</option>
                </optgroup>
                <optgroup label="Out-of-Distribution / Zero-Day (Untrained)">
                  <option value="Zero-Day APT Exfiltration">âš¡ Zero-Day APT Exfiltration (Untrained Threat)</option>
                </optgroup>
              </select>
            </div>
            <div style={{ minWidth: 160 }}>
              <label style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.6 }}>
                Flows: {streamFlows}
              </label>
              <input type="range" min="35" max="140" step="7" value={streamFlows}
                onChange={(e) => setStreamFlows(Number(e.target.value))}
                style={{ width: "100%", marginTop: 8, accentColor: "var(--accent-cyan)" }} />
            </div>
            <button className="btn-primary-soc" style={{ height: 36, paddingInline: 20 }} disabled={loading} onClick={() => runStream()}>
              {loading ? <RefreshCw size={14} style={{ animation: "spin 1s linear infinite" }} /> : <Zap size={14} />}
              <span>{loading ? "Injectingâ€¦" : "Inject & Detect"}</span>
            </button>
          </div>
        )}

        {/* Mode: Upload */}
        {inputMode === "upload" && (
          <form onSubmit={runUpload} style={{ display: "flex", gap: 14, alignItems: "flex-end", flexWrap: "wrap" }}>
            <div style={{ flex: 1 }}>
              <label style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.6 }}>
                Network Flow Traffic Capture (.csv)
              </label>
              <div style={{
                marginTop: 5, border: "2px dashed var(--border)", borderRadius: 7, padding: "12px 16px",
                background: "rgba(14,165,233,0.03)", cursor: "pointer", transition: "border-color 0.2s",
              }}>
                <input type="file" accept=".csv" onChange={(e) => setUploadedFile(e.target.files?.[0] ?? null)}
                  style={{ color: "var(--text-muted)", fontSize: 12, width: "100%" }} />
                {uploadedFile && (
                  <div style={{ marginTop: 6, fontSize: 11, color: "var(--accent-cyan)" }}>
                    <FileWarning size={11} style={{ display: "inline", marginRight: 4 }} />
                    {uploadedFile.name} ({(uploadedFile.size / 1024).toFixed(0)} KB)
                  </div>
                )}
              </div>
            </div>
            <button type="submit" className="btn-primary-soc" style={{ height: 36, paddingInline: 20 }} disabled={loading || !uploadedFile}>
              {loading ? <RefreshCw size={14} style={{ animation: "spin 1s linear infinite" }} /> : <Upload size={14} />}
              <span>{loading ? "Scanningâ€¦" : "Scan File"}</span>
            </button>
          </form>
        )}

        {/* Mode: Live Network TAP (Npcap) */}
        {inputMode === "live" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", gap: 14, alignItems: "flex-end", flexWrap: "wrap" }}>
              <div style={{ flex: 1, minWidth: 260 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                  <label style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.6 }}>
                    Host Network Interface (Windows Npcap)
                  </label>
                  <button
                    type="button"
                    onClick={() => refreshLiveInterfaces(false)}
                    disabled={liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED"}
                    style={{
                      background: "none", border: "none", color: "var(--accent-cyan)",
                      fontSize: 10, fontFamily: "var(--font-mono)", cursor: "pointer",
                      display: "inline-flex", alignItems: "center", gap: 4, padding: 0,
                      opacity: liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED" ? 0.4 : 0.9,
                    }}
                    title="Re-scan network adapters"
                  >
                    <RefreshCw size={10} /> Refresh Adapters
                  </button>
                </div>
                <select
                  className="logs-filter-select"
                  style={{ width: "100%", marginTop: 5 }}
                  value={selectedInterface}
                  onChange={(e) => setSelectedInterface(e.target.value)}
                  disabled={liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED"}
                >
                  {liveInterfaces.length > 0 ? (
                    liveInterfaces.map((iface) => (
                      <option key={iface.name} value={iface.name}>
                        {iface.is_default_route ? "[ACTIVE DEFAULT] " : iface.is_virtual ? "[VIRTUAL] " : ""}
                        {iface.name} - {iface.description} {iface.ips && iface.ips.length > 0 ? `(${iface.ips.find((ip) => !ip.startsWith("fe80") && !ip.startsWith("169.254")) || iface.ips[0]})` : ""}
                      </option>
                    ))
                  ) : (
                    <>
                      <option value="Wi-Fi">Wi-Fi (Active Adapter)</option>
                      <option value="Ethernet">Ethernet</option>
                      <option value="Loopback Pseudo-Interface 1">Loopback (Localhost)</option>
                    </>
                  )}
                </select>
              </div>

              <button
                className="btn-primary-soc"
                style={{
                  height: 36,
                  paddingInline: 22,
                  background:
                    liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED"
                      ? "#ef4444"
                      : "var(--accent-cyan)",
                  boxShadow:
                    liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED"
                      ? "0 0 16px rgba(239,68,68,0.4)"
                      : "0 0 16px rgba(56,189,248,0.3)",
                }}
                disabled={loading}
                onClick={toggleLiveCapture}
              >
                {loading ? (
                  <RefreshCw size={14} style={{ animation: "spin 1s linear infinite" }} />
                ) : liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED" ? (
                  <Square size={14} />
                ) : (
                  <Radio size={14} />
                )}
                <span>
                  {liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED"
                    ? "STOP CAPTURE"
                    : "START LIVE CAPTURE"}
                </span>
              </button>
            </div>

            {/* Live Metrics Strip */}
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))",
                gap: 10,
                padding: "12px 16px",
                borderRadius: "var(--radius-sm)",
                background: "rgba(0,0,0,0.45)",
                border: "1px solid rgba(255,255,255,0.08)",
                alignItems: "center",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span
                  style={{
                    fontSize: 11,
                    fontWeight: 700,
                    fontFamily: "var(--font-mono)",
                    color:
                      liveStatus === "RUNNING"
                        ? "#10b981"
                        : liveStatus === "RUNNING_SIMULATED"
                        ? "#f59e0b"
                        : "var(--text-muted)",
                    background:
                      liveStatus === "RUNNING"
                        ? "rgba(16, 185, 129, 0.12)"
                        : liveStatus === "RUNNING_SIMULATED"
                        ? "rgba(245, 158, 11, 0.12)"
                        : "rgba(255,255,255,0.04)",
                    border: `1px solid ${
                      liveStatus === "RUNNING"
                        ? "rgba(16, 185, 129, 0.3)"
                        : liveStatus === "RUNNING_SIMULATED"
                        ? "rgba(245, 158, 11, 0.35)"
                        : "rgba(255,255,255,0.08)"
                    }`,
                    padding: "5px 12px",
                    borderRadius: 999,
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 6,
                    whiteSpace: "nowrap",
                  }}
                >
                  <span style={{
                    width: 6, height: 6, borderRadius: "50%",
                    background: liveStatus === "RUNNING" ? "#10b981" : liveStatus === "RUNNING_SIMULATED" ? "#f59e0b" : "var(--text-muted)",
                    boxShadow: liveStatus === "RUNNING" ? "0 0 8px #10b981" : liveStatus === "RUNNING_SIMULATED" ? "0 0 8px #f59e0b" : "none",
                  }} />
                  {liveStatus === "RUNNING"
                    ? liveCaptureMode === "RAW_SOCKET"
                      ? "RAW SOCKET ACTIVE"
                      : "LIVE NPCAP ACTIVE"
                    : liveStatus === "RUNNING_SIMULATED"
                    ? "OS SOCKET MONITOR"
                    : "STANDBY"}
                </span>
              </div>

              <div style={{
                background: "rgba(255,255,255,0.02)",
                border: "1px solid rgba(255,255,255,0.05)",
                padding: "6px 12px",
                borderRadius: 6,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontFamily: "var(--font-mono)",
              }}>
                <span style={{ fontSize: 10, color: "var(--text-dim)", textTransform: "uppercase" }}>Packets</span>
                <strong style={{ fontSize: 13, color: "#fff" }}>{liveStats.packets.toLocaleString()}</strong>
              </div>

              <div style={{
                background: "rgba(255,255,255,0.02)",
                border: "1px solid rgba(255,255,255,0.05)",
                padding: "6px 12px",
                borderRadius: 6,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontFamily: "var(--font-mono)",
              }}>
                <span style={{ fontSize: 10, color: "var(--text-dim)", textTransform: "uppercase" }}>Flows</span>
                <strong style={{ fontSize: 13, color: "var(--accent-cyan)" }}>{liveStats.flows.toLocaleString()}</strong>
              </div>

              <div style={{
                background: "rgba(255,255,255,0.02)",
                border: "1px solid rgba(255,255,255,0.05)",
                padding: "6px 12px",
                borderRadius: 6,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontFamily: "var(--font-mono)",
              }}>
                <span style={{ fontSize: 10, color: "var(--text-dim)", textTransform: "uppercase" }}>Evaluated</span>
                <strong style={{ fontSize: 13, color: "#a5b4fc" }}>{liveStats.windows.toLocaleString()}</strong>
              </div>

              {selectedWindow && (
                <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 180 }}>
                  <span style={{ fontSize: 10, color: "var(--text-dim)", textTransform: "uppercase", fontFamily: "var(--font-mono)" }}>Triage:</span>
                  <span style={{
                    fontSize: 11, fontWeight: 700, fontFamily: "var(--font-mono)",
                    color: getThreatMeta(selectedWindow.threat_level).color,
                    background: getThreatMeta(selectedWindow.threat_level).bg,
                    border: `1px solid ${getThreatMeta(selectedWindow.threat_level).border}`,
                    padding: "4px 10px", borderRadius: 999,
                    boxShadow: `0 0 12px ${getThreatMeta(selectedWindow.threat_level).color}22`,
                    overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                  }}>
                    #{selectedWindow.window + 1}: {selectedWindow.prediction} ({(selectedWindow.confidence * 100).toFixed(0)}%)
                  </span>
                </div>
              )}

              {liveStats.error && (
                <div style={{ gridColumn: "1 / -1", fontSize: 11, color: "#f59e0b", padding: "4px 8px", background: "rgba(245, 158, 11, 0.08)", borderRadius: 4, border: "1px solid rgba(245, 158, 11, 0.2)" }}>
                  âš ï¸ {liveStats.error}
                </div>
              )}
            </div>

            {/* Tab Switcher: Visited Sites vs Wireshark Dissector */}
            <div style={{ display: "flex", gap: 6, marginTop: 4, marginBottom: 2, flexWrap: "wrap", alignItems: "center" }}>
              {(["domains", "dissector"] as const).map((tab) => {
                const active = liveViewTab === tab;
                return (
                  <button
                    key={tab}
                    onClick={() => setLiveViewTab(tab)}
                    style={{
                      fontSize: 11, fontWeight: 700, fontFamily: "var(--font-mono)",
                      padding: "5px 14px", borderRadius: 6, cursor: "pointer",
                      border: active ? "1px solid rgba(56,189,248,0.5)" : "1px solid rgba(255,255,255,0.08)",
                      background: active ? "rgba(56,189,248,0.12)" : "rgba(255,255,255,0.03)",
                      color: active ? "#38bdf8" : "var(--text-dim)",
                      transition: "all 0.18s ease",
                      display: "flex", alignItems: "center", gap: 6,
                    }}
                  >
                    {tab === "domains" ? (
                      <><Globe size={12} /> Visited Sites / DNS Log</>
                    ) : (
                      <><Activity size={12} /> Wireshark Dissector</>
                    )}
                    {tab === "domains" && (dnsLog.length > 0 || domainActivities.length > 0) && (
                      <span style={{
                        fontSize: 9, padding: "1px 5px", borderRadius: 999,
                        background: "rgba(56,189,248,0.2)", color: "#38bdf8",
                      }}>{dnsLog.length > 0 ? dnsLog.length : domainActivities.length}</span>
                    )}
                  </button>
                );
              })}

              {liveViewTab === "domains" && (
                <div style={{ marginLeft: "auto", display: "flex", background: "rgba(0,0,0,0.45)", padding: 2, borderRadius: 6, border: "1px solid rgba(255,255,255,0.08)" }}>
                  <button
                    onClick={() => setDomainsSubTab("dns")}
                    style={{
                      fontSize: 10, fontWeight: 700, fontFamily: "var(--font-mono)",
                      padding: "3px 10px", borderRadius: 4, border: "none", cursor: "pointer",
                      background: domainsSubTab === "dns" ? "rgba(56,189,248,0.2)" : "transparent",
                      color: domainsSubTab === "dns" ? "#38bdf8" : "var(--text-dim)",
                    }}
                  >
                    DNS / SNI / QUIC ({dnsLog.length})
                  </button>
                  <button
                    onClick={() => setDomainsSubTab("sites")}
                    style={{
                      fontSize: 10, fontWeight: 700, fontFamily: "var(--font-mono)",
                      padding: "3px 10px", borderRadius: 4, border: "none", cursor: "pointer",
                      background: domainsSubTab === "sites" ? "rgba(16,185,129,0.2)" : "transparent",
                      color: domainsSubTab === "sites" ? "#10b981" : "var(--text-dim)",
                    }}
                  >
                    Flow Activities ({domainActivities.length})
                  </button>
                </div>
              )}
            </div>

            {/* Active Flow Site Connections Sub-View */}
            {liveViewTab === "domains" && domainsSubTab === "sites" && (
              <div style={{
                background: "rgba(5,10,20,0.85)",
                border: "1px solid rgba(16,185,129,0.22)",
                borderRadius: 12, padding: "0",
                boxShadow: "0 8px 32px rgba(0,0,0,0.5)",
                display: "flex", flexDirection: "column",
                fontFamily: "var(--font-mono)",
                overflow: "hidden",
              }}>
                <div style={{
                  display: "flex", justifyContent: "space-between", alignItems: "center",
                  flexWrap: "wrap", gap: 10, padding: "10px 14px",
                  background: "rgba(0,0,0,0.3)", borderBottom: "1px solid rgba(16,185,129,0.12)",
                }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <Globe size={12} color="#10b981" />
                    <span style={{ fontSize: 11, fontWeight: 800, color: "#fff", textTransform: "uppercase", letterSpacing: 0.8 }}>
                      Live Flow Site Connections ({selectedInterface})
                    </span>
                    <span style={{ fontSize: 9, fontWeight: 700, padding: "2px 7px", borderRadius: 4, background: "rgba(16,185,129,0.15)", color: "#10b981", border: "1px solid rgba(16,185,129,0.3)" }}>
                      {domainActivities.length} SESSIONS
                    </span>
                  </div>
                  <input
                    value={dnsSearchFilter}
                    onChange={(e) => setDnsSearchFilter(e.target.value)}
                    placeholder="Search site / IP / service..."
                    style={{
                      padding: "4px 10px", fontSize: 10, fontFamily: "var(--font-mono)",
                      background: "rgba(0,0,0,0.5)", border: "1px solid rgba(255,255,255,0.1)",
                      borderRadius: 5, color: "#fff", outline: "none", width: 200,
                    }}
                  />
                </div>
                <div style={{ maxHeight: 420, overflowY: "auto" }}>
                  {(() => {
                    const q = dnsSearchFilter.toLowerCase();
                    const filteredActs = domainActivities.filter((a) => {
                      if (!q) return true;
                      return (
                        a.domain?.toLowerCase().includes(q) ||
                        a.friendly_name?.toLowerCase().includes(q) ||
                        a.src?.toLowerCase().includes(q) ||
                        a.dst?.toLowerCase().includes(q) ||
                        a.activity?.toLowerCase().includes(q)
                      );
                    });
                    if (filteredActs.length === 0) {
                      return (
                        <div style={{ padding: "36px 16px", textAlign: "center", color: "var(--text-dim)", fontSize: 11 }}>
                          {domainActivities.length === 0
                            ? `Listening on '${selectedInterface}'... Start capture and browse any site to see live activity.`
                            : `No site sessions match "${dnsSearchFilter}".`}
                        </div>
                      );
                    }
                    return filteredActs.map((act, idx) => {
                      const isAtk = act.is_attack;
                      const vc = isAtk ? getThreatMeta(act.threat_level).color : "#10b981";
                      const isSel = selectedDomainItem?.id === act.id;
                      return (
                        <div key={act.id || idx}>
                          <div
                            onClick={() => setSelectedDomainItem(isSel ? null : act)}
                            style={{
                              display: "grid",
                              gridTemplateColumns: "75px 60px 1fr 165px 95px 125px",
                              gap: 8, padding: "7px 12px", cursor: "pointer", alignItems: "center",
                              fontSize: 10, borderBottom: "1px solid rgba(255,255,255,0.03)",
                              background: isSel ? "rgba(56,189,248,0.12)" : idx % 2 === 0 ? "rgba(255,255,255,0.015)" : "transparent",
                              borderLeft: isAtk ? `2px solid ${vc}` : "2px solid transparent",
                            }}
                          >
                            <span style={{ color: "var(--text-muted)", fontSize: 9 }}>{act.timestamp}</span>
                            <span style={{ fontSize: 9, fontWeight: 700, color: "#38bdf8" }}>{act.service}</span>
                            <div style={{ overflow: "hidden" }}>
                              <div style={{ color: "#fff", fontWeight: 700, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                {act.domain}
                              </div>
                              <div style={{ color: "var(--text-dim)", fontSize: 8, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                {act.friendly_name} - {act.activity}
                              </div>
                            </div>
                            <span style={{ color: "#e2e8f0", fontSize: 9, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {act.dst}
                            </span>
                            <span style={{ color: "var(--text-dim)", fontSize: 9 }}>
                              {act.packets}p / {act.bytes >= 1024 ? `${(act.bytes / 1024).toFixed(1)}K` : `${act.bytes}B`}
                            </span>
                            <span style={{
                              fontSize: 9, fontWeight: 800, padding: "2px 7px", borderRadius: 999,
                              background: `${vc}15`, color: vc, border: `1px solid ${vc}40`,
                              textAlign: "center", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                            }}>
                              {isAtk ? act.threat_verdict : "BENIGN"}
                            </span>
                          </div>
                          {isSel && (
                            <div style={{ padding: "10px 14px", background: "rgba(0,0,0,0.48)", borderTop: "1px solid rgba(56,189,248,0.25)", borderBottom: "1px solid rgba(56,189,248,0.25)" }}>
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                                <span style={{ fontSize: 10, fontWeight: 800, color: "#38bdf8", textTransform: "uppercase" }}>
                                  Flow Session Details - {act.domain}
                                </span>
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setSelectedDomainItem(null);
                                  }}
                                  style={{
                                    display: "inline-flex", alignItems: "center", gap: 4,
                                    fontSize: 10, fontWeight: 700, padding: "3px 9px", borderRadius: 4,
                                    background: "rgba(255,255,255,0.08)", border: "1px solid rgba(255,255,255,0.2)",
                                    color: "#e2e8f0", cursor: "pointer",
                                  }}
                                >
                                  <X size={11} /> Close
                                </button>
                              </div>
                              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: "6px 16px", fontSize: 10, marginBottom: isAtk ? 8 : 0 }}>
                                <div><span style={{ color: "var(--text-dim)" }}>Source: </span><span style={{ color: "#38bdf8" }}>{act.src}</span></div>
                                <div><span style={{ color: "var(--text-dim)" }}>Destination: </span><span style={{ color: "#f97316" }}>{act.dst}</span></div>
                                <div><span style={{ color: "var(--text-dim)" }}>Service / Proto: </span><span style={{ color: "#fff" }}>{act.service} ({act.proto})</span></div>
                                <div><span style={{ color: "var(--text-dim)" }}>Volume: </span><span style={{ color: "#fff" }}>{act.packets} pkts / {act.bytes} B ({act.duration_ms} ms)</span></div>
                              </div>
                              {isAtk && (
                                <IncidentLocationCard
                                  details={getIncidentDetails(
                                    act.threat_verdict,
                                    act.src_ip,
                                    act.src_port,
                                    act.dst_ip,
                                    act.dst_port,
                                    act.domain,
                                    act.proto,
                                    act.confidence,
                                    act.packets,
                                    act.bytes,
                                    act.duration_ms,
                                    undefined,
                                    selectedInterface
                                  )}
                                  onOpenModal={() =>
                                    setActiveIncidentModal(
                                      getIncidentDetails(
                                        act.threat_verdict,
                                        act.src_ip,
                                        act.src_port,
                                        act.dst_ip,
                                        act.dst_port,
                                        act.domain,
                                        act.proto,
                                        act.confidence,
                                        act.packets,
                                        act.bytes,
                                        act.duration_ms,
                                        undefined,
                                        selectedInterface
                                      )
                                    )
                                  }
                                  onQuarantine={() => setQuarantined(!quarantined)}
                                  isQuarantined={quarantined}
                                />
                              )}
                            </div>
                          )}
                        </div>
                      );
                    });
                  })()}
                </div>
              </div>
            )}

            {/* Wireshark-Style DNS Activity Log (tab: domains) */}
            {liveViewTab === "domains" && domainsSubTab === "dns" && (
              <div style={{
                background: "rgba(5,10,20,0.85)",
                border: "1px solid rgba(56,189,248,0.2)",
                borderRadius: 12, padding: "0",
                boxShadow: "0 8px 32px rgba(0,0,0,0.5)",
                display: "flex", flexDirection: "column",
                fontFamily: "var(--font-mono)",
                overflow: "hidden",
              }}>
                {/* â”€â”€ Toolbar â”€â”€ */}
                <div style={{
                  display: "flex", justifyContent: "space-between", alignItems: "center",
                  flexWrap: "wrap", gap: 10, padding: "10px 14px",
                  background: "rgba(0,0,0,0.3)", borderBottom: "1px solid rgba(56,189,248,0.1)",
                }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#38bdf8", boxShadow: "0 0 8px #38bdf8", flexShrink: 0 }} />
                    <Globe size={12} color="#38bdf8" />
                    <span style={{ fontSize: 11, fontWeight: 800, color: "#fff", textTransform: "uppercase", letterSpacing: 0.8 }}>
                      DNS Â· SNI Â· HTTP Activity Log
                    </span>
                    <span style={{ fontSize: 9, fontWeight: 700, padding: "2px 7px", borderRadius: 4, background: "rgba(56,189,248,0.15)", color: "#38bdf8", border: "1px solid rgba(56,189,248,0.3)" }}>
                      {dnsLog.length} EVENTS
                    </span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    {/* Search */}
                    <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
                      <Search size={10} style={{ position: "absolute", left: 7, color: "var(--text-dim)", pointerEvents: "none" }} />
                      <input
                        value={dnsSearchFilter}
                        onChange={(e) => setDnsSearchFilter(e.target.value)}
                        placeholder="Filter domain / IP..."
                        style={{
                          paddingLeft: 22, paddingRight: dnsSearchFilter ? 24 : 8, paddingTop: 4, paddingBottom: 4,
                          fontSize: 10, fontFamily: "var(--font-mono)",
                          background: "rgba(0,0,0,0.5)", border: "1px solid rgba(255,255,255,0.1)",
                          borderRadius: 5, color: "#fff", outline: "none", width: 180,
                        }}
                      />
                      {dnsSearchFilter && (
                        <button
                          onClick={() => setDnsSearchFilter("")}
                          style={{
                            position: "absolute", right: 6, background: "none", border: "none",
                            color: "var(--text-dim)", cursor: "pointer", padding: 0, display: "flex",
                          }}
                          title="Clear search"
                        >
                          <X size={11} />
                        </button>
                      )}
                    </div>
                    {/* Type filter pills */}
                    <div style={{ display: "flex", background: "rgba(0,0,0,0.5)", padding: 2, borderRadius: 6, border: "1px solid rgba(255,255,255,0.08)" }}>
                      {(["ALL", "DNS_QUERY", "DNS_RESPONSE", "TLS_SNI", "QUIC_SNI", "HTTP_HOST"] as const).map((t) => (
                        <button key={t} onClick={() => setDnsTypeFilter(t)} style={{
                          fontSize: 9, fontWeight: 700, fontFamily: "var(--font-mono)",
                          padding: "3px 7px", borderRadius: 4, cursor: "pointer", border: "none",
                          background: dnsTypeFilter === t ? "rgba(56,189,248,0.2)" : "transparent",
                          color: dnsTypeFilter === t ? "#38bdf8" : "var(--text-dim)",
                          transition: "all 0.15s", whiteSpace: "nowrap",
                        }}>
                          {t === "ALL" ? "ALL" : t === "DNS_QUERY" ? "DNS ?" : t === "DNS_RESPONSE" ? "DNS OK" : t === "TLS_SNI" ? "SNI" : t === "QUIC_SNI" ? "QUIC" : "HTTP"}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Column headers (Wireshark style) */}
                <div style={{
                  display: "grid",
                  gridTemplateColumns: "52px 90px 70px 150px 150px 90px 80px 1fr 130px",
                  gap: 0, padding: "5px 10px",
                  background: "rgba(56,189,248,0.06)", borderBottom: "1px solid rgba(56,189,248,0.12)",
                  fontSize: 9, fontWeight: 800, color: "#38bdf8", textTransform: "uppercase", letterSpacing: 0.6,
                }}>
                  <span>No.</span>
                  <span>Time</span>
                  <span>Type</span>
                  <span>Source</span>
                  <span>Destination</span>
                  <span>Query Type</span>
                  <span>Protocol</span>
                  <span>Domain / Info</span>
                  <span>AI Verdict</span>
                </div>

                {/* Rows */}
                {(() => {
                  const q = dnsSearchFilter.toLowerCase();
                  const filtered = dnsLog.filter((row) => {
                    if (dnsTypeFilter !== "ALL" && row.event_type !== dnsTypeFilter) return false;
                    if (q && !row.domain?.toLowerCase().includes(q) && !row.src_ip?.includes(q) && !row.dst_ip?.includes(q) && !row.resolved_ip?.includes(q)) return false;
                    return true;
                  });

                  if (filtered.length === 0) {
                    return (
                      <div style={{ padding: "36px 16px", textAlign: "center", color: "var(--text-dim)", fontSize: 11, display: "flex", flexDirection: "column", alignItems: "center", gap: 10 }}>
                        <Globe size={28} style={{ opacity: 0.25 }} />
                        {dnsLog.length === 0 ? (
                          <>
                            <span>Listening on {selectedInterface} wire... DNS lookups, TLS SNI, and HTTP/3 QUIC sites will stream here live.</span>
                            {domainActivities.length > 0 && (
                              <button
                                onClick={() => setDomainsSubTab("sites")}
                                style={{
                                  fontSize: 11, fontWeight: 700, padding: "5px 14px", borderRadius: 5,
                                  background: "rgba(16,185,129,0.18)", color: "#10b981",
                                  border: "1px solid rgba(16,185,129,0.4)", cursor: "pointer",
                                }}
                              >
                                View {domainActivities.length} Active Flow Connections
                              </button>
                            )}
                          </>
                        ) : (
                          <>
                            <span style={{ color: "#f59e0b" }}>
                              No events match filter (Type: {dnsTypeFilter}{dnsSearchFilter ? `, Search: "${dnsSearchFilter}"` : ""}).
                            </span>
                            <span style={{ fontSize: 10, color: "var(--text-dim)" }}>
                              ({dnsLog.length} total events captured on wire)
                            </span>
                            <button
                              onClick={() => {
                                setDnsSearchFilter("");
                                setDnsTypeFilter("ALL");
                              }}
                              style={{
                                marginTop: 4,
                                fontSize: 11, fontWeight: 700, padding: "5px 14px", borderRadius: 5,
                                background: "rgba(56,189,248,0.18)", color: "#38bdf8",
                                border: "1px solid rgba(56,189,248,0.4)", cursor: "pointer",
                                display: "flex", alignItems: "center", gap: 6,
                              }}
                            >
                              Reset Filter & Show All {dnsLog.length} Wire Events
                            </button>
                          </>
                        )}
                      </div>
                    );
                  }

                  const typeColor: Record<string, string> = {
                    DNS_QUERY:    "#38bdf8",
                    DNS_RESPONSE: "#10b981",
                    TLS_SNI:      "#a855f7",
                    QUIC_SNI:     "#22d3ee",
                    HTTP_HOST:    "#f59e0b",
                  };
                  const typeBadge: Record<string, string> = {
                    DNS_QUERY: "DNS ?", DNS_RESPONSE: "DNS OK", TLS_SNI: "TLS SNI", QUIC_SNI: "QUIC H3", HTTP_HOST: "HTTP",
                  };

                  return (
                    <div style={{ maxHeight: 420, overflowY: "auto" }}>
                      {filtered.map((row, idx) => {
                        const isAttack = row.is_attack;
                        const verdictColor = isAttack
                          ? (row.threat_level === "CRITICAL" ? "#ef4444" : row.threat_level === "HIGH" ? "#f97316" : "#f59e0b")
                          : "#10b981";
                        const tc = typeColor[row.event_type] ?? "#64748b";
                        const selected = selectedDnsRow?.id === row.id;
                        const timeStr = row.timestamp ? row.timestamp.substring(11, 23) : "â€”";

                        return (
                          <div key={row.id ?? idx}>
                            <div
                              onClick={() => setSelectedDnsRow(selected ? null : row)}
                              style={{
                                display: "grid",
                                gridTemplateColumns: "52px 90px 70px 150px 150px 90px 80px 1fr 130px",
                                gap: 0, padding: "5px 10px", cursor: "pointer",
                                background: isAttack
                                  ? (selected ? `${verdictColor}18` : (idx % 2 === 0 ? "rgba(239,68,68,0.04)" : "rgba(239,68,68,0.02)"))
                                  : (selected ? "rgba(56,189,248,0.07)" : (idx % 2 === 0 ? "rgba(255,255,255,0.015)" : "transparent")),
                                borderLeft: isAttack ? `2px solid ${verdictColor}` : selected ? "2px solid #38bdf8" : "2px solid transparent",
                                transition: "background 0.1s",
                                fontSize: 10, alignItems: "center",
                              }}
                              onMouseEnter={(e) => { if (!selected) e.currentTarget.style.background = "rgba(56,189,248,0.05)"; }}
                              onMouseLeave={(e) => { if (!selected) e.currentTarget.style.background = isAttack ? (idx % 2 === 0 ? "rgba(239,68,68,0.04)" : "rgba(239,68,68,0.02)") : (idx % 2 === 0 ? "rgba(255,255,255,0.015)" : "transparent"); }}
                            >
                              {/* No. */}
                              <span style={{ color: "var(--text-dim)", fontSize: 9 }}>{row.id}</span>
                              {/* Time */}
                              <span style={{ color: "var(--text-muted)", fontSize: 9 }}>{timeStr}</span>
                              {/* Type badge */}
                              <span style={{
                                fontSize: 8, fontWeight: 800, padding: "2px 5px", borderRadius: 3,
                                background: `${tc}18`, color: tc, border: `1px solid ${tc}44`,
                                whiteSpace: "nowrap",
                              }}>{typeBadge[row.event_type] ?? row.event_type}</span>
                              {/* Source */}
                              <span style={{ color: "#e2e8f0", fontSize: 9, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                {row.src_ip}<span style={{ color: "#38bdf8" }}>:{row.src_port}</span>
                              </span>
                              {/* Destination */}
                              <span style={{ color: "#e2e8f0", fontSize: 9, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                {row.dst_ip}<span style={{ color: "#f97316" }}>:{row.dst_port}</span>
                              </span>
                              {/* Query Type */}
                              <span style={{ color: "var(--text-dim)", fontSize: 9 }}>{row.query_type}</span>
                              {/* Protocol */}
                              <span style={{ color: "var(--text-dim)", fontSize: 9 }}>{row.proto}</span>
                              {/* Domain / Info â€” the main Wireshark "Info" column */}
                              <div style={{ overflow: "hidden", display: "flex", flexDirection: "column", gap: 1 }}>
                                <span style={{ color: "#fff", fontWeight: 700, fontSize: 10, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                  {row.domain}
                                  {row.resolved_ip && (
                                    <span style={{ color: "#10b981", fontWeight: 400, marginLeft: 6 }}>â†’ {row.resolved_ip}</span>
                                  )}
                                </span>
                                <span style={{ color: "var(--text-dim)", fontSize: 8, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                  {row.friendly_name} Â· {row.activity}
                                </span>
                              </div>
                              {/* AI Verdict */}
                              <span style={{
                                fontSize: 9, fontWeight: 800, padding: "2px 7px", borderRadius: 999,
                                background: `${verdictColor}15`, color: verdictColor,
                                border: `1px solid ${verdictColor}40`,
                                whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
                                boxShadow: isAttack ? `0 0 6px ${verdictColor}33` : "none",
                              }}>
                                {isAttack ? `âš  ${row.threat_verdict}` : "âœ“ BENIGN"}
                              </span>
                            </div>

                            {/* Expanded detail row */}
                            {selected && (
                              <div style={{
                                padding: "12px 16px",
                                background: "rgba(0,0,0,0.55)",
                                borderTop: `1px solid ${tc}44`,
                                borderBottom: `1px solid ${tc}44`,
                                animation: "fadeIn 0.15s ease",
                              }}>
                                <div style={{
                                  display: "flex",
                                  justifyContent: "space-between",
                                  alignItems: "center",
                                  marginBottom: 10,
                                  paddingBottom: 6,
                                  borderBottom: "1px solid rgba(255,255,255,0.08)",
                                }}>
                                  <span style={{ fontSize: 10, fontWeight: 800, color: tc, textTransform: "uppercase", letterSpacing: 0.6 }}>
                                    Packet #{row.id} Inspection - {row.domain}
                                  </span>
                                  <button
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setSelectedDnsRow(null);
                                    }}
                                    style={{
                                      display: "inline-flex", alignItems: "center", gap: 4,
                                      fontSize: 10, fontWeight: 700, padding: "3px 10px", borderRadius: 4,
                                      background: "rgba(255,255,255,0.08)", border: "1px solid rgba(255,255,255,0.22)",
                                      color: "#fff", cursor: "pointer",
                                    }}
                                    title="Close packet details"
                                  >
                                    <X size={11} /> Close
                                  </button>
                                </div>

                                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "8px 24px", fontSize: 10 }}>
                                  <div>
                                    <span style={{ color: "var(--text-dim)" }}>Event Type: </span>
                                    <span style={{ color: tc, fontWeight: 700 }}>{row.event_type}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: "var(--text-dim)" }}>Domain: </span>
                                    <span style={{ color: "#fff", fontWeight: 700 }}>{row.domain}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: "var(--text-dim)" }}>Resolved IP: </span>
                                    <span style={{ color: "#10b981" }}>{row.resolved_ip || "None"}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: "var(--text-dim)" }}>Source: </span>
                                    <span style={{ color: "#e2e8f0" }}>{row.src_ip}:{row.src_port}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: "var(--text-dim)" }}>Destination: </span>
                                    <span style={{ color: "#e2e8f0" }}>{row.dst_ip}:{row.dst_port}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: "var(--text-dim)" }}>Query Type: </span>
                                    <span style={{ color: "#38bdf8" }}>{row.query_type}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: "var(--text-dim)" }}>Friendly Name: </span>
                                    <span style={{ color: "#fff" }}>{row.friendly_name}</span>
                                  </div>
                                  <div style={{ gridColumn: "2 / -1" }}>
                                    <span style={{ color: "var(--text-dim)" }}>Activity: </span>
                                    <span style={{ color: "#fff" }}>{row.activity}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: "var(--text-dim)" }}>Timestamp: </span>
                                    <span style={{ color: "var(--text-muted)" }}>{row.timestamp}</span>
                                  </div>
                                  <div style={{ gridColumn: "2 / -1" }}>
                                    <span style={{ color: "var(--text-dim)" }}>MEIC-ViT Verdict: </span>
                                    <span style={{ color: verdictColor, fontWeight: 800 }}>
                                      {row.threat_verdict} · {row.threat_level} · {(row.confidence * 100).toFixed(1)}% confidence
                                    </span>
                                  </div>
                                </div>
                                {isAttack && (
                                  <IncidentLocationCard
                                    details={getIncidentDetails(
                                      row.threat_verdict,
                                      row.src_ip,
                                      row.src_port,
                                      row.dst_ip,
                                      row.dst_port,
                                      row.domain,
                                      row.proto,
                                      row.confidence,
                                      undefined,
                                      undefined,
                                      undefined,
                                      undefined,
                                      selectedInterface
                                    )}
                                    onOpenModal={() =>
                                      setActiveIncidentModal(
                                        getIncidentDetails(
                                          row.threat_verdict,
                                          row.src_ip,
                                          row.src_port,
                                          row.dst_ip,
                                          row.dst_port,
                                          row.domain,
                                          row.proto,
                                          row.confidence,
                                          undefined,
                                          undefined,
                                          undefined,
                                          undefined,
                                          selectedInterface
                                        )
                                      )
                                    }
                                    onQuarantine={() => setQuarantined(!quarantined)}
                                    isQuarantined={quarantined}
                                  />
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  );
                })()}
              </div>
            )}

{/* Wireshark-Grade Live Wire Flow Dissector Station */}
            {liveViewTab === "dissector" && (
            <div
              style={{
                background: "rgba(5, 10, 20, 0.75)",
                border: "1px solid rgba(56, 189, 248, 0.2)",
                borderRadius: 12,
                padding: "14px 16px",
                boxShadow: "0 8px 32px rgba(0,0,0,0.45)",
                display: "flex",
                flexDirection: "column",
                gap: 12,
              }}
            >
              {/* Toolbar: Title, Filter, Protocol Selector, and PCAP Export */}
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#38bdf8", boxShadow: "0 0 8px #38bdf8" }} />
                    <span style={{ fontSize: 12, fontWeight: 800, color: "#fff", textTransform: "uppercase", letterSpacing: 0.8, fontFamily: "var(--font-mono)" }}>
                      Wireshark-Grade Live Wire Dissector
                    </span>
                  </div>
                  <span style={{
                    fontSize: 9, fontWeight: 700, padding: "2px 8px", borderRadius: 4,
                    background: "rgba(56, 189, 248, 0.15)", color: "#38bdf8", border: "1px solid rgba(56, 189, 248, 0.3)",
                    fontFamily: "var(--font-mono)",
                  }}>
                    NPCAP WIRE STREAM
                  </span>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  {/* Protocol Filter Pills */}
                  <div style={{ display: "flex", background: "rgba(0,0,0,0.4)", padding: 2, borderRadius: 6, border: "1px solid rgba(255,255,255,0.08)" }}>
                    {(["ALL", "TCP", "UDP", "DNS", "ICMP"] as const).map((proto) => (
                      <button
                        key={proto}
                        onClick={() => setFlowProtoFilter(proto)}
                        style={{
                          fontSize: 10,
                          fontWeight: 700,
                          fontFamily: "var(--font-mono)",
                          padding: "3px 8px",
                          borderRadius: 4,
                          background: flowProtoFilter === proto ? "rgba(56,189,248,0.25)" : "transparent",
                          color: flowProtoFilter === proto ? "#38bdf8" : "var(--text-muted)",
                          border: flowProtoFilter === proto ? "1px solid rgba(56,189,248,0.4)" : "1px solid transparent",
                          cursor: "pointer",
                        }}
                      >
                        {proto}
                      </button>
                    ))}
                  </div>

                  {/* Search / Port / IP Filter */}
                  <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
                    <Search size={12} style={{ position: "absolute", left: 8, color: "var(--text-muted)" }} />
                    <input
                      type="text"
                      value={flowSearchFilter}
                      onChange={(e) => setFlowSearchFilter(e.target.value)}
                      placeholder="Filter: domain, IP, port (e.g. google.com, :443, 1.1.1.1)"
                      style={{
                        padding: "4px 8px 4px 26px",
                        fontSize: 11,
                        fontFamily: "var(--font-mono)",
                        background: "rgba(0,0,0,0.5)",
                        border: "1px solid rgba(255,255,255,0.12)",
                        borderRadius: 6,
                        color: "#fff",
                        width: 220,
                        outline: "none",
                      }}
                    />
                    {flowSearchFilter && (
                      <button
                        onClick={() => setFlowSearchFilter("")}
                        style={{ position: "absolute", right: 6, background: "none", border: "none", color: "var(--text-muted)", cursor: "pointer" }}
                      >
                        <X size={11} />
                      </button>
                    )}
                  </div>

                  {/* Export PCAP to Wireshark Button */}
                  <a
                    href={API.downloadPcapUrl}
                    download={`unisecure_live_${Date.now()}.pcap`}
                    title="Export raw packets to a .pcap file openable directly in Wireshark"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 5,
                      padding: "5px 11px",
                      borderRadius: 6,
                      background: "linear-gradient(135deg, rgba(14,165,233,0.2), rgba(30,58,138,0.3))",
                      border: "1px solid rgba(56,189,248,0.4)",
                      color: "#38bdf8",
                      fontSize: 11,
                      fontWeight: 700,
                      fontFamily: "var(--font-mono)",
                      textDecoration: "none",
                      boxShadow: "0 0 10px rgba(56,189,248,0.15)",
                      cursor: "pointer",
                      transition: "all 0.15s",
                    }}
                  >
                    <FileDown size={13} />
                    <span>EXPORT WIRESHARK (.PCAP)</span>
                  </a>
                </div>
              </div>

              {/* Wireshark-Style Tabular Dissector View */}
              <div
                style={{
                  maxHeight: 220,
                  overflowY: "auto",
                  border: "1px solid rgba(255,255,255,0.08)",
                  borderRadius: 8,
                  background: "rgba(0,0,0,0.6)",
                }}
              >
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 10, fontFamily: "var(--font-mono)" }}>
                  <thead style={{ position: "sticky", top: 0, background: "rgba(10, 18, 30, 0.95)", borderBottom: "1px solid rgba(56,189,248,0.25)", zIndex: 2 }}>
                    <tr style={{ color: "var(--text-dim)", textAlign: "left" }}>
                      <th style={{ padding: "6px 8px", width: 35 }}>#</th>
                      <th style={{ padding: "6px 8px", width: 65 }}>TIME</th>
                      <th style={{ padding: "6px 8px", width: 55 }}>PROTO</th>
                      <th style={{ padding: "6px 8px" }}>SOURCE IP : SPORT</th>
                      <th style={{ padding: "6px 4px", width: 20 }}></th>
                      <th style={{ padding: "6px 8px" }}>DESTINATION IP : DPORT</th>
                      <th style={{ padding: "6px 8px", width: 85 }}>SERVICE</th>
                      <th style={{ padding: "6px 8px", width: 95 }}>FLAGS</th>
                      <th style={{ padding: "6px 8px", width: 90 }}>PKTS / SIZE</th>
                      <th style={{ padding: "6px 8px", width: 60 }}>DURATION</th>
                      <th style={{ padding: "6px 8px", width: 70, textAlign: "center" }}>INSPECT</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentFlows.length === 0 ? (
                      <tr>
                        <td colSpan={11} style={{ padding: "20px 0", textAlign: "center", color: "var(--text-muted)" }}>
                          Listening on interface &apos;{selectedInterface}&apos;... Packets and 5-tuple ports will stream live as traffic flows.
                        </td>
                      </tr>
                    ) : (
                      recentFlows
                        .filter((f) => {
                          if (flowProtoFilter !== "ALL") {
                            if (flowProtoFilter === "DNS") {
                              const isDns = (f.service && f.service.includes("DNS")) || f.src_port === 53 || f.dst_port === 53 || !!f.domain;
                              if (!isDns) return false;
                            } else if (f.proto !== flowProtoFilter) {
                              return false;
                            }
                          }
                          if (!flowSearchFilter) return true;
                          const q = flowSearchFilter.toLowerCase();
                          return (
                            f.src.toLowerCase().includes(q) ||
                            f.dst.toLowerCase().includes(q) ||
                            (f.service && f.service.toLowerCase().includes(q)) ||
                            (f.flags && f.flags.toLowerCase().includes(q)) ||
                            (f.src_port && String(f.src_port).includes(q)) ||
                            (f.dst_port && String(f.dst_port).includes(q)) ||
                            (f.domain && f.domain.toLowerCase().includes(q)) ||
                            (f.friendly && f.friendly.toLowerCase().includes(q)) ||
                            (f.src_ip && f.src_ip.toLowerCase().includes(q)) ||
                            (f.dst_ip && f.dst_ip.toLowerCase().includes(q))
                          );
                        })
                        .slice()
                        .reverse()
                        .map((f, idx) => {
                          const isSelected = selectedDissectFlow?.src === f.src && selectedDissectFlow?.dst === f.dst;
                          const protoColor = f.proto === "TCP" ? "#a78bfa" : f.proto === "UDP" ? "#fbbf24" : "#34d399";
                          return (
                            <tr
                              key={idx}
                              onClick={() => setSelectedDissectFlow(isSelected ? null : f)}
                              style={{
                                cursor: "pointer",
                                borderBottom: "1px solid rgba(255,255,255,0.03)",
                                background: isSelected
                                  ? "rgba(56, 189, 248, 0.16)"
                                  : idx === 0
                                  ? "rgba(56, 189, 248, 0.06)"
                                  : idx % 2 === 0
                                  ? "rgba(255,255,255,0.01)"
                                  : "transparent",
                                transition: "background 0.1s",
                              }}
                            >
                              <td style={{ padding: "5px 8px", color: "var(--text-dim)" }}>{idx + 1}</td>
                              <td style={{ padding: "5px 8px", color: "var(--text-muted)" }}>{f.timestamp ?? "â€”"}</td>
                              <td style={{ padding: "5px 8px" }}>
                                <span style={{
                                  padding: "1px 5px",
                                  borderRadius: 3,
                                  fontSize: 9,
                                  fontWeight: 800,
                                  background: `${protoColor}18`,
                                  color: protoColor,
                                  border: `1px solid ${protoColor}44`,
                                }}>
                                  {f.proto}
                                </span>
                              </td>
                              <td style={{ padding: "5px 8px" }}>
                                <span style={{ color: "#e2e8f0" }}>{f.src_ip ?? f.src.split(":")[0]}</span>
                                <span style={{
                                  marginLeft: 6,
                                  padding: "1px 4px",
                                  borderRadius: 3,
                                  background: "rgba(56,189,248,0.15)",
                                  color: "#38bdf8",
                                  fontWeight: 700,
                                  border: "1px solid rgba(56,189,248,0.3)",
                                }}>
                                  :{f.src_port ?? f.src.split(":")[1]}
                                </span>
                              </td>
                              <td style={{ padding: "5px 4px", color: "var(--text-dim)", textAlign: "center" }}>â†’</td>
                              <td style={{ padding: "5px 8px" }}>
                                <div>
                                  <span style={{ color: "#e2e8f0" }}>{f.dst_ip ?? f.dst.split(":")[0]}</span>
                                  <span style={{
                                    marginLeft: 6,
                                    padding: "1px 4px",
                                    borderRadius: 3,
                                    background: "rgba(249,115,22,0.15)",
                                    color: "#f97316",
                                    fontWeight: 700,
                                    border: "1px solid rgba(249,115,22,0.3)",
                                  }}>
                                    :{f.dst_port ?? f.dst.split(":")[1]}
                                  </span>
                                </div>
                                {f.domain && (
                                  <div
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setDnsSearchFilter(f.domain!);
                                      setLiveViewTab("domains");
                                    }}
                                    title={`Click to filter DNS log for ${f.domain}`}
                                    style={{
                                      marginTop: 2, fontSize: 9, fontWeight: 700,
                                      color: "#38bdf8", cursor: "pointer",
                                      display: "flex", alignItems: "center", gap: 3,
                                    }}
                                  >
                                    <Globe size={9} /> {f.domain}
                                  </div>
                                )}
                              </td>
                              <td style={{ padding: "5px 8px" }}>
                                <span style={{
                                  fontSize: 9,
                                  color: f.service?.includes("443") || f.service?.includes("HTTPS") ? "#38bdf8" : f.service?.includes("DNS") ? "#fbbf24" : "#94a3b8",
                                  fontWeight: 600,
                                }}>
                                  {f.service ?? "TCP"}
                                </span>
                                {/* Domain name badge — the site name behind the raw IP */}
                                {f.domain && (
                                  <div style={{
                                    marginTop: 2, fontSize: 8, fontWeight: 700,
                                    color: "#38bdf8", fontFamily: "var(--font-mono)",
                                    overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                                    maxWidth: 100,
                                  }} title={f.domain}>
                                    🌐 {f.domain}
                                  </div>
                                )}
                              </td>
                              <td style={{ padding: "5px 8px" }}>
                                <span style={{
                                  fontSize: 9,
                                  padding: "1px 4px",
                                  borderRadius: 3,
                                  background: "rgba(255,255,255,0.05)",
                                  color: f.flags?.includes("SYN") ? "#f43f5e" : f.flags?.includes("FIN") ? "#eab308" : "#cbd5e1",
                                  border: "1px solid rgba(255,255,255,0.08)",
                                }}>
                                  {f.flags ?? f.proto}
                                </span>
                              </td>
                              <td style={{ padding: "5px 8px", color: "var(--text-muted)" }}>
                                {f.packets} pkts ({f.bytes >= 1024 ? `${(f.bytes / 1024).toFixed(1)}K` : f.bytes} B)
                              </td>
                              <td style={{ padding: "5px 8px", color: "var(--text-dim)" }}>
                                {f.duration_ms} ms
                              </td>
                              <td style={{ padding: "5px 8px", textAlign: "center" }}>
                                <div style={{ display: "flex", gap: 4, justifyContent: "center", alignItems: "center" }}>
                                  {/* DNS lookup cross-link — switches to DNS log tab pre-filtered to this domain */}
                                  {(f.domain || f.dst_ip) && (
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setDnsSearchFilter(f.domain || f.dst_ip || "");
                                        setLiveViewTab("domains");
                                      }}
                                      title={`Search DNS log for ${f.domain || f.dst_ip}`}
                                      style={{
                                        fontSize: 9, fontWeight: 700, padding: "2px 5px", borderRadius: 3,
                                        background: "rgba(16,185,129,0.12)", color: "#10b981",
                                        border: "1px solid rgba(16,185,129,0.3)", cursor: "pointer",
                                        display: "flex", alignItems: "center", gap: 3,
                                      }}
                                    >
                                      <Globe size={8} /> DNS
                                    </button>
                                  )}
                                  <button
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setSelectedDissectFlow(isSelected ? null : f);
                                    }}
                                    style={{
                                      fontSize: 9,
                                      fontWeight: 700,
                                      padding: "2px 6px",
                                      borderRadius: 3,
                                      background: isSelected ? "#38bdf8" : "rgba(255,255,255,0.06)",
                                      color: isSelected ? "#000" : "var(--accent-cyan)",
                                      border: "1px solid rgba(56,189,248,0.3)",
                                      cursor: "pointer",
                                    }}
                                  >
                                    {isSelected ? "CLOSE" : "TRACK"}
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Wireshark Packet Dissector Inspector Panel (Detailed 5-Tuple & Protocol Dissection) */}
              {selectedDissectFlow && (
                <div
                  style={{
                    background: "linear-gradient(135deg, rgba(8, 15, 30, 0.95), rgba(4, 8, 16, 0.95))",
                    border: "1px solid rgba(56, 189, 248, 0.4)",
                    borderRadius: 8,
                    padding: 14,
                    display: "flex",
                    flexDirection: "column",
                    gap: 10,
                    boxShadow: "0 4px 20px rgba(0,0,0,0.6)",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", borderBottom: "1px solid rgba(255,255,255,0.08)", paddingBottom: 8 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span style={{ fontSize: 11, fontWeight: 800, color: "var(--accent-cyan)", fontFamily: "var(--font-mono)", textTransform: "uppercase" }}>
                        Wireshark Flow Dissector Analysis
                      </span>
                      <span style={{ fontSize: 10, color: "var(--text-muted)", fontFamily: "var(--font-mono)" }}>
                        {selectedDissectFlow.src} â†’ {selectedDissectFlow.dst} ({selectedDissectFlow.proto})
                      </span>
                    </div>
                    <button
                      onClick={() => setSelectedDissectFlow(null)}
                      style={{
                        display: "inline-flex", alignItems: "center", gap: 4,
                        fontSize: 10, fontWeight: 700, padding: "3px 9px", borderRadius: 4,
                        background: "rgba(255,255,255,0.08)", border: "1px solid rgba(255,255,255,0.2)",
                        color: "#e2e8f0", cursor: "pointer",
                      }}
                      title="Close dissector details"
                    >
                      <X size={12} /> Close
                    </button>
                  </div>

                  <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 10 }}>

                    {/* Layer 7 — Application / DNS Resolution */}
                    {selectedDissectFlow.domain && (
                      <div style={{
                        background: "rgba(56,189,248,0.07)", padding: "10px 12px", borderRadius: 6,
                        border: "1px solid rgba(56,189,248,0.25)", gridColumn: "1 / -1",
                        display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8,
                      }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 10, fontFamily: "var(--font-mono)", fontSize: 10 }}>
                          <Globe size={14} color="#38bdf8" />
                          <div>
                            <span style={{ color: "var(--text-dim)" }}>Resolved Domain: </span>
                            <strong style={{ color: "#38bdf8", fontSize: 12 }}>{selectedDissectFlow.domain}</strong>
                            {selectedDissectFlow.friendly && (
                              <span style={{ color: "var(--text-dim)", marginLeft: 10 }}>({selectedDissectFlow.friendly})</span>
                            )}
                          </div>
                        </div>
                        <button
                          onClick={() => {
                            setDnsSearchFilter(selectedDissectFlow.domain!);
                            setLiveViewTab("domains");
                            setSelectedDissectFlow(null);
                          }}
                          style={{
                            fontSize: 10, fontWeight: 700, padding: "4px 12px", borderRadius: 5, cursor: "pointer",
                            background: "rgba(56,189,248,0.15)", color: "#38bdf8",
                            border: "1px solid rgba(56,189,248,0.4)",
                            display: "flex", alignItems: "center", gap: 5,
                          }}
                        >
                          <Search size={10} /> Search DNS log for "{selectedDissectFlow.domain}"
                        </button>
                      </div>
                    )}

                    {/* Layer 3 - IP Header */}
                    <div style={{ background: "rgba(0,0,0,0.4)", padding: "8px 12px", borderRadius: 6, border: "1px solid rgba(255,255,255,0.05)" }}>
                      <div style={{ fontSize: 9, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", marginBottom: 6 }}>
                        Layer 3 (Internet Protocol)
                      </div>
                      <div style={{ fontSize: 10, fontFamily: "var(--font-mono)", display: "flex", flexDirection: "column", gap: 3 }}>
                        <div><span style={{ color: "var(--text-dim)" }}>Source IP:</span> <strong style={{ color: "#38bdf8" }}>{selectedDissectFlow.src_ip ?? selectedDissectFlow.src.split(":")[0]}</strong></div>
                        <div><span style={{ color: "var(--text-dim)" }}>Destination IP:</span> <strong style={{ color: "#f97316" }}>{selectedDissectFlow.dst_ip ?? selectedDissectFlow.dst.split(":")[0]}</strong></div>
                        <div><span style={{ color: "var(--text-dim)" }}>Protocol ID:</span> <span style={{ color: "#e2e8f0" }}>{selectedDissectFlow.proto === "TCP" ? "6 (TCP)" : selectedDissectFlow.proto === "UDP" ? "17 (UDP)" : "1 (ICMP)"}</span></div>
                      </div>
                    </div>

                    {/* Layer 4 - Transport Header & Ports */}
                    <div style={{ background: "rgba(0,0,0,0.4)", padding: "8px 12px", borderRadius: 6, border: "1px solid rgba(255,255,255,0.05)" }}>
                      <div style={{ fontSize: 9, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", marginBottom: 6 }}>
                        Layer 4 (Transport & Ports)
                      </div>
                      <div style={{ fontSize: 10, fontFamily: "var(--font-mono)", display: "flex", flexDirection: "column", gap: 3 }}>
                        <div><span style={{ color: "var(--text-dim)" }}>Source Port (sport):</span> <strong style={{ color: "#38bdf8" }}>{selectedDissectFlow.src_port ?? selectedDissectFlow.src.split(":")[1]}</strong></div>
                        <div><span style={{ color: "var(--text-dim)" }}>Dest Port (dport):</span> <strong style={{ color: "#f97316" }}>{selectedDissectFlow.dst_port ?? selectedDissectFlow.dst.split(":")[1]}</strong> ({selectedDissectFlow.service ?? "Standard"})</div>
                        <div><span style={{ color: "var(--text-dim)" }}>TCP Flags:</span> <strong style={{ color: "#f43f5e" }}>[{selectedDissectFlow.flags ?? selectedDissectFlow.proto}]</strong></div>
                      </div>
                    </div>

                    {/* Flow Dynamics (CICFlowMeter) */}
                    <div style={{ background: "rgba(0,0,0,0.4)", padding: "8px 12px", borderRadius: 6, border: "1px solid rgba(255,255,255,0.05)" }}>
                      <div style={{ fontSize: 9, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", marginBottom: 6 }}>
                        Flow Dynamics (CICFlowMeter)
                      </div>
                      <div style={{ fontSize: 10, fontFamily: "var(--font-mono)", display: "flex", flexDirection: "column", gap: 3 }}>
                        <div><span style={{ color: "var(--text-dim)" }}>Total Packets:</span> <span style={{ color: "#e2e8f0" }}>{selectedDissectFlow.packets} pkts</span></div>
                        <div><span style={{ color: "var(--text-dim)" }}>Total Payload:</span> <span style={{ color: "#e2e8f0" }}>{selectedDissectFlow.bytes} Bytes ({((selectedDissectFlow.bytes) / 1024).toFixed(2)} KB)</span></div>
                        <div><span style={{ color: "var(--text-dim)" }}>Flow Duration:</span> <span style={{ color: "#e2e8f0" }}>{selectedDissectFlow.duration_ms} ms</span></div>
                        <div><span style={{ color: "var(--text-dim)" }}>Throughput Rate:</span> <span style={{ color: "var(--accent-cyan)" }}>{selectedDissectFlow.flow_bytes_s ?? (selectedDissectFlow.duration_ms > 0 ? ((selectedDissectFlow.bytes / selectedDissectFlow.duration_ms) * 1000).toFixed(1) : 0)} B/s</span></div>
                      </div>
                    </div>

                    {/* Wireshark Filter Hint */}
                    <div style={{ background: "rgba(0,0,0,0.4)", padding: "8px 12px", borderRadius: 6, border: "1px solid rgba(255,255,255,0.05)" }}>
                      <div style={{ fontSize: 9, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", marginBottom: 6 }}>
                        Direct Wireshark Display Filter
                      </div>
                      <div style={{ fontSize: 9, fontFamily: "var(--font-mono)", color: "var(--accent-cyan)", background: "rgba(0,0,0,0.6)", padding: "6px 8px", borderRadius: 4, border: "1px dashed rgba(56,189,248,0.4)", userSelect: "all", wordBreak: "break-all" }}>
                        ip.addr == {selectedDissectFlow.src_ip ?? selectedDissectFlow.src.split(":")[0]} &amp;&amp; {selectedDissectFlow.proto.toLowerCase()}.port == {selectedDissectFlow.dst_port ?? selectedDissectFlow.dst.split(":")[1]}
                      </div>
                      <div style={{ fontSize: 9, color: "var(--text-muted)", marginTop: 4 }}>
                        Paste this into Wireshark&apos;s filter bar to isolate this exact session.
                      </div>
                    </div>

                    {/* Incident Location & Forensic Dossier for Hostile / Anomalous Flow */}
                    {((selectedDissectFlow.threat_level && selectedDissectFlow.threat_level !== "LOW") ||
                      (selectedDissectFlow.threat_verdict && !isBenignPrediction(selectedDissectFlow.threat_verdict))) && (
                      <div style={{ gridColumn: "1 / -1" }}>
                        <IncidentLocationCard
                          details={getIncidentDetails(
                            selectedDissectFlow.threat_verdict || "Anomalous Flow Activity",
                            selectedDissectFlow.src_ip || selectedDissectFlow.src.split(":")[0],
                            selectedDissectFlow.src_port || parseInt(selectedDissectFlow.src.split(":")[1] || "0", 10),
                            selectedDissectFlow.dst_ip || selectedDissectFlow.dst.split(":")[0],
                            selectedDissectFlow.dst_port || parseInt(selectedDissectFlow.dst.split(":")[1] || "0", 10),
                            selectedDissectFlow.domain,
                            selectedDissectFlow.proto,
                            selectedDissectFlow.confidence || 0.95,
                            selectedDissectFlow.packets,
                            selectedDissectFlow.bytes,
                            selectedDissectFlow.duration_ms,
                            selectedDissectFlow.flags,
                            selectedInterface
                          )}
                          onOpenModal={() =>
                            setActiveIncidentModal(
                              getIncidentDetails(
                                selectedDissectFlow.threat_verdict || "Anomalous Flow Activity",
                                selectedDissectFlow.src_ip || selectedDissectFlow.src.split(":")[0],
                                selectedDissectFlow.src_port || parseInt(selectedDissectFlow.src.split(":")[1] || "0", 10),
                                selectedDissectFlow.dst_ip || selectedDissectFlow.dst.split(":")[0],
                                selectedDissectFlow.dst_port || parseInt(selectedDissectFlow.dst.split(":")[1] || "0", 10),
                                selectedDissectFlow.domain,
                                selectedDissectFlow.proto,
                                selectedDissectFlow.confidence || 0.95,
                                selectedDissectFlow.packets,
                                selectedDissectFlow.bytes,
                                selectedDissectFlow.duration_ms,
                                selectedDissectFlow.flags,
                                selectedInterface
                              )
                            )
                          }
                          onQuarantine={() => setQuarantined(!quarantined)}
                          isQuarantined={quarantined}
                        />
                      </div>
                    )}

                    {/* One-click Incident Forensic Deep Dive & Close buttons */}
                    <div style={{ gridColumn: "1 / -1", display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 4 }}>
                      <button
                        onClick={() =>
                          setActiveIncidentModal(
                            getIncidentDetails(
                              selectedDissectFlow.threat_verdict || (selectedDissectFlow.threat_level && selectedDissectFlow.threat_level !== "LOW" ? "Suspicious Flow Vector" : "Flow Connection Session"),
                              selectedDissectFlow.src_ip || selectedDissectFlow.src.split(":")[0],
                              selectedDissectFlow.src_port || parseInt(selectedDissectFlow.src.split(":")[1] || "0", 10),
                              selectedDissectFlow.dst_ip || selectedDissectFlow.dst.split(":")[0],
                              selectedDissectFlow.dst_port || parseInt(selectedDissectFlow.dst.split(":")[1] || "0", 10),
                              selectedDissectFlow.domain,
                              selectedDissectFlow.proto,
                              selectedDissectFlow.confidence || 0.95,
                              selectedDissectFlow.packets,
                              selectedDissectFlow.bytes,
                              selectedDissectFlow.duration_ms,
                              selectedDissectFlow.flags,
                              selectedInterface
                            )
                          )
                        }
                        style={{
                          fontSize: 10, fontWeight: 700, padding: "5px 12px", borderRadius: 5,
                          background: "rgba(239,68,68,0.15)", color: "#ef4444", border: "1px solid rgba(239,68,68,0.4)",
                          cursor: "pointer", display: "flex", alignItems: "center", gap: 6,
                        }}
                      >
                        <MapPin size={11} /> Open Forensic Location Dossier
                      </button>
                      <button
                        onClick={() => setSelectedDissectFlow(null)}
                        style={{
                          fontSize: 10, fontWeight: 700, padding: "5px 12px", borderRadius: 5,
                          background: "rgba(255,255,255,0.08)", color: "#e2e8f0", border: "1px solid rgba(255,255,255,0.2)",
                          cursor: "pointer", display: "flex", alignItems: "center", gap: 5,
                        }}
                      >
                        <X size={11} /> Close Details
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
            )}

          </div>
        )}

        {/* Quick Threat Test Vector Chips */}
        <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid rgba(255,255,255,0.06)", display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
          <span style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.8, marginRight: 4, fontFamily: "var(--font-mono)" }}>
            Quick Vectors:
          </span>
          {[
            { label: "DDoS SYN Flood", dot: "#ef4444", attack: "DDoS Attack" },
            { label: "PortScan Recon", dot: "#f97316", attack: "PortScan Probe" },
            { label: "Botnet C2 Beacon", dot: "#f59e0b", attack: "Botnet C2 Beaconing" },
            { label: "Zero-Day APT", dot: "#38bdf8", attack: "Zero-Day APT Exfiltration" },
            { label: "UNSW Exploits", dot: "#ef4444", attack: "UNSW Exploits" },
            { label: "UNSW Generic", dot: "#f43f5e", attack: "UNSW Generic" },
            { label: "UNSW Worms", dot: "#dc2626", attack: "UNSW Worms" },
            { label: "UNSW Normal", dot: "#10b981", attack: "UNSW Normal" },
            { label: "Benign Baseline", dot: "#10b981", attack: "Normal Traffic" },
          ].map((item) => (
            <button
              key={item.label}
              disabled={loading}
              onClick={async () => {
                if (inputMode === "live") {
                  setLoading(true);
                  try {
                    const res = await API.injectLiveAttack(item.attack, 35);
                    if (res.result && res.result.windows && res.result.windows.length > 0) {
                      setResult(res.result);
                      setSelectedWindow(res.result.windows[res.result.windows.length - 1]);
                    }
                    const st = await API.getLiveStatus();
                    setLiveStats({
                      packets: st.packets_captured,
                      flows: st.flows_completed,
                      windows: st.windows_processed,
                      error: st.error,
                    });
                    if (st.recent_flows) setRecentFlows(st.recent_flows);
                  } catch (e: any) {
                    setError(e.message ?? "Attack injection failed");
                  } finally {
                    setLoading(false);
                  }
                } else {
                  setInputMode("stream");
                  setStreamAttack(item.attack);
                  runStream(item.attack);
                }
              }}
              style={{
                fontSize: 11,
                fontWeight: 600,
                fontFamily: "var(--font-mono)",
                padding: "4px 10px",
                borderRadius: 999,
                background: "rgba(255, 255, 255, 0.03)",
                border: "1px solid rgba(255, 255, 255, 0.09)",
                color: "var(--text-muted)",
                cursor: "pointer",
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                transition: "all 0.18s cubic-bezier(0.16, 1, 0.3, 1)",
                boxShadow: "0 1px 3px rgba(0,0,0,0.3)",
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.color = "#fff";
                e.currentTarget.style.background = "rgba(255, 255, 255, 0.07)";
                e.currentTarget.style.borderColor = `${item.dot}80`;
                e.currentTarget.style.boxShadow = `0 0 10px ${item.dot}33`;
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.color = "var(--text-muted)";
                e.currentTarget.style.background = "rgba(255, 255, 255, 0.03)";
                e.currentTarget.style.borderColor = "rgba(255, 255, 255, 0.09)";
                e.currentTarget.style.boxShadow = "0 1px 3px rgba(0,0,0,0.3)";
              }}
            >
              <span style={{
                width: 7,
                height: 7,
                borderRadius: "50%",
                background: item.dot,
                boxShadow: `0 0 6px ${item.dot}`,
                flexShrink: 0,
              }} />
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* â”€â”€ Loading scanner â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      {loading && (
        <div style={{
          background: "linear-gradient(135deg, rgba(8,16,32,0.97), rgba(12,23,44,0.97))",
          border: "1px solid var(--border)", borderRadius: "var(--radius-md)", padding: "32px 24px",
          textAlign: "center", position: "relative", overflow: "hidden",
          boxShadow: "var(--shadow-card)",
        }}>
          <div style={{
            position: "absolute", left: 0, right: 0,
            top: `${scanLine}%`, height: 2,
            background: "linear-gradient(90deg, transparent, var(--accent-cyan), transparent)",
            transition: "top 0.04s linear",
            boxShadow: "0 0 12px var(--accent-cyan)",
          }} />
          <Cpu size={32} color="var(--accent-cyan)" style={{ marginBottom: 12 }} />
          <div style={{ fontSize: 15, fontWeight: 800, color: "#fff", letterSpacing: -0.2 }}>MEIC-ViT Neural Inference Running</div>
          <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4, fontFamily: "var(--font-mono)" }}>
            Mapping 35 normalized flows â†’ 35Ã—35 RGB tensors â†’ Multi-Head Attentionâ€¦
          </div>
          <div style={{ display: "flex", justifyContent: "center", gap: 14, marginTop: 18, flexWrap: "wrap" }}>
            {["Path A: Global Volumetric", "Path B: Row-Visual Convolutions", "Path C: Multi-Head Transformer"].map((p, i) => (
              <div key={p} style={{
                fontSize: 10, color: "var(--accent-cyan)", fontFamily: "var(--font-mono)",
                padding: "5px 12px", borderRadius: 999,
                background: "rgba(56,189,248,0.08)", border: "1px solid rgba(56,189,248,0.25)",
                animation: `fadeIn 0.3s ease ${i * 0.15}s both`,
              }}>
                {p}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* â”€â”€ Error â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      {error && (
        <div style={{ background: "rgba(239,68,68,0.12)", border: "1px solid rgba(239,68,68,0.4)", borderRadius: 8, padding: "12px 16px", display: "flex", gap: 10, alignItems: "center" }}>
          <XCircle size={16} color="#ef4444" />
          <span style={{ color: "#ef4444", fontSize: 13 }}>{error}</span>
        </div>
      )}

      {/* â”€â”€ Live TAP Standing-by / Capturing Card â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      {!result && !loading && inputMode === "live" && (
        <div className="panel" style={{ padding: "44px 24px", textAlign: "center", borderRadius: "var(--radius-md)", position: "relative", overflow: "hidden" }}>
          <div style={{
            position: "absolute", top: "50%", left: "50%",
            transform: "translate(-50%, -50%)",
            width: 300, height: 300,
            borderRadius: "50%",
            border: `1px solid ${liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED" ? "rgba(16, 185, 129, 0.12)" : "rgba(56, 189, 248, 0.1)"}`,
            pointerEvents: "none",
          }} />
          <div style={{
            width: 68, height: 68, borderRadius: "50%",
            background: liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED" ? "rgba(16, 185, 129, 0.12)" : "rgba(56, 189, 248, 0.12)",
            border: `1px solid ${liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED" ? "rgba(16, 185, 129, 0.3)" : "rgba(56, 189, 248, 0.3)"}`,
            display: "inline-flex", alignItems: "center", justifyContent: "center",
            boxShadow: liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED" ? "0 0 30px rgba(16, 185, 129, 0.3)" : "0 0 30px rgba(56, 189, 248, 0.25)",
            marginBottom: 18,
          }}>
            <Radio
              size={32}
              color={liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED" ? "#10b981" : "var(--accent-cyan)"}
            />
          </div>
          <div style={{ fontSize: 18, fontWeight: 800, color: "#fff", letterSpacing: -0.3 }}>
            {liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED"
              ? "Live Network Packet Sniffing Active"
              : "Live Network TAP Standing-by"}
          </div>
          <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 6, maxWidth: 520, marginInline: "auto", lineHeight: 1.6 }}>
            {liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED"
              ? `Extracting 35-feature bidirectional flows in real-time (${liveStats.flows} flows collected). MEIC-ViT automatically evaluates each 35-flow sliding window, or immediately when you click STOP CAPTURE.`
              : "Select your active network interface (e.g. Wi-Fi) above and click START LIVE CAPTURE to begin sniffing live traffic from your computer."}
          </div>
          {(liveStatus === "RUNNING" || liveStatus === "RUNNING_SIMULATED") && (
            <div style={{ marginTop: 22, display: "flex", flexDirection: "column", alignItems: "center", gap: 8 }}>
              <div style={{ fontSize: 11, fontFamily: "var(--font-mono)", color: "var(--text-dim)" }}>
                Current Window Ingestion:{" "}
                <strong style={{ color: "var(--accent-cyan)" }}>{liveStats.flows % 35} / 35 flows</strong>
              </div>
              <div style={{ width: 240, height: 5, background: "rgba(255, 255, 255, 0.08)", borderRadius: 999, overflow: "hidden" }}>
                <div style={{
                  width: `${((liveStats.flows % 35) / 35) * 100}%`,
                  height: "100%",
                  background: "linear-gradient(90deg, var(--accent-blue), var(--accent-cyan))",
                  borderRadius: 999,
                  transition: "width 0.3s ease",
                  boxShadow: "0 0 10px var(--accent-cyan)",
                }} />
              </div>
            </div>
          )}
        </div>
      )}

      {/* â”€â”€ RESULTS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      {result && !loading && (
        <>
          {/* â”€â”€ KPI Strip â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
          <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
            <KpiCard
              label="Primary Threat"
              value={topThreat.length > 14 ? topThreat.slice(0, 13) + "â€¦" : topThreat}
              sub={attackCount > 0 ? `${attackCount} hostile windows detected` : "Network Clear"}
              color={topThreatMeta.color}
              icon={<ShieldX size={16} color={topThreatMeta.color} />}
              pulse={attackCount > 0}
            />
            <KpiCard
              label="Attack Windows"
              value={attackCount}
              sub={`${result.confirmed_threats_count ?? attackCount} confirmed â€¢ ${result.provisional_threats_count ?? 0} gated provisional`}
              color={attackCount > 0 ? "#ef4444" : "#10b981"}
              icon={<Target size={16} color={attackCount > 0 ? "#ef4444" : "#10b981"} />}
              pulse={attackCount > 0}
            />
            <KpiCard
              label="Model Confidence"
              value={`${(avgConf * 100).toFixed(1)}%`}
              sub="Mean across all windows"
              color="#38bdf8"
              icon={<TrendingUp size={16} color="#38bdf8" />}
            />
            <KpiCard
              label="Inference Time"
              value={`${(result.elapsed_s * 1000).toFixed(0)}ms`}
              sub={`${windows.length} windows processed`}
              color="#818cf8"
              icon={<Clock size={16} color="#818cf8" />}
            />
          </div>

          {/* â”€â”€ Alert Banner (critical / high only) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
          {attackCount > 0 && (
            <div style={{
              background: `linear-gradient(135deg, ${topThreatMeta.bg}, rgba(8,16,32,0.9))`,
              border: `1px solid ${topThreatMeta.border}`,
              borderLeft: `4px solid ${topThreatMeta.color}`,
              borderRadius: 10, padding: "14px 18px",
              display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap",
              boxShadow: `0 0 24px ${topThreatMeta.glow}`,
            }}>
              <PulseDot color={topThreatMeta.color} />
              <div style={{ flex: 1, minWidth: 260 }}>
                <div style={{ fontSize: 13, fontWeight: 700, color: topThreatMeta.color }}>
                  ðŸš¨ INTRUSION DETECTED â€” {topThreat}
                </div>
                <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}>
                  {attackCount} malicious traffic windows detected â€¢{" "}
                  {windows.length > 0 ? ((attackCount / windows.length) * 100).toFixed(1) : "0.0"}% of analyzed flows are hostile â€¢{" "}
                  Threat Level: <strong style={{ color: topThreatMeta.color }}>{topThreat}</strong>
                </div>
              </div>

              {/* Action Buttons */}
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <button
                  onClick={() => {
                    const topWindow = attackWindows[0] || selectedWindow;
                    const f0 = topWindow?.flows?.[0];
                    setActiveIncidentModal(
                      getIncidentDetails(
                        topThreat,
                        f0?.src_ip || "10.21.16.30",
                        f0?.src_port || 52008,
                        f0?.dst_ip || "192.168.1.1",
                        f0?.dst_port || 443,
                        undefined,
                        f0?.proto || "TCP",
                        topWindow?.confidence || avgConf || 0.98,
                        f0?.packets || 35,
                        f0?.bytes || 14200,
                        f0?.duration_ms || 1200,
                        "SYN,ACK,PSH",
                        selectedInterface
                      )
                    );
                  }}
                  style={{
                    display: "flex", alignItems: "center", gap: 6,
                    padding: "7px 14px", borderRadius: 6,
                    background: "rgba(239,68,68,0.25)", border: "1px solid #ef4444",
                    color: "#fff", fontSize: 11, fontWeight: 700, cursor: "pointer",
                    boxShadow: "0 0 16px rgba(239,68,68,0.4)",
                  }}
                  title="Open full-screen forensic incident dossier and location details"
                >
                  <MapPin size={13} color="#ef4444" />
                  <span>INVESTIGATE INCIDENT LOCATION</span>
                </button>

                {quarantined ? (
                  <button
                    onClick={() => setQuarantined(false)}
                    style={{
                      display: "flex", alignItems: "center", gap: 6,
                      padding: "6px 12px", borderRadius: 6,
                      background: "rgba(16,185,129,0.18)", border: "1px solid #10b981",
                      color: "#10b981", fontSize: 11, fontWeight: 700, cursor: "pointer",
                    }}
                  >
                    <ShieldCheck size={14} />
                    <span>QUARANTINED (UNDO)</span>
                  </button>
                ) : (
                  <button
                    onClick={() => setQuarantined(true)}
                    style={{
                      display: "flex", alignItems: "center", gap: 6,
                      padding: "7px 14px", borderRadius: 6,
                      background: "#ef4444", border: "1px solid rgba(239,68,68,0.6)",
                      color: "#fff", fontSize: 11, fontWeight: 700, cursor: "pointer",
                      boxShadow: "0 0 12px rgba(239,68,68,0.4)",
                    }}
                  >
                    <Lock size={13} />
                    <span>QUARANTINE VECTOR</span>
                  </button>
                )}

                <button
                  onClick={exportIncidentReport}
                  style={{
                    display: "flex", alignItems: "center", gap: 6,
                    padding: "7px 12px", borderRadius: 6,
                    background: "rgba(255,255,255,0.06)", border: "1px solid var(--border)",
                    color: "#fff", fontSize: 11, fontWeight: 600, cursor: "pointer",
                  }}
                  title="Export complete threat audit and softmax distributions as JSON"
                >
                  <Download size={13} />
                  <span>EXPORT REPORT</span>
                </button>
              </div>

              <div style={{
                fontSize: 22, fontWeight: 900, fontFamily: "var(--font-mono)",
                color: topThreatMeta.color, letterSpacing: -1,
              }}>
                {topThreat}
              </div>
            </div>
          )}

          {!attackWindows.length && (
            <div style={{
              background: "rgba(16,185,129,0.08)", border: "1px solid rgba(16,185,129,0.3)",
              borderLeft: "4px solid #10b981", borderRadius: 10, padding: "12px 18px",
              display: "flex", alignItems: "center", gap: 12,
            }}>
              <CheckCircle2 size={18} color="#10b981" />
              <div>
                <div style={{ fontSize: 13, fontWeight: 700, color: "#10b981" }}>Network Clear â€” No Intrusions Detected</div>
                <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}>
                  All {windows.length} analyzed windows classified as BENIGN. Mean confidence: {(avgConf * 100).toFixed(1)}%
                </div>
              </div>
            </div>
          )}

          {/* â”€â”€ Main Two-Column â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
          <div className="pipeline-results-grid" style={{ display: "grid", gridTemplateColumns: "1.5fr 1fr", gap: 16, alignItems: "start" }}>

            {/* Left: Window Audit Table */}
            <div className="panel" style={{ padding: 0, overflow: "hidden" }}>
              <div style={{ padding: "12px 14px 10px", borderBottom: "1px solid var(--border)" }}>
                <div className="panel-title">
                  <BarChart3 size={15} color="var(--accent-cyan)" />
                  <span>Per-Window Threat Audit ({windows.length} slices)</span>
                </div>
                <div style={{ display: "flex", gap: 6, marginTop: 10, flexWrap: "wrap", alignItems: "center" }}>
                  {["ALL", "CONFIRMED", "ATTACK", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((f) => (
                    <button
                      key={f}
                      onClick={() => setFilterLevel(f)}
                      style={{
                        fontSize: 10, fontWeight: 700, letterSpacing: 0.5, fontFamily: "var(--font-mono)",
                        padding: "4px 10px", borderRadius: 999, cursor: "pointer",
                        background: filterLevel === f ? "var(--accent-cyan)" : "rgba(255,255,255,0.03)",
                        color: filterLevel === f ? "#090d16" : "var(--text-muted)",
                        border: filterLevel === f ? "1px solid var(--accent-cyan)" : "1px solid rgba(255,255,255,0.08)",
                        boxShadow: filterLevel === f ? "0 0 12px rgba(56, 189, 248, 0.35)" : "none",
                        transition: "all 0.18s ease",
                      }}
                    >
                      {f === "CONFIRMED" ? "CONFIRMED ONLY (â‰¥60%)" : f}
                    </button>
                  ))}
                  <span style={{ marginLeft: "auto", fontSize: 10, color: "var(--accent-cyan)", fontFamily: "var(--font-mono)" }}>
                    ðŸ›¡ï¸ Gating: 60% Threshold
                  </span>
                </div>
              </div>
              <div style={{ maxHeight: 360, overflowX: "auto", overflowY: "auto" }}>
                <table className="sensor-table" style={{ fontSize: 12 }}>
                  <thead>
                    <tr>
                      <th style={{ padding: "7px 10px" }}>WIN</th>
                      <th style={{ padding: "7px 8px" }}>PREDICTION</th>
                      <th style={{ padding: "7px 8px" }}>LEVEL</th>
                      <th style={{ padding: "7px 8px" }}>CONF</th>
                      <th style={{ padding: "7px 8px" }}>STATUS</th>
                      <th style={{ padding: "7px 8px" }}>GROUND TRUTH</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredWindows.map((w, i) => (
                      <WindowRow
                        key={w.window}
                        w={w}
                        isSelected={selectedWindow?.window === w.window}
                        onClick={() => setSelectedWindow(w)}
                        idx={i}
                      />
                    ))}
                    {filteredWindows.length === 0 && (
                      <tr>
                        <td colSpan={6} style={{ textAlign: "center", padding: 24, color: "var(--text-dim)", fontSize: 12 }}>
                          No windows match this filter
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Right: Detail Panel + Distribution */}
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>

              {/* Attention heatmap + probabilities */}
              {selectedWindow && (
                <div id="window-detail-inspector" className="panel" style={{ padding: 16 }}>
                  <div className="panel-header" style={{ marginBottom: 12 }}>
                    <div className="panel-title">
                      <Eye size={14} color="var(--accent-purple)" />
                      <span>Window #{selectedWindow.window + 1} â€” Attention Map</span>
                    </div>
                    <span style={{
                      fontSize: 10, fontWeight: 700,
                      padding: "2px 8px", borderRadius: 3,
                      background: getThreatMeta(selectedWindow.threat_level).bg,
                      color: getThreatMeta(selectedWindow.threat_level).color,
                      border: `1px solid ${getThreatMeta(selectedWindow.threat_level).border}`,
                    }}>
                      {selectedWindow.threat_level}
                    </span>
                  </div>

                  <div style={{ textAlign: "center", marginBottom: 14 }}>
                    <img
                      src={`data:image/png;base64,${selectedWindow.composite_b64}`}
                      alt="RGB + Attention heatmap"
                      style={{ width: "100%", maxWidth: 320, borderRadius: 6, border: "1px solid var(--border)", imageRendering: "pixelated" }}
                    />
                    <div style={{ display: "flex", justifyContent: "space-around", marginTop: 6, fontSize: 10, fontFamily: "var(--font-mono)", color: "var(--text-dim)" }}>
                      <span>â† 24-bit RGB Flow</span>
                      <span style={{ color: "#f97316" }}>Attention Map â†’</span>
                    </div>
                  </div>

                  {/* Prediction headline */}
                  <div style={{
                    background: getThreatMeta(selectedWindow.threat_level).bg,
                    border: `1px solid ${getThreatMeta(selectedWindow.threat_level).border}`,
                    borderRadius: 7, padding: "10px 14px", marginBottom: 12,
                  }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <div style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase" }}>Predicted Class</div>
                      {selectedWindow.confidence_status && (
                        <span style={{
                          fontSize: 9, fontWeight: 700, padding: "2px 6px", borderRadius: 3,
                          background: selectedWindow.confidence_status === "CONFIRMED" ? "rgba(16,185,129,0.2)" : "rgba(245,158,11,0.2)",
                          color: selectedWindow.confidence_status === "CONFIRMED" ? "#10b981" : "#f59e0b",
                          border: `1px solid ${selectedWindow.confidence_status === "CONFIRMED" ? "rgba(16,185,129,0.4)" : "rgba(245,158,11,0.4)"}`,
                        }}>
                          {selectedWindow.confidence_status} {selectedWindow.is_persistent ? "â€¢ PERSISTENT" : ""}
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: 15, fontWeight: 800, color: getThreatMeta(selectedWindow.threat_level).color, marginTop: 2 }}>
                      {selectedWindow.prediction}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}>
                      Confidence: {(selectedWindow.confidence * 100).toFixed(1)}%
                    </div>
                    {selectedWindow.confidence_status !== "CONFIRMED" && selectedWindow.threat_level !== "LOW" && (
                      <div style={{ fontSize: 10, color: "#f59e0b", marginTop: 6, lineHeight: 1.3, background: "rgba(245,158,11,0.08)", padding: "4px 8px", borderRadius: 4 }}>
                        â„¹ï¸ <strong>Early Boundary Slice (&lt;60% Conf):</strong> Gated provisional to prevent false alerts until consecutive windows confirm attack persistence.
                      </div>
                    )}
                  </div>

                  {/* Top-5 softmax bars */}
                  <div style={{ fontSize: 10, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.6, marginBottom: 8 }}>
                    Top-5 Softmax Distribution
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                    {selectedWindow.top5.map((c, i) => (
                      <div key={c.label}>
                        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10, marginBottom: 2 }}>
                          <span style={{ color: i === 0 ? "#fff" : "var(--text-muted)", fontWeight: i === 0 ? 700 : 400, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: "68%" }}>
                            {i === 0 && <ChevronRight size={10} style={{ display: "inline", marginRight: 2 }} />}
                            {c.label}
                          </span>
                          <span style={{ fontFamily: "var(--font-mono)", color: i === 0 ? "var(--accent-cyan)" : "var(--text-dim)", flexShrink: 0 }}>
                            {(c.prob * 100).toFixed(1)}%
                          </span>
                        </div>
                        <div style={{ height: 3, background: "rgba(255,255,255,0.06)", borderRadius: 999 }}>
                          <div style={{
                            height: "100%", width: `${c.prob * 100}%`, borderRadius: 999,
                            background: i === 0 ? "var(--accent-cyan)" : "rgba(56,189,248,0.3)",
                            transition: "width 0.5s cubic-bezier(0.4,0,0.2,1)",
                          }} />
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* â”€â”€ Per-Window Flow Forensics Table â”€â”€ */}
                  {selectedWindow.flows && selectedWindow.flows.length > 0 && (
                    <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid rgba(255,255,255,0.07)" }}>
                      {/* Header row */}
                      <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 8 }}>
                        <div style={{ width: 6, height: 6, borderRadius: "50%", background: "var(--accent-cyan)", flexShrink: 0 }} />
                        <span style={{ fontSize: 10, fontWeight: 700, color: "var(--accent-cyan)", textTransform: "uppercase", letterSpacing: 0.8 }}>
                          Flow Forensics
                        </span>
                        <span style={{ fontSize: 9, color: "var(--text-dim)", marginLeft: "auto", fontFamily: "var(--font-mono)" }}>
                          {selectedWindow.flows.length} connections in window #{selectedWindow.window + 1}
                        </span>
                      </div>

                      {/* Column labels */}
                      <div style={{
                        display: "grid",
                        gridTemplateColumns: "1fr 1fr 48px 52px 48px 52px",
                        fontSize: 8, fontWeight: 700, color: "var(--text-dim)",
                        textTransform: "uppercase", letterSpacing: 0.5,
                        padding: "2px 6px", marginBottom: 2,
                      }}>
                        <span>Source</span>
                        <span>Destination</span>
                        <span>Proto</span>
                        <span style={{ textAlign: "right" }}>Pkts</span>
                        <span style={{ textAlign: "right" }}>Bytes</span>
                        <span style={{ textAlign: "right" }}>Dur ms</span>
                      </div>

                      {/* Flow rows */}
                      <div style={{ maxHeight: 210, overflowY: "auto", display: "flex", flexDirection: "column", gap: 2 }}>
                        {selectedWindow.flows.map((f, idx) => (
                          <div key={idx} style={{
                            display: "grid",
                            gridTemplateColumns: "1fr 1fr 48px 52px 48px 52px",
                            alignItems: "center",
                            fontSize: 9, fontFamily: "var(--font-mono)",
                            padding: "4px 6px",
                            background: idx % 2 === 0 ? "rgba(255,255,255,0.028)" : "transparent",
                            borderRadius: 3,
                            gap: 4,
                          }}>
                            {/* Source IP:Port */}
                            <span style={{ color: "#38bdf8", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                                  title={`${f.src_ip}:${f.src_port}`}>
                              {f.src_ip}<span style={{ color: "var(--text-dim)" }}>:{f.src_port}</span>
                            </span>
                            {/* Dest IP:Port */}
                            <span style={{ color: "#f97316", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                                  title={`${f.dst_ip}:${f.dst_port}`}>
                              {f.dst_ip}<span style={{ color: "var(--text-dim)" }}>:{f.dst_port}</span>
                            </span>
                            {/* Protocol badge */}
                            <span style={{
                              color: f.proto === "TCP" ? "#a78bfa" : f.proto === "UDP" ? "#fbbf24" : "#6ee7b7",
                              fontWeight: 700, fontSize: 8,
                            }}>
                              {f.proto}
                            </span>
                            {/* Packets */}
                            <span style={{ color: "var(--text-dim)", textAlign: "right" }}>{f.packets}</span>
                            {/* Bytes */}
                            <span style={{ color: "var(--text-dim)", textAlign: "right" }}>
                              {f.bytes >= 1024
                                ? `${(f.bytes / 1024).toFixed(1)}K`
                                : f.bytes}
                            </span>
                            {/* Duration */}
                            <span style={{ color: "var(--text-dim)", textAlign: "right" }}>{f.duration_ms}</span>
                          </div>
                        ))}
                      </div>

                      {/* Mini legend */}
                      <div style={{ display: "flex", gap: 10, marginTop: 7, fontSize: 8, color: "var(--text-dim)" }}>
                        <span><span style={{ color: "#38bdf8" }}>■</span> SRC</span>
                        <span><span style={{ color: "#f97316" }}>■</span> DST</span>
                        <span><span style={{ color: "#a78bfa" }}>■</span> TCP</span>
                        <span><span style={{ color: "#fbbf24" }}>■</span> UDP</span>
                        <span><span style={{ color: "#6ee7b7" }}>■</span> ICMP</span>
                      </div>
                    </div>
                  )}

                  {/* Incident Location & Forensic Dossier for Malicious Attention Window */}
                  {selectedWindow.threat_level !== "LOW" && !isBenignPrediction(selectedWindow.prediction) && (
                    <IncidentLocationCard
                      details={getIncidentDetails(
                        selectedWindow.prediction,
                        selectedWindow.flows?.[0]?.src_ip || "10.21.16.30",
                        selectedWindow.flows?.[0]?.src_port || 52008,
                        selectedWindow.flows?.[0]?.dst_ip || "192.168.1.1",
                        selectedWindow.flows?.[0]?.dst_port || 80,
                        undefined,
                        selectedWindow.flows?.[0]?.proto || "TCP",
                        selectedWindow.confidence,
                        selectedWindow.flows?.reduce((acc, f) => acc + (f.packets || 0), 0) || 35,
                        selectedWindow.flows?.reduce((acc, f) => acc + (f.bytes || 0), 0) || 14200,
                        selectedWindow.flows?.[0]?.duration_ms || 1250,
                        "SYN,ACK,PSH",
                        selectedInterface
                      )}
                      onOpenModal={() =>
                        setActiveIncidentModal(
                          getIncidentDetails(
                            selectedWindow.prediction,
                            selectedWindow.flows?.[0]?.src_ip || "10.21.16.30",
                            selectedWindow.flows?.[0]?.src_port || 52008,
                            selectedWindow.flows?.[0]?.dst_ip || "192.168.1.1",
                            selectedWindow.flows?.[0]?.dst_port || 80,
                            undefined,
                            selectedWindow.flows?.[0]?.proto || "TCP",
                            selectedWindow.confidence,
                            selectedWindow.flows?.reduce((acc, f) => acc + (f.packets || 0), 0) || 35,
                            selectedWindow.flows?.reduce((acc, f) => acc + (f.bytes || 0), 0) || 14200,
                            selectedWindow.flows?.[0]?.duration_ms || 1250,
                            "SYN,ACK,PSH",
                            selectedInterface
                          )
                        )
                      }
                      onQuarantine={() => setQuarantined(!quarantined)}
                      isQuarantined={quarantined}
                    />
                  )}
                </div>
              )}

              {/* Attack Class Distribution */}
              {classDist.length > 0 && (
                <div className="panel" style={{ padding: 16 }}>
                  <div className="panel-title" style={{ marginBottom: 12 }}>
                    <BarChart3 size={14} color="var(--accent-amber)" />
                    <span>Threat Class Distribution</span>
                  </div>
                  <div>
                    {classDist.map((c) => (
                      <ThreatBar
                        key={c.label}
                        label={c.label}
                        count={c.count}
                        total={windows.length}
                        color={c.color}
                        level={c.level}
                      />
                    ))}
                  </div>

                  {/* Summary row */}
                  <div style={{
                    marginTop: 12, display: "flex", gap: 12,
                    padding: "10px 0", borderTop: "1px solid rgba(255,255,255,0.05)",
                  }}>
                    <div style={{ flex: 1, textAlign: "center" }}>
                      <div style={{ fontSize: 18, fontWeight: 800, color: "#ef4444", fontFamily: "var(--font-mono)" }}>{attackWindows.length}</div>
                      <div style={{ fontSize: 9, color: "var(--text-dim)", textTransform: "uppercase" }}>Malicious</div>
                    </div>
                    <div style={{ width: 1, background: "var(--border)" }} />
                    <div style={{ flex: 1, textAlign: "center" }}>
                      <div style={{ fontSize: 18, fontWeight: 800, color: "#10b981", fontFamily: "var(--font-mono)" }}>{benignWindows.length}</div>
                      <div style={{ fontSize: 9, color: "var(--text-dim)", textTransform: "uppercase" }}>Benign</div>
                    </div>
                    <div style={{ width: 1, background: "var(--border)" }} />
                    <div style={{ flex: 1, textAlign: "center" }}>
                      <div style={{ fontSize: 18, fontWeight: 800, color: "#38bdf8", fontFamily: "var(--font-mono)" }}>{classDist.length}</div>
                      <div style={{ fontSize: 9, color: "var(--text-dim)", textTransform: "uppercase" }}>Classes</div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* â”€â”€ Threat Timeline (horizontal scroll of all windows) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
          <div className="panel" style={{ padding: "12px 14px" }}>
            <div className="panel-title" style={{ marginBottom: 10 }}>
              <Activity size={14} color="var(--accent-green)" />
              <span>Threat Timeline â€” Sliding Window Sequence</span>
              <span style={{ marginLeft: "auto", fontSize: 10, color: "var(--text-dim)", fontFamily: "var(--font-mono)" }}>
                W=35, S=18 (48.6% overlap) Â· Click any cell to inspect
              </span>
            </div>
            <div style={{ display: "flex", gap: 3, overflowX: "auto", paddingBottom: 6 }}>
              {windows.map((w) => {
                const m = getThreatMeta(w.threat_level);
                const isAtk = !isBenignPrediction(w.prediction);
                const isSel = selectedWindow?.window === w.window;
                return (
                  <div
                    key={w.window}
                    title={`#${w.window + 1}: ${w.prediction} (${(w.confidence * 100).toFixed(0)}%)`}
                    onClick={() => setSelectedWindow(w)}
                    style={{
                      width: 24, height: 36, flexShrink: 0, borderRadius: 3,
                      background: isAtk ? m.color : "#10b981",
                      opacity: isSel ? 1 : isAtk ? 0.7 + w.confidence * 0.3 : 0.3 + w.confidence * 0.3,
                      cursor: "pointer",
                      border: isSel ? "2px solid #fff" : "1px solid transparent",
                      transition: "opacity 0.2s, border 0.15s",
                      position: "relative",
                    }}
                  >
                    {isSel && (
                      <div style={{
                        position: "absolute", top: -6, left: "50%", transform: "translateX(-50%)",
                        width: 0, height: 0,
                        borderLeft: "4px solid transparent", borderRight: "4px solid transparent",
                        borderTop: "5px solid #fff",
                      }} />
                    )}
                  </div>
                );
              })}
            </div>
            <div style={{ display: "flex", gap: 16, marginTop: 8, fontSize: 10, color: "var(--text-dim)" }}>
              <span>ðŸ”´ Critical / High attack</span>
              <span>ðŸŸ  Medium threat</span>
              <span>ðŸŸ¢ Benign</span>
              <span>Â· Brightness = confidence</span>
            </div>
          </div>
        </>
      )}

      {/* Full-Screen Incident Forensic Dossier Modal */}
      {activeIncidentModal && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 9999,
            background: "rgba(3, 7, 18, 0.88)",
            backdropFilter: "blur(10px)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: 20,
            animation: "fadeIn 0.2s ease",
          }}
          onClick={(e) => {
            if (e.target === e.currentTarget) setActiveIncidentModal(null);
          }}
        >
          <div
            style={{
              width: "100%",
              maxWidth: 880,
              maxHeight: "92vh",
              background: "linear-gradient(135deg, rgba(14,24,44,0.98), rgba(8,14,26,0.98))",
              border: `1px solid ${getThreatMeta(activeIncidentModal.threatLevel).color}66`,
              borderRadius: 14,
              boxShadow: `0 25px 60px rgba(0,0,0,0.85), 0 0 40px ${getThreatMeta(activeIncidentModal.threatLevel).glow}`,
              display: "flex",
              flexDirection: "column",
              overflow: "hidden",
            }}
          >
            {/* Modal Header */}
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                padding: "16px 20px",
                background: "rgba(0,0,0,0.4)",
                borderBottom: "1px solid rgba(255,255,255,0.08)",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <AlertOctagon size={20} color={getThreatMeta(activeIncidentModal.threatLevel).color} />
                <div>
                  <div style={{ fontSize: 14, fontWeight: 800, color: "#fff", letterSpacing: 0.5, display: "flex", alignItems: "center", gap: 8 }}>
                    <span>CRITICAL INCIDENT FORENSIC DOSSIER</span>
                    <span style={{
                      fontSize: 10, fontWeight: 700, padding: "2px 8px", borderRadius: 4,
                      background: getThreatMeta(activeIncidentModal.threatLevel).bg,
                      color: getThreatMeta(activeIncidentModal.threatLevel).color,
                      border: `1px solid ${getThreatMeta(activeIncidentModal.threatLevel).border}`,
                    }}>
                      {activeIncidentModal.threatLevel}
                    </span>
                  </div>
                  <div style={{ fontSize: 10, color: "var(--text-dim)", fontFamily: "var(--font-mono)", marginTop: 2 }}>
                    Incident Reference: {activeIncidentModal.incidentId} • Recorded: {activeIncidentModal.timestamp}
                  </div>
                </div>
              </div>
              <button
                onClick={() => setActiveIncidentModal(null)}
                style={{
                  background: "rgba(255,255,255,0.06)",
                  border: "1px solid rgba(255,255,255,0.12)",
                  color: "#cbd5e1",
                  borderRadius: 6,
                  padding: "6px 10px",
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                }}
              >
                <X size={16} />
              </button>
            </div>

            {/* Modal Scrollable Content */}
            <div style={{ padding: "20px 22px", overflowY: "auto", display: "flex", flexDirection: "column", gap: 16 }}>
              {/* Location Topology */}
              <div>
                <div style={{ fontSize: 10, fontWeight: 800, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.8, marginBottom: 8, display: "flex", alignItems: "center", gap: 6 }}>
                  <MapPin size={13} color="var(--accent-cyan)" /> Exact Incident Network Location & Direction
                </div>
                <div style={{
                  display: "grid", gridTemplateColumns: "1fr auto 1fr", gap: 14, alignItems: "center",
                  background: "rgba(0,0,0,0.55)", padding: "14px 18px", borderRadius: 8,
                  border: "1px solid rgba(255,255,255,0.06)",
                }}>
                  <div>
                    <span style={{ fontSize: 9, color: "var(--text-dim)", textTransform: "uppercase" }}>Origin / Source Host</span>
                    <div style={{ fontSize: 15, fontWeight: 800, color: "#38bdf8", fontFamily: "var(--font-mono)", marginTop: 2 }}>
                      {activeIncidentModal.srcIp}:{activeIncidentModal.srcPort}
                    </div>
                    <div style={{ fontSize: 10, color: "var(--text-muted)", marginTop: 2 }}>{activeIncidentModal.srcHostDesc}</div>
                  </div>

                  <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 4, padding: "0 12px" }}>
                    <span style={{
                      fontSize: 9, fontWeight: 800, padding: "3px 8px", borderRadius: 4,
                      background: `${getThreatMeta(activeIncidentModal.threatLevel).color}22`,
                      color: getThreatMeta(activeIncidentModal.threatLevel).color,
                      border: `1px solid ${getThreatMeta(activeIncidentModal.threatLevel).color}55`,
                    }}>
                      {activeIncidentModal.direction}
                    </span>
                    <div style={{ display: "flex", alignItems: "center", gap: 4, color: "var(--text-dim)", margin: "4px 0" }}>
                      <div style={{ width: 36, height: 1, background: "rgba(255,255,255,0.2)" }} />
                      <ArrowRight size={14} color={getThreatMeta(activeIncidentModal.threatLevel).color} />
                      <div style={{ width: 36, height: 1, background: "rgba(255,255,255,0.2)" }} />
                    </div>
                    <span style={{ fontSize: 9, color: "var(--text-dim)", fontFamily: "var(--font-mono)" }}>
                      {activeIncidentModal.proto} via {activeIncidentModal.networkInterface}
                    </span>
                  </div>

                  <div style={{ textAlign: "right" }}>
                    <span style={{ fontSize: 9, color: "var(--text-dim)", textTransform: "uppercase" }}>Target / Destination Server</span>
                    <div style={{ fontSize: 15, fontWeight: 800, color: "#f97316", fontFamily: "var(--font-mono)", marginTop: 2 }}>
                      {activeIncidentModal.dstIp}:{activeIncidentModal.dstPort}
                    </div>
                    <div style={{ fontSize: 10, color: "#38bdf8", fontWeight: 700, marginTop: 2 }}>
                      {activeIncidentModal.domain || activeIncidentModal.service}
                    </div>
                  </div>
                </div>

                <div style={{ marginTop: 10, fontSize: 11, color: "#e2e8f0", lineHeight: 1.6, background: "rgba(239,68,68,0.08)", padding: "10px 14px", borderRadius: 6, border: "1px solid rgba(239,68,68,0.25)" }}>
                  <strong style={{ color: "#ef4444" }}>📍 Incident Forensic Narrative: </strong> {activeIncidentModal.locationSummary}
                </div>
              </div>

              {/* MITRE ATT&CK & Detection Mechanism */}
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                <div style={{ background: "rgba(0,0,0,0.45)", padding: "12px 14px", borderRadius: 8, border: "1px solid rgba(255,255,255,0.06)" }}>
                  <span style={{ fontSize: 9, fontWeight: 800, color: "var(--text-dim)", textTransform: "uppercase" }}>MITRE ATT&CK Classification</span>
                  <div style={{ fontSize: 13, fontWeight: 800, color: "#38bdf8", marginTop: 4 }}>
                    {activeIncidentModal.mitreTechnique}
                  </div>
                  <div style={{ fontSize: 10, color: "var(--text-muted)", marginTop: 3 }}>
                    Tactic: <strong style={{ color: "#fff" }}>{activeIncidentModal.mitreTactic}</strong>
                  </div>
                </div>
                <div style={{ background: "rgba(0,0,0,0.45)", padding: "12px 14px", borderRadius: 8, border: "1px solid rgba(255,255,255,0.06)" }}>
                  <span style={{ fontSize: 9, fontWeight: 800, color: "var(--text-dim)", textTransform: "uppercase" }}>Vision AI Detection Mechanism</span>
                  <div style={{ fontSize: 11, color: "#e2e8f0", marginTop: 4, lineHeight: 1.5 }}>
                    {activeIncidentModal.detectionReason}
                  </div>
                </div>
              </div>

              {/* Forensic Evidence Telemetry Matrix */}
              <div>
                <div style={{ fontSize: 10, fontWeight: 800, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: 0.8, marginBottom: 8, display: "flex", alignItems: "center", gap: 6 }}>
                  <FileText size={13} color="var(--accent-amber)" /> Forensic Telemetry Matrix
                </div>
                <div style={{
                  display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 8,
                  background: "rgba(0,0,0,0.35)", padding: 12, borderRadius: 8, border: "1px solid rgba(255,255,255,0.05)",
                }}>
                  {activeIncidentModal.evidence.map((ev, i) => (
                    <div key={i} style={{ display: "flex", flexDirection: "column", gap: 2, padding: "6px 8px", background: "rgba(255,255,255,0.02)", borderRadius: 4 }}>
                      <span style={{ fontSize: 9, color: "var(--text-dim)", textTransform: "uppercase" }}>{ev.label}</span>
                      <strong style={{ fontSize: 11, color: "#fff", fontFamily: "var(--font-mono)" }}>{ev.value}</strong>
                    </div>
                  ))}
                </div>
              </div>

              {/* Containment Playbook CLI */}
              <div style={{ background: "rgba(0,0,0,0.65)", padding: "14px 16px", borderRadius: 8, border: "1px solid rgba(56,189,248,0.3)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                  <span style={{ fontSize: 11, fontWeight: 800, color: "var(--accent-cyan)", textTransform: "uppercase", display: "flex", alignItems: "center", gap: 6 }}>
                    <Terminal size={14} /> Immediate Incident Containment Command (PowerShell)
                  </span>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      onClick={() => setQuarantined(!quarantined)}
                      style={{
                        fontSize: 10, fontWeight: 700, padding: "4px 10px", borderRadius: 5,
                        background: quarantined ? "rgba(16,185,129,0.2)" : "rgba(239,68,68,0.25)",
                        color: quarantined ? "#10b981" : "#ef4444",
                        border: `1px solid ${quarantined ? "#10b981" : "#ef4444"}`,
                        cursor: "pointer", display: "flex", alignItems: "center", gap: 5,
                      }}
                    >
                      <Lock size={11} />
                      <span>{quarantined ? "SOCKET QUARANTINED" : "QUARANTINE HOST"}</span>
                    </button>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(activeIncidentModal.containmentCommand);
                        setCopiedIncidentCmd(true);
                        setTimeout(() => setCopiedIncidentCmd(false), 2000);
                      }}
                      style={{
                        fontSize: 10, fontWeight: 700, padding: "4px 10px", borderRadius: 5,
                        background: copiedIncidentCmd ? "rgba(16,185,129,0.2)" : "rgba(56,189,248,0.2)",
                        color: copiedIncidentCmd ? "#10b981" : "#38bdf8",
                        border: `1px solid ${copiedIncidentCmd ? "#10b981" : "rgba(56,189,248,0.4)"}`,
                        cursor: "pointer", display: "flex", alignItems: "center", gap: 5,
                      }}
                    >
                      {copiedIncidentCmd ? <Check size={11} /> : <Copy size={11} />}
                      <span>{copiedIncidentCmd ? "Copied!" : "Copy CLI Rule"}</span>
                    </button>
                  </div>
                </div>
                <div style={{ fontSize: 11, fontFamily: "var(--font-mono)", color: "#10b981", background: "rgba(0,0,0,0.85)", padding: "8px 12px", borderRadius: 5, overflowX: "auto", whiteSpace: "nowrap" }}>
                  {activeIncidentModal.containmentCommand}
                </div>
                <div style={{ fontSize: 9, color: "var(--text-dim)", marginTop: 6 }}>
                  Paste and execute in an elevated Administrator PowerShell prompt to sever this socket at the kernel network stack level.
                </div>
              </div>
            </div>

            {/* Modal Footer */}
            <div style={{
              display: "flex", justifyContent: "flex-end", gap: 10, padding: "12px 20px",
              background: "rgba(0,0,0,0.4)", borderTop: "1px solid rgba(255,255,255,0.08)",
            }}>
              <button
                onClick={exportIncidentReport}
                style={{
                  display: "flex", alignItems: "center", gap: 6,
                  padding: "7px 14px", borderRadius: 6,
                  background: "rgba(255,255,255,0.06)", border: "1px solid rgba(255,255,255,0.15)",
                  color: "#fff", fontSize: 11, fontWeight: 600, cursor: "pointer",
                }}
              >
                <Download size={12} />
                <span>EXPORT INCIDENT REPORT (JSON)</span>
              </button>
              <button
                onClick={() => setActiveIncidentModal(null)}
                style={{
                  padding: "7px 18px", borderRadius: 6,
                  background: "var(--accent-cyan)", border: "none",
                  color: "#081020", fontSize: 11, fontWeight: 800, cursor: "pointer",
                }}
              >
                CLOSE DOSSIER
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Keyframe animations (injected inline) */}
      <style>{`
        @keyframes ping {
          75%, 100% { transform: scale(2); opacity: 0; }
        }
        @keyframes spin {
          to { transform: rotate(360deg); }
        }
        @keyframes fadeIn {
          from { opacity: 0; transform: translateY(4px); }
          to   { opacity: 1; transform: translateY(0); }
        }
      `}</style>
    </div>
  );
};
