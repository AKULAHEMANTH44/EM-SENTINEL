import { useCallback, useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { jsPDF } from 'jspdf';
import {
  Activity,
  Archive,
  CheckCircle2,
  Clock,
  Download,
  FileSearch,
  FolderKanban,
  GitBranch,
  History,
  Link2,
  Lock,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api, hasAuthToken, type AuthUser } from '../api';
import type {
  ChainOfCustodyEventRecord,
  ConfidenceLevel,
  EventRelationshipRecord,
  EvidenceIntegrityCheckRecord,
  ForensicAnalysisRecord,
  ForensicArtifactRole,
  ForensicCaseRecord,
  ForensicEvidenceRecord,
  ForensicFileExaminationResult,
  ForensicObservationRecord,
  ForensicsIncidentOverview,
  ForensicsIncidentReport,
  IncidentClassificationRecord,
  IncidentDetailBundle,
  IncidentLifecycleStatus,
  IncidentNoteRecord,
  IncidentRecord,
  IncidentStatusHistoryRecord,
  PermissionScopeRecord,
  SeverityLevel,
  TimelineEventRecord,
} from '../../shared/types';
import { triggerTextDownload } from './DeviceSecurityView';
import {
  ConfidenceText,
  EmptyState,
  Panel,
  SeverityText,
  StatusNotice,
  formatUtcTime,
} from './ui';

export type ForensicsTabId =
  | 'overview'
  | 'cases'
  | 'evidence'
  | 'integrity'
  | 'custody'
  | 'file-exam'
  | 'metadata'
  | 'timeline'
  | 'correlation'
  | 'incidents'
  | 'investigation'
  | 'recommendations'
  | 'history'
  | 'reports';

export const FORENSICS_TABS: Array<{ id: ForensicsTabId; label: string }> = [
  { id: 'overview', label: 'Forensics Overview' },
  { id: 'cases', label: 'Case Management' },
  { id: 'evidence', label: 'Evidence Registry' },
  { id: 'integrity', label: 'Evidence Integrity' },
  { id: 'custody', label: 'Chain of Custody' },
  { id: 'file-exam', label: 'File Examination' },
  { id: 'metadata', label: 'Metadata Intelligence' },
  { id: 'timeline', label: 'Timeline Intelligence' },
  { id: 'correlation', label: 'Event Correlation' },
  { id: 'incidents', label: 'Incident Overview' },
  { id: 'investigation', label: 'Incident Investigation' },
  { id: 'recommendations', label: 'Response Recommendations' },
  { id: 'history', label: 'Evidence & History' },
  { id: 'reports', label: 'Reports' },
];

const LIFECYCLE_NEXT_STATES: Record<IncidentLifecycleStatus, IncidentLifecycleStatus[]> = {
  DETECTED: ['TRIAGED'],
  TRIAGED: ['INVESTIGATING'],
  INVESTIGATING: ['RESPONSE_RECOMMENDED', 'UNDER_REVIEW'],
  RESPONSE_RECOMMENDED: ['UNDER_REVIEW', 'RESOLVED'],
  UNDER_REVIEW: ['INVESTIGATING', 'RESOLVED'],
  RESOLVED: ['CLOSED', 'UNDER_REVIEW'],
  CLOSED: [],
};

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function utf8ToBase64(text: string): string {
  return uint8ToBase64(new TextEncoder().encode(text));
}

function escapeSafeCsvCell(val: unknown): string {
  let str = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildForensicsIncidentReportPdf(report: ForensicsIncidentReport): jsPDF {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  let y = 48;

  const ensureSpace = (needed = 40) => {
    if (y + needed > 780) {
      doc.addPage();
      y = 48;
    }
  };

  const addHeading = (title: string) => {
    ensureSpace(32);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text(title, 40, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
  };

  const addWrapped = (text: string, lineHeight = 12) => {
    const lines = doc.splitTextToSize(text, 515) as string[];
    for (const line of lines) {
      ensureSpace(lineHeight + 4);
      doc.text(line, 40, y);
      y += lineHeight;
    }
  };

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('EM-SENTINEL Digital Forensics & Incident Response Report', 40, y);
  y += 22;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  addWrapped(`Report ID: ${report.reportId} | Generated: ${report.generatedAt}`);
  addWrapped(
    `Divisions: ${report.scopeSummary.divisionsCovered.join(', ')} | Secret Exclusion Verified: ${report.scopeSummary.secretExclusionVerified}`,
  );
  addWrapped(report.summary);
  y += 8;

  addHeading('1. Executive Metrics & Severity Distribution');
  addWrapped(
    `Cases=${report.scopeSummary.totalCases} | Evidence=${report.scopeSummary.totalEvidence} | Incidents=${report.scopeSummary.totalIncidents} | TimelineEvents=${report.scopeSummary.totalTimelineEvents} | Correlations=${report.scopeSummary.totalCorrelations}`,
  );
  addWrapped(
    `Severity: Critical=${report.severityDistribution.CRITICAL}, High=${report.severityDistribution.HIGH}, Medium=${report.severityDistribution.MEDIUM}, Low=${report.severityDistribution.LOW}, Info=${report.severityDistribution.INFORMATIONAL}`,
  );
  y += 6;

  addHeading(`2. Forensic Cases (${report.cases.length})`);
  if (report.cases.length === 0) {
    addWrapped('No forensic cases recorded.');
  } else {
    for (const c of report.cases.slice(0, 20)) {
      addWrapped(`${c.caseNumber} (${c.id}) [${c.priority} / ${c.status}] — ${c.title} | Lead: ${c.leadInvestigator}`);
    }
  }
  y += 6;

  addHeading(`3. Evidence Inventory & Integrity (${report.evidenceInventory.length})`);
  if (report.evidenceInventory.length === 0) {
    addWrapped('No forensic evidence registered.');
  } else {
    for (const ev of report.evidenceInventory.slice(0, 25)) {
      addWrapped(
        `${ev.id} [${ev.artifactRole} v${ev.versionNumber}] ${ev.evidenceTitle} | Status: ${ev.integrityStatus} | SHA-256: ${ev.sha256Hash}`,
      );
    }
  }
  y += 6;

  addHeading(`4. Incidents & Lifecycle Status (${report.incidents.length})`);
  if (report.incidents.length === 0) {
    addWrapped('No incidents registered.');
  } else {
    for (const inc of report.incidents.slice(0, 20)) {
      addWrapped(
        `${inc.id} [${inc.lifecycleStatus} | ${inc.severity} | Impact ${inc.impactScore}] ${inc.title} | Assets: ${inc.affectedAssets.join(', ')}`,
      );
    }
  }
  y += 6;

  addHeading(`5. Cross-Phase Correlations (${report.correlations.length})`);
  if (report.correlations.length === 0) {
    addWrapped('No cross-phase correlations recorded.');
  } else {
    for (const corr of report.correlations.slice(0, 20)) {
      addWrapped(`[${corr.confidence} | ${corr.severity}] ${corr.sourceEventId} <-> ${corr.targetEventId}: ${corr.explanation}`);
    }
  }
  y += 6;

  addHeading(`6. Response Recommendations (${report.recommendations.length}) & Post-Incident Reviews (${report.postIncidentReviews.length})`);
  for (const rec of report.recommendations.slice(0, 15)) {
    addWrapped(`REC ${rec.id} (${rec.incidentId}) [Risk: ${rec.riskLevel} | Approval: ${rec.approvalStatus}] ${rec.title}`);
  }
  for (const rev of report.postIncidentReviews.slice(0, 10)) {
    addWrapped(`REVIEW ${rev.id} (${rev.incidentId}) by ${rev.reviewer}: Root Cause — ${rev.rootCauseSummary}`);
  }
  y += 6;

  addHeading('7. Provenance & Technical Limitations');
  for (const lim of report.provenanceAndLimitations) {
    addWrapped(`- ${lim}`);
  }

  return doc;
}

export function DigitalForensicsIncidentView({
  currentUser,
  scopes,
  onOpenAuth,
  onRefreshData,
  initialTab = 'overview',
}: {
  currentUser: AuthUser | null;
  scopes: PermissionScopeRecord[];
  onOpenAuth: () => void;
  onRefreshData: () => Promise<void>;
  initialTab?: ForensicsTabId;
}) {
  const [activeTab, setActiveTab] = useState<ForensicsTabId>(initialTab);
  const [overview, setOverview] = useState<ForensicsIncidentOverview | null>(null);
  const [cases, setCases] = useState<ForensicCaseRecord[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [selectedCaseBundle, setSelectedCaseBundle] = useState<{
    caseRecord: ForensicCaseRecord;
    evidence: ForensicEvidenceRecord[];
    observations: ForensicObservationRecord[];
    analyses: ForensicAnalysisRecord[];
    custodyHistory: ChainOfCustodyEventRecord[];
  } | null>(null);

  const [evidenceList, setEvidenceList] = useState<ForensicEvidenceRecord[]>([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string>('');
  const [custodyBundle, setCustodyBundle] = useState<{
    evidence: ForensicEvidenceRecord;
    custodyHistory: ChainOfCustodyEventRecord[];
    integrityChecks: EvidenceIntegrityCheckRecord[];
  } | null>(null);

  const [analyses, setAnalyses] = useState<ForensicAnalysisRecord[]>([]);
  const [latestFileExam, setLatestFileExam] = useState<{
    examination: ForensicFileExaminationResult;
    observations: ForensicObservationRecord[];
    engineEvidenceId: string;
  } | null>(null);

  const [timeline, setTimeline] = useState<TimelineEventRecord[]>([]);
  const [tlPhaseFilter, setTlPhaseFilter] = useState<string>('ALL');
  const [tlReliabilityFilter, setTlReliabilityFilter] = useState<string>('ALL');
  const [tlHideDuplicates, setTlHideDuplicates] = useState<boolean>(false);

  const [correlations, setCorrelations] = useState<EventRelationshipRecord[]>([]);
  const [lastCorrelationStats, setLastCorrelationStats] = useState<{
    signalsEvaluated: number;
    uncorrelatedSignalsCount: number;
    newlyCreated: number;
  } | null>(null);

  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [incidentBundle, setIncidentBundle] = useState<IncidentDetailBundle | null>(null);

  const [historyData, setHistoryData] = useState<{
    analyses: ForensicAnalysisRecord[];
    integrityChecks: EvidenceIntegrityCheckRecord[];
    custodyEvents: ChainOfCustodyEventRecord[];
    statusHistory: IncidentStatusHistoryRecord[];
  } | null>(null);
  const [reportData, setReportData] = useState<ForensicsIncidentReport | null>(null);

  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Forms: Case
  const [caseTitle, setCaseTitle] = useState('');
  const [caseDesc, setCaseDesc] = useState('');
  const [casePriority, setCasePriority] = useState<SeverityLevel>('HIGH');
  const [caseScopeId, setCaseScopeId] = useState('');

  // Forms: Evidence Registration
  const [evCaseId, setEvCaseId] = useState('');
  const [evTitle, setEvTitle] = useState('');
  const [evType, setEvType] = useState<ForensicEvidenceRecord['artifactType']>('file_artifact');
  const [evRole, setEvRole] = useState<ForensicArtifactRole>('original_reference');
  const [evParentId, setEvParentId] = useState('');
  const [evSource, setEvSource] = useState('');
  const [evCustodian, setEvCustodian] = useState('');
  const [evContentText, setEvContentText] = useState('');
  const [evBase64, setEvBase64] = useState('');
  const [evSubmittedSha, setEvSubmittedSha] = useState('');
  const [evReliability, setEvReliability] = useState<ConfidenceLevel>('HIGH');
  const [evIsComplete, setEvIsComplete] = useState(true);
  const [evNotes, setEvNotes] = useState('');

  // Forms: Integrity Check
  const [verifySha, setVerifySha] = useState('');
  const [verifyText, setVerifyText] = useState('');
  const [verifyBase64, setVerifyBase64] = useState('');
  const [verifyNotes, setVerifyNotes] = useState('');

  // Forms: Custody Transfer
  const [custodyTo, setCustodyTo] = useState('');
  const [custodyPurpose, setCustodyPurpose] = useState('');
  const [custodyNotes, setCustodyNotes] = useState('');

  // Forms: File Examination
  const [examFilename, setExamFilename] = useState('suspicious_sample.txt');
  const [examBase64, setExamBase64] = useState('');
  const [examTextFallback, setExamTextFallback] = useState('');
  const [examCaseId, setExamCaseId] = useState('');
  const [examEvidenceId, setExamEvidenceId] = useState('');

  // Forms: Log Analysis
  const [logCaseId, setLogCaseId] = useState('');
  const [logEvidenceId, setLogEvidenceId] = useState('');
  const [logSourceSystem, setLogSourceSystem] = useState('syslog-auth');
  const [logReliability, setLogReliability] = useState<ConfidenceLevel>('HIGH');
  const [logLinesText, setLogLinesText] = useState('');
  const [logNotes, setLogNotes] = useState('');

  // Forms: Timeline Manual Event
  const [tlSourceSystem, setTlSourceSystem] = useState('Endpoint Event Log');
  const [tlPhase, setTlPhase] = useState('phase7_forensics');
  const [tlReliability, setTlReliability] = useState<ConfidenceLevel>('HIGH');
  const [tlTimestamp, setTlTimestamp] = useState('2026-11-24T01:30:00Z');
  const [tlEventType, setTlEventType] = useState('artifact_observed');
  const [tlTitle, setTlTitle] = useState('');
  const [tlDesc, setTlDesc] = useState('');
  const [tlActorAsset, setTlActorAsset] = useState('workstation-01');

  // Forms: Create Incident
  const [incCaseId, setIncCaseId] = useState('');
  const [incTitle, setIncTitle] = useState('');
  const [incSummary, setIncSummary] = useState('');
  const [incCategory, setIncCategory] =
    useState<IncidentClassificationRecord['category']>('suspicious_artifact');
  const [incVector, setIncVector] = useState('Phishing Attachment / Static Indicator');
  const [incBaseImpact, setIncBaseImpact] = useState(72);
  const [incConfidence, setIncConfidence] = useState(0.85);
  const [incAssetsText, setIncAssetsText] = useState('workstation-01, identity-idp');
  const [incImpactText, setIncImpactText] = useState(
    'Potential unauthorized artifact execution risk under investigation.',
  );

  // Forms: Incident Detail Actions
  const [nextLifecycle, setNextLifecycle] = useState<IncidentLifecycleStatus>('TRIAGED');
  const [lifecycleReason, setLifecycleReason] = useState('');
  const [assocEvidenceId, setAssocEvidenceId] = useState('');
  const [assocRelevance, setAssocRelevance] = useState('');
  const [noteType, setNoteType] = useState<IncidentNoteRecord['noteType']>('investigation');
  const [noteContent, setNoteContent] = useState('');
  const [noteRefsText, setNoteRefsText] = useState('');
  const [recTitle, setRecTitle] = useState('');
  const [recSummary, setRecSummary] = useState('');
  const [recRisk, setRecRisk] = useState<'low' | 'medium' | 'high'>('medium');
  const [revRootCause, setRevRootCause] = useState('');
  const [revImpactSummary, setRevImpactSummary] = useState('');
  const [revWorkedWell, setRevWorkedWell] = useState('');
  const [revLessonsText, setRevLessonsText] = useState('');
  const [revPreventiveText, setRevPreventiveText] = useState('');
  const [revLimitations, setRevLimitations] = useState('');

  const isWriter = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const loadAll = useCallback(async () => {
    if (!currentUser || !hasAuthToken()) {
      setOverview(null);
      return;
    }
    setLoading(true);
    try {
      const [ov, cs, ev, an, tl, cr, inc, hist, rep] = await Promise.all([
        api.getForensicsOverview(),
        api.listForensicCases(),
        api.listForensicEvidence(),
        api.listForensicAnalyses(),
        api.getForensicTimeline({
          sourcePhase: tlPhaseFilter,
          sourceReliability: tlReliabilityFilter,
          hideDuplicates: tlHideDuplicates,
        }),
        api.listForensicCorrelations(),
        api.listIncidents(),
        api.getForensicsHistory(60),
        api.getForensicsReport(),
      ]);

      setOverview(ov);
      setCases(cs.cases);
      setEvidenceList(ev.evidence);
      setAnalyses(an.analyses);
      setTimeline(tl.timeline);
      setCorrelations(cr.correlations);
      setIncidents(inc.incidents);
      setHistoryData(hist);
      setReportData(rep.report);

      if (cs.cases.length > 0) {
        setSelectedCaseId((prev) => prev || cs.cases[0].id);
        setEvCaseId((prev) => prev || cs.cases[0].id);
        setLogCaseId((prev) => prev || cs.cases[0].id);
      }
      if (ev.evidence.length > 0) {
        setSelectedEvidenceId((prev) => prev || ev.evidence[0].id);
        setAssocEvidenceId((prev) => prev || ev.evidence[0].id);
      }
      if (inc.incidents.length > 0) {
        setSelectedIncidentId((prev) => prev || inc.incidents[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Digital Forensics & Incident Response workspace.');
    } finally {
      setLoading(false);
    }
  }, [currentUser, tlPhaseFilter, tlReliabilityFilter, tlHideDuplicates]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (!currentUser || !hasAuthToken() || !selectedCaseId) {
      setSelectedCaseBundle(null);
      return;
    }
    api
      .getForensicCase(selectedCaseId)
      .then((res) => setSelectedCaseBundle(res))
      .catch(() => setSelectedCaseBundle(null));
  }, [currentUser, selectedCaseId]);

  useEffect(() => {
    if (!currentUser || !hasAuthToken() || !selectedEvidenceId) {
      setCustodyBundle(null);
      return;
    }
    api
      .getEvidenceCustody(selectedEvidenceId)
      .then((res) => setCustodyBundle(res))
      .catch(() => setCustodyBundle(null));
  }, [currentUser, selectedEvidenceId]);

  useEffect(() => {
    if (!currentUser || !hasAuthToken() || !selectedIncidentId) {
      setIncidentBundle(null);
      return;
    }
    api
      .getIncidentBundle(selectedIncidentId)
      .then((res) => {
        setIncidentBundle(res);
        const allowed = LIFECYCLE_NEXT_STATES[res.incident.lifecycleStatus];
        if (allowed.length > 0) setNextLifecycle(allowed[0]);
      })
      .catch(() => setIncidentBundle(null));
  }, [currentUser, selectedIncidentId]);

  const handleFilePicker = (
    e: ChangeEvent<HTMLInputElement>,
    onLoaded: (filename: string, base64: string) => void,
  ) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      setError(`Selected file "${file.name}" exceeds the 512 KB non-executing static inspection limit.`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        onLoaded(file.name, uint8ToBase64(new Uint8Array(reader.result)));
      }
    };
    reader.readAsArrayBuffer(file);
  };

  const guardWriter = () => {
    setError(null);
    setNotice(null);
    if (!currentUser) {
      onOpenAuth();
      return false;
    }
    if (!isWriter) {
      setError('Analyst or Administrator role is required to modify forensic or incident records.');
      return false;
    }
    return true;
  };

  const handleCreateCase = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter()) return;
    try {
      const res = await api.createForensicCase({
        title: caseTitle,
        description: caseDesc,
        priority: casePriority,
        authorizationScopeId: caseScopeId || null,
      });
      setCaseTitle('');
      setCaseDesc('');
      setSelectedCaseId(res.caseRecord.id);
      setEvCaseId(res.caseRecord.id);
      setLogCaseId(res.caseRecord.id);
      setNotice(`Forensic case ${res.caseRecord.caseNumber} (${res.caseRecord.id}) opened.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create forensic case.');
    }
  };

  const handleRegisterEvidence = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter()) return;
    try {
      const encoded = evBase64 || (evContentText.trim() ? utf8ToBase64(evContentText) : undefined);
      const res = await api.registerForensicEvidence({
        caseId: evCaseId,
        evidenceTitle: evTitle,
        artifactType: evType,
        artifactRole: evRole,
        parentEvidenceId: evParentId || null,
        sourcePathOrOrigin: evSource,
        custodianOwner: evCustodian || currentUser!.username,
        contentBase64: encoded,
        submittedSha256: evSubmittedSha.trim() || undefined,
        isComplete: evIsComplete,
        reliability: evReliability,
        handlingNotes: evNotes.trim() || undefined,
      });
      setEvTitle('');
      setEvSource('');
      setEvContentText('');
      setEvBase64('');
      setEvSubmittedSha('');
      setEvNotes('');
      setSelectedEvidenceId(res.evidence.id);
      setNotice(
        `Evidence ${res.evidence.id} sealed with SHA-256 ${res.evidence.sha256Hash.slice(0, 16)}… (${res.evidence.integrityStatus}).`,
      );
      await loadAll();
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to register forensic evidence.');
    }
  };

  const handleVerifyIntegrity = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter() || !selectedEvidenceId) return;
    try {
      const encoded =
        verifyBase64 || (verifyText.trim() ? utf8ToBase64(verifyText) : undefined);
      const res = await api.verifyForensicEvidence(selectedEvidenceId, {
        contentBase64: encoded,
        submittedSha256: verifySha.trim() || undefined,
        notes: verifyNotes.trim() || undefined,
      });
      setVerifyText('');
      setVerifyBase64('');
      setVerifySha('');
      setVerifyNotes('');
      setNotice(
        res.check.matched
          ? `Integrity check passed for ${res.evidence.id} (${res.check.verificationMethod}).`
          : `ALERT: Integrity mismatch detected on ${res.evidence.id}. Original baseline hash preserved.`,
      );
      const bundle = await api.getEvidenceCustody(selectedEvidenceId);
      setCustodyBundle(bundle);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Integrity verification failed.');
    }
  };

  const handleTransferCustody = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter() || !selectedEvidenceId) return;
    try {
      const res = await api.transferEvidenceCustody(selectedEvidenceId, {
        toCustodian: custodyTo,
        purpose: custodyPurpose,
        notes: custodyNotes.trim() || undefined,
      });
      setCustodyTo('');
      setCustodyPurpose('');
      setCustodyNotes('');
      setNotice(`Custody of ${res.evidence.id} transferred to ${res.evidence.custodianOwner} (v${res.evidence.versionNumber}).`);
      const bundle = await api.getEvidenceCustody(selectedEvidenceId);
      setCustodyBundle(bundle);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Custody transfer failed.');
    }
  };

  const handleExamineFile = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter()) return;
    const payloadB64 = examBase64 || (examTextFallback.trim() ? utf8ToBase64(examTextFallback) : '');
    if (!payloadB64) {
      setError('Select a file (<= 512 KB) or enter static sample text to examine.');
      return;
    }
    try {
      const res = await api.examineForensicFile({
        filename: examFilename,
        contentBase64: payloadB64,
        caseId: examCaseId || null,
        evidenceId: examEvidenceId || null,
      });
      setLatestFileExam({
        examination: res.examination,
        observations: res.observations,
        engineEvidenceId: res.engineEvidenceId,
      });
      setNotice(
        `Non-executing static exam completed for "${res.examination.filename}" (${res.examination.detectedMagicType}, ${res.examination.suspiciousIndicators.length} indicator(s)).`,
      );
      await loadAll();
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Static file examination failed.');
    }
  };

  const handleAnalyzeLogs = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter()) return;
    const rawLogLines = logLinesText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (rawLogLines.length === 0) {
      setError('Enter one or more log lines to analyze.');
      return;
    }
    try {
      const res = await api.analyzeForensicLogs({
        caseId: logCaseId,
        evidenceId: logEvidenceId || null,
        sourceSystem: logSourceSystem,
        reliability: logReliability,
        rawLogLines,
        analystNotes: logNotes.trim() || undefined,
      });
      setLogLinesText('');
      setLogNotes('');
      setNotice(
        `Log batch analyzed (${res.timelineEventsCreated.length} timeline events normalized, ${res.outliersDetected} Z-score outlier bucket(s)).`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Log analysis failed.');
    }
  };

  const handleGenerateSystemTimeline = async () => {
    if (!guardWriter()) return;
    try {
      const res = await api.generateForensicTimeline({
        caseId: selectedCaseId || null,
        incidentId: selectedIncidentId || null,
        includeSystemSources: true,
      });
      setNotice(
        `Timeline synchronized: ${res.created.length} event(s) normalized (${res.duplicatesFlagged} duplicate signature(s) flagged).`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Timeline synchronization failed.');
    }
  };

  const handleAddManualTimelineEvent = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter()) return;
    try {
      const res = await api.generateForensicTimeline({
        caseId: selectedCaseId || null,
        incidentId: selectedIncidentId || null,
        events: [
          {
            sourcePhase: tlPhase,
            sourceSystem: tlSourceSystem,
            sourceReliability: tlReliability,
            originalTimestamp: tlTimestamp,
            eventType: tlEventType,
            title: tlTitle,
            description: tlDesc,
            actorOrAsset: tlActorAsset,
          },
        ],
      });
      setTlTitle('');
      setTlDesc('');
      setNotice(
        `Timeline event normalized to UTC (${res.duplicatesFlagged > 0 ? 'duplicate flagged' : 'unique signature'}).`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to add timeline event.');
    }
  };

  const handleRunCorrelations = async () => {
    if (!guardWriter()) return;
    try {
      const res = await api.runForensicCorrelation({
        caseId: selectedCaseId || null,
        incidentId: selectedIncidentId || null,
      });
      setLastCorrelationStats({
        signalsEvaluated: res.signalsEvaluated,
        uncorrelatedSignalsCount: res.uncorrelatedSignalsCount,
        newlyCreated: res.correlationsCreated.length,
      });
      setNotice(
        `Evaluated ${res.signalsEvaluated} cross-phase signals: ${res.correlationsCreated.length} new correlation(s) linked, ${res.uncorrelatedSignalsCount} left uncorrelated.`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cross-phase correlation failed.');
    }
  };

  const handleCreateIncident = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter()) return;
    try {
      const affectedAssets = incAssetsText
        .split(',')
        .map((a) => a.trim())
        .filter(Boolean);
      const bundle = await api.createIncident({
        caseId: incCaseId || null,
        title: incTitle,
        summary: incSummary,
        category: incCategory,
        attackVectorOrSource: incVector,
        baseImpact: incBaseImpact,
        confidenceScore: incConfidence,
        affectedAssets: affectedAssets.length > 0 ? affectedAssets : ['unspecified-asset'],
        impactAssessment: incImpactText,
      });
      setIncTitle('');
      setIncSummary('');
      setSelectedIncidentId(bundle.incident.id);
      setIncidentBundle(bundle);
      setActiveTab('investigation');
      setNotice(`Incident ${bundle.incident.id} registered in DETECTED state (Impact ${bundle.incident.impactScore}).`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to register incident.');
    }
  };

  const handleUpdateLifecycle = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter() || !selectedIncidentId) return;
    try {
      const updated = await api.updateIncidentLifecycle(selectedIncidentId, {
        newStatus: nextLifecycle,
        reason: lifecycleReason,
      });
      setIncidentBundle(updated);
      setLifecycleReason('');
      const allowed = LIFECYCLE_NEXT_STATES[updated.incident.lifecycleStatus];
      if (allowed.length > 0) setNextLifecycle(allowed[0]);
      setNotice(`Incident ${updated.incident.id} transitioned to ${updated.incident.lifecycleStatus}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Lifecycle transition rejected.');
    }
  };

  const handleAssociateEvidence = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter() || !selectedIncidentId || !assocEvidenceId) return;
    try {
      await api.associateIncidentEvidence(selectedIncidentId, {
        evidenceId: assocEvidenceId,
        relevanceNote: assocRelevance,
      });
      setAssocRelevance('');
      setNotice(`Evidence ${assocEvidenceId} linked to incident ${selectedIncidentId}.`);
      setIncidentBundle(await api.getIncidentBundle(selectedIncidentId));
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to link evidence.');
    }
  };

  const handleAddNote = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter() || !selectedIncidentId) return;
    try {
      const refs = noteRefsText
        .split(',')
        .map((r) => r.trim())
        .filter(Boolean);
      await api.addIncidentNote(selectedIncidentId, {
        noteType,
        content: noteContent,
        evidenceRefs: refs,
      });
      setNoteContent('');
      setNoteRefsText('');
      setNotice('Investigation note saved.');
      setIncidentBundle(await api.getIncidentBundle(selectedIncidentId));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to add investigation note.');
    }
  };

  const handleAddRecommendation = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter() || !selectedIncidentId) return;
    try {
      const res = await api.addIncidentRecommendation(selectedIncidentId, {
        title: recTitle,
        actionSummary: recSummary,
        riskLevel: recRisk,
      });
      setRecTitle('');
      setRecSummary('');
      setNotice(
        `Response recommendation ${res.recommendation.id} queued in Defensive Action Engine (${res.recommendation.approvalStatus}).`,
      );
      setIncidentBundle(await api.getIncidentBundle(selectedIncidentId));
      await loadAll();
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to propose response recommendation.');
    }
  };

  const handleSubmitReview = async (e: FormEvent) => {
    e.preventDefault();
    if (!guardWriter() || !selectedIncidentId) return;
    try {
      const lessons = revLessonsText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const preventive = revPreventiveText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      await api.submitPostIncidentReview(selectedIncidentId, {
        rootCauseSummary: revRootCause,
        impactSummary: revImpactSummary,
        whatWorkedWell: revWorkedWell,
        lessonsLearned: lessons.length > 0 ? lessons : ['Preserve forensic timeline earlier'],
        preventiveRecommendations: preventive.length > 0 ? preventive : ['Enforce MFA & artifact signing'],
        limitations: revLimitations.trim() || undefined,
      });
      setNotice(`Post-incident review stored for ${selectedIncidentId}.`);
      setIncidentBundle(await api.getIncidentBundle(selectedIncidentId));
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to record post-incident review.');
    }
  };

  const handleDownloadTimelineCsv = () => {
    const header = [
      'id',
      'normalized_timestamp',
      'original_timestamp',
      'source_phase',
      'source_system',
      'source_reliability',
      'event_type',
      'title',
      'actor_or_asset',
      'is_duplicate',
      'evidence_ref',
    ];
    const rows = timeline.map((t) =>
      [
        t.id,
        t.normalizedTimestamp,
        t.originalTimestamp,
        t.sourcePhase,
        t.sourceSystem,
        t.sourceReliability,
        t.eventType,
        t.title,
        t.actorOrAsset,
        String(t.isDuplicate),
        t.evidenceRef || '',
      ]
        .map(escapeSafeCsvCell)
        .join(','),
    );
    triggerTextDownload(
      'em-sentinel-forensic-timeline.csv',
      [header.join(','), ...rows].join('\n'),
      'text/csv;charset=utf-8',
    );
  };

  if (!currentUser) {
    return (
      <Panel
        title="Digital Forensics & Incident Response Intelligence (Divisions 33–34)"
        subtitle="Non-executing artifact examination, SHA-256 evidence integrity, chain-of-custody ledger, timeline normalization & audited incident response"
      >
        <EmptyState
          title="Operator Sign-In Required"
          description="Forensic evidence, chain-of-custody records, static file examination, and incident investigations are protected by Role-Based Access Control and immutable audit logging."
          action={
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 whitespace-nowrap"
            >
              <Lock className="h-3.5 w-3.5" /> Operator Sign In
            </button>
          }
        />
      </Panel>
    );
  }

  return (
    <div className="space-y-6">
      <Panel
        title="Digital Forensics & Incident Response Ecosystem"
        subtitle="Phase 7 · Divisions 33 & 34 · Evidence-Preserving Static Analysis, Timeline Correlation & Audited Incident Lifecycle"
        action={
          <button
            type="button"
            onClick={loadAll}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        }
      >
        <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-4">
          {FORENSICS_TABS.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-cyan-600 text-white'
                    : 'border border-slate-800 bg-[#090D16] text-slate-300 hover:bg-slate-800'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div className="mt-4 space-y-3">
          {error && <StatusNotice kind="error" message={error} />}
          {notice && <StatusNotice kind="success" message={notice} />}
        </div>
      </Panel>

      {/* TAB 1: Forensics Overview */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6 text-xs">
            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-slate-400">Forensic Cases</p>
              <p className="mt-1 font-mono text-2xl font-bold text-slate-100 tabular-nums">
                {overview?.counts.cases ?? 0}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Open: {overview?.counts.openCases ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-slate-400">Evidence Records</p>
              <p className="mt-1 font-mono text-2xl font-bold text-cyan-300 tabular-nums">
                {overview?.counts.evidenceItems ?? 0}
              </p>
              <p className="mt-1 text-emerald-400 tabular-nums">
                Verified: {overview?.counts.integrityVerified ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-slate-400">Integrity Alerts</p>
              <p
                className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                  (overview?.counts.integrityMismatches ?? 0) > 0 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {overview?.counts.integrityMismatches ?? 0}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Custody Events: {overview?.counts.custodyEvents ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-slate-400">Static Exams &amp; Obs</p>
              <p className="mt-1 font-mono text-2xl font-bold text-slate-100 tabular-nums">
                {overview?.counts.fileExaminations ?? 0}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Observations: {overview?.counts.observations ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-slate-400">Timeline &amp; Links</p>
              <p className="mt-1 font-mono text-2xl font-bold text-slate-100 tabular-nums">
                {overview?.counts.timelineEvents ?? 0}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Correlations: {overview?.counts.correlations ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-slate-400">Incidents</p>
              <p className="mt-1 font-mono text-2xl font-bold text-amber-300 tabular-nums">
                {overview?.counts.incidents ?? 0}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Pending Actions: {overview?.counts.pendingRecommendations ?? 0}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <Panel
              className="lg:col-span-6"
              title="Recent Forensic Cases"
              subtitle="Authorised evidence & examination containers"
            >
              {!overview || overview.recentCases.length === 0 ? (
                <EmptyState
                  title="No Forensic Cases Open"
                  description="Open a forensic case in Case Management before registering digital artifacts or running log analysis."
                />
              ) : (
                <div className="space-y-2.5 text-xs">
                  {overview.recentCases.map((c) => (
                    <div
                      key={c.id}
                      className="rounded-lg border border-slate-800 bg-[#090D16] p-3 flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <p className="font-mono text-cyan-300">{c.caseNumber}</p>
                        <p className="font-medium text-slate-100 truncate">{c.title}</p>
                        <p className="text-slate-400">
                          Lead: {c.leadInvestigator} · {formatUtcTime(c.createdAt)}
                        </p>
                      </div>
                      <SeverityText severity={c.priority} />
                    </div>
                  ))}
                </div>
              )}
            </Panel>

            <Panel
              className="lg:col-span-6"
              title="Forensic Capability & Safety Boundaries"
              subtitle="Transparent engineering guardrails enforced across Divisions 33 & 34"
            >
              <ul className="space-y-2 text-xs text-slate-300">
                {(overview?.capabilityBoundaries || []).map((b) => (
                  <li key={b} className="flex items-start gap-2 rounded-lg border border-slate-800 bg-[#090D16] p-3">
                    <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400 mt-0.5" />
                    <span>{b}</span>
                  </li>
                ))}
              </ul>
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 2: Case Management */}
      {activeTab === 'cases' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Panel
            className="lg:col-span-5"
            title="Open Forensic Case"
            subtitle="Requires Analyst or Admin role · Linked to authorisation scope if specified"
          >
            <form onSubmit={handleCreateCase} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300">Case Title</label>
                <input
                  type="text"
                  required
                  minLength={3}
                  value={caseTitle}
                  onChange={(e) => setCaseTitle(e.target.value)}
                  placeholder="e.g. Suspicious Archive Delivery Investigation"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Priority</label>
                  <select
                    value={casePriority}
                    onChange={(e) => setCasePriority(e.target.value as SeverityLevel)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                    <option value="INFORMATIONAL">INFORMATIONAL</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-300">Authorisation Scope (Optional)</label>
                  <select
                    value={caseScopeId}
                    onChange={(e) => setCaseScopeId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="">None specified</option>
                    {scopes.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.id} — {s.targetPattern}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-slate-300">Case Scope &amp; Background</label>
                <textarea
                  required
                  minLength={5}
                  rows={3}
                  value={caseDesc}
                  onChange={(e) => setCaseDesc(e.target.value)}
                  placeholder="Describe authorised evidence scope, host/asset context, and investigative questions..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={!isWriter}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" /> Create Forensic Case
              </button>
            </form>
          </Panel>

          <Panel
            className="lg:col-span-7"
            title={`Case Directory (${cases.length})`}
            subtitle="Select a case to inspect acquired evidence, custody ledger, and analyses"
          >
            {cases.length === 0 ? (
              <EmptyState
                title="No Forensic Cases Recorded"
                description="Create your first authorised investigation case on the left."
              />
            ) : (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  {cases.map((c) => {
                    const selected = c.id === selectedCaseId;
                    return (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => setSelectedCaseId(c.id)}
                        className={`rounded-lg border p-3.5 text-left transition-colors ${
                          selected
                            ? 'border-cyan-500/60 bg-cyan-950/20'
                            : 'border-slate-800 bg-[#090D16] hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-cyan-300">{c.caseNumber}</span>
                          <SeverityText severity={c.priority} />
                        </div>
                        <p className="mt-1 font-medium text-slate-100">{c.title}</p>
                        <p className="mt-1 text-slate-400 line-clamp-2">{c.description}</p>
                        <p className="mt-1.5 font-mono text-[11px] text-slate-500">
                          {c.id} · Lead: {c.leadInvestigator}
                        </p>
                      </button>
                    );
                  })}
                </div>

                {selectedCaseBundle && (
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
                      <span className="font-semibold text-slate-100">
                        Active Case Bundle: {selectedCaseBundle.caseRecord.caseNumber}
                      </span>
                      <span className="font-mono text-slate-400 tabular-nums">
                        Evidence: {selectedCaseBundle.evidence.length} · Observations:{' '}
                        {selectedCaseBundle.observations.length} · Analyses:{' '}
                        {selectedCaseBundle.analyses.length}
                      </span>
                    </div>
                    <p className="text-slate-300">{selectedCaseBundle.caseRecord.description}</p>
                    <p className="text-[11px] text-amber-300/90">
                      Limitations: {selectedCaseBundle.caseRecord.limitations.join(' ')}
                    </p>
                  </div>
                )}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 3: Evidence Registry */}
      {activeTab === 'evidence' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Panel
            className="lg:col-span-5"
            title="Register & Seal Forensic Evidence"
            subtitle="Computes immutable baseline SHA-256 hash and creates initial Chain-of-Custody entry"
          >
            <form onSubmit={handleRegisterEvidence} className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Forensic Case</label>
                  <select
                    required
                    value={evCaseId}
                    onChange={(e) => setEvCaseId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="">Select case...</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.caseNumber} — {c.title}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-300">Artifact Role</label>
                  <select
                    value={evRole}
                    onChange={(e) => setEvRole(e.target.value as ForensicArtifactRole)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="original_reference">Original Reference</option>
                    <option value="forensic_copy">Forensic Copy (Working)</option>
                    <option value="derived_analysis">Derived Analysis</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Evidence Title</label>
                  <input
                    type="text"
                    required
                    value={evTitle}
                    onChange={(e) => setEvTitle(e.target.value)}
                    placeholder="e.g. Gateway Auth Log Export"
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-300">Artifact Type</label>
                  <select
                    value={evType}
                    onChange={(e) => setEvType(e.target.value as ForensicEvidenceRecord['artifactType'])}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="file_artifact">File Artifact</option>
                    <option value="archive_package">Archive Package</option>
                    <option value="document_artifact">Document Artifact</option>
                    <option value="log_export">Log Export</option>
                    <option value="directory_manifest">Directory Manifest</option>
                    <option value="metadata_snapshot">Metadata Snapshot</option>
                  </select>
                </div>
              </div>

              {evRole !== 'original_reference' && (
                <div>
                  <label className="block text-slate-300">Parent Original Evidence</label>
                  <select
                    value={evParentId}
                    onChange={(e) => setEvParentId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="">Optional parent evidence...</option>
                    {evidenceList.map((ev) => (
                      <option key={ev.id} value={ev.id}>
                        {ev.id} — {ev.evidenceTitle}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Source Path / Origin</label>
                  <input
                    type="text"
                    required
                    value={evSource}
                    onChange={(e) => setEvSource(e.target.value)}
                    placeholder="e.g. /var/log/auth-export.log"
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-300">Custodian Owner</label>
                  <input
                    type="text"
                    required
                    value={evCustodian}
                    onChange={(e) => setEvCustodian(e.target.value)}
                    placeholder={currentUser.username}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  />
                </div>
              </div>

              <div>
                <label className="block text-slate-300">Upload Artifact File (&le; 512 KB, Optional)</label>
                <input
                  type="file"
                  onChange={(e) =>
                    handleFilePicker(e, (fname, b64) => {
                      setEvBase64(b64);
                      if (!evTitle) setEvTitle(fname);
                      if (!evSource) setEvSource(`upload://${fname}`);
                    })
                  }
                  className="mt-1 block w-full text-slate-300 file:mr-3 file:rounded-md file:border file:border-slate-700 file:bg-[#090D16] file:px-3 file:py-1.5 file:text-xs file:text-cyan-300"
                />
              </div>

              <div>
                <label className="block text-slate-300">Or Paste Sample / Manifest Content (Optional)</label>
                <textarea
                  rows={2}
                  value={evContentText}
                  onChange={(e) => setEvContentText(e.target.value)}
                  placeholder="Text or manifest bytes for deterministic SHA-256 sealing..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
              </div>

              <div className="grid grid-cols-3 gap-3 items-end">
                <div className="col-span-2">
                  <label className="block text-slate-300">Expected SHA-256 (Optional)</label>
                  <input
                    type="text"
                    value={evSubmittedSha}
                    onChange={(e) => setEvSubmittedSha(e.target.value)}
                    placeholder="64-hex SHA-256 digest"
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-300">Source Reliability</label>
                  <select
                    value={evReliability}
                    onChange={(e) => setEvReliability(e.target.value as ConfidenceLevel)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
              </div>

              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={evIsComplete}
                  onChange={(e) => setEvIsComplete(e.target.checked)}
                  className="h-4 w-4 accent-cyan-500"
                />
                <span>Acquisition complete (uncheck to flag partial/incomplete artifact)</span>
              </label>

              <button
                type="submit"
                disabled={!isWriter || cases.length === 0}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <Archive className="h-3.5 w-3.5" /> Register &amp; Hash Seal Evidence
              </button>
            </form>
          </Panel>

          <Panel
            className="lg:col-span-7"
            title={`Evidence Registry (${evidenceList.length})`}
            subtitle="Immutable baseline SHA-256 hashes with original vs forensic copy provenance"
          >
            {evidenceList.length === 0 ? (
              <EmptyState
                title="No Forensic Evidence Registered"
                description="Register an authorized file, log export, archive, or manifest on the left."
              />
            ) : (
              <div className="space-y-2.5 text-xs">
                {evidenceList.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-cyan-300">{ev.id}</span>
                        <span className="font-semibold text-slate-100">{ev.evidenceTitle}</span>
                      </div>
                      <span
                        className={`font-mono font-semibold ${
                          ev.integrityStatus === 'verified'
                            ? 'text-emerald-400'
                            : ev.integrityStatus === 'mismatch_tampered'
                              ? 'text-rose-400'
                              : 'text-amber-300'
                        }`}
                      >
                        {ev.integrityStatus.toUpperCase()}
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400 break-all">
                      SHA-256: {ev.sha256Hash}
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-slate-400">
                      <span>
                        Role: {ev.artifactRole} (v{ev.versionNumber}) · Type: {ev.artifactType} · Size:{' '}
                        {ev.sizeBytes} B
                      </span>
                      <span>
                        Custodian: {ev.custodianOwner} · Case: {ev.caseId}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 4: Evidence Integrity */}
      {activeTab === 'integrity' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Panel
            className="lg:col-span-5"
            title="Verify Evidence SHA-256 Integrity"
            subtitle="Compares re-submitted bytes or digest against immutable intake baseline; never overwrites original hash"
          >
            <form onSubmit={handleVerifyIntegrity} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300">Target Evidence Record</label>
                <select
                  required
                  value={selectedEvidenceId}
                  onChange={(e) => setSelectedEvidenceId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                >
                  <option value="">Select evidence...</option>
                  {evidenceList.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      {ev.id} — {ev.evidenceTitle} ({ev.integrityStatus})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-300">Re-upload File to Recompute SHA-256 (Optional)</label>
                <input
                  type="file"
                  onChange={(e) =>
                    handleFilePicker(e, (_fn, b64) => setVerifyBase64(b64))
                  }
                  className="mt-1 block w-full text-slate-300 file:mr-3 file:rounded-md file:border file:border-slate-700 file:bg-[#090D16] file:px-3 file:py-1.5 file:text-xs file:text-cyan-300"
                />
              </div>
              <div>
                <label className="block text-slate-300">Or Re-submit Text Content</label>
                <textarea
                  rows={2}
                  value={verifyText}
                  onChange={(e) => setVerifyText(e.target.value)}
                  placeholder="Leave blank + Digest blank to run stored SHA-256 recheck..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Or Submitted 64-Hex SHA-256 Digest</label>
                <input
                  type="text"
                  value={verifySha}
                  onChange={(e) => setVerifySha(e.target.value)}
                  placeholder="Optional SHA-256 digest to compare against baseline"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Verification Notes</label>
                <input
                  type="text"
                  value={verifyNotes}
                  onChange={(e) => setVerifyNotes(e.target.value)}
                  placeholder="Verification context..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={!isWriter || !selectedEvidenceId}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" /> Run Integrity Verification
              </button>
            </form>
          </Panel>

          <Panel
            className="lg:col-span-7"
            title="Verification Ledger & Baseline Comparison"
            subtitle={custodyBundle ? `${custodyBundle.evidence.id} · Baseline ${custodyBundle.evidence.sha256Hash}` : 'Select an evidence item'}
          >
            {!custodyBundle ? (
              <EmptyState
                title="No Evidence Selected"
                description="Register evidence or select an evidence item to review SHA-256 integrity checks."
              />
            ) : (
              <div className="space-y-3 text-xs">
                {custodyBundle.integrityChecks.map((chk) => (
                  <div key={chk.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-cyan-300">
                        {chk.id} · {chk.verificationMethod}
                      </span>
                      <span className={chk.matched ? 'font-semibold text-emerald-400' : 'font-semibold text-rose-400'}>
                        {chk.matched ? 'MATCHED' : 'MISMATCH / TAMPERED'}
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-slate-400 break-all">
                      Expected: {chk.expectedSha256}
                    </p>
                    <p className="font-mono text-[11px] text-slate-300 break-all">
                      Computed: {chk.computedSha256}
                    </p>
                    <p className="text-slate-300">{chk.notes}</p>
                    <p className="text-[11px] text-slate-500">
                      Checked by {chk.checkedBy} · {formatUtcTime(chk.checkedAt)}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 5: Chain of Custody */}
      {activeTab === 'custody' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Panel
            className="lg:col-span-5"
            title="Record Chain-of-Custody Transfer"
            subtitle="Appends immutable custody ledger entry and increments evidence handling version"
          >
            <form onSubmit={handleTransferCustody} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300">Evidence Item</label>
                <select
                  required
                  value={selectedEvidenceId}
                  onChange={(e) => setSelectedEvidenceId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                >
                  <option value="">Select evidence...</option>
                  {evidenceList.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      {ev.id} — {ev.evidenceTitle} (Custodian: {ev.custodianOwner})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-300">New Custodian Owner</label>
                <input
                  type="text"
                  required
                  value={custodyTo}
                  onChange={(e) => setCustodyTo(e.target.value)}
                  placeholder="e.g. DFIR Lab Vault / Lead Responder"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Transfer Purpose</label>
                <input
                  type="text"
                  required
                  value={custodyPurpose}
                  onChange={(e) => setCustodyPurpose(e.target.value)}
                  placeholder="e.g. Offline static examination & timeline correlation"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Handling Notes</label>
                <input
                  type="text"
                  value={custodyNotes}
                  onChange={(e) => setCustodyNotes(e.target.value)}
                  placeholder="Seal verification notes..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={!isWriter || !selectedEvidenceId}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <GitBranch className="h-3.5 w-3.5" /> Record Custody Transfer
              </button>
            </form>
          </Panel>

          <Panel
            className="lg:col-span-7"
            title="Immutable Chain-of-Custody Ledger"
            subtitle={custodyBundle ? `Showing chronological custody trail for ${custodyBundle.evidence.id}` : 'Select an evidence item'}
          >
            {!custodyBundle || custodyBundle.custodyHistory.length === 0 ? (
              <EmptyState
                title="No Custody Events Available"
                description="Register forensic evidence to initiate an immutable chain-of-custody trail."
              />
            ) : (
              <div className="space-y-2.5 text-xs">
                {custodyBundle.custodyHistory.map((c) => (
                  <div key={c.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-cyan-300">
                        {c.id} · {c.actionType}
                      </span>
                      <span className={c.integrityVerified ? 'text-emerald-400' : 'text-rose-400'}>
                        {c.integrityVerified ? 'Integrity OK' : 'Integrity Flagged'}
                      </span>
                    </div>
                    <p className="text-slate-100 font-medium">{c.purpose}</p>
                    <p className="text-slate-400">
                      Actor: {c.actor}
                      {c.fromCustodian ? ` · From: ${c.fromCustodian}` : ''}
                      {c.toCustodian ? ` · To: ${c.toCustodian}` : ''}
                    </p>
                    <p className="font-mono text-[11px] text-slate-500 break-all">
                      Digest at Event: {c.sha256AtEvent} · {formatUtcTime(c.occurredAt)}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 6: File Examination */}
      {activeTab === 'file-exam' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Panel
            className="lg:col-span-5"
            title="Non-Executing Static File & Archive Examiner"
            subtitle="Inspects magic signatures, MIME, entropy, PDF/OOXML metadata, and bounded ZIP/GZIP headers (<= 512 KB, depth <= 2, 64 entries)"
          >
            <form onSubmit={handleExamineFile} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300">Upload Sample Artifact (&le; 512 KB, Never Executed)</label>
                <input
                  type="file"
                  onChange={(e) =>
                    handleFilePicker(e, (fname, b64) => {
                      setExamFilename(fname);
                      setExamBase64(b64);
                    })
                  }
                  className="mt-1 block w-full text-slate-300 file:mr-3 file:rounded-md file:border file:border-slate-700 file:bg-[#090D16] file:px-3 file:py-1.5 file:text-xs file:text-cyan-300"
                />
              </div>
              <div>
                <label className="block text-slate-300">Filename (Preserved for Extension Consistency Check)</label>
                <input
                  type="text"
                  required
                  value={examFilename}
                  onChange={(e) => setExamFilename(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Or Static Text / Header Payload</label>
                <textarea
                  rows={3}
                  value={examTextFallback}
                  onChange={(e) => setExamTextFallback(e.target.value)}
                  placeholder="Optional text/PDF/script sample if not uploading a file..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Link to Case (Optional)</label>
                  <select
                    value={examCaseId}
                    onChange={(e) => setExamCaseId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="">Standalone exam</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.caseNumber}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-300">Link to Evidence (Optional)</label>
                  <select
                    value={examEvidenceId}
                    onChange={(e) => setExamEvidenceId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="">None</option>
                    {evidenceList.map((ev) => (
                      <option key={ev.id} value={ev.id}>
                        {ev.id}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <button
                type="submit"
                disabled={!isWriter}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <FileSearch className="h-3.5 w-3.5" /> Inspect Artifact Safely
              </button>
            </form>
          </Panel>

          <Panel
            className="lg:col-span-7"
            title="Static Examination Result"
            subtitle="Signature, entropy, bounded archive structure, and active document markers"
          >
            {!latestFileExam ? (
              <EmptyState
                title="No File Examined in Session"
                description="Submit any file (PDF, DOCX, ZIP, script, or binary) on the left for non-executing static forensics."
              />
            ) : (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3">
                    <p className="text-slate-400">Magic Signature</p>
                    <p className="mt-1 font-mono font-semibold text-cyan-300">
                      {latestFileExam.examination.detectedMagicType}
                    </p>
                    <p className="text-[11px] text-slate-400">{latestFileExam.examination.mimeType}</p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3">
                    <p className="text-slate-400">Extension Match</p>
                    <p
                      className={`mt-1 font-semibold ${
                        latestFileExam.examination.extensionConsistent ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {latestFileExam.examination.extensionConsistent ? 'Consistent' : 'MISMATCH'}
                    </p>
                    <p className="text-[11px] text-slate-400">
                      .{latestFileExam.examination.declaredExtension}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3">
                    <p className="text-slate-400">Shannon Entropy</p>
                    <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                      {latestFileExam.examination.shannonEntropyBits} bits
                    </p>
                    <p className="text-[11px] text-slate-400 truncate">
                      {latestFileExam.examination.entropyClassification}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3">
                    <p className="text-slate-400">Executed Code</p>
                    <p className="mt-1 font-mono font-semibold text-emerald-400">
                      {String(latestFileExam.examination.executedCode)}
                    </p>
                    <p className="text-[11px] text-slate-400 tabular-nums">
                      {latestFileExam.examination.sizeBytes} bytes
                    </p>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 font-mono text-[11px] text-slate-300 break-all">
                  SHA-256: {latestFileExam.examination.sha256Hash} · Engine 3 Ref: {latestFileExam.engineEvidenceId}
                </div>

                {latestFileExam.examination.suspiciousIndicators.length > 0 && (
                  <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3.5 space-y-1">
                    <p className="font-semibold text-amber-300">Static Indicators Detected</p>
                    <ul className="list-disc pl-4 space-y-1 text-slate-200">
                      {latestFileExam.examination.suspiciousIndicators.map((ind) => (
                        <li key={ind}>{ind}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {latestFileExam.examination.archiveInspection.isArchive && (
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-2">
                    <div className="flex items-center justify-between">
                      <p className="font-semibold text-slate-200">
                        Archive Entries ({latestFileExam.examination.archiveInspection.entryCount})
                      </p>
                      <span className="font-mono text-slate-400">
                        Depth: {latestFileExam.examination.archiveInspection.maxNestingDepthObserved}/
                        {latestFileExam.examination.archiveInspection.nestingLimitEnforced}
                      </span>
                    </div>
                    <div className="max-h-40 overflow-y-auto space-y-1 font-mono text-[11px] text-slate-300">
                      {latestFileExam.examination.archiveInspection.entries.map((ent, idx) => (
                        <div key={`${ent.entryName}-${idx}`} className="flex justify-between gap-2">
                          <span className="truncate">{ent.entryName}</span>
                          <span className="shrink-0 text-slate-400 tabular-nums">
                            {ent.compressedBytes} &rarr; {ent.uncompressedBytes} B
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {latestFileExam.examination.documentMetadata.format && (
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                    <p className="font-semibold text-slate-200">
                      Document Metadata ({latestFileExam.examination.documentMetadata.format})
                    </p>
                    <pre className="text-[11px] text-slate-300 whitespace-pre-wrap">
                      {JSON.stringify(latestFileExam.examination.documentMetadata, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 7: Metadata Intelligence & Authorized Log Analysis */}
      {activeTab === 'metadata' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Panel
            className="lg:col-span-5"
            title="Authorized Sanitized Log Batch Analysis"
            subtitle="Deterministic pattern extraction, Shannon entropy scoring & statistical Z-score volume outlier detection"
          >
            <form onSubmit={handleAnalyzeLogs} className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Case</label>
                  <select
                    required
                    value={logCaseId}
                    onChange={(e) => setLogCaseId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="">Select case...</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.caseNumber}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-300">Source Reliability</label>
                  <select
                    value={logReliability}
                    onChange={(e) => setLogReliability(e.target.value as ConfidenceLevel)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Source System</label>
                  <input
                    type="text"
                    required
                    value={logSourceSystem}
                    onChange={(e) => setLogSourceSystem(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-300">Evidence Ref (Optional)</label>
                  <select
                    value={logEvidenceId}
                    onChange={(e) => setLogEvidenceId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="">None</option>
                    {evidenceList.map((ev) => (
                      <option key={ev.id} value={ev.id}>
                        {ev.id}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-slate-300">Raw Authorized Log Lines (Secrets Auto-Redacted)</label>
                <textarea
                  required
                  rows={6}
                  value={logLinesText}
                  onChange={(e) => setLogLinesText(e.target.value)}
                  placeholder="2026-11-24T01:12:00Z failed login for operator01 from 198.51.100.14&#10;2026-11-24T01:13:05Z sudo escalation check triggered"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Analyst Notes</label>
                <input
                  type="text"
                  value={logNotes}
                  onChange={(e) => setLogNotes(e.target.value)}
                  placeholder="Scope & log rotation boundary notes..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={!isWriter || cases.length === 0}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <Activity className="h-3.5 w-3.5" /> Analyze Logs &amp; Emit Timeline
              </button>
            </form>
          </Panel>

          <Panel
            className="lg:col-span-7"
            title={`Recorded Forensic Analyses & Metadata Reviews (${analyses.length})`}
            subtitle="Reproducible parameters, indicators, and analyst provenance"
          >
            {analyses.length === 0 ? (
              <EmptyState
                title="No Analyses Recorded Yet"
                description="Examine a file or analyze a sanitized log batch to store reproducible metadata analyses."
              />
            ) : (
              <div className="space-y-3 text-xs">
                {analyses.map((a) => (
                  <div key={a.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-cyan-300">
                        {a.id} · {a.analysisType}
                      </span>
                      <ConfidenceText confidence={a.confidence} score={a.confidenceScore} />
                    </div>
                    <p className="font-medium text-slate-100">{a.findingsSummary}</p>
                    {a.suspiciousIndicators.length > 0 && (
                      <p className="text-amber-300">
                        Indicators: {a.suspiciousIndicators.join(' · ')}
                      </p>
                    )}
                    <p className="text-slate-400">
                      Case: {a.caseId} · Analyst: {a.createdBy} · {formatUtcTime(a.createdAt)}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 8: Timeline Intelligence */}
      {activeTab === 'timeline' && (
        <div className="space-y-6">
          <Panel
            title="Unified Forensic Timeline Intelligence"
            subtitle="UTC-normalized cross-source timeline with duplicate detection and source reliability filtering"
            action={
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleGenerateSystemTimeline}
                  disabled={!isWriter}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
                >
                  <Clock className="h-3.5 w-3.5" /> Sync Phases 2–7 Events
                </button>
                <button
                  type="button"
                  onClick={() =>
                    triggerTextDownload(
                      'em-sentinel-forensic-timeline.json',
                      JSON.stringify({ exportedAt: new Date().toISOString(), timeline }, null, 2),
                      'application/json',
                    )
                  }
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
                >
                  Export JSON
                </button>
                <button
                  type="button"
                  onClick={handleDownloadTimelineCsv}
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
                >
                  Export CSV
                </button>
              </div>
            }
          >
            <div className="mb-4 flex flex-wrap items-center gap-3 text-xs">
              <select
                value={tlPhaseFilter}
                onChange={(e) => setTlPhaseFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-slate-100"
              >
                <option value="ALL">All Phases</option>
                <option value="phase2_website">Phase 2 Website</option>
                <option value="phase6_identity">Phase 6 Identity/Auth</option>
                <option value="phase7_forensics">Phase 7 Forensics</option>
              </select>
              <select
                value={tlReliabilityFilter}
                onChange={(e) => setTlReliabilityFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-slate-100"
              >
                <option value="ALL">All Reliabilities</option>
                <option value="HIGH">HIGH Reliability</option>
                <option value="MEDIUM">MEDIUM Reliability</option>
                <option value="LOW">LOW Reliability</option>
              </select>
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={tlHideDuplicates}
                  onChange={(e) => setTlHideDuplicates(e.target.checked)}
                  className="h-4 w-4 accent-cyan-500"
                />
                <span>Hide Duplicate Events</span>
              </label>
            </div>

            {timeline.length === 0 ? (
              <EmptyState
                title="Timeline Empty"
                description="Sync system events above or add normalized forensic events below."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Normalized UTC</th>
                      <th className="py-2 pr-3 font-medium">Phase / Source</th>
                      <th className="py-2 pr-3 font-medium">Event</th>
                      <th className="py-2 pr-3 font-medium">Asset / Actor</th>
                      <th className="py-2 pr-3 font-medium">Reliability</th>
                      <th className="py-2 font-medium">Duplicate</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {timeline.map((ev) => (
                      <tr key={ev.id}>
                        <td className="py-2 pr-3 font-mono text-cyan-300 whitespace-nowrap tabular-nums">
                          {formatUtcTime(ev.normalizedTimestamp)}
                        </td>
                        <td className="py-2 pr-3 text-slate-300">
                          <div>{ev.sourceSystem}</div>
                          <div className="font-mono text-[11px] text-slate-500">{ev.sourcePhase}</div>
                        </td>
                        <td className="py-2 pr-3 text-slate-100">
                          <div className="font-medium">{ev.title}</div>
                          <div className="text-slate-400">{ev.description}</div>
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{ev.actorOrAsset}</td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{ev.sourceReliability}</td>
                        <td className="py-2 font-mono">
                          {ev.isDuplicate ? (
                            <span className="text-amber-300">DUP ({ev.duplicateOfId})</span>
                          ) : (
                            <span className="text-emerald-400">Unique</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel
            title="Ingest External Timestamped Event (Auto-Normalized to UTC)"
            subtitle="Supports timezone-offset timestamps such as 2026-11-24T03:00:00+02:00"
          >
            <form onSubmit={handleAddManualTimelineEvent} className="grid grid-cols-1 gap-3 sm:grid-cols-6 text-xs">
              <input
                type="text"
                required
                value={tlTimestamp}
                onChange={(e) => setTlTimestamp(e.target.value)}
                placeholder="Original timestamp (ISO / offset)"
                className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <input
                type="text"
                required
                value={tlSourceSystem}
                onChange={(e) => setTlSourceSystem(e.target.value)}
                placeholder="Source system"
                className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <select
                value={tlPhase}
                onChange={(e) => setTlPhase(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="phase7_forensics">phase7_forensics</option>
                <option value="phase2_website">phase2_website</option>
                <option value="phase3_network">phase3_network</option>
                <option value="phase4_device">phase4_device</option>
                <option value="phase5_threat">phase5_threat</option>
                <option value="phase6_identity">phase6_identity</option>
              </select>
              <select
                value={tlReliability}
                onChange={(e) => setTlReliability(e.target.value as ConfidenceLevel)}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
              <input
                type="text"
                required
                value={tlTitle}
                onChange={(e) => setTlTitle(e.target.value)}
                placeholder="Event title"
                className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <input
                type="text"
                required
                value={tlDesc}
                onChange={(e) => setTlDesc(e.target.value)}
                placeholder="Observed event summary"
                className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <input
                type="text"
                required
                value={tlActorAsset}
                onChange={(e) => setTlActorAsset(e.target.value)}
                placeholder="Asset / Actor"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <button
                type="submit"
                disabled={!isWriter}
                className="rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                Add Event
              </button>
            </form>
          </Panel>
        </div>
      )}

      {/* TAB 9: Event Correlation */}
      {activeTab === 'correlation' && (
        <Panel
          title="Cross-Phase Event & Signal Correlation (Phases 2–7)"
          subtitle="Reasoning Engine links shared assets, indicators, or verified 15-minute proximity; unrelated signals remain uncorrelated"
          action={
            <button
              type="button"
              onClick={handleRunCorrelations}
              disabled={!isWriter}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Play className="h-3.5 w-3.5" /> Run Cross-Phase Correlation
            </button>
          }
        >
          {lastCorrelationStats && (
            <div className="mb-4 rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-3 text-xs text-cyan-100 font-mono tabular-nums">
              Evaluated: {lastCorrelationStats.signalsEvaluated} · New Correlations:{' '}
              {lastCorrelationStats.newlyCreated} · Unrelated / Left Uncorrelated:{' '}
              {lastCorrelationStats.uncorrelatedSignalsCount}
            </div>
          )}

          {correlations.length === 0 ? (
            <EmptyState
              title="No Cross-Phase Correlations Linked"
              description="Run cross-phase correlation once evidence, observations, or findings across Phases 2–7 share an asset or indicator."
            />
          ) : (
            <div className="space-y-3 text-xs">
              {correlations.map((rel) => (
                <div key={rel.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-cyan-300">
                      {rel.id} · {rel.relationshipType} ({rel.sourceEventId} &harr; {rel.targetEventId})
                    </span>
                    <div className="flex items-center gap-3">
                      <ConfidenceText confidence={rel.confidence} score={rel.confidenceScore} />
                      <SeverityText severity={rel.severity} />
                    </div>
                  </div>
                  <p className="text-slate-100">{rel.explanation}</p>
                  <p className="font-mono text-[11px] text-slate-400">
                    Supporting Evidence: {rel.supportingEvidenceRefs.join(', ')} · Source Reliability:{' '}
                    {rel.sourceReliability}
                  </p>
                  <p className="text-[11px] text-amber-300/90">Limitations: {rel.limitations}</p>
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {/* TAB 10: Incident Overview */}
      {activeTab === 'incidents' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Panel
            className="lg:col-span-5"
            title="Register Security Incident"
            subtitle="Scored by Risk Intelligence Engine · Enters strict audited DETECTED -> CLOSED lifecycle"
          >
            <form onSubmit={handleCreateIncident} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300">Incident Title</label>
                <input
                  type="text"
                  required
                  minLength={3}
                  value={incTitle}
                  onChange={(e) => setIncTitle(e.target.value)}
                  placeholder="e.g. Disguised Executable & Auth Anomaly on Edge Portal"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Category</label>
                  <select
                    value={incCategory}
                    onChange={(e) => setIncCategory(e.target.value as IncidentClassificationRecord['category'])}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="suspicious_artifact">Suspicious Artifact</option>
                    <option value="unauthorized_access">Unauthorized Access</option>
                    <option value="integrity_violation">Integrity Violation</option>
                    <option value="configuration_exposure">Configuration Exposure</option>
                    <option value="data_privacy_risk">Data Privacy Risk</option>
                    <option value="availability_disruption">Availability Disruption</option>
                    <option value="multi_signal_investigation">Multi-Signal Investigation</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-300">Linked Forensic Case</label>
                  <select
                    value={incCaseId}
                    onChange={(e) => setIncCaseId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="">Optional case...</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.caseNumber}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-slate-300">Attack Vector / Origin</label>
                <input
                  type="text"
                  required
                  value={incVector}
                  onChange={(e) => setIncVector(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">Base Impact (0–100)</label>
                  <input
                    type="number"
                    min={0}
                    max={100}
                    value={incBaseImpact}
                    onChange={(e) => setIncBaseImpact(Number(e.target.value))}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-300">Confidence (0.1–1.0)</label>
                  <input
                    type="number"
                    min={0.1}
                    max={1}
                    step={0.05}
                    value={incConfidence}
                    onChange={(e) => setIncConfidence(Number(e.target.value))}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                  />
                </div>
              </div>
              <div>
                <label className="block text-slate-300">Affected Assets (Comma-Separated)</label>
                <input
                  type="text"
                  required
                  value={incAssetsText}
                  onChange={(e) => setIncAssetsText(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Incident Summary</label>
                <textarea
                  required
                  minLength={5}
                  rows={2}
                  value={incSummary}
                  onChange={(e) => setIncSummary(e.target.value)}
                  placeholder="Initial factual summary of observed indicators..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Impact Assessment</label>
                <input
                  type="text"
                  required
                  value={incImpactText}
                  onChange={(e) => setIncImpactText(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={!isWriter}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <ShieldAlert className="h-3.5 w-3.5" /> Register Incident
              </button>
            </form>
          </Panel>

          <Panel
            className="lg:col-span-7"
            title={`Incident Queue (${incidents.length})`}
            subtitle="Click any incident to open its full investigation, lifecycle, and evidence workspace"
          >
            {incidents.length === 0 ? (
              <EmptyState
                title="No Incidents Registered"
                description="Register a security incident on the left to begin audited triage and response."
              />
            ) : (
              <div className="space-y-2.5 text-xs">
                {incidents.map((inc) => (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => {
                      setSelectedIncidentId(inc.id);
                      setActiveTab('investigation');
                    }}
                    className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                      selectedIncidentId === inc.id
                        ? 'border-cyan-500/60 bg-cyan-950/20'
                        : 'border-slate-800 bg-[#090D16] hover:border-slate-700'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-cyan-300">{inc.id}</span>
                        <span className="font-semibold text-slate-100">{inc.title}</span>
                      </div>
                      <div className="flex items-center gap-3">
                        <span className="font-mono text-slate-200">{inc.lifecycleStatus}</span>
                        <SeverityText severity={inc.severity} />
                      </div>
                    </div>
                    <p className="mt-1 text-slate-400">{inc.summary}</p>
                    <div className="mt-1.5 flex flex-wrap justify-between font-mono text-[11px] text-slate-500 tabular-nums">
                      <span>Assets: {inc.affectedAssets.join(', ')}</span>
                      <span>
                        Impact: {inc.impactScore} · Lead: {inc.leadResponder}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 11: Incident Investigation */}
      {activeTab === 'investigation' && (
        <div className="space-y-6">
          <Panel
            title="Incident Investigation Workspace"
            subtitle="Audited lifecycle transitions, evidence association, investigation notes, and post-incident review"
            action={
              <select
                value={selectedIncidentId}
                onChange={(e) => setSelectedIncidentId(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs text-slate-100"
              >
                <option value="">Select incident...</option>
                {incidents.map((i) => (
                  <option key={i.id} value={i.id}>
                    {i.id} [{i.lifecycleStatus}] — {i.title}
                  </option>
                ))}
              </select>
            }
          >
            {!incidentBundle ? (
              <EmptyState
                title="No Incident Selected"
                description="Register or select an incident to manage lifecycle transitions, evidence links, and closure reviews."
              />
            ) : (
              <div className="space-y-5 text-xs">
                <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                    <p className="text-slate-400">Lifecycle Status</p>
                    <p className="mt-1 font-mono text-base font-bold text-cyan-300">
                      {incidentBundle.incident.lifecycleStatus}
                    </p>
                    <p className="mt-1 text-slate-400">
                      Category: {incidentBundle.classification?.category || '—'}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                    <p className="text-slate-400">Severity &amp; Impact</p>
                    <div className="mt-1 flex items-center gap-3">
                      <SeverityText severity={incidentBundle.incident.severity} />
                      <span className="font-mono font-semibold text-slate-100 tabular-nums">
                        Score: {incidentBundle.incident.impactScore}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-400">
                      Vector: {incidentBundle.classification?.attackVectorOrSource || '—'}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                    <p className="text-slate-400">Affected Assets &amp; Evidence</p>
                    <p className="mt-1 font-mono text-slate-100">
                      {incidentBundle.incident.affectedAssets.join(', ')}
                    </p>
                    <p className="mt-1 text-slate-400 tabular-nums">
                      Linked Evidence: {incidentBundle.evidenceAssociations.length} · Notes:{' '}
                      {incidentBundle.notes.length}
                    </p>
                  </div>
                </div>

                {/* Lifecycle transition & evidence association */}
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <form
                    onSubmit={handleUpdateLifecycle}
                    className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-3"
                  >
                    <p className="font-semibold text-slate-200">Transition Lifecycle State</p>
                    {LIFECYCLE_NEXT_STATES[incidentBundle.incident.lifecycleStatus].length === 0 ? (
                      <p className="text-slate-400">Incident is CLOSED. No further state transitions allowed.</p>
                    ) : (
                      <>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <select
                            value={nextLifecycle}
                            onChange={(e) => setNextLifecycle(e.target.value as IncidentLifecycleStatus)}
                            className="rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-100"
                          >
                            {LIFECYCLE_NEXT_STATES[incidentBundle.incident.lifecycleStatus].map((st) => (
                              <option key={st} value={st}>
                                {st}
                              </option>
                            ))}
                          </select>
                          <input
                            type="text"
                            required
                            minLength={3}
                            value={lifecycleReason}
                            onChange={(e) => setLifecycleReason(e.target.value)}
                            placeholder="Audited transition rationale..."
                            className="rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-100"
                          />
                        </div>
                        <button
                          type="submit"
                          disabled={!isWriter}
                          className="rounded-lg bg-cyan-600 px-3.5 py-1.5 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                        >
                          Advance State
                        </button>
                      </>
                    )}
                  </form>

                  <form
                    onSubmit={handleAssociateEvidence}
                    className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-3"
                  >
                    <p className="font-semibold text-slate-200">Link Forensic Evidence to Incident</p>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <select
                        required
                        value={assocEvidenceId}
                        onChange={(e) => setAssocEvidenceId(e.target.value)}
                        className="rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-100"
                      >
                        <option value="">Select evidence...</option>
                        {evidenceList.map((ev) => (
                          <option key={ev.id} value={ev.id}>
                            {ev.id} — {ev.evidenceTitle}
                          </option>
                        ))}
                      </select>
                      <input
                        type="text"
                        required
                        minLength={3}
                        value={assocRelevance}
                        onChange={(e) => setAssocRelevance(e.target.value)}
                        placeholder="Relevance note..."
                        className="rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-100"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={!isWriter || evidenceList.length === 0}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-3.5 py-1.5 font-semibold text-cyan-200 hover:bg-cyan-950/60 disabled:opacity-50"
                    >
                      <Link2 className="h-3.5 w-3.5" /> Associate Evidence
                    </button>
                  </form>
                </div>

                {/* Investigation Notes & Post-Incident Review */}
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <form
                    onSubmit={handleAddNote}
                    className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-3"
                  >
                    <p className="font-semibold text-slate-200">Add Investigation Note</p>
                    <div className="grid grid-cols-2 gap-2">
                      <select
                        value={noteType}
                        onChange={(e) => setNoteType(e.target.value as IncidentNoteRecord['noteType'])}
                        className="rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-100"
                      >
                        <option value="investigation">Investigation</option>
                        <option value="triage">Triage</option>
                        <option value="evidence_review">Evidence Review</option>
                        <option value="impact_assessment">Impact Assessment</option>
                      </select>
                      <input
                        type="text"
                        value={noteRefsText}
                        onChange={(e) => setNoteRefsText(e.target.value)}
                        placeholder="Evidence refs (e.g. FEVD-1234)"
                        className="rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 font-mono text-slate-100"
                      />
                    </div>
                    <textarea
                      required
                      rows={2}
                      value={noteContent}
                      onChange={(e) => setNoteContent(e.target.value)}
                      placeholder="Document findings, artifact verification, or containment observations..."
                      className="w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-100"
                    />
                    <button
                      type="submit"
                      disabled={!isWriter}
                      className="rounded-lg bg-cyan-600 px-3.5 py-1.5 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                    >
                      Save Note
                    </button>
                    <div className="space-y-1.5 border-t border-slate-800 pt-2">
                      {incidentBundle.notes.map((n) => (
                        <div key={n.id} className="text-slate-300">
                          <span className="font-mono text-cyan-300">[{n.noteType}]</span> {n.content}{' '}
                          <span className="text-slate-500">— {n.author}</span>
                        </div>
                      ))}
                    </div>
                  </form>

                  <form
                    onSubmit={handleSubmitReview}
                    className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2.5"
                  >
                    <p className="font-semibold text-slate-200">Post-Incident Closure Review</p>
                    <input
                      type="text"
                      required
                      value={revRootCause}
                      onChange={(e) => setRevRootCause(e.target.value)}
                      placeholder="Root cause summary..."
                      className="w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-1.5 text-slate-100"
                    />
                    <input
                      type="text"
                      required
                      value={revImpactSummary}
                      onChange={(e) => setRevImpactSummary(e.target.value)}
                      placeholder="Verified impact summary..."
                      className="w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-1.5 text-slate-100"
                    />
                    <input
                      type="text"
                      required
                      value={revWorkedWell}
                      onChange={(e) => setRevWorkedWell(e.target.value)}
                      placeholder="What worked well during detection & containment..."
                      className="w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-1.5 text-slate-100"
                    />
                    <div className="grid grid-cols-2 gap-2">
                      <textarea
                        rows={2}
                        value={revLessonsText}
                        onChange={(e) => setRevLessonsText(e.target.value)}
                        placeholder="Lessons learned (one per line)"
                        className="rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-1.5 text-slate-100"
                      />
                      <textarea
                        rows={2}
                        value={revPreventiveText}
                        onChange={(e) => setRevPreventiveText(e.target.value)}
                        placeholder="Preventive recommendations (one per line)"
                        className="rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-1.5 text-slate-100"
                      />
                    </div>
                    <input
                      type="text"
                      value={revLimitations}
                      onChange={(e) => setRevLimitations(e.target.value)}
                      placeholder="Visibility limitations (optional)"
                      className="w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-1.5 text-slate-100"
                    />
                    <button
                      type="submit"
                      disabled={!isWriter}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-950/30 px-3.5 py-1.5 font-semibold text-emerald-200 hover:bg-emerald-950/60 disabled:opacity-50"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" /> Store Post-Incident Review
                    </button>
                    {incidentBundle.postIncidentReview && (
                      <div className="border-t border-slate-800 pt-2 text-emerald-300">
                        Saved Review {incidentBundle.postIncidentReview.id}:{' '}
                        {incidentBundle.postIncidentReview.rootCauseSummary}
                      </div>
                    )}
                  </form>
                </div>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 12: Response Recommendations */}
      {activeTab === 'recommendations' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Panel
            className="lg:col-span-5"
            title="Propose Incident Response Recommendation"
            subtitle="Routed through Defensive Action Engine (Engine 6); requires human operator approval—never auto-executes"
          >
            <form onSubmit={handleAddRecommendation} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300">Target Incident</label>
                <select
                  required
                  value={selectedIncidentId}
                  onChange={(e) => setSelectedIncidentId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                >
                  <option value="">Select incident...</option>
                  {incidents.map((i) => (
                    <option key={i.id} value={i.id}>
                      {i.id} — {i.title}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-300">Recommendation Title</label>
                <input
                  type="text"
                  required
                  value={recTitle}
                  onChange={(e) => setRecTitle(e.target.value)}
                  placeholder="e.g. Isolate Endpoint & Rotate Compromised Session Tokens"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300">Risk Level</label>
                <select
                  value={recRisk}
                  onChange={(e) => setRecRisk(e.target.value as 'low' | 'medium' | 'high')}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-300">Guided Defensive Action Plan</label>
                <textarea
                  required
                  rows={3}
                  value={recSummary}
                  onChange={(e) => setRecSummary(e.target.value)}
                  placeholder="Concrete defensive containment/remediation steps for human operator approval..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={!isWriter || !selectedIncidentId}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <FolderKanban className="h-3.5 w-3.5" /> Queue Approval-Gated Action
              </button>
            </form>
          </Panel>

          <Panel
            className="lg:col-span-7"
            title="Queued Defensive Recommendations"
            subtitle="Synchronized with Engine 6 Defensive Actions approval status"
          >
            {!incidentBundle || incidentBundle.recommendations.length === 0 ? (
              <EmptyState
                title="No Recommendations Queued"
                description="Propose a containment or remediation step on the left; operators can approve it in Defensive Actions."
              />
            ) : (
              <div className="space-y-2.5 text-xs">
                {incidentBundle.recommendations.map((rec) => (
                  <div key={rec.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-cyan-300">
                        {rec.id} {rec.defensiveActionId ? `(${rec.defensiveActionId})` : ''}
                      </span>
                      <span className="font-mono font-semibold text-amber-300">
                        {rec.approvalStatus.toUpperCase()} · Risk: {rec.riskLevel}
                      </span>
                    </div>
                    <p className="font-medium text-slate-100">{rec.title}</p>
                    <p className="text-slate-300">{rec.actionSummary}</p>
                    <p className="text-[11px] text-slate-500">
                      Proposed by {rec.recommendedBy}
                      {rec.approvedBy ? ` · Approved by ${rec.approvedBy}` : ''} · {formatUtcTime(rec.createdAt)}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 13: Evidence & History */}
      {activeTab === 'history' && (
        <Panel
          title="Forensic & Incident Audit History"
          subtitle="Chronological custody transfers, SHA-256 verification checks, analyses, and incident lifecycle transitions"
        >
          {!historyData ? (
            <p className="text-xs text-slate-400">Loading forensic history...</p>
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 text-xs">
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                <p className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <History className="h-3.5 w-3.5 text-cyan-400" /> Chain of Custody Events ({historyData.custodyEvents.length})
                </p>
                {historyData.custodyEvents.length === 0 ? (
                  <p className="text-slate-500">No custody events logged yet.</p>
                ) : (
                  historyData.custodyEvents.slice(0, 15).map((c) => (
                    <div key={c.id} className="border-b border-slate-800/70 pb-1.5">
                      <span className="font-mono text-cyan-300">{c.evidenceId}</span> [{c.actionType}] —{' '}
                      {c.purpose} ({formatUtcTime(c.occurredAt)})
                    </div>
                  ))
                )}
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                <p className="font-semibold text-slate-200">
                  Incident Lifecycle Transitions ({historyData.statusHistory.length})
                </p>
                {historyData.statusHistory.length === 0 ? (
                  <p className="text-slate-500">No incident status transitions logged yet.</p>
                ) : (
                  historyData.statusHistory.slice(0, 15).map((h) => (
                    <div key={h.id} className="border-b border-slate-800/70 pb-1.5">
                      <span className="font-mono text-cyan-300">{h.incidentId}</span>:{' '}
                      {h.previousStatus || 'NEW'} &rarr; {h.newStatus} ({h.reason}) ·{' '}
                      {formatUtcTime(h.changedAt)}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 14: Reports */}
      {activeTab === 'reports' && (
        <Panel
          title="Digital Forensics & Incident Response Report"
          subtitle="Authenticated PDF, JSON & CSV exports with immutable SHA-256 evidence references and CSV formula neutralization"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!reportData}
                onClick={() => {
                  if (!reportData) return;
                  const doc = buildForensicsIncidentReportPdf(reportData);
                  doc.save(`em-sentinel-forensics-incident-report-${reportData.reportId.toLowerCase()}.pdf`);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" /> Download PDF
              </button>
              <button
                type="button"
                onClick={async () => {
                  try {
                    const text = await api.fetchAuthenticatedBlobText('/api/forensics/reports/export.json');
                    triggerTextDownload('em-sentinel-forensics-incident-report.json', text, 'application/json');
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'JSON export failed.');
                  }
                }}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
              >
                JSON
              </button>
              <button
                type="button"
                onClick={async () => {
                  try {
                    const text = await api.fetchAuthenticatedBlobText('/api/forensics/reports/export.csv');
                    triggerTextDownload('em-sentinel-forensics-incident-report.csv', text, 'text/csv;charset=utf-8');
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'CSV export failed.');
                  }
                }}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
              >
                CSV
              </button>
            </div>
          }
        >
          {!reportData ? (
            <p className="text-xs text-slate-400">Loading Phase 7 report...</p>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                <p className="font-mono text-cyan-300">
                  {reportData.reportId} · Generated {formatUtcTime(reportData.generatedAt)}
                </p>
                <p className="mt-1 text-slate-200">{reportData.summary}</p>
              </div>
              <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">Cases &amp; Evidence</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {reportData.scopeSummary.totalCases} Cases · {reportData.scopeSummary.totalEvidence} Evidence
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">Incidents &amp; Reviews</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {reportData.scopeSummary.totalIncidents} Incidents · {reportData.postIncidentReviews.length} Reviews
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">Timeline &amp; Links</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {reportData.scopeSummary.totalTimelineEvents} Events · {reportData.scopeSummary.totalCorrelations} Links
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">Secret Redaction</p>
                  <p className="mt-1 font-mono font-semibold text-emerald-400">
                    Verified: {String(reportData.scopeSummary.secretExclusionVerified)}
                  </p>
                </div>
              </div>
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}
