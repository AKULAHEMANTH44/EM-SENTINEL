import crypto from 'node:crypto';
import { LocalAiEngine } from '../engines/localAiEngine.js';

export interface IocExtractionResult {
  ipv4: string[];
  domains: string[];
  urls: string[];
  sha256: string[];
  md5: string[];
  emails: string[];
  homoglyphOrSuspiciousDomains: Array<{
    domain: string;
    reasons: string[];
    shannonEntropyBits: number;
  }>;
  secretOrPiiMatches: Array<{
    category: string;
    count: number;
    sampleRedacted: string;
  }>;
}

export interface FileStaticTriageResult {
  filename: string;
  sizeBytes: number;
  sha256: string;
  detectedMagicType: string;
  extensionMismatch: boolean;
  shannonEntropyBits: number;
  entropyAssessment: string;
  suspiciousStrings: string[];
  limitations: string[];
}

export class ThreatAndFileAnalyzer {
  private readonly ai = new LocalAiEngine();

  extractIndicatorsAndCheckPii(rawText: string): IocExtractionResult {
    const text = rawText || '';
    const ipv4 = [...new Set(text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [])];
    const urls = [...new Set(text.match(/https?:\/\/[^\s"'<>]+/gi) || [])];
    const emails = [...new Set(text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [])];
    const sha256 = [...new Set(text.match(/\b[a-fA-F0-9]{64}\b/g) || [])];
    const md5 = [...new Set(text.match(/\b[a-fA-F0-9]{32}\b/g) || [])];

    const rawDomains = text.match(/\b(?:[a-zA-Z0-9-]+\.)+(?:[a-zA-Z]{2,24})\b/g) || [];
    const domains = [...new Set(rawDomains.map((d) => d.toLowerCase()))].slice(0, 50);

    const homoglyphOrSuspiciousDomains = domains
      .map((domain) => {
        const reasons: string[] = [];
        const stem = domain.split('.')[0] || domain;
        const entropy = this.ai.analyzeEntropy(stem);
        if (domain.includes('xn--')) reasons.push('Punycode IDN label (xn--) detected');
        if (domain.split('.').length >= 4) reasons.push('Deep subdomain nesting (>= 4 labels)');
        if (entropy.shannonEntropyBits >= 3.65 && stem.length >= 10) {
          reasons.push(`Elevated lexical entropy (${entropy.shannonEntropyBits} bits)`);
        }
        return { domain, reasons, shannonEntropyBits: entropy.shannonEntropyBits };
      })
      .filter((d) => d.reasons.length > 0);

    // Local PII / Credential exposure detection (never stores raw secret values)
    const secretOrPiiMatches: IocExtractionResult['secretOrPiiMatches'] = [];
    const patterns: Array<{ category: string; regex: RegExp }> = [
      { category: 'Generic API / Bearer Token Pattern', regex: /\b(?:sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{20,})\b/g },
      { category: 'Private Key Header', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
      { category: 'Email Address (PII)', regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g },
    ];

    for (const p of patterns) {
      const found = text.match(p.regex);
      if (found && found.length > 0) {
        const first = found[0];
        const redacted =
          first.length > 8
            ? `${first.slice(0, 4)}...${first.slice(-3)}`
            : '***REDACTED***';
        secretOrPiiMatches.push({
          category: p.category,
          count: found.length,
          sampleRedacted: redacted,
        });
      }
    }

    return {
      ipv4: ipv4.slice(0, 50),
      domains,
      urls: urls.slice(0, 50),
      sha256: sha256.slice(0, 50),
      md5: md5.slice(0, 50),
      emails: emails.slice(0, 50),
      homoglyphOrSuspiciousDomains,
      secretOrPiiMatches,
    };
  }

  triageUploadedSample(filename: string, buffer: Buffer): FileStaticTriageResult {
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    const sizeBytes = buffer.length;
    const detectedMagicType = detectMagicType(buffer);

    const ext = filename.includes('.') ? filename.split('.').pop()!.toLowerCase() : '';
    const extensionMismatch =
      (detectedMagicType === 'PE_EXECUTABLE (MZ)' && ext !== 'exe' && ext !== 'dll' && ext !== 'sys') ||
      (detectedMagicType === 'ELF_BINARY' && ext !== 'elf' && ext !== 'so' && ext !== 'bin' && ext !== '') ||
      (detectedMagicType === 'PDF_DOCUMENT' && ext !== 'pdf') ||
      (detectedMagicType === 'ZIP_ARCHIVE' && !['zip', 'jar', 'apk', 'docx', 'xlsx'].includes(ext));

    // Byte entropy 0 - 8 bits
    const shannonEntropyBits = computeBufferEntropy(buffer);
    let entropyAssessment = 'Normal byte distribution';
    if (shannonEntropyBits >= 7.2) {
      entropyAssessment = 'High entropy (>= 7.2 bits/byte) — typical of compressed, encrypted, or packed payloads';
    } else if (shannonEntropyBits <= 2.5 && sizeBytes > 64) {
      entropyAssessment = 'Low entropy — uniform or repetitive text/padding';
    }

    const asciiPreview = buffer.slice(0, 128_000).toString('utf8');
    const indicatorChecks = [
      'powershell -enc',
      'FromBase64String',
      'eval(',
      'child_process',
      '/bin/sh',
      'CreateRemoteThread',
      'VirtualAlloc',
      'wget http://',
      'curl http://',
    ];
    const suspiciousStrings = indicatorChecks.filter((marker) =>
      asciiPreview.toLowerCase().includes(marker.toLowerCase()),
    );

    return {
      filename,
      sizeBytes,
      sha256,
      detectedMagicType,
      extensionMismatch,
      shannonEntropyBits,
      entropyAssessment,
      suspiciousStrings,
      limitations: [
        'Non-executing static metadata and entropy triage only.',
        'Does not perform dynamic sandbox detonation or full AV signature matching.',
      ],
    };
  }
}

function detectMagicType(buf: Buffer): string {
  if (buf.length < 4) return 'UNKNOWN_SHORT_BUFFER';
  if (buf[0] === 0x4d && buf[1] === 0x5a) return 'PE_EXECUTABLE (MZ)';
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return 'ELF_BINARY';
  if (buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) return 'PDF_DOCUMENT';
  if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) return 'ZIP_ARCHIVE';
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'PNG_IMAGE';
  if (buf[0] === 0x7b || buf[0] === 0x5b || /^[ -~\t\r\n]+$/.test(buf.slice(0, 256).toString('utf8'))) {
    return 'PLAIN_TEXT_OR_SCRIPT';
  }
  return 'BINARY_DATA';
}

function computeBufferEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]]++;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / buf.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}
