import type {
  AssetRecord,
  ConfidenceLevel,
  SeverityLevel,
} from '../../shared/types.js';

export interface RiskCalculationInput {
  baseImpact: number; // 0 - 100
  confidenceScore: number; // 0.0 - 1.0
  assetCriticality?: AssetRecord['criticality'];
  exposureFactor?: number; // 0.5 - 1.2 (default 1.0)
}

export interface RiskCalculationResult {
  riskScore: number; // 0 - 100
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  priority: 'P1_IMMEDIATE' | 'P2_HIGH' | 'P3_MEDIUM' | 'P4_LOW';
  formulaExplanation: string;
}

const CRITICALITY_WEIGHT: Record<AssetRecord['criticality'], number> = {
  critical: 1.15,
  high: 1.0,
  medium: 0.9,
  low: 0.75,
};

export class RiskIntelligenceEngine {
  /**
   * Documented deterministic risk scoring formula:
   * RiskScore = clamp(0, 100, BaseImpact * ConfidenceMultiplier * CriticalityMultiplier * ExposureFactor)
   */
  calculateRisk(input: RiskCalculationInput): RiskCalculationResult {
    const base = Math.min(Math.max(input.baseImpact, 0), 100);
    const conf = Math.min(Math.max(input.confidenceScore, 0.1), 1.0);
    const criticality = input.assetCriticality ?? 'high';
    const critWeight = CRITICALITY_WEIGHT[criticality];
    const exposure = Math.min(Math.max(input.exposureFactor ?? 1.0, 0.5), 1.2);

    const confMultiplier = conf >= 0.8 ? 1.0 : conf >= 0.5 ? 0.85 : 0.65;
    const rawScore = base * confMultiplier * critWeight * exposure;
    const riskScore = Number(Math.min(100, Math.max(0, rawScore)).toFixed(1));

    const severity = this.mapScoreToSeverity(riskScore, base);
    const confidence: ConfidenceLevel = conf >= 0.8 ? 'HIGH' : conf >= 0.5 ? 'MEDIUM' : 'LOW';

    let priority: RiskCalculationResult['priority'] = 'P4_LOW';
    if (severity === 'CRITICAL') priority = 'P1_IMMEDIATE';
    else if (severity === 'HIGH') priority = 'P2_HIGH';
    else if (severity === 'MEDIUM') priority = 'P3_MEDIUM';

    return {
      riskScore,
      severity,
      confidence,
      priority,
      formulaExplanation: `Base(${base}) * ConfMult(${confMultiplier}) * Crit(${critWeight}) * Exp(${exposure}) = ${riskScore}`,
    };
  }

  private mapScoreToSeverity(riskScore: number, baseImpact: number): SeverityLevel {
    if (baseImpact <= 15 && riskScore < 20) return 'INFORMATIONAL';
    if (riskScore >= 85) return 'CRITICAL';
    if (riskScore >= 65) return 'HIGH';
    if (riskScore >= 40) return 'MEDIUM';
    if (riskScore >= 18) return 'LOW';
    return 'INFORMATIONAL';
  }
}
