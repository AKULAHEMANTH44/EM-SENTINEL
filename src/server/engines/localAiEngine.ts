import os from 'node:os';
import type { ConfidenceLevel } from '../../shared/types.js';

export interface EntropyAnalysis {
  shannonEntropyBits: number;
  length: number;
  uniqueCharacters: number;
  digitRatio: number;
  symbolRatio: number;
  classification: 'low_entropy' | 'normal_entropy' | 'elevated_entropy' | 'high_entropy';
  algorithmType: 'statistical_heuristic';
}

export interface AnomalyCheckResult {
  mean: number;
  stdDev: number;
  outliers: Array<{ index: number; value: number; zScore: number }>;
  algorithmType: 'statistical_zscore';
}

export interface BaselineEvaluationMetrics {
  algorithmType: 'rule_based' | 'statistical_baseline';
  sampleCount: number;
  truePositives: number;
  falsePositives: number;
  trueNegatives: number;
  falseNegatives: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  note: string;
}

export class LocalAiEngine {
  /**
   * Computes Shannon entropy H(X) = -sum(p_i * log2(p_i)) locally.
   */
  analyzeEntropy(input: string): EntropyAnalysis {
    const text = input || '';
    const len = text.length;
    if (len === 0) {
      return {
        shannonEntropyBits: 0,
        length: 0,
        uniqueCharacters: 0,
        digitRatio: 0,
        symbolRatio: 0,
        classification: 'low_entropy',
        algorithmType: 'statistical_heuristic',
      };
    }

    const freq = new Map<string, number>();
    let digits = 0;
    let symbols = 0;

    for (const ch of text) {
      freq.set(ch, (freq.get(ch) ?? 0) + 1);
      if (ch >= '0' && ch <= '9') digits++;
      else if (!/[a-zA-Z]/.test(ch)) symbols++;
    }

    let entropy = 0;
    for (const count of freq.values()) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }

    const rounded = Number(entropy.toFixed(4));
    let classification: EntropyAnalysis['classification'] = 'normal_entropy';
    if (rounded < 2.2) classification = 'low_entropy';
    else if (rounded >= 4.5) classification = 'high_entropy';
    else if (rounded >= 3.65) classification = 'elevated_entropy';

    return {
      shannonEntropyBits: rounded,
      length: len,
      uniqueCharacters: freq.size,
      digitRatio: Number((digits / len).toFixed(4)),
      symbolRatio: Number((symbols / len).toFixed(4)),
      classification,
      algorithmType: 'statistical_heuristic',
    };
  }

  /**
   * Statistical Z-score outlier detection for latency/telemetry series.
   */
  detectOutliers(values: number[], zThreshold = 2.0): AnomalyCheckResult {
    if (values.length < 3) {
      const mean = values.length
        ? values.reduce((a, b) => a + b, 0) / values.length
        : 0;
      return {
        mean: Number(mean.toFixed(3)),
        stdDev: 0,
        outliers: [],
        algorithmType: 'statistical_zscore',
      };
    }

    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    const variance =
      values.reduce((acc, v) => acc + (v - mean) ** 2, 0) / values.length;
    const stdDev = Math.sqrt(variance);

    const outliers: AnomalyCheckResult['outliers'] = [];
    if (stdDev > 0) {
      values.forEach((value, index) => {
        const zScore = Math.abs(value - mean) / stdDev;
        if (zScore >= zThreshold) {
          outliers.push({
            index,
            value,
            zScore: Number(zScore.toFixed(3)),
          });
        }
      });
    }

    return {
      mean: Number(mean.toFixed(3)),
      stdDev: Number(stdDev.toFixed(3)),
      outliers,
      algorithmType: 'statistical_zscore',
    };
  }

  /**
   * Evaluates deterministic rule/entropy baseline on labelled validation samples.
   * Explicitly never claims neural training when executing rule/statistical logic.
   */
  evaluateDgaEntropyBaseline(thresholdBits = 3.65): BaselineEvaluationMetrics {
    const labelledBenchmark: Array<{ label: string; isAnomalous: boolean }> = [
      { label: 'api.github.com', isAnomalous: false },
      { label: 'portal.university.edu', isAnomalous: false },
      { label: 'cdn.cloudflare.net', isAnomalous: false },
      { label: 'mail.example.org', isAnomalous: false },
      { label: 'status.cloudprovider.io', isAnomalous: false },
      { label: 'docs.python.org', isAnomalous: false },
      { label: 'xk9q2m8z7p4v1w.biz', isAnomalous: true },
      { label: 'a9f8b7c6d5e4f3a2.xyz', isAnomalous: true },
      { label: 'q7w8e9r0t1y2u3i4.top', isAnomalous: true },
      { label: 'z4x8c2v6b9n1m3k5.info', isAnomalous: true },
      { label: 'support.healthcare.gov', isAnomalous: false },
      { label: 'p0o9i8u7y6t5r4e3.ru', isAnomalous: true },
    ];

    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;

    for (const item of labelledBenchmark) {
      const stem = item.label.split('.')[0];
      const { shannonEntropyBits } = this.analyzeEntropy(stem);
      const predicted = shannonEntropyBits >= thresholdBits;
      if (predicted && item.isAnomalous) tp++;
      else if (predicted && !item.isAnomalous) fp++;
      else if (!predicted && !item.isAnomalous) tn++;
      else fn++;
    }

    const total = labelledBenchmark.length;
    const accuracy = (tp + tn) / total;
    const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
    const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
    const f1Score = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);

    return {
      algorithmType: 'statistical_baseline',
      sampleCount: total,
      truePositives: tp,
      falsePositives: fp,
      trueNegatives: tn,
      falseNegatives: fn,
      accuracy: Number(accuracy.toFixed(4)),
      precision: Number(precision.toFixed(4)),
      recall: Number(recall.toFixed(4)),
      f1Score: Number(f1Score.toFixed(4)),
      note: `Evaluated locally using Shannon entropy threshold >= ${thresholdBits} bits on ${total} synthetic labelled samples. No neural model trained.`,
    };
  }

  evaluateConfidenceLabel(score: number): ConfidenceLevel {
    if (score >= 0.8) return 'HIGH';
    if (score >= 0.5) return 'MEDIUM';
    return 'LOW';
  }

  getLocalHardwareTelemetry() {
    const cpus = os.cpus();
    return {
      platform: os.platform(),
      arch: os.arch(),
      cpuModel: cpus[0]?.model ?? 'unknown',
      cpuCores: cpus.length,
      totalMemoryMb: Math.round(os.totalmem() / (1024 * 1024)),
      freeMemoryMb: Math.round(os.freemem() / (1024 * 1024)),
      gpuAccelerated: false,
      executionMode: 'local_cpu_deterministic_and_statistical',
    };
  }

  detectModifiedMadOutliers(values: number[], threshold = 3.5): {
    status: 'COMPLETED' | 'INSUFFICIENT_DATA';
    median: number | null;
    mad: number | null;
    outliers: Array<{ index: number; value: number; modifiedZ: number; isAnomaly: boolean }>;
    anomalyRate: number | null;
    note: string;
  } {
    const clean = values.filter((v) => typeof v === 'number' && Number.isFinite(v));
    if (clean.length < 3) {
      return {
        status: 'INSUFFICIENT_DATA',
        median: null,
        mad: null,
        outliers: [],
        anomalyRate: null,
        note: 'At least 3 finite observations are required for Modified Z-Score / MAD anomaly detection.',
      };
    }
    const sorted = [...clean].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    const median =
      sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
    const absDevs = clean.map((v) => Math.abs(v - median)).sort((a, b) => a - b);
    const mad =
      absDevs.length % 2 === 0 ? (absDevs[mid - 1] + absDevs[mid]) / 2 : absDevs[mid];

    const mean = clean.reduce((a, b) => a + b, 0) / clean.length;
    const stdDev = Math.sqrt(
      clean.reduce((acc, v) => acc + (v - mean) ** 2, 0) / clean.length,
    );

    const outliers = clean.map((value, index) => {
      let modifiedZ = 0;
      if (mad > 1e-9) {
        modifiedZ = (0.6745 * (value - median)) / mad;
      } else if (stdDev > 1e-9) {
        modifiedZ = (value - mean) / stdDev;
      }
      return {
        index,
        value: Number(value.toFixed(4)),
        modifiedZ: Number(modifiedZ.toFixed(4)),
        isAnomaly: Math.abs(modifiedZ) >= threshold,
      };
    });
    const anomalyCount = outliers.filter((o) => o.isAnomaly).length;
    return {
      status: 'COMPLETED',
      median: Number(median.toFixed(4)),
      mad: Number(mad.toFixed(4)),
      outliers,
      anomalyRate: Number((anomalyCount / clean.length).toFixed(4)),
      note: `Modified Z-Score / MAD computed on ${clean.length} observations (threshold |z| >= ${threshold}).`,
    };
  }

  scoreIsolationForest(
    rows: Array<Record<string, number>>,
    featureNames: string[],
    options?: { numTrees?: number; sampleSize?: number; seed?: number; threshold?: number },
  ): {
    status: 'COMPLETED' | 'INSUFFICIENT_DATA';
    algorithm: 'isolation_forest';
    sampleCount: number;
    featureCount: number;
    latencyMs: number;
    threshold: number;
    scores: Array<{
      index: number;
      anomalyScore: number;
      isAnomaly: boolean;
      confidenceInterval: { lower: number; upper: number };
      topFeatures: Array<{
        featureName: string;
        valueSummary: string;
        contributionWeight: number;
        direction: 'increases_risk' | 'decreases_risk' | 'neutral';
      }>;
    }>;
    anomalyRate: number | null;
    note: string;
  } {
    const startMs = performance.now();
    const validFeatures = featureNames.filter((f) =>
      rows.every((r) => typeof r[f] === 'number' && Number.isFinite(r[f])),
    );
    const numTrees = Math.min(Math.max(options?.numTrees ?? 48, 8), 100);
    const threshold = options?.threshold ?? 0.6;
    if (rows.length < 4 || validFeatures.length === 0) {
      return {
        status: 'INSUFFICIENT_DATA',
        algorithm: 'isolation_forest',
        sampleCount: rows.length,
        featureCount: validFeatures.length,
        latencyMs: Number((performance.now() - startMs).toFixed(3)),
        threshold,
        scores: [],
        anomalyRate: null,
        note: 'Isolation Forest requires at least 4 rows and 1 finite numeric feature.',
      };
    }

    // Deterministic Mulberry32 PRNG for reproducible evaluation
    let state = (options?.seed ?? 133742) >>> 0;
    const rand = () => {
      state += 0x6d2b79f5;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t ^= t + Math.imul(t ^ (t >>> 7), 61 | t);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };

    const subSize = Math.min(options?.sampleSize ?? 64, rows.length);
    const maxDepth = Math.max(1, Math.ceil(Math.log2(subSize)));

    const cFactor = (n: number): number => {
      if (n <= 1) return 0;
      if (n === 2) return 1;
      const harmonic = Math.log(n - 1) + 0.5772156649;
      return 2 * harmonic - (2 * (n - 1)) / n;
    };

    interface IsoNode {
      leafSize?: number;
      feature?: string;
      splitValue?: number;
      left?: IsoNode;
      right?: IsoNode;
    }

    const buildTree = (indices: number[], depth: number): IsoNode => {
      if (depth >= maxDepth || indices.length <= 1) {
        return { leafSize: indices.length };
      }
      // Try random candidate features up to validFeatures.length * 2 to find non-constant split
      for (let attempt = 0; attempt < validFeatures.length * 2; attempt++) {
        const feat = validFeatures[Math.floor(rand() * validFeatures.length)];
        let min = Infinity;
        let max = -Infinity;
        for (const idx of indices) {
          const v = rows[idx][feat];
          if (v < min) min = v;
          if (v > max) max = v;
        }
        if (max - min > 1e-12) {
          const splitValue = min + rand() * (max - min);
          const leftIdx: number[] = [];
          const rightIdx: number[] = [];
          for (const idx of indices) {
            if (rows[idx][feat] < splitValue) leftIdx.push(idx);
            else rightIdx.push(idx);
          }
          if (leftIdx.length > 0 && rightIdx.length > 0) {
            return {
              feature: feat,
              splitValue,
              left: buildTree(leftIdx, depth + 1),
              right: buildTree(rightIdx, depth + 1),
            };
          }
        }
      }
      return { leafSize: indices.length };
    };

    const pathLength = (row: Record<string, number>, node: IsoNode, depth: number): number => {
      if (node.leafSize !== undefined || !node.feature || node.splitValue === undefined) {
        return depth + cFactor(node.leafSize ?? 1);
      }
      if (row[node.feature] < node.splitValue) {
        return node.left ? pathLength(row, node.left, depth + 1) : depth;
      }
      return node.right ? pathLength(row, node.right, depth + 1) : depth;
    };

    const trees: IsoNode[] = [];
    const allIdx = rows.map((_, i) => i);
    for (let t = 0; t < numTrees; t++) {
      // Deterministic reservoir/Fisher-Yates sample
      const pool = [...allIdx];
      for (let i = pool.length - 1; i > 0; i--) {
        const j = Math.floor(rand() * (i + 1));
        [pool[i], pool[j]] = [pool[j], pool[i]];
      }
      trees.push(buildTree(pool.slice(0, subSize), 0));
    }

    // Feature medians and MAD/std for explainable contribution attribution
    const featStats = new Map<string, { mean: number; std: number }>();
    for (const f of validFeatures) {
      const vals = rows.map((r) => r[f]);
      const mean = vals.reduce((a, b) => a + b, 0) / vals.length;
      const std = Math.sqrt(vals.reduce((a, v) => a + (v - mean) ** 2, 0) / vals.length) || 1;
      featStats.set(f, { mean, std });
    }

    const cn = cFactor(subSize);
    const scores = rows.map((row, index) => {
      const treeScores = trees.map((tree) => {
        const h = pathLength(row, tree, 0);
        return cn > 0 ? Math.pow(2, -h / cn) : 0.5;
      });
      const meanScore = treeScores.reduce((a, b) => a + b, 0) / treeScores.length;
      const stdErr =
        Math.sqrt(
          treeScores.reduce((acc, s) => acc + (s - meanScore) ** 2, 0) / treeScores.length,
        ) / Math.sqrt(treeScores.length);

      const contributions = validFeatures
        .map((f) => {
          const st = featStats.get(f)!;
          const z = Math.abs(row[f] - st.mean) / st.std;
          return {
            featureName: f,
            valueSummary: `${row[f].toFixed(3)} (mean ${st.mean.toFixed(3)})`,
            rawZ: z,
          };
        })
        .sort((a, b) => b.rawZ - a.rawZ);
      const totalZ = contributions.reduce((acc, c) => acc + c.rawZ, 0) || 1;
      const topFeatures = contributions.slice(0, 5).map((c) => {
        const weight = Number((c.rawZ / totalZ).toFixed(4));
        return {
          featureName: c.featureName,
          valueSummary: c.valueSummary,
          contributionWeight: weight,
          direction: (c.rawZ >= 1.5 ? 'increases_risk' : 'neutral') as
            | 'increases_risk'
            | 'decreases_risk'
            | 'neutral',
        };
      });

      return {
        index,
        anomalyScore: Number(meanScore.toFixed(4)),
        isAnomaly: meanScore >= threshold,
        confidenceInterval: {
          lower: Number(Math.max(0, meanScore - 1.96 * stdErr).toFixed(4)),
          upper: Number(Math.min(1, meanScore + 1.96 * stdErr).toFixed(4)),
        },
        topFeatures,
      };
    });

    const anomalyCount = scores.filter((s) => s.isAnomaly).length;
    return {
      status: 'COMPLETED',
      algorithm: 'isolation_forest',
      sampleCount: rows.length,
      featureCount: validFeatures.length,
      latencyMs: Number((performance.now() - startMs).toFixed(3)),
      threshold,
      scores,
      anomalyRate: Number((anomalyCount / rows.length).toFixed(4)),
      note: `Deterministic Isolation Forest (${numTrees} trees, subsample=${subSize}, seed=${options?.seed ?? 133742}) evaluated locally without external AI APIs.`,
    };
  }

  evaluateClassificationBaseline(
    yTrue: number[],
    yPred: number[],
  ): {
    status: 'COMPLETED' | 'INSUFFICIENT_DATA';
    sampleCount: number;
    confusionMatrix: { tp: number; fp: number; tn: number; fn: number } | null;
    metrics: Array<{ name: string; value: number | null; status: 'COMPUTED' | 'UNAVAILABLE'; note: string }>;
  } {
    if (yTrue.length < 2 || yTrue.length !== yPred.length) {
      return {
        status: 'INSUFFICIENT_DATA',
        sampleCount: Math.min(yTrue.length, yPred.length),
        confusionMatrix: null,
        metrics: [
          { name: 'accuracy', value: null, status: 'UNAVAILABLE', note: 'Requires >= 2 matched ground-truth/predicted samples.' },
          { name: 'precision', value: null, status: 'UNAVAILABLE', note: 'Insufficient evaluation samples.' },
          { name: 'recall', value: null, status: 'UNAVAILABLE', note: 'Insufficient evaluation samples.' },
          { name: 'f1_score', value: null, status: 'UNAVAILABLE', note: 'Insufficient evaluation samples.' },
        ],
      };
    }

    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;
    for (let i = 0; i < yTrue.length; i++) {
      const actual = yTrue[i] >= 0.5 ? 1 : 0;
      const pred = yPred[i] >= 0.5 ? 1 : 0;
      if (actual === 1 && pred === 1) tp++;
      else if (actual === 0 && pred === 1) fp++;
      else if (actual === 0 && pred === 0) tn++;
      else fn++;
    }

    const total = yTrue.length;
    const accuracy = (tp + tn) / total;
    const precision = tp + fp > 0 ? tp / (tp + fp) : null;
    const recall = tp + fn > 0 ? tp / (tp + fn) : null;
    const f1 =
      precision !== null && recall !== null && precision + recall > 0
        ? (2 * precision * recall) / (precision + recall)
        : null;

    return {
      status: 'COMPLETED',
      sampleCount: total,
      confusionMatrix: { tp, fp, tn, fn },
      metrics: [
        { name: 'accuracy', value: Number(accuracy.toFixed(4)), status: 'COMPUTED', note: `${tp + tn}/${total} exact binary matches.` },
        {
          name: 'precision',
          value: precision !== null ? Number(precision.toFixed(4)) : null,
          status: precision !== null ? 'COMPUTED' : 'UNAVAILABLE',
          note: precision !== null ? `TP=${tp}, FP=${fp}` : 'Unavailable: zero positive predictions (TP+FP=0).',
        },
        {
          name: 'recall',
          value: recall !== null ? Number(recall.toFixed(4)) : null,
          status: recall !== null ? 'COMPUTED' : 'UNAVAILABLE',
          note: recall !== null ? `TP=${tp}, FN=${fn}` : 'Unavailable: zero positive ground-truth instances (TP+FN=0).',
        },
        {
          name: 'f1_score',
          value: f1 !== null ? Number(f1.toFixed(4)) : null,
          status: f1 !== null ? 'COMPUTED' : 'UNAVAILABLE',
          note: f1 !== null ? 'Harmonic mean of precision and recall.' : 'Unavailable because precision or recall is undefined.',
        },
      ],
    };
  }

  evaluateRegressionBaseline(
    yTrue: number[],
    yPred: number[],
  ): {
    status: 'COMPLETED' | 'INSUFFICIENT_DATA';
    sampleCount: number;
    metrics: Array<{ name: string; value: number | null; status: 'COMPUTED' | 'UNAVAILABLE'; note: string }>;
  } {
    if (yTrue.length < 2 || yTrue.length !== yPred.length) {
      return {
        status: 'INSUFFICIENT_DATA',
        sampleCount: Math.min(yTrue.length, yPred.length),
        metrics: [
          { name: 'mae', value: null, status: 'UNAVAILABLE', note: 'Requires >= 2 matched target/prediction values.' },
          { name: 'rmse', value: null, status: 'UNAVAILABLE', note: 'Insufficient evaluation samples.' },
          { name: 'r2', value: null, status: 'UNAVAILABLE', note: 'Insufficient evaluation samples.' },
        ],
      };
    }

    const n = yTrue.length;
    let absErrSum = 0;
    let sqErrSum = 0;
    const meanTrue = yTrue.reduce((a, b) => a + b, 0) / n;
    let totalVar = 0;

    for (let i = 0; i < n; i++) {
      const err = yTrue[i] - yPred[i];
      absErrSum += Math.abs(err);
      sqErrSum += err * err;
      totalVar += (yTrue[i] - meanTrue) ** 2;
    }

    const mae = absErrSum / n;
    const rmse = Math.sqrt(sqErrSum / n);
    const r2 = totalVar > 1e-12 ? 1 - sqErrSum / totalVar : null;

    return {
      status: 'COMPLETED',
      sampleCount: n,
      metrics: [
        { name: 'mae', value: Number(mae.toFixed(4)), status: 'COMPUTED', note: 'Mean Absolute Error across samples.' },
        { name: 'rmse', value: Number(rmse.toFixed(4)), status: 'COMPUTED', note: 'Root Mean Squared Error across samples.' },
        {
          name: 'r2',
          value: r2 !== null ? Number(r2.toFixed(4)) : null,
          status: r2 !== null ? 'COMPUTED' : 'UNAVAILABLE',
          note: r2 !== null ? 'Coefficient of determination.' : 'Unavailable: target variance is zero.',
        },
      ],
    };
  }

  forecastTimeSeriesRisk(
    points: Array<{ timestamp: string; score: number }>,
    horizonDays = 14,
  ): {
    predictedScore: number;
    confidenceLower: number;
    confidenceUpper: number;
    confidenceLevel: ConfidenceLevel;
    trendDirection: 'RISING' | 'STABLE' | 'DECLINING' | 'INSUFFICIENT_HISTORY';
    slopePerStep: number;
    residualStdDev: number;
    methodology: string;
  } {
    const clean = points.filter((p) => Number.isFinite(p.score));
    if (clean.length < 3) {
      const current = clean.length > 0 ? clean[clean.length - 1].score : 0;
      return {
        predictedScore: Number(current.toFixed(2)),
        confidenceLower: Number(Math.max(0, current - 20).toFixed(2)),
        confidenceUpper: Number(Math.min(100, current + 20).toFixed(2)),
        confidenceLevel: 'LOW',
        trendDirection: 'INSUFFICIENT_HISTORY',
        slopePerStep: 0,
        residualStdDev: 20,
        methodology: `Insufficient historical observations (${clean.length} < 3); holding last observed baseline with +/-20 uncertainty band.`,
      };
    }

    const n = clean.length;
    const xs = clean.map((_, i) => i);
    const ys = clean.map((p) => p.score);
    const meanX = (n - 1) / 2;
    const meanY = ys.reduce((a, b) => a + b, 0) / n;
    let num = 0;
    let den = 0;
    for (let i = 0; i < n; i++) {
      num += (xs[i] - meanX) * (ys[i] - meanY);
      den += (xs[i] - meanX) ** 2;
    }
    const slope = den > 0 ? num / den : 0;
    const intercept = meanY - slope * meanX;
    const residuals = ys.map((y, i) => y - (intercept + slope * xs[i]));
    const rss = residuals.reduce((a, r) => a + r * r, 0);
    const residualStdDev = Math.sqrt(rss / Math.max(1, n - 2));

    // Scale step projection conservatively by horizon
    const horizonSteps = Math.max(1, Math.min(4, horizonDays / 7));
    const rawPred = intercept + slope * (n - 1 + horizonSteps);
    const predictedScore = Math.max(0, Math.min(100, rawPred));

    // Standard prediction interval widening with horizon extrapolation
    const margin = Math.max(3, 1.96 * residualStdDev * Math.sqrt(1 + 1 / n + horizonSteps * 0.12));
    const confidenceLower = Math.max(0, predictedScore - margin);
    const confidenceUpper = Math.min(100, predictedScore + margin);

    const trendDirection: 'RISING' | 'STABLE' | 'DECLINING' =
      slope > 0.8 ? 'RISING' : slope < -0.8 ? 'DECLINING' : 'STABLE';
    const confidenceLevel: ConfidenceLevel =
      n >= 8 && residualStdDev <= 8 ? 'HIGH' : n >= 4 && residualStdDev <= 15 ? 'MEDIUM' : 'LOW';

    return {
      predictedScore: Number(predictedScore.toFixed(2)),
      confidenceLower: Number(confidenceLower.toFixed(2)),
      confidenceUpper: Number(confidenceUpper.toFixed(2)),
      confidenceLevel,
      trendDirection,
      slopePerStep: Number(slope.toFixed(4)),
      residualStdDev: Number(residualStdDev.toFixed(3)),
      methodology: `OLS linear trend regression across ${n} historical risk observations with 95% residual prediction interval over ${horizonDays}-day horizon.`,
    };
  }

  computeDriftMetrics(
    baseline: number[],
    current: number[],
    featureName: string,
  ): {
    psiScore: number | null;
    meanShiftZ: number | null;
    ksStatistic: number | null;
    driftSeverity: 'STABLE' | 'MODERATE_SHIFT' | 'SIGNIFICANT_DRIFT' | 'INSUFFICIENT_DATA';
    driftDetected: boolean;
    explanation: string;
  } {
    const base = baseline.filter((v) => typeof v === 'number' && Number.isFinite(v));
    const curr = current.filter((v) => typeof v === 'number' && Number.isFinite(v));
    if (base.length < 5 || curr.length < 5) {
      return {
        psiScore: null,
        meanShiftZ: null,
        ksStatistic: null,
        driftSeverity: 'INSUFFICIENT_DATA',
        driftDetected: false,
        explanation: `Insufficient samples for ${featureName} drift test (baseline=${base.length}, current=${curr.length}; minimum 5 each required).`,
      };
    }

    const baseSorted = [...base].sort((a, b) => a - b);
    const currSorted = [...curr].sort((a, b) => a - b);

    // 10-bin PSI anchored on baseline min/max
    const minVal = Math.min(baseSorted[0], currSorted[0]);
    const maxVal = Math.max(baseSorted[baseSorted.length - 1], currSorted[currSorted.length - 1]);
    const span = maxVal - minVal;
    const bins = 10;
    let psi = 0;

    if (span <= 1e-12) {
      psi = 0;
    } else {
      const baseCounts = new Array<number>(bins).fill(0);
      const currCounts = new Array<number>(bins).fill(0);
      for (const v of base) {
        const b = Math.min(bins - 1, Math.floor(((v - minVal) / span) * bins));
        baseCounts[b]++;
      }
      for (const v of curr) {
        const b = Math.min(bins - 1, Math.floor(((v - minVal) / span) * bins));
        currCounts[b]++;
      }
      for (let i = 0; i < bins; i++) {
        const p = Math.max(1e-4, baseCounts[i] / base.length);
        const q = Math.max(1e-4, currCounts[i] / curr.length);
        psi += (q - p) * Math.log(q / p);
      }
    }

    const baseMean = base.reduce((a, b) => a + b, 0) / base.length;
    const currMean = curr.reduce((a, b) => a + b, 0) / curr.length;
    const baseStd = Math.sqrt(base.reduce((a, v) => a + (v - baseMean) ** 2, 0) / base.length);
    const meanShiftZ = baseStd > 1e-9 ? (currMean - baseMean) / baseStd : currMean === baseMean ? 0 : 10;

    // Two-sample Kolmogorov-Smirnov statistic
    const merged = Array.from(new Set([...baseSorted, ...currSorted])).sort((a, b) => a - b);
    let ks = 0;
    let ib = 0;
    let ic = 0;
    for (const val of merged) {
      while (ib < baseSorted.length && baseSorted[ib] <= val) ib++;
      while (ic < currSorted.length && currSorted[ic] <= val) ic++;
      const diff = Math.abs(ib / baseSorted.length - ic / currSorted.length);
      if (diff > ks) ks = diff;
    }

    const driftSeverity: 'STABLE' | 'MODERATE_SHIFT' | 'SIGNIFICANT_DRIFT' =
      psi >= 0.25 || ks >= 0.35 || Math.abs(meanShiftZ) >= 2.0
        ? 'SIGNIFICANT_DRIFT'
        : psi >= 0.1 || ks >= 0.2 || Math.abs(meanShiftZ) >= 1.0
          ? 'MODERATE_SHIFT'
          : 'STABLE';

    const driftDetected = driftSeverity !== 'STABLE';
    return {
      psiScore: Number(psi.toFixed(4)),
      meanShiftZ: Number(meanShiftZ.toFixed(4)),
      ksStatistic: Number(ks.toFixed(4)),
      driftSeverity,
      driftDetected,
      explanation: `Feature "${featureName}" PSI=${psi.toFixed(3)}, KS=${ks.toFixed(3)}, MeanShiftZ=${meanShiftZ.toFixed(2)} (baseMean=${baseMean.toFixed(3)} -> currMean=${currMean.toFixed(3)}).`,
    };
  }
}
