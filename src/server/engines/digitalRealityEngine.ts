import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AssetRecord, AssetType } from '../../shared/types.js';
import { safeJsonParse } from './permissionEngine.js';

export interface CreateAssetInput {
  name: string;
  assetType: AssetType;
  target: string;
  owner: string;
  environment: string;
  criticality: AssetRecord['criticality'];
  metadata?: Record<string, unknown>;
}

export class DigitalRealityEngine {
  constructor(private readonly db: DatabaseSync) {}

  registerAsset(input: CreateAssetInput): AssetRecord {
    const id = `AST-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const metadata = input.metadata ?? {};

    this.db
      .prepare(
        `INSERT INTO assets (id, name, asset_type, target, owner, environment, criticality, metadata_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.name.trim(),
        input.assetType,
        input.target.trim(),
        input.owner.trim(),
        input.environment.trim(),
        input.criticality,
        JSON.stringify(metadata),
        now,
        now,
      );

    return {
      id,
      name: input.name.trim(),
      assetType: input.assetType,
      target: input.target.trim(),
      owner: input.owner.trim(),
      environment: input.environment.trim(),
      criticality: input.criticality,
      metadata,
      createdAt: now,
      updatedAt: now,
    };
  }

  getAsset(id: string): AssetRecord | null {
    const row = this.db.prepare('SELECT * FROM assets WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapRow(row) : null;
  }

  findAssetByTarget(target: string): AssetRecord | null {
    const normalized = target.trim().toLowerCase();
    const rows = this.db.prepare('SELECT * FROM assets ORDER BY created_at DESC').all() as Array<
      Record<string, unknown>
    >;
    for (const r of rows) {
      const candidate = String(r.target).trim().toLowerCase();
      if (candidate === normalized || extractHostname(candidate) === extractHostname(normalized)) {
        return this.mapRow(r);
      }
    }
    return null;
  }

  listAssets(): AssetRecord[] {
    const rows = this.db.prepare('SELECT * FROM assets ORDER BY updated_at DESC').all() as Array<
      Record<string, unknown>
    >;
    return rows.map((r) => this.mapRow(r));
  }

  deleteAsset(id: string): boolean {
    const res = this.db.prepare('DELETE FROM assets WHERE id = ?').run(id);
    return res.changes > 0;
  }

  buildRealityGraph() {
    const assets = this.listAssets();
    const findings = this.db
      .prepare('SELECT id, asset_id, affected_asset, severity, verification_status, division_id FROM findings')
      .all() as Array<Record<string, unknown>>;

    return assets.map((asset) => {
      const relatedFindings = findings.filter(
        (f) => f.asset_id === asset.id || String(f.affected_asset).includes(extractHostname(asset.target)),
      );
      const openFindings = relatedFindings.filter(
        (f) => f.verification_status !== 'remediated' && f.verification_status !== 'false_positive',
      );
      return {
        asset,
        openFindingCount: openFindings.length,
        criticalOrHighCount: openFindings.filter(
          (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
        ).length,
        divisionsAssessed: [...new Set(relatedFindings.map((f) => Number(f.division_id)))],
      };
    });
  }

  private mapRow(r: Record<string, unknown>): AssetRecord {
    return {
      id: String(r.id),
      name: String(r.name),
      assetType: r.asset_type as AssetType,
      target: String(r.target),
      owner: String(r.owner),
      environment: String(r.environment),
      criticality: r.criticality as AssetRecord['criticality'],
      metadata: safeJsonParse(String(r.metadata_json), {}),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }
}

function extractHostname(value: string): string {
  try {
    const u = new URL(value.includes('://') ? value : `https://${value}`);
    return u.hostname.toLowerCase();
  } catch {
    return value.toLowerCase();
  }
}
