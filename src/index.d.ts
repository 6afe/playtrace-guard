export interface TelemetryField { name: string; type?: string; category?: string; freeText?: boolean; hashed?: boolean; anonymous?: boolean; [k: string]: unknown; }
export interface TelemetryEvent { name: string; purpose?: string; lawfulBasis?: string; retentionDays?: number | 'indefinite' | null; thirdParties?: string[]; disclosedInPrivacyPolicy?: boolean; fields?: TelemetryField[]; [k: string]: unknown; }
export interface TelemetrySchema {
  name?: string;
  audience?: { minAge?: number; directedToChildren?: boolean; mixedAudience?: boolean; ageGate?: boolean; parentalConsent?: boolean };
  consent?: { mode?: 'parental' | 'opt-in' | 'opt-out' | 'none'; beforeCollection?: boolean; granular?: boolean };
  rights?: { deletion?: boolean; export?: boolean; correction?: boolean };
  events: TelemetryEvent[];
  suppressions?: Array<{ code: string; path?: string; reason: string }>;
  sdks?: Array<{ name: string; purpose?: string; collects?: string[]; consentGated?: boolean; shared?: boolean; disclosedInPrivacyPolicy?: boolean }>;
  [k: string]: unknown;
}
export interface Finding { code: string; severity: 'error' | 'warning'; path: string; message: string; remediation: string; }
export interface AuditReport { ok: boolean; score: number; summary: { errors: number; warnings: number; suppressed: number; events: number; personalFields: number; childAudience: boolean; minorAudience: boolean }; findings: Finding[]; suppressed: Array<Finding & { suppressedBy: string }>; inventory: Array<{ event: string; field: string; category: string; purpose: string | null; retentionDays: unknown; thirdParties: string[] }>; }
export declare function auditTelemetry(schema: TelemetrySchema, options?: { ignore?: string[] }): AuditReport;
export declare function diffSchemas(before: TelemetrySchema, after: TelemetrySchema, options?: { ignore?: string[] }): { ok: boolean; findings: Finding[]; suppressed: Array<Finding & { suppressedBy: string }> };
export declare function inventoryMarkdown(schema: TelemetrySchema): string;
export declare function classifyField(field: TelemetryField): string;
export declare function isPersonalCategory(category: string): boolean;
export declare function validateSchemaShape(schema: unknown): string[];
declare const _default: { auditTelemetry: typeof auditTelemetry; diffSchemas: typeof diffSchemas; inventoryMarkdown: typeof inventoryMarkdown; classifyField: typeof classifyField; isPersonalCategory: typeof isPersonalCategory; validateSchemaShape: typeof validateSchemaShape };
export default _default;
