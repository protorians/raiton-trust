/**
 * Stable public error catalogue.
 *
 * Codes are stable across releases and safe to expose to API clients. HTTP
 * statuses are aligned with the Raiton error catalogue. The default message is
 * French; actionable hints go in `details.hint`.
 */
export interface TrustErrorDefinition {
  code: string
  status: number
  message: string
  docsUrl?: string
}

const DOCS = "https://github.com/protorians/raiton-trust/blob/main/docs/errors.md"

function define(code: string, status: number, message: string): TrustErrorDefinition {
  return {code, status, message, docsUrl: `${DOCS}#${code.toLowerCase()}`}
}

export const TRUST_ERRORS = {
  CONFIG_INVALID: define("TRUST_CONFIG_INVALID", 500, "La configuration de confiance est invalide."),
  CAPABILITY_UNKNOWN: define("TRUST_CAPABILITY_UNKNOWN", 500, "La capacité demandée est inconnue."),
  CAPABILITY_DEPENDENCY: define("TRUST_CAPABILITY_DEPENDENCY", 500, "Une dépendance de capacité est manquante."),
  CAPABILITY_DISABLED: define("TRUST_CAPABILITY_DISABLED", 403, "Cette capacité de confiance est désactivée."),
  SECRET_MISSING: define("TRUST_SECRET_MISSING", 500, "Un secret requis est absent de l'environnement."),
  ADAPTER_MISSING: define("TRUST_ADAPTER_MISSING", 500, "Aucun adaptateur de persistance n'est configuré."),
  ADAPTER_INCOMPLETE: define("TRUST_ADAPTER_INCOMPLETE", 500, "L'adaptateur de persistance est incomplet."),
  TENANT_REQUIRED: define("TRUST_TENANT_REQUIRED", 403, "Un tenant résolu est requis en mode multi-tenant."),
  TENANT_FORBIDDEN: define("TRUST_TENANT_FORBIDDEN", 403, "Accès refusé."),
  PERMISSION_DENIED: define("TRUST_PERMISSION_DENIED", 403, "Permission refusée."),
  RATE_LIMITED: define("TRUST_RATE_LIMITED", 429, "Trop de requêtes."),
  VALIDATION_FAILED: define("TRUST_VALIDATION_FAILED", 422, "La requête est invalide."),
  CONFIRMATION_REQUIRED: define("TRUST_CONFIRMATION_REQUIRED", 409, "Cette opération destructive exige une confirmation explicite."),
  IDENTITY_NOT_FOUND: define("TRUST_IDENTITY_NOT_FOUND", 404, "Vérification d'identité introuvable."),
  IDENTITY_INVALID: define("TRUST_IDENTITY_INVALID", 422, "La demande de vérification d'identité est invalide."),
  CONSENT_REQUIRED: define("TRUST_CONSENT_REQUIRED", 422, "Le consentement du sujet est requis."),
  IDENTITY_ALREADY_DECIDED: define("TRUST_IDENTITY_ALREADY_DECIDED", 409, "Cette vérification d'identité a déjà été décidée."),
  DOCUMENT_MISSING: define("TRUST_DOCUMENT_MISSING", 422, "Un document d'identité est requis."),
  LIVENESS_REQUIRED: define("TRUST_LIVENESS_REQUIRED", 422, "Une preuve de liveness est requise."),
  BUSINESS_NOT_FOUND: define("TRUST_BUSINESS_NOT_FOUND", 404, "Vérification d'entreprise introuvable."),
  BUSINESS_INVALID: define("TRUST_BUSINESS_INVALID", 422, "La demande de vérification d'entreprise est invalide."),
  BUSINESS_ALREADY_DECIDED: define("TRUST_BUSINESS_ALREADY_DECIDED", 409, "Cette vérification d'entreprise a déjà été décidée."),
  REGISTRY_NOT_VERIFIED: define("TRUST_REGISTRY_NOT_VERIFIED", 422, "Le registre d'entreprise n'est pas vérifié."),
  BENEFICIAL_OWNERS_REQUIRED: define("TRUST_BENEFICIAL_OWNERS_REQUIRED", 422, "Les bénéficiaires effectifs sont requis."),
  REPRESENTATION_REQUIRED: define("TRUST_REPRESENTATION_REQUIRED", 422, "La représentation de l'entreprise est requise."),
  SCREENING_NOT_FOUND: define("TRUST_SCREENING_NOT_FOUND", 404, "Résultat de screening introuvable."),
  SCREENING_INVALID: define("TRUST_SCREENING_INVALID", 422, "La demande de screening AML est invalide."),
  SCREENING_ALREADY_REVIEWED: define("TRUST_SCREENING_ALREADY_REVIEWED", 409, "Ce screening a déjà été revu."),
  SCREENING_PROVIDER_UNAVAILABLE: define("TRUST_SCREENING_PROVIDER_UNAVAILABLE", 503, "Le fournisseur de screening AML est indisponible."),
  IDENTITY_PROOFING_NOT_FOUND: define("TRUST_IDENTITY_PROOFING_NOT_FOUND", 404, "Preuve d'identité introuvable."),
  IDENTITY_PROOFING_INSUFFICIENT_EVIDENCE: define("TRUST_IDENTITY_PROOFING_INSUFFICIENT_EVIDENCE", 422, "Les preuves d'identité sont insuffisantes."),
  IDENTITY_PROOFING_ASSURANCE_UNMET: define("TRUST_IDENTITY_PROOFING_ASSURANCE_UNMET", 422, "Le niveau de garantie demandé n'est pas atteint."),
  CREDENTIAL_NOT_FOUND: define("TRUST_CREDENTIAL_NOT_FOUND", 404, "Credential introuvable."),
  CREDENTIAL_INVALID: define("TRUST_CREDENTIAL_INVALID", 422, "La credential est invalide."),
  CREDENTIAL_EXPIRED: define("TRUST_CREDENTIAL_EXPIRED", 410, "La credential a expiré."),
  CREDENTIAL_REVOKED: define("TRUST_CREDENTIAL_REVOKED", 410, "La credential a été révoquée."),
  CREDENTIAL_ALREADY_REVOKED: define("TRUST_CREDENTIAL_ALREADY_REVOKED", 409, "Cette credential est déjà révoquée."),
  CREDENTIAL_SCHEMA_UNKNOWN: define("TRUST_CREDENTIAL_SCHEMA_UNKNOWN", 422, "Le schéma de credential est inconnu."),
  CREDENTIAL_FORMAT_UNSUPPORTED: define("TRUST_CREDENTIAL_FORMAT_UNSUPPORTED", 422, "Le format de credential n'est pas supporté."),
  PRESENTATION_NOT_FOUND: define("TRUST_PRESENTATION_NOT_FOUND", 404, "Présentation introuvable."),
  PRESENTATION_INVALID: define("TRUST_PRESENTATION_INVALID", 422, "La présentation de credential est invalide."),
  PROOF_INVALID: define("TRUST_PROOF_INVALID", 422, "La preuve cryptographique est invalide."),
  SIGNATURE_NOT_FOUND: define("TRUST_SIGNATURE_NOT_FOUND", 404, "Demande de signature introuvable."),
  SIGNATURE_REQUEST_FINALIZED: define("TRUST_SIGNATURE_REQUEST_FINALIZED", 409, "Cette demande de signature est clôturée."),
  SIGNATURE_SIGNER_NOT_FOUND: define("TRUST_SIGNATURE_SIGNER_NOT_FOUND", 404, "Signataire introuvable."),
  SIGNATURE_ALREADY_SIGNED: define("TRUST_SIGNATURE_ALREADY_SIGNED", 409, "Ce signataire a déjà signé."),
  SIGNATURE_ORDER_VIOLATION: define("TRUST_SIGNATURE_ORDER_VIOLATION", 409, "L'ordre de signature n'est pas respecté."),
  SIGNATURE_DEADLINE_EXPIRED: define("TRUST_SIGNATURE_DEADLINE_EXPIRED", 410, "La date limite de signature est dépassée."),
  SIGNATURE_CERTIFICATE_INVALID: define("TRUST_SIGNATURE_CERTIFICATE_INVALID", 422, "Le certificat de signature est expiré, révoqué ou invalide."),
  SIGNATURE_INCOMPLETE: define("TRUST_SIGNATURE_INCOMPLETE", 409, "Le dossier de signature n'est pas complet."),
  TIMESTAMP_NOT_FOUND: define("TRUST_TIMESTAMP_NOT_FOUND", 404, "Jeton d'horodatage introuvable."),
  TIMESTAMP_INVALID: define("TRUST_TIMESTAMP_INVALID", 422, "Le jeton d'horodatage est invalide."),
  TIMESTAMP_TAMPERED: define("TRUST_TIMESTAMP_TAMPERED", 422, "Le hash du document ne correspond pas au jeton d'horodatage."),
  TIMESTAMP_AUTHORITY_UNAVAILABLE: define("TRUST_TIMESTAMP_AUTHORITY_UNAVAILABLE", 503, "L'autorité d'horodatage est indisponible."),
  PERSONHOOD_CHALLENGE_NOT_FOUND: define("TRUST_PERSONHOOD_CHALLENGE_NOT_FOUND", 404, "Défi de preuve de personhood introuvable."),
  PERSONHOOD_CHALLENGE_INVALID: define("TRUST_PERSONHOOD_CHALLENGE_INVALID", 422, "La réponse au défi anti-bot est invalide."),
  PERSONHOOD_CHALLENGE_EXPIRED: define("TRUST_PERSONHOOD_CHALLENGE_EXPIRED", 410, "Le défi anti-bot a expiré."),
  PERSONHOOD_CHALLENGE_USED: define("TRUST_PERSONHOOD_CHALLENGE_USED", 409, "Ce défi anti-bot a déjà été utilisé."),
  PERSONHOOD_DUPLICATE: define("TRUST_PERSONHOOD_DUPLICATE", 409, "Une preuve de personhood active existe déjà pour ce sujet."),
  PERSONHOOD_NOT_FOUND: define("TRUST_PERSONHOOD_NOT_FOUND", 404, "Preuve de personhood introuvable."),
  PERSONHOOD_INVALID: define("TRUST_PERSONHOOD_INVALID", 422, "La preuve de personhood est invalide."),
  WALLET_NOT_FOUND: define("TRUST_WALLET_NOT_FOUND", 404, "Wallet introuvable."),
  WALLET_INVALID: define("TRUST_WALLET_INVALID", 422, "Le wallet est invalide."),
  WALLET_REVOKED: define("TRUST_WALLET_REVOKED", 410, "Ce wallet a été révoqué."),
  WALLET_KEY_MATERIAL_FORBIDDEN: define("TRUST_WALLET_KEY_MATERIAL_FORBIDDEN", 422, "Le wallet ne peut stocker que des références de clés, jamais de clé privée."),
  WALLET_LIMIT: define("TRUST_WALLET_LIMIT", 409, "La limite de credentials du wallet est atteinte."),
  WALLET_CREDENTIAL_NOT_FOUND: define("TRUST_WALLET_CREDENTIAL_NOT_FOUND", 404, "Credential absente de ce wallet."),
  WALLET_CREDENTIAL_ALREADY_ADDED: define("TRUST_WALLET_CREDENTIAL_ALREADY_ADDED", 409, "Cette credential est déjà présente dans le wallet."),
  NOT_IMPLEMENTED: define("TRUST_NOT_IMPLEMENTED", 501, "Cette opération n'est pas implémentée."),
  INTERNAL_ERROR: define("TRUST_INTERNAL_ERROR", 500, "Erreur interne de confiance."),
} as const

export type TrustErrorCode = (typeof TRUST_ERRORS)[keyof typeof TRUST_ERRORS]["code"]

export class TrustError extends Error {
  public readonly code: string
  public readonly status: number
  public readonly details?: Record<string, unknown>
  public readonly docsUrl: string

  constructor(
    definition: TrustErrorDefinition | string,
    details?: Record<string, unknown>,
    message?: string,
  ) {
    const resolved = typeof definition === "string"
      ? Object.values(TRUST_ERRORS).find(error => error.code === definition) ?? TRUST_ERRORS.NOT_IMPLEMENTED
      : definition
    super(message ?? resolved.message)
    this.name = "TrustError"
    this.code = resolved.code
    this.status = resolved.status
    this.details = details
    this.docsUrl = resolved.docsUrl ?? DOCS
  }

  toJSON(): Record<string, unknown> {
    return {
      error: true,
      name: this.name,
      code: this.code,
      status: this.status,
      message: this.message,
      ...(this.details ? {details: this.details} : {}),
      docsUrl: this.docsUrl,
    }
  }
}

export function isTrustError(error: unknown): error is TrustError {
  return error instanceof TrustError
    || Boolean(
      error
      && typeof error === "object"
      && (error as any).name === "TrustError"
      && typeof (error as any).code === "string",
    )
}

export function trustErrorFor(code: string): TrustErrorDefinition {
  return Object.values(TRUST_ERRORS).find(error => error.code === code) ?? TRUST_ERRORS.NOT_IMPLEMENTED
}

export function toTrustError(error: unknown): TrustError {
  if (isTrustError(error)) return error
  const message = error instanceof Error ? error.message : String(error)
  return new TrustError(TRUST_ERRORS.INTERNAL_ERROR, {message})
}
