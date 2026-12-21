# Catalogue d'erreurs — @raiton/trust

[English](./errors.md) | **Français**

Chaque erreur publique est une `TrustError` portant un `code` stable, un `status` HTTP, un
`message` en français par défaut, des `details` actionnables optionnelles (dont `hint`) et un
`docsUrl` pointant vers ce catalogue.

```ts
import {isTrustError, TrustError} from "@raiton/trust/errors"

try {
  await kernel.kyc.get("missing", ctx)
} catch (error) {
  if (isTrustError(error)) console.log(error.code, error.status, error.toJSON())
}
```

## Configuration et socle

| Code | HTTP | Signification |
|---|---|---|
| `TRUST_CONFIG_INVALID` | 500 | Configuration invalide (bornes, dialecte, configVersion, divergence de manifeste). |
| `TRUST_CAPABILITY_UNKNOWN` | 500 | Capacité inconnue (nom, code ou alias). |
| `TRUST_CAPABILITY_DEPENDENCY` | 500 | Dépendance de capacité manquante ou circulaire. |
| `TRUST_CAPABILITY_DISABLED` | 403 | La capacité requise par l'action est désactivée. |
| `TRUST_SECRET_MISSING` | 500 | `TRUST_SIGNING_KEY` ou `TRUST_ENCRYPTION_KEY` (ou variables configurées) absent. |
| `TRUST_ADAPTER_MISSING` | 500 | Aucun adaptateur de persistance ou runtime non configuré. |
| `TRUST_ADAPTER_INCOMPLETE` | 500 | Adaptateur incomplet ou capacités actives non supportées ; `details.missing` les nomme. |
| `TRUST_TENANT_REQUIRED` | 403 | Le mode multi-tenant exige un tenant résolu côté serveur. |
| `TRUST_TENANT_FORBIDDEN` | 403 | Accès tenant refusé. |
| `TRUST_PERMISSION_DENIED` | 403 | Permission ou authentification refusée. |
| `TRUST_RATE_LIMITED` | 429 | Limite de débit atteinte. |
| `TRUST_VALIDATION_FAILED` | 422 | Charge utile ou filtre invalide. |
| `TRUST_CONFIRMATION_REQUIRED` | 409 | Opération destructive CLI/config exige `--force`/`--confirm`/`--yes`. |
| `TRUST_NOT_IMPLEMENTED` | 501 | Opération non implémentée. |
| `TRUST_INTERNAL_ERROR` | 500 | Erreur interne inattendue. |

## KYC / KYB / AML

| Code | HTTP | Signification |
|---|---|---|
| `TRUST_IDENTITY_NOT_FOUND` | 404 | Vérification d'identité absente ou étrangère. |
| `TRUST_IDENTITY_INVALID` | 422 | Demande KYC invalide (sujet, niveau de garantie, score liveness). |
| `TRUST_CONSENT_REQUIRED` | 422 | Le consentement explicite du sujet est requis. |
| `TRUST_IDENTITY_ALREADY_DECIDED` | 409 | Vérification déjà approuvée ou rejetée. |
| `TRUST_DOCUMENT_MISSING` | 422 | Document d'identité requis. |
| `TRUST_LIVENESS_REQUIRED` | 422 | Preuve de liveness requise. |
| `TRUST_BUSINESS_NOT_FOUND` | 404 | Vérification d'entreprise absente ou étrangère. |
| `TRUST_BUSINESS_INVALID` | 422 | Demande KYB invalide (bénéficiaires, pourcentages, liens). |
| `TRUST_BUSINESS_ALREADY_DECIDED` | 409 | Vérification d'entreprise déjà approuvée ou rejetée. |
| `TRUST_REGISTRY_NOT_VERIFIED` | 422 | Vérification du registre d'entreprise non validée. |
| `TRUST_BENEFICIAL_OWNERS_REQUIRED` | 422 | Bénéficiaires effectifs requis. |
| `TRUST_REPRESENTATION_REQUIRED` | 422 | Représentation de l'entreprise requise. |
| `TRUST_SCREENING_NOT_FOUND` | 404 | Screening absent ou étranger. |
| `TRUST_SCREENING_INVALID` | 422 | Sujet de screening invalide ou liste vide. |
| `TRUST_SCREENING_ALREADY_REVIEWED` | 409 | Screening déjà résolu. |
| `TRUST_SCREENING_PROVIDER_UNAVAILABLE` | 503 | Fournisseur AML optionnel en échec ; aucun succès simulé. |
| `TRUST_IDENTITY_PROOFING_NOT_FOUND` | 404 | Résultat de preuve d'identité absent ou étranger. |
| `TRUST_IDENTITY_PROOFING_INSUFFICIENT_EVIDENCE` | 422 | Preuves documentaires/liveness/biométriques manquantes. |
| `TRUST_IDENTITY_PROOFING_ASSURANCE_UNMET` | 422 | Niveau de garantie demandé non atteint. |

## Verifiable credentials et wallet

| Code | HTTP | Signification |
|---|---|---|
| `TRUST_CREDENTIAL_NOT_FOUND` | 404 | Credential absente ou étrangère. |
| `TRUST_CREDENTIAL_INVALID` | 422 | Structure de credential ou date d'expiration invalide. |
| `TRUST_CREDENTIAL_EXPIRED` | 410 | Credential expirée. |
| `TRUST_CREDENTIAL_REVOKED` | 410 | Credential révoquée. |
| `TRUST_CREDENTIAL_ALREADY_REVOKED` | 409 | Credential déjà révoquée. |
| `TRUST_CREDENTIAL_SCHEMA_UNKNOWN` | 422 | Schéma non déclaré dans la configuration. |
| `TRUST_CREDENTIAL_FORMAT_UNSUPPORTED` | 422 | Format hors `w3c-vc`/`sd-jwt`/`mdl` ou désactivé. |
| `TRUST_PRESENTATION_NOT_FOUND` | 404 | Présentation absente ou étrangère. |
| `TRUST_PRESENTATION_INVALID` | 422 | Présentation malformée, vérificateur divergent ou divulgation invalide. |
| `TRUST_PROOF_INVALID` | 422 | Preuve de credential, présentation, horodatage ou signature invalide. |
| `TRUST_WALLET_NOT_FOUND` | 404 | Wallet absent ou étranger. |
| `TRUST_WALLET_INVALID` | 422 | État ou charge utile du wallet invalide. |
| `TRUST_WALLET_REVOKED` | 410 | Wallet révoqué. |
| `TRUST_WALLET_KEY_MATERIAL_FORBIDDEN` | 422 | Clé privée brute ou matériel de clé interdit fourni. |
| `TRUST_WALLET_LIMIT` | 409 | Limite de credentials du wallet atteinte. |
| `TRUST_WALLET_CREDENTIAL_NOT_FOUND` | 404 | Credential absente du wallet. |
| `TRUST_WALLET_CREDENTIAL_ALREADY_ADDED` | 409 | Credential déjà présente dans le wallet. |

## E-signature, horodatage et personhood

| Code | HTTP | Signification |
|---|---|---|
| `TRUST_SIGNATURE_NOT_FOUND` | 404 | Demande de signature absente ou étrangère. |
| `TRUST_SIGNATURE_REQUEST_FINALIZED` | 409 | Demande déjà terminée, refusée, annulée ou expirée. |
| `TRUST_SIGNATURE_SIGNER_NOT_FOUND` | 404 | Signataire introuvable. |
| `TRUST_SIGNATURE_ALREADY_SIGNED` | 409 | Signataire ayant déjà signé ou refusé. |
| `TRUST_SIGNATURE_ORDER_VIOLATION` | 409 | Signature hors ordre refusée. |
| `TRUST_SIGNATURE_DEADLINE_EXPIRED` | 410 | Échéance de signature dépassée. |
| `TRUST_SIGNATURE_CERTIFICATE_INVALID` | 422 | Certificat expiré, révoqué ou incomplet selon la politique. |
| `TRUST_SIGNATURE_INCOMPLETE` | 409 | Enveloppe ou dossier de preuve incomplet (par exemple horodatage manquant). |
| `TRUST_TIMESTAMP_NOT_FOUND` | 404 | Jeton d'horodatage introuvable. |
| `TRUST_TIMESTAMP_INVALID` | 422 | Jeton ou signature d'horodatage malformé ou invalide. |
| `TRUST_TIMESTAMP_TAMPERED` | 422 | Le hash fourni diffère du hash horodaté. |
| `TRUST_TIMESTAMP_AUTHORITY_UNAVAILABLE` | 503 | Hook d'autorité d'horodatage optionnel en échec. |
| `TRUST_PERSONHOOD_CHALLENGE_NOT_FOUND` | 404 | Défi anti-bot introuvable. |
| `TRUST_PERSONHOOD_CHALLENGE_INVALID` | 422 | Nonce de défi invalide. |
| `TRUST_PERSONHOOD_CHALLENGE_EXPIRED` | 410 | Défi expiré. |
| `TRUST_PERSONHOOD_CHALLENGE_USED` | 409 | Défi déjà utilisé. |
| `TRUST_PERSONHOOD_DUPLICATE` | 409 | Une preuve de personhood active existe déjà pour ce hash de sujet. |
| `TRUST_PERSONHOOD_NOT_FOUND` | 404 | Preuve de personhood introuvable. |
| `TRUST_PERSONHOOD_INVALID` | 422 | Preuve de personhood révoquée, expirée ou invalide. |
