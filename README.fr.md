# @raiton/trust — Confiance numérique

[English](./README.md) | **Français**

> KYC/KYB, AML, preuve d'identité, verifiable credentials, e-signature, horodatage et wallet.

**Famille** : Trust, Crypto & Compliance  
**Framework cible** : Raiton `6.22.0-beta.48`

## Rôle

`@raiton/trust` fournit les briques métier de confiance numérique : vérification d'identité et d'entreprise, AML, preuve d'identité, verifiable credentials W3C/SD-JWT/mDL, e-signature, horodatage RFC 3161, preuve de personhood et wallet. Il assemble `@raiton/vault`, `@raiton/auth`, `@raiton/storage` et `@raiton/notify` pour les parcours régulés.

## Capacités

| Capacité | Description | Dépend de |
|---|---|---|
| `kyc` | Vérification d'identité personne physique, documents, biométrie et liveness. | — |
| `kyb` | Vérification d'entreprise, registre, bénéficiaires effectifs et représentation. | kyc |
| `aml` | Screening sanctions, PEP, listes, scoring et gestion des faux positifs. | kyc |
| `identity-proofing` | Documents, biométrie, liveness et niveaux de garantie. | kyc |
| `verifiable-credentials` | Émission, présentation et vérification W3C VC, SD-JWT et mDL. | vault |
| `e-signature` | Workflows de signature, eIDAS, signatures qualifiées et preuves. | vault |
| `timestamping` | Horodatage RFC 3161 et preuve d'existence. | vault |
| `proof-of-personhood` | Unicité, anti-bot et preuve de personne sans révéler l'identité. | identity-proofing |
| `wallet` | Émission, stockage, présentation, vérification et révocation de credentials. | verifiable-credentials |

## Surfaces

- **REST** : routes générées depuis les contrats schema-first.
- **GraphQL** : surface optionnelle déléguée aux mêmes handlers et gardes.
- **MCP** : `trust.verify`, `trust.issue`, `trust.present`, `trust.revoke`.
- **CLI** : `raiton trust init`, `raiton trust verify`, `raiton trust issue`, `raiton trust wallet`, `raiton trust doctor`.
- **Studio** : ressources d'administration générées depuis les contrats.

## Dépendances

- **`@raiton/vault`** : clés, signatures, chiffrement et révocation.
- **`@raiton/auth`** : identité, principal, organisations et consentement.
- **`@raiton/storage`** : documents, médias et dossiers de preuve.
- **`@raiton/notify`** : convocations, relances et notifications de signature.
- **`@raiton/compliance`** : classification, rétention, DSR et preuves.
- **`@raiton/workflow`** : revues manuelles et parcours longs.

## Standard « Raiton Bolt 2026 »

- [x] Capacités activables et configuration validée.
- [x] Contrat d'adaptateur + in-memory + génération ORM.
- [x] Contrats schema-first → REST, OpenAPI, client, MCP, structured outputs.
- [x] CQRS, événements, files, outbox et idempotence.
- [x] CLI, diagnostic, migrations et ressources Studio.
- [x] Hooks vault, compliance et IA.
- [x] Documentation FR/EN, tests et snapshots de contrats.

## Démarrer avec SpecKit

> Le scaffold `.specify/` et les skills `.agents/skills/` sont mutualisés depuis `raiton-auth`. Copier ces dossiers dans le module (ou exécuter SpecKit depuis le dépôt du module) avant de lancer les commandes.

```bash
# Depuis le dossier du module
$speckit-clarify specs/001-trust-foundation/spec.md
$speckit-plan specs/001-trust-foundation/spec.md
$speckit-tasks specs/001-trust-foundation/spec.md
```
