# @raiton/trust — Confiance numérique

[English](./README.md) | **Français**

> KYC/KYB, AML, preuve d'identité, verifiable credentials, e-signature, horodatage RFC 3161, preuve de personhood et wallet pour le framework Raiton.

**Famille** : Trust, Crypto & Compliance  
**Framework cible** : Raiton `6.22.0-beta.48`  
**Version du paquet** : `0.1.0-beta.1`

## Rôle

`@raiton/trust` fournit les briques métier de la confiance numérique : vérification d'identité et d'entreprise, screening AML, preuve d'identité avec niveaux de garantie, credentials vérifiables W3C VC / SD-JWT / mDL, parcours de signature électronique avec niveaux eIDAS, horodatage de type RFC 3161, preuve de personhood anti-bot et wallets serveur.

Le paquet est **agnostique de l'ORM** : la persistance passe exclusivement par le contrat `TrustAdapter` (avec un `MemoryTrustAdapter` sans dépendance pour les tests, démonstrations et évaluations d'agents). Il orchestre des hooks écosystème optionnels (`@raiton/vault`, `@raiton/compliance`, `@raiton/notify`, `@raiton/workflow`, fournisseurs AML/horodatage) sans jamais les importer statiquement. Ce n'est ni un fournisseur KYC, ni un coffre cryptographique, ni une autorité de certification légale.

## Capacités

| Capacité | Ce qu'elle apporte | Dépend de | Surfaces |
|---|---|---|---|
| `foundation` | Noyau, configuration validée, adaptateur, plugin, health-check et CLI. | — | REST, CLI |
| `kyc` | Vérification personne physique : consentement, documents, liveness, décision, revue manuelle et preuves. | foundation | REST, MCP |
| `kyb` | Vérification au registre, bénéficiaires effectifs, représentation et décision liée au KYC. | kyc | REST, MCP |
| `aml` | Screening sanctions, PEP et listes, scoring déterministe, revue des faux positifs. | kyc | REST, MCP |
| `identity-proofing` | Preuves documentaires, biométriques et liveness avec niveaux `low`/`substantial`/`high`. | kyc | REST, MCP |
| `verifiable-credentials` | Émission, signature, présentation sélective, vérification et révocation W3C VC, SD-JWT et mDL. | foundation | REST, MCP |
| `e-signature` | Signataires ordonnés, niveaux eIDAS, échéances, certificats, hashes, horodatages et dossier de preuve. | foundation | REST, MCP |
| `timestamping` | Jeton d'horodatage de type RFC 3161 sur un hash de document, vérification et preuve d'existence. | foundation | REST, MCP |
| `proof-of-personhood` | Registre d'unicité par hash opaque de sujet, défi anti-bot, preuve sans identité brute. | identity-proofing | REST, MCP |
| `wallet` | Wallets avec références de clés uniquement (jamais de clé brute), stockage, présentation, vérification et révocation. | verifiable-credentials | REST, MCP |

`foundation` est implicitement inclus. Les dépendances manquantes, les noms/alias de capacités inconnus et les adaptateurs incomplets sont refusés fail-closed avec une erreur `TRUST_*`.

## Prérequis

- Bun `>=1.4.0`
- `raiton` `^6.22.0-beta.48`
- Hooks optionnels (déclarés en peer dependencies optionnelles, jamais importés statiquement) : `@raiton/vault`, `@raiton/auth`, `@raiton/storage`, `@raiton/notify`, `@raiton/compliance`, `@raiton/workflow`, `@raiton/studio`, `@raiton/agents`, `@raiton/ai`.

## Démarrage rapide

```bash
bun add @raiton/trust
bun raiton trust init --capabilities kyc,aml,verifiable-credentials,e-signature,timestamping --with-persistence
bun raiton trust doctor --json
```

```ts
import {createTrustKernel, MemoryTrustAdapter, TrustRuntime} from "@raiton/trust"

const kernel = createTrustKernel({
  capabilities: ["foundation", "kyc", "aml", "verifiable-credentials", "e-signature", "timestamping"],
  multiTenant: false,
}, {
  adapter: new MemoryTrustAdapter(),
  validateSecrets: false, // définissez TRUST_SIGNING_KEY / TRUST_ENCRYPTION_KEY en production
})

TrustRuntime.use(kernel)

const verification = await kernel.kyc.createRequest({
  subjectId: "user-1",
  subject: {fullName: "Ada Lovelace"},
  consent: {granted: true, version: "1.0"},
  documents: [{type: "passport", number: "X1234567", fileRef: "storage://doc/1"}],
  liveness: {performed: true, score: 0.98},
}, {actorId: "operator-1", correlationId: "corr-1"})

const decided = await kernel.kyc.decide(verification.id, {
  decision: "approve",
  reason: "Documents conformes",
  score: 92,
}, {actorId: "operator-1", correlationId: "corr-1"})

const credential = await kernel.verifiableCredentials.issue({
  subjectId: "user-1",
  schema: "KycCredential",
  format: "sd-jwt",
  claims: {name: "Ada Lovelace", level: "substantial"},
}, {actorId: "issuer-1"})

const presentation = await kernel.verifiableCredentials.present({
  credentialId: credential.id,
  verifier: "did:web:relying-party.example",
  disclosedClaims: ["level"],
})

const result = await kernel.verifiableCredentials.verifyPresentation(presentation.id)
```

Le plugin expose le même runtime via l'Artifact Bridge :

```ts
import {TrustPlugin, trustHealth} from "@raiton/trust/plugin"

// raiton.config.ts
export default {
  trust: {
    enabled: true,
    module: {
      capabilities: ["foundation", "kyc", "verifiable-credentials"],
      multiTenant: true,
    },
  },
}
```

## Configuration

`raiton-trust.config.json` (ou la section `trust.module` de `raiton.config.*`) accepte :

- `capabilities` : noms canoniques, codes numériques (`001`…`010`) ou alias.
- `multiTenant` : activé, chaque opération exige un tenant résolu côté serveur ; les ressources absentes ou étrangères renvoient le même refus introuvable.
- `kyc`, `kyb`, `aml`, `identityProofing`, `verifiableCredentials`, `eSignature`, `timestamping`, `proofOfPersonhood`, `wallet` : blocs de politique validés avec valeurs par défaut sûres.
- `persistence` : `orm`, `dialect` (`postgres`/`mysql`/`sqlite`), `directory`, `tablePrefix`, `strategy`, `manifest`.
- `secrets` : `signingKeyEnv` (`TRUST_SIGNING_KEY` par défaut) et `encryptionKeyEnv` (`TRUST_ENCRYPTION_KEY` par défaut). Les secrets sont validés quand le plugin tourne avec `enabled: true` ou quand `validateSecrets` n'est pas `false` à la création du kernel. La signature HMAC est un repli déterministe pour les tests ; la production doit brancher un hook vault.
- `observability`, `quotas`.

La configuration est validée au démarrage : capacités inconnues, dépendances manquantes, dépendances circulaires, valeurs hors bornes et secrets absents sont refusés explicitement.

## Surfaces

Toutes les surfaces délèguent aux mêmes services et gardes du kernel ; aucune règle métier n'est dupliquée.

- **CQRS** : les contrats de `@raiton/trust/contracts` (`defineCommand`/`defineQuery`) couvrent chaque action avec un seul `@CommandHandler`/`@QueryHandler` par action.
- **REST** : `TrustController` (`@Controllable("/trust")`) expose `/trust/health` (health-check public) et des routes gardées par `@Authenticate("jwt")`, `@Scopes("trust:...")`, contrats TypeBox `@Input`/`@Output` et sérialiseur d'erreurs stable.
- **GraphQL** : `TrustGraphQLResolver` optionnel résout les champs via les mêmes services et le middleware tenant.
- **MCP** : `TrustMcpServer` expose `trust.verify` (`trust:verify`), `trust.issue` (`trust:issue`), `trust.present` (`trust:present`) et `trust.revoke` (`trust:revoke`).
- **Agents** : `TRUST_AGENT_TOOLS` expose les mêmes opérations via `defineTool` pour `@raiton/agents`/`@raiton/ai`.
- **Studio** : `TRUST_STUDIO_RESOURCES` est généré depuis les contrats CQRS (liste, détail, inspection, actions).
- **Jobs** : `planTrustJobs(config)` filtre les descripteurs par capacité active avec clés de déduplication, retry, DLQ et sémantique outbox.

## CLI

```text
raiton trust init         Configure capacités, adaptateur et plan de persistance
raiton trust verify       Crée/lit/décide une demande KYC ou vérifie credential/présentation
raiton trust issue        Émet une verifiable credential ou une demande de signature
raiton trust wallet       Crée/lit/liste/ajoute/présente/vérifie/révoque wallets et credentials
raiton trust doctor       Diagnostique configuration, secrets, adaptateur et migrations en attente
raiton trust capabilities Liste l'état des capacités
raiton trust generate     Génère schéma, modèle, repository, migration et squelette d'adaptateur ORM-agnostiques
```

Toutes les commandes supportent `--json`, des codes de sortie stables (`0` succès, `1` échec métier/contrôle, `2` erreur de configuration/service), `--dry-run` lorsque pertinent, `--force` pour remplacer la configuration et une confirmation explicite (`--confirm`/`--yes`) avant les opérations destructives du wallet. Aucun secret n'est imprimé en sortie lisible ou JSON.

## Hooks

- **Vault** (optionnel) : `sign`, `verify`, `encrypt`, `decrypt`, `revoke`. Lorsqu'il est présent, les PII documentaires sont chiffrées, les charges biométriques/liveness restent masquées, les credentials et preuves sont signés via le vault et la révocation de clés est déléguée. Aucune clé privée brute n'est jamais stockée par le wallet.
- **Compliance** (optionnel) : `evidence(entry)` reçoit chaque décision d'audit (acteur, tenant, ressource, action, décision, corrélation, métadonnées assainies).
- **Notify** (optionnel) : invitations et relances de signature.
- **Workflow** (optionnel) : hook de démarrage de revue manuelle pour les décisions KYC/AML ambiguës.
- **Fournisseur AML** (optionnel) : hook `aml.screen` ; en cas d'échec, le module renvoie `TRUST_SCREENING_PROVIDER_UNAVAILABLE` et ne simule jamais de succès.
- **Autorité d'horodatage** (optionnelle) : `timestamping.issue`/`verify` ; si indisponible, l'e-signature conserve la signature en attente et le dossier n'est pas complet.

## Persistance et migrations

Le cœur n'importe jamais d'ORM ni de client SQL. `TrustAdapter` déclare un `Repository<T>` par collection (`identityVerifications`, `businessVerifications`, `screeningResults`, `identityProofings`, `credentials`, `presentations`, `signatureRequests`, `signatureEnvelopes`, `timestamps`, `personhoodChallenges`, `personhoodProofs`, `wallets`, `revocations`, `audits`) plus un exécuteur `transaction`. `validateTrustAdapter` nomme chaque opération manquante avant la première requête. `raiton trust generate` écrit des fragments de migration SQL multi-dialecte et des squelettes ORM (`prisma`, `drizzle`, `typeorm`, `kysely`, `sequelize`, `generic`) pour `postgres`, `mysql` et `sqlite`, en préservant les zones d'extension générées en mode patch. Les migrations en attente sont signalées par `doctor` et ne sont jamais appliquées automatiquement en production.

## Événements et erreurs

Les événements de cycle de vie sont schema-first (`defineEvent`) et horodatés en UTC : installation terminée, démarrage, vérification créée/décidée, entreprise créée/décidée, screening terminé/revu, preuve d'identité terminée, credential émise/présentée/vérifiée/révoquée, signature demandée/signée/terminée/refusée/annulée, horodatage émis, personhood émis, wallet créé, audit enregistré. Les événements ne contiennent jamais de secret ni de donnée d'identité brute ; `sanitizeSecrets` et `maskPii` sont exportés.

Les erreurs portent des codes stables `TRUST_*`, un message en français par défaut, un statut HTTP, des indications actionnables dans `details` et un `docsUrl`. Voir [docs/errors.fr.md](./docs/errors.fr.md).

## Sécurité et multi-tenant

- Une capacité désactivée échoue avec `TRUST_CAPABILITY_DISABLED` et ne monte ni route, ni commande, ni outil MCP, ni consommateur.
- En mode multi-tenant, un tenant absent échoue avec `TRUST_TENANT_REQUIRED` ; les lectures/écritures inter-tenant renvoient la même erreur introuvable qu'une ressource absente.
- Les PII sont masquées dans les événements/audits, les numéros de documents sont masqués (`****1234`), les données biométriques ne sont jamais journalisées et les dossiers de preuve n'exposent que des identifiants masqués, hashes et pistes d'audit.
- Les credentials refusent les entrées malformées, à schéma inconnu, expirées et révoquées avec des codes stables ; la divulgation sélective ne révèle que les attributs demandés.
- Les signatures sont refusées hors ordre et après échéance ; les certificats expirés/révoqués sont refusés ou dégradés selon `eSignature.certificatePolicy`.
- Un wallet refuse toute clé privée brute et ne stocke que des références.

## Documentation

- [docs/errors.md](./docs/errors.md) — catalogue d'erreurs (anglais)
- [docs/errors.fr.md](./docs/errors.fr.md) — catalogue d'erreurs (français)
- [llms.txt](./llms.txt) — résumé compact destiné aux agents
- [AGENTS.md](./AGENTS.md) — invariants et commandes

## Développement

```bash
bun install
bun run typecheck
bun test tests
```

Les tests sont déterministes : horloge fixe injectée, adaptateur en mémoire, aucun réseau, aucun secret réel.

## Principes

- ORM-agnostique, fail-closed et capacités activables.
- Un handler CQRS par action, réutilisé par toutes les surfaces.
- Vault et compliance sont des hooks optionnels, jamais des imports durs.
- Erreurs stables, documentation bilingue et aucune fuite de secret ou de PII.

## Licence

MIT
