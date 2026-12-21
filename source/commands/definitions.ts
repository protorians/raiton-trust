import {RaitonCommand} from "raiton/core"
import type {Command} from "commander"
import {TrustCliService, type CliResult} from "../cli/service.ts"

function emit(result: CliResult, options: Record<string, any> = {}): void {
  if (result.data !== undefined) {
    if (options.json || options.ci) {
      const payload = Array.isArray(result.data)
        ? {code: result.code, data: result.data}
        : {code: result.code, ...((result.data && typeof result.data === "object") ? result.data as object : {result: result.data})}
      process.stdout.write(JSON.stringify(payload) + "\n")
    } else if (result.message) {
      process.stdout.write(`${result.message}\n`)
    } else if (typeof result.data === "string") {
      process.stdout.write(`${result.data}\n`)
    } else {
      process.stdout.write(JSON.stringify(result.data, null, 2) + "\n")
    }
  } else if (result.message) {
    if (options.json || options.ci) process.stdout.write(JSON.stringify({code: result.code, message: result.message}) + "\n")
    else process.stdout.write(`${result.message}\n`)
  }
  process.exitCode = result.code
}

export abstract class TrustDomainCommand extends RaitonCommand {
  protected readonly service: TrustCliService

  constructor(cli: Command, workdir: string, appdir = "") {
    super(cli, workdir, appdir)
    this.service = new TrustCliService(workdir)
  }

  protected get trustParent(): Command {
    if (this.cli.name() === "trust") return this.cli
    const existing = this.cli.commands.find(command => command.name() === "trust")
    if (existing) return existing
    return this.cli
      .command("trust")
      .description("Confiance numérique : KYC/KYB, AML, credentials vérifiables, e-signature, horodatage (@raiton/trust)")
  }

  protected define(parent: Command, name: string, description: string, configure: (command: Command) => void): Command {
    const existing = parent.commands.find(command => command.name() === name)
    if (existing) {
      if ((existing as any).__raitonTrustCommand) return existing
      const index = parent.commands.indexOf(existing)
      if (index >= 0) (parent.commands as Command[]).splice(index, 1)
    }
    const command = parent.command(name).description(description)
    ;(command as any).__raitonTrustCommand = true
    configure(command)
    return command
  }

  protected options(command: any): Record<string, any> {
    if (command && typeof command.opts === "function") return command.opts()
    return command && typeof command === "object" ? command : {}
  }

  protected async done(result: CliResult | Promise<CliResult>, options: Record<string, any> = {}): Promise<void> {
    emit(await result, options)
  }
}

export class InitCommand extends TrustDomainCommand {
  readonly name = "init"
  readonly description = "Configure @raiton/trust dans une application Raiton"
  readonly version = "0.1.0-beta.1"

  register(): void {
    const trust = this.trustParent
    this.define(trust, this.name, this.description, command => {
      command
        .option("--yes", "Mode non interactif")
        .option("--capabilities <liste>", "Capacités séparées par des virgules (foundation, kyc, kyb, aml, identity-proofing, verifiable-credentials, e-signature, timestamping, proof-of-personhood, wallet)")
        .option("--adapter <nom>", "Adaptateur (memory)")
        .option("--orm <orm>", "prisma, drizzle, typeorm, kysely, sequelize, generic")
        .option("--dialect <dialect>", "postgres, mysql, sqlite")
        .option("--directory <directory>", "Répertoire de persistance")
        .option("--multi-tenant", "Active le mode multi-tenant")
        .option("--with-persistence", "Génère les artefacts de persistance")
        .option("--dry-run", "Aucune écriture")
        .option("--force", "Remplace la configuration existante")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.init(this.options(cmd)), this.options(cmd)))
    })
  }
}

export class VerifyCommand extends TrustDomainCommand {
  readonly name = "verify"
  readonly description = "Lancer ou vérifier une demande d'identité, une credential ou un horodatage"
  readonly version = "0.1.0-beta.1"

  register(): void {
    const trust = this.trustParent
    this.define(trust, this.name, this.description, command => {
      command
        .option("--subject-id <id>", "Identifiant du sujet à vérifier")
        .option("--subject <id|json>", "Sujet ou identifiant de sujet")
        .option("--name <nom>", "Nom du sujet")
        .option("--email <email>", "Email du sujet")
        .option("--consent", "Consentement explicite accordé")
        .option("--assurance-level <niveau>", "low, substantial, high")
        .option("--documents <json|fichier>", "Documents d'identité")
        .option("--document <json|fichier>", "Document d'identité unique")
        .option("--liveness <json>", "Preuve de liveness")
        .option("--id <id>", "Identifiant de vérification KYC")
        .option("--decision <decision>", "approve, reject, review")
        .option("--reason <motif>", "Motif de décision")
        .option("--score <score>", "Score de vérification")
        .option("--evidence", "Inclure le dossier de preuve")
        .option("--credential <id>", "Credential à vérifier")
        .option("--presentation <id>", "Présentation à vérifier")
        .option("--token <jeton>", "Jeton de présentation")
        .option("--verifier <id>", "Vérificateur attendu")
        .option("--actor-id <acteur>", "Acteur")
        .option("--tenant-id <tenant>", "Tenant")
        .option("--correlation-id <id>", "Corrélation")
        .option("--dry-run", "Simulation sans écriture")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.verify(this.options(cmd)), this.options(cmd)))
    })
  }
}

export class IssueCommand extends TrustDomainCommand {
  readonly name = "issue"
  readonly description = "Émettre une verifiable credential ou une demande de signature"
  readonly version = "0.1.0-beta.1"

  register(): void {
    const trust = this.trustParent
    this.define(trust, this.name, this.description, command => {
      command
        .option("--kind <kind>", "credential, signature", "credential")
        .option("--subject-id <id>", "Identifiant du sujet")
        .option("--subject <id>", "Identifiant du sujet")
        .option("--schema <schema>", "Schéma de credential", "VerificationCredential")
        .option("--claims <json|fichier>", "Attributs de la credential")
        .option("--format <format>", "w3c-vc, sd-jwt, mdl")
        .option("--issuer <issuer>", "Émetteur")
        .option("--expires-at <iso>", "Date d'expiration")
        .option("--expires-in-seconds <secondes>", "Durée de validité")
        .option("--document <fichier|hash|json>", "Document à signer")
        .option("--document-name <nom>", "Nom du document")
        .option("--hash <sha256>", "Hash du document")
        .option("--signers <json|liste>", "Signataires")
        .option("--signer <nom>", "Signataire unique")
        .option("--level <niveau>", "simple, advanced, qualified")
        .option("--ordered <booleen>", "Signature ordonnée")
        .option("--deadline-at <iso>", "Date limite de signature")
        .option("--deadline-seconds <secondes>", "Délai de signature")
        .option("--notifications <liste>", "Canaux de notification")
        .option("--actor-id <acteur>", "Acteur")
        .option("--tenant-id <tenant>", "Tenant")
        .option("--correlation-id <id>", "Corrélation")
        .option("--dry-run", "Simulation sans écriture")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.issue(this.options(cmd)), this.options(cmd)))
    })
  }
}

export class WalletCommand extends TrustDomainCommand {
  readonly name = "wallet"
  readonly description = "Gérer les wallets et les présentations"
  readonly version = "0.1.0-beta.1"

  register(): void {
    const trust = this.trustParent
    this.define(trust, this.name, this.description, command => {
      command
        .option("--action <action>", "create, get, list, add, present, verify, revoke-credential, revoke")
        .option("--wallet <id>", "Identifiant du wallet")
        .option("--owner <id>", "Propriétaire du wallet")
        .option("--label <label>", "Libellé")
        .option("--key-references <json>", "Références de clés (jamais de clé privée)")
        .option("--credential <id>", "Credential")
        .option("--verifier <id>", "Vérificateur")
        .option("--disclosed-claims <liste>", "Attributs divulgués")
        .option("--challenge <challenge>", "Challenge")
        .option("--presentation <id>", "Présentation")
        .option("--token <jeton>", "Jeton de présentation")
        .option("--reason <motif>", "Motif de révocation")
        .option("--revoke-credentials <booleen>", "Révoquer aussi les credentials")
        .option("--confirm", "Confirme une opération destructive")
        .option("--yes", "Confirme une opération destructive")
        .option("--actor-id <acteur>", "Acteur")
        .option("--tenant-id <tenant>", "Tenant")
        .option("--correlation-id <id>", "Corrélation")
        .option("--dry-run", "Simulation sans écriture")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.wallet(this.options(cmd)), this.options(cmd)))
    })
  }
}

export class DoctorCommand extends TrustDomainCommand {
  readonly name = "doctor"
  readonly description = "Diagnostique les fournisseurs, certificats, secrets et migrations"
  readonly version = "0.1.0-beta.1"

  register(): void {
    const trust = this.trustParent
    this.define(trust, this.name, this.description, command => {
      command
        .option("--orm <orm>", "ORM attendu dans le manifeste")
        .option("--dialect <dialect>", "Dialecte attendu")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.doctor(this.options(cmd)), this.options(cmd)))
    })
  }
}

export class CapabilitiesCommand extends TrustDomainCommand {
  readonly name = "capabilities"
  readonly description = "Liste les capacités et leur état d'activation"
  readonly version = "0.1.0-beta.1"

  register(): void {
    const trust = this.trustParent
    this.define(trust, this.name, this.description, command => {
      command
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.capabilities(this.options(cmd)), this.options(cmd)))
    })
  }
}

export class GenerateCommand extends TrustDomainCommand {
  readonly name = "generate"
  readonly description = "Génère les artefacts de persistance ORM-agnostiques"
  readonly version = "0.1.0-beta.1"

  register(): void {
    const trust = this.trustParent
    this.define(trust, this.name, this.description, command => {
      command
        .option("--orm <orm>", "prisma, drizzle, typeorm, kysely, sequelize, generic")
        .option("--dialect <dialect>", "postgres, mysql, sqlite")
        .option("--entity <nom>", "Entité(s) à générer")
        .option("--artifact <nom>", "Artefact(s) à générer")
        .option("--patch", "Met à jour les fichiers générés en préservant la zone d'extension")
        .option("--dry-run", "Aucune écriture")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.generate(this.options(cmd)), this.options(cmd)))
    })
  }
}

const DOMAIN_COMMANDS = [InitCommand, VerifyCommand, IssueCommand, WalletCommand, DoctorCommand, CapabilitiesCommand, GenerateCommand]

export default class TrustCommand extends TrustDomainCommand {
  readonly name = "trust"
  readonly description = "Confiance numérique (@raiton/trust)"
  readonly version = "0.1.0-beta.1"

  register(): void {
    const trust = this.trustParent
    for (const CommandClass of DOMAIN_COMMANDS) {
      const command = new CommandClass(trust, this.workdir, this.appdir)
      command.register()
    }
  }
}

export {TrustCommand}
