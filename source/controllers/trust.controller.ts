import {Authenticate, CurrentUser, Public, Scopes} from "raiton/auth"
import {Body, Controllable, Get, HealthCheck, Hookable, Param, Post, Req} from "raiton/framework"
import {Input, Output} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import {TrustRuntime} from "../kernel.ts"
import {trustHealth} from "../plugin.ts"
import {isTrustError, TRUST_ERRORS, TrustError} from "../errors.ts"
import type {TrustOperationContext} from "../types.ts"
import {
  AddWalletCredentialBody,
  CancelSignatureBody,
  CreateBusinessBody,
  CreateIdentityBody,
  CreateWalletBody,
  DecideBusinessBody,
  DecideIdentityBody,
  DeclineSignatureBody,
  IssueCredentialBody,
  ListQuery,
  PersonhoodChallengeBody,
  PersonhoodProofBody,
  PresentCredentialBody,
  RequestSignatureBody,
  RevokeCredentialBody,
  RevokeWalletBody,
  ReviewScreeningBody,
  ScreenSubjectBody,
  SetRepresentationBody,
  SignSignatureBody,
  SubmitIdentityDocumentsBody,
  TimestampIssueBody,
  TimestampVerifyBody,
  UpdateBeneficialOwnersBody,
  VerifyCredentialBody,
  VerifyIdentityProofingBody,
  VerifyPersonhoodBody,
  VerifyPresentationBody,
  VerifyRegistryBody,
  View,
  WalletPresentBody,
  WalletRevokeBody,
  WalletVerifyBody,
} from "../http/contracts.ts"

function trust() {
  return TrustRuntime.require()
}

export async function run<T>(work: () => Promise<T> | T): Promise<T | Record<string, unknown>> {
  try {
    return await work()
  } catch (error) {
    if (isTrustError(error)) {
      return {
        error: true,
        code: error.code,
        status: error.status,
        statusCode: error.status,
        message: error.message,
        ...(error.details ? {details: error.details} : {}),
        docsUrl: error.docsUrl,
      }
    }
    throw error
  }
}

function header(req: any, name: string): string | undefined {
  const headers = req?.headers
  if (!headers) return undefined
  if (typeof headers.get === "function") return headers.get(name) ?? undefined
  return headers[name] ?? headers[name.toLowerCase()] ?? undefined
}

export function requestContext(req: any, principal: AuthPrincipal | null = null): TrustOperationContext {
  const tenantHeader = header(req, "x-tenant-id") ?? header(req, "x-organization-id")
  const principalTenant = (principal?.attributes as any)?.tenantId ?? (principal?.attributes as any)?.organizationId ?? null
  return {
    actorId: principal?.id ?? null,
    tenantId: tenantHeader ?? principalTenant ?? null,
    correlationId: req?.state?.requestId ?? header(req, "x-correlation-id") ?? req?.correlationId ?? null,
    requestId: req?.state?.requestId ?? null,
    ip: req?.ip ?? header(req, "x-forwarded-for") ?? null,
  }
}

export function unauthorized(): never {
  throw Object.assign(
    new TrustError(TRUST_ERRORS.PERMISSION_DENIED, {reason: "unauthenticated"}),
    {status: 401},
  )
}

function principalOrFail(principal: AuthPrincipal | null): AuthPrincipal {
  if (!principal) unauthorized()
  return principal!
}

@Hookable()
@Controllable("/trust")
export class TrustController {
  @Get("/health")
  @Public()
  @HealthCheck({summary: "Santé de @raiton/trust"})
  @Output(View)
  health() {
    return run(() => trustHealth())
  }

  @Get("/capabilities")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  capabilities(@CurrentUser() principal: AuthPrincipal | null) {
    principalOrFail(principal)
    return run(() => Promise.resolve(
      trust().config.capabilities.map(id => ({id, enabled: true})),
    ))
  }

  // --- KYC -----------------------------------------------------------------

  @Post("/identity-verifications")
  @Authenticate("jwt")
  @Scopes("trust:write")
  @Input(CreateIdentityBody)
  @Output(View)
  createIdentity(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().kyc.createRequest(body, requestContext(req, principal)))
  }

  @Get("/identity-verifications")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Input({query: ListQuery})
  @Output(View)
  listIdentities(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().kyc.list({
      ...(q.subjectId ? {subjectId: q.subjectId} : {}),
      ...(q.status ? {status: q.status} : {}),
    } as any, requestContext(req, principal)))
  }

  @Get("/identity-verifications/:id")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  getIdentity(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().kyc.get(id, requestContext(req, principal)))
  }

  @Post("/identity-verifications/:id/documents")
  @Authenticate("jwt")
  @Scopes("trust:write")
  @Input(SubmitIdentityDocumentsBody)
  @Output(View)
  submitIdentityDocuments(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().kyc.submitDocuments(id, body, requestContext(req, principal)))
  }

  @Post("/identity-verifications/:id/decide")
  @Authenticate("jwt")
  @Scopes("trust:decide")
  @Input(DecideIdentityBody)
  @Output(View)
  decideIdentity(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().kyc.decide(id, body, requestContext(req, principal)))
  }

  @Get("/identity-verifications/:id/evidence")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  identityEvidence(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().kyc.evidence(id, requestContext(req, principal)))
  }

  // --- KYB -----------------------------------------------------------------

  @Post("/business-verifications")
  @Authenticate("jwt")
  @Scopes("trust:write")
  @Input(CreateBusinessBody)
  @Output(View)
  createBusiness(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().kyb.createRequest(body, requestContext(req, principal)))
  }

  @Get("/business-verifications")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listBusinesses(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().kyb.list({
      ...(q.status ? {status: q.status} : {}),
      ...(q.country ? {country: q.country} : {}),
    } as any, requestContext(req, principal)))
  }

  @Get("/business-verifications/:id")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  getBusiness(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().kyb.get(id, requestContext(req, principal)))
  }

  @Post("/business-verifications/:id/registry")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Input(VerifyRegistryBody)
  @Output(View)
  verifyBusinessRegistry(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().kyb.verifyRegistry(id, body, requestContext(req, principal)))
  }

  @Post("/business-verifications/:id/owners")
  @Authenticate("jwt")
  @Scopes("trust:write")
  @Input(UpdateBeneficialOwnersBody)
  @Output(View)
  updateBeneficialOwners(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().kyb.setBeneficialOwners(id, body.owners, requestContext(req, principal)))
  }

  @Post("/business-verifications/:id/representation")
  @Authenticate("jwt")
  @Scopes("trust:write")
  @Input(SetRepresentationBody)
  @Output(View)
  setBusinessRepresentation(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().kyb.setRepresentation(id, body, requestContext(req, principal)))
  }

  @Post("/business-verifications/:id/decide")
  @Authenticate("jwt")
  @Scopes("trust:decide")
  @Input(DecideBusinessBody)
  @Output(View)
  decideBusiness(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().kyb.decide(id, body, requestContext(req, principal)))
  }

  // --- AML -----------------------------------------------------------------

  @Post("/screenings")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Input(ScreenSubjectBody)
  @Output(View)
  screenSubject(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().aml.screen(body, requestContext(req, principal)))
  }

  @Get("/screenings")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listScreenings(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().aml.list({
      ...(q.status ? {status: q.status} : {}),
      ...(q.subjectId ? {subjectId: q.subjectId} : {}),
    } as any, requestContext(req, principal)))
  }

  @Get("/screenings/:id")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  getScreening(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().aml.get(id, requestContext(req, principal)))
  }

  @Post("/screenings/:id/review")
  @Authenticate("jwt")
  @Scopes("trust:decide")
  @Input(ReviewScreeningBody)
  @Output(View)
  reviewScreening(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().aml.review(id, body, requestContext(req, principal)))
  }

  // --- Identity proofing ---------------------------------------------------

  @Post("/identity-proofings")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Input(VerifyIdentityProofingBody)
  @Output(View)
  verifyIdentityProofing(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().identityProofing.verify(body, requestContext(req, principal)))
  }

  @Get("/identity-proofings")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listIdentityProofings(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().identityProofing.list({
      ...(q.subjectId ? {subjectId: q.subjectId} : {}),
      ...(q.status ? {status: q.status} : {}),
    } as any, requestContext(req, principal)))
  }

  // --- Verifiable credentials ----------------------------------------------

  @Post("/credentials")
  @Authenticate("jwt")
  @Scopes("trust:issue")
  @Input(IssueCredentialBody)
  @Output(View)
  issueCredential(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().verifiableCredentials.issue(body, requestContext(req, principal)))
  }

  @Get("/credentials")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listCredentials(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().verifiableCredentials.list({
      ...(q.subjectId ? {subjectId: q.subjectId} : {}),
      ...(q.schema ? {schema: q.schema} : {}),
      ...(q.status ? {status: q.status} : {}),
    } as any, requestContext(req, principal)))
  }

  @Get("/credentials/:id")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  getCredential(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().verifiableCredentials.get(id, requestContext(req, principal)))
  }

  @Post("/credentials/:id/verify")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Input(VerifyCredentialBody)
  @Output(View)
  verifyCredential(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().verifiableCredentials.verifyCredential(body?.credentialId ?? id, requestContext(req, principal)))
  }

  @Post("/credentials/:id/revoke")
  @Authenticate("jwt")
  @Scopes("trust:revoke")
  @Input(RevokeCredentialBody)
  @Output(View)
  revokeCredential(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().verifiableCredentials.revoke(id, body, requestContext(req, principal)))
  }

  @Post("/credentials/:id/present")
  @Authenticate("jwt")
  @Scopes("trust:present")
  @Input(PresentCredentialBody)
  @Output(View)
  presentCredential(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().verifiableCredentials.present({...body, credentialId: body?.credentialId ?? id}, requestContext(req, principal)))
  }

  @Get("/presentations")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listPresentations(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().verifiableCredentials.listPresentations({
      ...(q.credentialId ? {credentialId: q.credentialId} : {}),
      ...(q.verifier ? {verifier: q.verifier} : {}),
    }, requestContext(req, principal)))
  }

  @Get("/presentations/:id")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  getPresentation(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().verifiableCredentials.getPresentation(id, requestContext(req, principal)))
  }

  @Post("/presentations/:id/verify")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Input(VerifyPresentationBody)
  @Output(View)
  verifyPresentation(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().verifiableCredentials.verifyPresentation({
      ...(body ?? {}),
      presentationId: body?.presentationId ?? id,
    }, requestContext(req, principal)))
  }

  // --- E-signature ---------------------------------------------------------

  @Post("/signature-requests")
  @Authenticate("jwt")
  @Scopes("trust:issue")
  @Input(RequestSignatureBody)
  @Output(View)
  requestSignature(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().eSignature.createRequest(body, requestContext(req, principal)))
  }

  @Get("/signature-requests")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listSignatureRequests(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().eSignature.listRequests({
      ...(q.status ? {status: q.status} : {}),
      ...(q.level ? {level: q.level} : {}),
    } as any, requestContext(req, principal)))
  }

  @Get("/signature-requests/:id")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  getSignatureRequest(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().eSignature.getRequest(id, requestContext(req, principal)))
  }

  @Post("/signature-requests/:id/sign")
  @Authenticate("jwt")
  @Scopes("trust:sign")
  @Input(SignSignatureBody)
  @Output(View)
  signSignature(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().eSignature.sign(id, body, requestContext(req, principal)))
  }

  @Post("/signature-requests/:id/complete")
  @Authenticate("jwt")
  @Scopes("trust:sign")
  @Output(View)
  completeSignature(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().eSignature.complete(id, requestContext(req, principal)))
  }

  @Post("/signature-requests/:id/decline")
  @Authenticate("jwt")
  @Scopes("trust:sign")
  @Input(DeclineSignatureBody)
  @Output(View)
  declineSignature(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().eSignature.decline(id, body, requestContext(req, principal)))
  }

  @Post("/signature-requests/:id/cancel")
  @Authenticate("jwt")
  @Scopes("trust:sign")
  @Input(CancelSignatureBody)
  @Output(View)
  cancelSignature(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().eSignature.cancel(id, body, requestContext(req, principal)))
  }

  @Post("/signature-requests/:id/verify")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Output(View)
  verifySignature(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().eSignature.verifyRequest(id, requestContext(req, principal)))
  }

  @Get("/signature-requests/:id/dossier")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  signatureDossier(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().eSignature.dossier(id, requestContext(req, principal)))
  }

  // --- Timestamping --------------------------------------------------------

  @Post("/timestamps")
  @Authenticate("jwt")
  @Scopes("trust:issue")
  @Input(TimestampIssueBody)
  @Output(View)
  issueTimestamp(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().timestamping.issue(body, requestContext(req, principal)))
  }

  @Get("/timestamps")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listTimestamps(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().timestamping.list(q.hash ? {hash: q.hash} : {}, requestContext(req, principal)))
  }

  @Get("/timestamps/:id")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  getTimestamp(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().timestamping.get(id, requestContext(req, principal)))
  }

  @Post("/timestamps/verify")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Input(TimestampVerifyBody)
  @Output(View)
  verifyTimestamp(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().timestamping.verify(body, requestContext(req, principal)))
  }

  @Get("/timestamps/existence")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  proofOfExistence(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().timestamping.proofOfExistence(req?.query?.hash, requestContext(req, principal)))
  }

  // --- Proof of personhood -------------------------------------------------

  @Post("/personhood/challenges")
  @Authenticate("jwt")
  @Scopes("trust:write")
  @Input(PersonhoodChallengeBody)
  @Output(View)
  createPersonhoodChallenge(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().personhood.createChallenge(body ?? {}, requestContext(req, principal)))
  }

  @Post("/personhood/proofs")
  @Authenticate("jwt")
  @Scopes("trust:issue")
  @Input(PersonhoodProofBody)
  @Output(View)
  issuePersonhoodProof(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().personhood.issueProof(body, requestContext(req, principal)))
  }

  @Post("/personhood/verify")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Input(VerifyPersonhoodBody)
  @Output(View)
  verifyPersonhoodProof(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().personhood.verifyProof(body, requestContext(req, principal)))
  }

  @Get("/personhood/proofs")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listPersonhoodProofs(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().personhood.listProofs(q.status ? {status: q.status} : {}, requestContext(req, principal)))
  }

  // --- Wallet --------------------------------------------------------------

  @Post("/wallets")
  @Authenticate("jwt")
  @Scopes("trust:write")
  @Input(CreateWalletBody)
  @Output(View)
  createWallet(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().wallet.create(body, requestContext(req, principal)))
  }

  @Get("/wallets")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  listWallets(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    principalOrFail(principal)
    const q = req?.query ?? {}
    return run(() => trust().wallet.list({
      ...(q.ownerId ? {ownerId: q.ownerId} : {}),
      ...(q.status ? {status: q.status} : {}),
    } as any, requestContext(req, principal)))
  }

  @Get("/wallets/:id")
  @Authenticate("jwt")
  @Scopes("trust:read")
  @Output(View)
  getWallet(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    principalOrFail(principal)
    return run(() => trust().wallet.get(id, requestContext(req, principal)))
  }

  @Post("/wallets/:id/credentials")
  @Authenticate("jwt")
  @Scopes("trust:write")
  @Input(AddWalletCredentialBody)
  @Output(View)
  addWalletCredential(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().wallet.addCredential(id, body, requestContext(req, principal)))
  }

  @Post("/wallets/:id/present")
  @Authenticate("jwt")
  @Scopes("trust:present")
  @Input(WalletPresentBody)
  @Output(View)
  presentFromWallet(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().wallet.present(id, body, requestContext(req, principal)))
  }

  @Post("/wallets/:id/verify")
  @Authenticate("jwt")
  @Scopes("trust:verify")
  @Input(WalletVerifyBody)
  @Output(View)
  verifyWalletPresentation(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().wallet.verifyPresentation(id, body, requestContext(req, principal)))
  }

  @Post("/wallets/:id/credentials/:credentialId/revoke")
  @Authenticate("jwt")
  @Scopes("trust:revoke")
  @Input(WalletRevokeBody)
  @Output(View)
  revokeWalletCredential(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Param("credentialId") credentialId: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().wallet.revokeCredential(id, credentialId, body.reason, requestContext(req, principal)))
  }

  @Post("/wallets/:id/revoke")
  @Authenticate("jwt")
  @Scopes("trust:revoke")
  @Input(RevokeWalletBody)
  @Output(View)
  revokeWallet(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    principalOrFail(principal)
    return run(() => trust().wallet.revoke(id, body, requestContext(req, principal)))
  }
}
