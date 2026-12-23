import "reflect-metadata"
import {Arg, GqlContext, GqlCurrentUser, Mutation, Query, Resolver} from "raiton/graphql"
import {Authenticate} from "raiton/auth"
import {t} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import {Hookable} from "raiton/framework"
import {TrustRuntime} from "../kernel.ts"
import {requestContext} from "../controllers/trust.controller.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"

function trust() {
  return TrustRuntime.require()
}

function principalId(principal: AuthPrincipal | null): string {
  if (!principal) {
    throw new TrustError(TRUST_ERRORS.PERMISSION_DENIED, {reason: "unauthenticated"})
  }
  return principal.id
}

function ctxOf(context: any, principal: AuthPrincipal | null) {
  return requestContext(context?.req ?? context, principal)
}

/**
 * Optional GraphQL surface. Every field delegates to the same service and
 * guards as REST and MCP, without duplicating business rules or tenant filters.
 */
@Hookable()
@Resolver("TrustQuery")
@Authenticate("jwt")
export class TrustGraphQLResolver {
  @Query("trustHealth", {result: t.any()})
  health(@GqlCurrentUser() principal: AuthPrincipal | null) {
    principalId(principal)
    return trust().health()
  }

  @Query("identityVerification", {result: t.any()})
  identityVerification(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().kyc.get(id, ctxOf(context, principal))
  }

  @Query("identityVerifications", {result: t.array(t.any())})
  identityVerifications(@GqlCurrentUser() principal: AuthPrincipal | null, @GqlContext() context: any) {
    principalId(principal)
    return trust().kyc.list({}, ctxOf(context, principal))
  }

  @Query("businessVerification", {result: t.any()})
  businessVerification(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().kyb.get(id, ctxOf(context, principal))
  }

  @Query("screening", {result: t.any()})
  screening(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().aml.get(id, ctxOf(context, principal))
  }

  @Query("credential", {result: t.any()})
  credential(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().verifiableCredentials.get(id, ctxOf(context, principal))
  }

  @Query("presentation", {result: t.any()})
  presentation(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().verifiableCredentials.getPresentation(id, ctxOf(context, principal))
  }

  @Query("signatureRequest", {result: t.any()})
  signatureRequest(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().eSignature.getRequest(id, ctxOf(context, principal))
  }

  @Query("signatureDossier", {result: t.any()})
  signatureDossier(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("requestId", t.string()) requestId: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().eSignature.dossier(requestId, ctxOf(context, principal))
  }

  @Query("timestamp", {result: t.any()})
  timestamp(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().timestamping.get(id, ctxOf(context, principal))
  }

  @Query("personhoodProof", {result: t.any()})
  personhoodProof(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.optional(t.string())) id: string | undefined,
    @Arg("subjectHash", t.optional(t.string())) subjectHash: string | undefined,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().personhood.verifyProof({
      ...(id ? {proofId: id} : {}),
      ...(subjectHash ? {subjectHash} : {}),
    }, ctxOf(context, principal))
  }

  @Query("wallet", {result: t.any()})
  wallet(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().wallet.get(id, ctxOf(context, principal))
  }

  @Query("wallets", {result: t.array(t.any())})
  wallets(@GqlCurrentUser() principal: AuthPrincipal | null, @GqlContext() context: any) {
    principalId(principal)
    return trust().wallet.list({}, ctxOf(context, principal))
  }

  @Mutation("createIdentityVerification", {result: t.any()})
  createIdentityVerification(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("subjectId", t.string()) subjectId: string,
    @Arg("subject", t.any()) subject: any,
    @Arg("consent", t.optional(t.any())) consent: any,
    @Arg("documents", t.optional(t.array(t.any()))) documents: any[] | undefined,
    @Arg("assuranceLevel", t.optional(t.string())) assuranceLevel: any,
    @Arg("liveness", t.optional(t.any())) liveness: any,
    @GqlContext() context: any,
  ) {
    principalId(principal)
    return trust().kyc.createRequest({
      subjectId,
      subject,
      consent,
      documents,
      assuranceLevel,
      liveness,
    }, ctxOf(context, principal))
  }

  @Mutation("decideIdentityVerification", {result: t.any()})
  decideIdentityVerification(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("id", t.string()) id: string,
    @Arg("decision", t.string()) decision: any,
    @Arg("reason", t.optional(t.string())) reason?: string,
    @Arg("score", t.optional(t.number())) score?: number,
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().kyc.decide(id, {decision, reason, score}, ctxOf(context, principal))
  }

  @Mutation("screenSubject", {result: t.any()})
  screenSubject(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("subject", t.any()) subject: any,
    @Arg("lists", t.optional(t.array(t.string()))) lists?: string[],
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().aml.screen({subject, lists}, ctxOf(context, principal))
  }

  @Mutation("issueCredential", {result: t.any()})
  issueCredential(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("subjectId", t.string()) subjectId: string,
    @Arg("schema", t.string()) schema: string,
    @Arg("claims", t.any()) claims: any,
    @Arg("format", t.optional(t.string())) format?: any,
    @Arg("expiresInSeconds", t.optional(t.number())) expiresInSeconds?: number,
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().verifiableCredentials.issue({
      subjectId,
      schema,
      claims,
      format,
      expiresInSeconds,
    }, ctxOf(context, principal))
  }

  @Mutation("presentCredential", {result: t.any()})
  presentCredential(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("credentialId", t.string()) credentialId: string,
    @Arg("verifier", t.string()) verifier: string,
    @Arg("disclosedClaims", t.optional(t.array(t.string()))) disclosedClaims?: string[],
    @Arg("challenge", t.optional(t.string())) challenge?: string,
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().verifiableCredentials.present({
      credentialId,
      verifier,
      disclosedClaims,
      challenge,
    }, ctxOf(context, principal))
  }

  @Mutation("verifyPresentation", {result: t.any()})
  verifyPresentation(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("presentationId", t.string()) presentationId: string,
    @Arg("verifier", t.optional(t.string())) verifier?: string,
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().verifiableCredentials.verifyPresentation({presentationId, verifier}, ctxOf(context, principal))
  }

  @Mutation("revokeCredential", {result: t.any()})
  revokeCredential(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("credentialId", t.string()) credentialId: string,
    @Arg("reason", t.string()) reason: string,
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().verifiableCredentials.revoke(credentialId, {reason}, ctxOf(context, principal))
  }

  @Mutation("requestSignature", {result: t.any()})
  requestSignature(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("document", t.any()) document: any,
    @Arg("signers", t.array(t.any())) signers: any[],
    @Arg("level", t.optional(t.string())) level?: any,
    @Arg("ordered", t.optional(t.boolean())) ordered?: boolean,
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().eSignature.createRequest({document, signers, level, ordered}, ctxOf(context, principal))
  }

  @Mutation("signSignatureRequest", {result: t.any()})
  signSignatureRequest(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("requestId", t.string()) requestId: string,
    @Arg("signerId", t.optional(t.string())) signerId?: string,
    @Arg("certificate", t.optional(t.any())) certificate?: any,
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().eSignature.sign(requestId, {signerId, certificate}, ctxOf(context, principal))
  }

  @Mutation("createWallet", {result: t.any()})
  createWallet(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("ownerId", t.string()) ownerId: string,
    @Arg("label", t.optional(t.string())) label?: string,
    @GqlContext() context?: any,
  ) {
    principalId(principal)
    return trust().wallet.create({ownerId, label}, ctxOf(context, principal))
  }
}
