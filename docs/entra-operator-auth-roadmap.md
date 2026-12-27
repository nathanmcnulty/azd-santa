# Entra sign-in for Santa operators

Keep the optional VM pilot on the existing local MFA path until a complete Entra
browser sign-in and local recovery are both verified. Continue evaluating the
application-owned OpenID Connect path from [PR #279](https://github.com/nathanmcnulty/azd-santa/pull/279)
for that VM. Evaluate platform Easy Auth only for a separately approved
Container Apps administrator surface. Both paths leave the Intune-only default
and device Monitor sync outside the operator sign-in decision.

| Host | Candidate | Deployment impact |
| --- | --- | --- |
| VM | Application-owned single-tenant OpenID Connect with the existing private HTTPS entrypoint. Use the maintained local MFA and recovery path until the candidate is qualified. | A future pilot needs the existing approved origin, an exact redirect URI, an assigned enterprise application, and a safely provisioned identity-provider credential if required by the selected client flow. Keep the backend listener private. |
| Container Apps | Evaluate Easy Auth on a separate administrator application. Keep device sync on its own ingress and authentication policy. | This requires an administrator app, identity-provider configuration, its own HTTPS origin and an approved route to the private backend. Assess the added infrastructure and operational cost during Container Apps qualification. |

Microsoft documents Easy Auth as built-in middleware for supported Azure
application hosts. The VM deployment uses its own reverse proxy and Django
application. The middleware described for App Service is part of App Service
itself. Container Apps injects verified principal headers at its own ingress.
[App Service authentication architecture](https://learn.microsoft.com/en-us/azure/app-service/overview-authentication-authorization#feature-architecture) · [Container Apps authentication](https://learn.microsoft.com/en-us/azure/container-apps/authentication#access-user-claims-in-application-code)

## Operator authority

- Bind the identity provider to the expected tenant, application audience and
  issuer. Require assignment to the enterprise application and a dedicated
  `Santa.Operator` app role. For the one-operator pilot, also match the approved
  Entra object ID. Use tenant ID and object ID as the persistent identity key.
  Keep authorization in the application, including for administrator URLs reached
  after a session is restored. [Container Apps Entra configuration](https://learn.microsoft.com/en-us/azure/container-apps/authentication-entra) · [Entra application access](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/what-is-access-management)
- Apply the approved Entra Conditional Access policy to the operator and this
  enterprise application. Verify the resulting MFA and session policy in an
  actual browser rehearsal. The existing local emergency path remains subject to
  [local MFA and recovery](operator-recovery.md). Assess available Entra licensing
  before making Conditional Access a deployment prerequisite. [Conditional Access grant controls](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant)
- Trust platform principal headers only on the administrator path that passed
  through the selected Easy Auth boundary. Keep direct origin and alternate
  ingress access closed. Any additional proxy must discard external identity
  headers and preserve the reviewed HTTPS origin and callback behavior. The VM
  path derives the operator from its validated OpenID Connect session.
- Preserve per-device sync bearer authority and the dedicated service API
  permissions. Browser authorization grants no sync credential, service token,
  Microsoft Graph role, or Azure resource role.

## Migration and recovery

1. Review the exact application, pilot assignment, expected Conditional Access
   outcome, callback and logout URLs, origin, credential custody and owner. Apply
   those changes only through a separately approved lab plan. The [current VM
   draft](https://github.com/nathanmcnulty/azd-santa/blob/8ad98f23105c1e5640fb2a2683d52dd6a3057a17/docs/operator-mfa.md#L88-L115)
   checks credential custody and container groups before starting or restarting
   the application. Verify that startup boundary on the selected host.
2. Stage the new administrator path with local recovery still available through the
   private operator route. Verify sign-in for the assigned operator and denial
   for missing assignment, missing role and wrong tenant. Verify Monitor sync
   on the one approved pilot device. Confirm that direct origin requests cannot
   reach the operator interface.
3. Verify application-session invalidation and provider logout together. For
   Container Apps, this includes the platform logout endpoint. Test re-entry
   after role removal and confirm the bounded session policy, since logout and
   assignment changes do not by themselves establish application-side expiry.
   [Container Apps sign-out](https://learn.microsoft.com/en-us/azure/container-apps/authentication#sign-out-of-a-session)
4. Rehearse loss of Entra access using the existing private local recovery
   controller. Roll back by restoring the prior administrator route and closing
   the candidate route. Recheck local MFA and unchanged device authentication
   before cleaning up the exact pilot app assignment and credentials.

The #279 rehearsal reached Entra sign-in but observed no callback. Its disposable
identity resources were cleaned up. The investigation records a design and a
qualification plan. The existing VM draft still needs complete browser and
recovery qualification. Container Apps Easy Auth would need its own reviewed
implementation and native qualification.
