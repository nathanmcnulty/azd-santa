# Entra sign-in for Santa operators

Local MFA remains the VM default. [PR #279](https://github.com/nathanmcnulty/azd-santa/pull/279)
added opt-in [Entra sign-in on a fresh, separate private VM](../experiments/vm/README.md#optional-entra-sign-in-on-a-fresh-vm).
In-place conversion is unsupported. The Intune-only default and one-device
Monitor sync remain unchanged.

[PR #375](https://github.com/nathanmcnulty/azd-santa/pull/375) added a separately
authorized [restricted one-Mac HTTPS window](https-edge.md#restricted-one-mac-application-window).
It changes no authentication settings. Verify browser sign-in and device sync
separately.

| Host | Operator sign-in | Deployment impact |
| --- | --- | --- |
| VM | Application-owned single-tenant OpenID Connect. | Follow [Entra onboarding](operator-mfa.md#entra-operator-onboarding) for the exact HTTPS callback, client secret and operator assignment. Keep the backend listener private. |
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
  actual browser rehearsal. If configured, the emergency path still requires
  [local MFA](operator-recovery.md). Assess available Entra licensing
  before making Conditional Access a deployment prerequisite. [Conditional Access grant controls](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant)
- Trust platform principal headers only on the administrator path that passed
  through the selected Easy Auth boundary. Keep direct origin and alternate
  ingress access closed. Any additional proxy must discard external identity
  headers and preserve the reviewed HTTPS origin and callback behavior. The VM
  path derives the operator from its validated OpenID Connect session.
- Preserve per-device sync bearer authority and the dedicated service API
  permissions. Browser authorization grants no sync credential, service token,
  Microsoft Graph role, or Azure resource role.

## Recovery and qualification

Decide **before the first Entra sign-in**. The first successful login creates
a human account and closes local bootstrap.

- If recovery is needed, [bootstrap the local operator](operator-recovery.md),
  enroll in MFA, verify sign-in at `/accounts/login/?recovery=1` and sign out.
- Skip local setup only for a disposable Entra-only lab you can discard if
  Entra access is lost. The recovery URL cannot create an operator.

The #279 rehearsal reached Entra sign-in without observing a callback. The live
callback and local recovery in Entra mode remain unqualified. Follow the
[browser rehearsal checklist](operator-mfa.md#evidence-for-an-optional-entra-browser-rehearsal)
under separate approval. Verify credential custody at startup and restart,
direct-origin isolation, denial after role removal and recovery where configured.

For rollback, close access and discard the lab or return to a separate,
previously qualified local-MFA runtime. Recheck local MFA and device sync
before reopening access.

Container Apps Easy Auth still requires separate approval, implementation and
qualification, including [platform sign-out](https://learn.microsoft.com/en-us/azure/container-apps/authentication#sign-out-of-a-session),
session expiry and denial after role removal.
