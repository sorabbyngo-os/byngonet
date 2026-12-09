# Byngonet Remote Resource Access and Control

## Purpose

This document defines how a user or authorized application requests an
operation on a resource exposed by another Sorabbyngo OS device.

Byngonet provides device-to-device communication and coordinates authorized
remote resource requests. It does not provide unrestricted control of another
device, its operating system, kernel, or hardware.

The receiving device retains authority over its own resources and enforces
its local security and authorization policies.

## Architectural Principles

Remote operations follow these principles:

- Users and authorized applications may initiate supported operations.
- Chameha is an optional user-facing AI interface, not a mandatory gateway.
- AION governs AI-initiated operations where applicable.
- Local capability checks apply on the requesting device.
- Byngonet establishes authenticated communication and transports defined
  requests and responses.
- Discovery, identity, pairing, authentication, and authorization are
  distinct security functions.
- Pairing does not grant unrestricted resource access.
- The receiving resource-owning service makes the final authorization
  decision for its resources.
- Only explicitly exposed and supported operations may be requested.
- The receiving device must not rely solely on the requesting device's
  claims or decisions.

## Requesting Device

A remote operation begins with a user or authorized local application.

The requesting component submits a defined operation through the supported
local Byngonet interface.

Before the request is sent:

- Byngonet local IPC/API authorization checks whether the requesting
  component may initiate the operation.
- Local authorization does not grant access to resources on the receiving
  device.
- The requested operation and resource scope are constrained.
- Applicable user consent and local policy requirements are evaluated.
- AI-initiated operations are subject to AION governance.
- The operation must use a supported Byngonet API rather than unrestricted
  transport access.

Chameha may provide a conversational interface for a user request. It does
not independently grant remote resource permissions or bypass local policy.

AION governs AI runtime operations and policy decisions. Its approval does
not replace authorization by the receiving device.

Ordinary user- or application-initiated operations do not require an AI
runtime merely because they use Byngonet.

## Remote Request Flow

The following diagram describes the intended logical flow. It does not
represent an implementation-complete sequence or mandate that every request
passes through an AI component.

```mermaid
flowchart TD
    A["User or Authorized Application"] --> B["Optional Chameha Interface"]
    A --> C["Byngonet Local IPC / API Authorization"]
    B --> D["AION Governance for AI-Initiated Operations"]
    D --> C
    C --> E["Byngonet Local API"]
    E --> F["Identity and Authenticated Session"]
    F --> G["Remote Byngonet Service"]
    G --> H["Request Validation"]
    H --> I["Receiving Resource-Owning Service"]
    I --> J["Local Authorization and Enforcement"]
    J --> K["Supported System Interface or HAL"]
    K --> L["Authorized Resource Operation"]
    L --> M["Result or Error"]
    M --> G
    G --> F
    F --> E
    E --> N["Requesting Application or User"]
```


The optional AI path applies only where the operation originates from an AI
assistant or requires AION governance under applicable policy.

## Identity, Pairing, and Communication

Before remote operations can be performed, the devices must establish the
appropriate identity and communication relationship.

The lifecycle includes:
1. Discovering a potentially reachable device when discovery is explicitly
   enabled.
2. Verifying the device's cryptographic identity.
3. Completing the required pairing or device-relationship process.
4. Establishing an authenticated communication session.
5. Submitting a bounded request over the supported remote protocol.
Discovery results are untrusted input. Discovery alone does not establish
identity, pairing, trust, or resource authorization.

Device identity must remain independent of IP address, MAC address,
hostname, and display name.

Communication sessions must enforce appropriate authentication,
confidentiality, integrity, replay protection, and resource limits.

## Receiving Device Authorization

The receiving device is the final authority over its own resources.

When a request arrives:
- The receiving Byngonet service validates the request structure and
  authenticated session.
- The request is checked for supported operation types and resource scope.
- The receiving resource-owning service evaluates its local access policy.
- Applicable user consent, permissions, and system restrictions are enforced.
- The operation is rejected if authorization or validation fails.
- Only an explicitly authorized operation is passed to the appropriate
  system service or hardware interface.

Authorization must be evaluated by the service that owns the resource.
The resource-owning authority decides whether requested permission may be
granted. Where a capability credential is required, `byngonet-security`
handles its cryptographic issuance, validation and revocation within that
authorized scope; it does not independently approve access.

`byngonet-core` coordinates remote resource operations but cannot grant
resource permissions.

A remote capability claim, pairing relationship, AION decision, or
administrator status on the requesting device must not independently grant
access.

Revocation, expiration, user permissions, and changes in local policy must
be respected.

## Resource and Hardware Boundaries

Byngonet coordinates requests for explicitly exposed resources. It does not
directly expose arbitrary remote hardware or kernel interfaces.

The receiving service determines which operations are available and how
they are executed.

Where hardware abstraction is required, the receiving device may use HAL
or another supported local system interface. HAL exposes supported local
hardware operations under the receiving device's own policy and access
controls. Byngonet does not directly control arbitrary remote hardware.

Examples of possible resource operations include:
- Reading an explicitly shared device status.
- Accessing an authorized sensor reading.
- Requesting a supported device service operation.
- Transferring an authorized file or data object.
- Coordinating an approved synchronization operation.
These examples describe possible operation categories, not features
confirmed as implemented.

Remote resource coordination must not create fake kernel devices or
unrestricted remote device nodes.

## Response and Delivery Handling

The receiving service returns a defined result or error through the
authenticated communication session.

The response lifecycle must distinguish:
- Request received.
- Request structurally validated.
- Authorization accepted or rejected.
- Operation accepted for processing.
- Operation completed or failed.
- Result delivered to the requesting device.
A transport-level receipt does not prove that a resource operation was
authorized or completed.

Interrupted connections, timeouts, duplicate requests, and partial results
must be handled explicitly.

Operations that may be retried must use appropriate idempotency or durable
deduplication mechanisms to prevent unintended repeated effects.

Queued or replayed requests must be revalidated against current membership,
revocation state, capability validity and receiving-device policy. An
authorization decision made before an offline interval must not automatically
authorize execution after reconnection.

Sensitive response data must remain within the authorized resource and
user scope.

## Security Monitoring and Recovery

Byngonet emits defined operational and security events for relevant
communication and resource-access activity.

Sentinel may consume relevant events for continuous security monitoring.

The Fixer remains a separate, non-AI, user-controlled diagnostic and
recovery component. Any scan or repair action requires user authorization
and applicable system-policy approval.

Neither monitoring nor recovery changes the receiving service's authority
over its resources.

## Prohibited Operations

Byngonet remote resource access must not provide:
- Unrestricted remote shell access.
- Arbitrary remote command execution.
- Unrestricted remote code execution.
- Direct remote kernel access.
- Automatic access to all resources of a paired device.
- Unrestricted hardware control.
- Executable-agent migration between devices.
- Bypasses of receiving-device authorization.
- Implicit access based solely on discovery, pairing, or device presence.
Any future extension must define its operation scope, security properties,
authorization requirements, and failure behavior before implementation.

## Implementation Status

This document defines the intended remote resource access architecture.

The request lifecycle, authorization interfaces, remote protocol schemas,
resource operation model, response semantics, and integration boundaries
require detailed specification and verification.

The architecture must not be interpreted as evidence that remote control
features are already implemented.

Production Byngonet components are intended to be Rust-based.
