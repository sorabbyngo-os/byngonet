# Byngonet Security Model

## 1. Purpose

Byngonet security protects device identity, pairing relationships,
communication sessions, remote requests, transferred data and
synchronization delivery.

Security is enforced across separate layers. Discovery, identity,
pairing, session authentication and resource authorization are
distinct operations and must not be treated as interchangeable.

## 2. Cryptographic Device Identity

Each device has a persistent cryptographic identity independent of
its hostname, IP address, MAC address or display name.

The identity private key must be protected by the device's key-storage
facilities. Hardware-backed protection should be used where available.

A claimed Node ID or public key is not proof of identity by itself.
Authentication must establish proof of possession of the relevant
private key and validate the applicable identity relationship.

Private keys and pairing secrets must not be exposed through
discovery messages, logs, remote protocol payloads or ordinary
application interfaces.

## 3. Pairing and Device Relationships

Pairing establishes a cryptographically authenticated relationship
between devices.

The pairing lifecycle must support:

- Explicit pairing initiation and confirmation.
- Mutual device authentication.
- Secure establishment and storage of relationship material.
- User-scoped or system-scoped relationship ownership.
- Revocation and removal of relationships.
- Key rotation and recovery.
- Expiration and failure handling.

Discovery does not establish pairing. Pairing does not automatically
authorize access to every resource on either device.

A device relationship must have a clearly defined scope and owner.

## 4. Authenticated Sessions

Communication sessions must be established between authenticated
devices.

Session establishment must define:

- Peer authentication and relationship validation.
- Secure session-key establishment.
- Protocol version and feature negotiation.
- Session identifiers and sequence handling.
- Session expiration, timeout and closure.
- Reconnection and recovery behavior.
- Protection against downgrade and replay attacks.

Session keys must be independent of public discovery identifiers
and protected identity material. Key derivation and cryptographic
operations must use established, reviewed cryptographic libraries.

## 5. Encryption and Integrity

Remote communication must protect confidentiality and integrity
using established authenticated encryption mechanisms.

Security protection must cover the relevant protocol envelope,
including message type, sender and recipient context, sequence
information and payload.

Implementations must validate cryptographic inputs and reject
malformed, unauthenticated or incorrectly sequenced messages.

There must be no silent fallback to plaintext, unauthenticated
communication or weaker security when negotiation or verification
fails.

Cryptographic algorithms, parameters and key lifecycle rules require
a dedicated specification and security review before implementation.

## 6. Resource Authorization

Authentication establishes which device participates in a session.
It does not grant unrestricted resource access.

Every remote resource request must be evaluated by the receiving
device and its resource-owning OS service.

Authorization must consider:

- The requesting device and authenticated session.
- The applicable pairing relationship.
- The requesting user or system principal.
- The specific resource and requested operation.
- Local security policy and resource limits.
- Required user or administrator approval.
- Grant expiration, revocation and current resource state.

The receiving device's resource-owning service retains final
authorization authority. AION governance does not override this
enforcement boundary.

## 7. Local IPC Authentication and Authorization

Local Byngonet clients are authenticated using OS process credentials
and Unix Domain Socket permissions.

The Byngonet daemon applies service-side authorization to every local
API operation, evaluating the requesting OS identity and the permitted
operation and resource scope.

Authorization to invoke a local Byngonet operation does not grant
access to a remote resource. Every remote resource request remains
subject to authorization by the receiving device's resource-owning
OS service.

## 8. Capability Tokens

Capability tokens may represent narrowly scoped, time-bounded
permissions for specific operations.

Where used, tokens must be verifiable, protected against tampering,
bound to the appropriate identity and context, and subject to
expiration and revocation.

Tokens must not become universal device-trust credentials or bypass
the receiving resource owner's authorization checks.

The token format, issuer, validation rules, delegation model and
revocation mechanism require a dedicated specification.

## 9. Replay Protection and Resource Limits

Authenticated protocol messages must use appropriate sequence,
nonce or equivalent freshness mechanisms.

Implementations must distinguish malicious replay of protocol
messages from legitimate synchronization retry and delivery replay.

Protocol processing must enforce bounded message sizes, queues,
concurrent sessions, transfer resources and other configured limits.

Malformed input, authentication failures and authorization failures
must not create trusted relationships or grant resource access.

## 10. Security Ownership and Monitoring

- Byngonet owns device communication, identity relationships,
  authenticated sessions and secure transport.
- AION governs AI reasoning, planning and AI-initiated operations.
- The receiving device's resource-owning OS service enforces
  authorization and local policy.
- Sentinel owns continuous security monitoring and consumes
  relevant Byngonet security events.
- The Fixer performs user-authorized, on-demand diagnostics and
  recovery; it is not an autonomous security enforcement agent.

No component may use pairing or session establishment to bypass
the receiving device's resource authorization boundary.

## 11. Implementation Status

This document defines intended security responsibilities and
requirements. It does not claim that production identity management,
pairing, cryptographic sessions, capability tokens, revocation or
authorization enforcement are implemented.

Cryptographic selections, token formats, key lifecycle procedures
and detailed threat models require specification, security review
and implementation testing.
