# Byngonet Device Discovery

## 1. Purpose

Device discovery allows a user or an explicitly configured service
to locate devices that may be available for Byngonet communication.

Discovery provides connection candidates only. It does not establish
device identity, pairing, trust, authorization or resource access.

## 2. Privacy and Default Behavior

Discovery and advertising are disabled by default.

A user or authorized system configuration must explicitly enable the
relevant discovery method. Enabling one method does not automatically
enable other methods.

Byngonet must avoid continuous public presence advertising. Discovery
should operate only within the scope and duration required by the
active configuration or user request.

Discovery behavior must account for information exposed through
network announcements, Bluetooth advertisements, device names,
addresses, service metadata and timing patterns.

Where discovery identifiers are needed, temporary or rotating
identifiers should be used where appropriate. Discovery identifiers
must not expose private cryptographic identity material or become
unnecessary stable public device identifiers.

## 3. Discovery Methods

The following are supported architectural discovery candidates.
Their availability depends on hardware, operating-system support,
network configuration and explicit user or administrator settings.

### 3.1 mDNS

mDNS may be used to discover Byngonet services on a local network.

It must be explicitly enabled. Service announcements should disclose
only the minimum information needed for discovery and must not expose
private identity keys, pairing secrets or sensitive resource details.

An mDNS result is an untrusted connection candidate.

### 3.2 Bluetooth Low Energy Discovery

BLE discovery may be used for nearby device discovery where supported.

Scanning and advertising must follow explicit configuration and
privacy requirements. Advertising must not expose persistent identity
material or sensitive device information.

A BLE discovery result does not establish that the discovered device
is genuine or authorized.

### 3.3 LAN Discovery

LAN discovery may use suitable local-network mechanisms, including
multicast or broadcast where explicitly configured.

Discovery traffic must be bounded and validated. Byngonet must not
assume that a local network is trusted merely because a device is
reachable on it.

LAN discovery must respect network boundaries and must not silently
expand into discovery on other interfaces or networks.

## 4. Device Identity and Node IDs

Each device has a persistent cryptographic identity independent of
its hostname, IP address, MAC address or display name.

The private identity key must remain protected by the device's
identity and key-storage facilities. Hardware-backed protection
should be used where available.

A persistent Node ID is an identity reference, not proof of possession
of the corresponding private key. It must not be treated as
authentication by itself.

Public discovery messages should use temporary or rotating references
where appropriate rather than unnecessarily exposing a stable Node ID.

Identity exchange and proof of possession belong to authenticated
identity and session procedures, not unauthenticated discovery.

## 5. Peer Verification

Discovery results are untrusted input.

Before a discovered device can participate in authenticated
communication, Byngonet must establish its identity through the
approved authentication and session procedures.

Peer verification must establish the relevant cryptographic proof
and validate the applicable pairing relationship and key status.

The process must account for revoked or expired relationships,
key rotation, recovery and authentication failure.

Discovery, reachability, a matching device name or possession of a
claimed Node ID must never independently establish trust.

Pairing establishes a device relationship; it does not grant access
to remote resources. The receiving device's resource-owning OS
service retains final authorization authority.

## 6. Discovery Lifecycle and Failure Handling

Discovery services must support explicit start and stop behavior,
bounded scanning and announcement intervals, timeouts and cleanup.

They must validate incoming data and enforce limits on message sizes,
peer records, processing work and resource consumption.

Malformed, stale, duplicated or unauthenticated discovery messages
must not create trusted peers or trigger resource access.

Failure of a discovery method must not silently enable a different
method or weaken authentication requirements.

## 7. Architectural Boundaries

- Byngonet owns discovery, rendezvous and connection-candidate handling.
- Cryptographic device identity and pairing are handled by the
  identity and session procedures.
- The receiving device's resource-owning OS service authorizes
  remote resource access.
- AION governs AI-initiated operations but does not replace
  receiving-device enforcement.
- Sentinel may consume relevant discovery and connection security
  events for continuous monitoring.
- Discovery does not execute remote commands or migrate agents.

## 8. Implementation Status

This document defines intended discovery behavior and privacy
requirements. It does not claim that mDNS, BLE, LAN discovery,
temporary identifiers or peer verification are implemented.

Specific discovery protocols, identifier formats, timing policies
and interoperability behavior require detailed specification,
security review and implementation testing.
