# SAP/STP/SIHP Protocol Stack Design Document

## 1. Introduction

This document outlines the design for the SAP/STP/SIHP protocol stack, a secure alternative to the traditional TCP/UDP/IP stack. The primary goal of this protocol stack is to provide a foundation for secure, private, and robust peer-to-peer (P2P) communication, as well as secure inter-process communication within a single machine.

The design of this protocol stack is heavily inspired by the principles and technologies of ATProtocol, Hypercore, BetaNet 1.2, Micro Transport Protocol (μTP), TOR, and I2P, aiming to create a next-generation network protocol that prioritizes security and privacy from the ground up.

### 1.1. Guiding Principles

* **Security by Default:** All communications are encrypted and authenticated by default. There are no insecure or "cleartext" modes of operation.
* **Decentralization:** The protocol stack is designed to operate in a decentralized manner, with no central points of failure or control.
* **Anonymity and Privacy:** The protocol stack incorporates mechanisms to protect the privacy and anonymity of its users, making it difficult to trace the origin or destination of communications.
* **Efficiency:** The protocol is designed to be efficient, especially for P2P applications, by using advanced congestion control mechanisms.
* **Flexibility:** The protocol stack is designed to be flexible and adaptable, capable of running over various underlying network technologies.

## 2. Core Concepts

The SAP/STP/SIHP stack integrates concepts from several existing technologies:

* **BetaNet 1.2:** The layered approach to security and the use of modern cryptographic primitives are inspired by BetaNet.
* **Micro Transport Protocol (μTP):** STP's congestion control mechanism is based on μTP's LEDBAT (Low Extra Delay Background Transport) algorithm, which allows for high-speed data transfers without negatively impacting other network traffic.
* **TOR (The Onion Router):** SIHP incorporates the concept of onion routing from TOR, wrapping data in multiple layers of encryption to provide anonymity.
* **I2P (Invisible Internet Project):** SIHP uses cryptographic identifiers for addressing, similar to I2P's destinations. It also adopts the concept of garlic routing, which bundles multiple messages together to make traffic analysis more difficult.

## 3. Protocol Layers

### 3.1. SIHP (Secure Identifiable Hash Protocol)

SIHP is the network layer protocol, responsible for addressing, routing, and packet forwarding.

#### 3.1.1. Addressing

* **SIHP Addresses:** Instead of IP addresses, endpoints in the SIHP network are identified by their SIHP address. An SIHP address is a cryptographic hash of the endpoint's public key. This provides a self-certifying and globally unique address for each peer.
* **Address Resolution:** A distributed hash table (DHT) is used to resolve SIHP addresses to network locations (i.e., the IP address and port of the peer's node).

#### 3.1.2. Routing

* **Onion/Garlic Routing:** SIHP uses a combined form of onion + garlic routing for all communications. When a peer wants to send data, it selects a path of relay nodes from the network. The data is then wrapped in multiple layers of encryption, one for each node in the path. Each relay node can only decrypt its layer, revealing the next hop in the path. This ensures that no single node knows both the origin and the destination of the data.
* **Packet Structure:** An SIHP packet consists of a header and a payload. The header contains the SIHP address of the destination and routing information for the next hop. The payload is the encrypted data from the upper layer (STP).

### 3.2. STP (Secure Transfer Protocol)

STP is the transport layer protocol, providing a secure and reliable data transfer service.

#### 3.2.1. Connection Management

* **Connection-Oriented:** STP is a connection-oriented protocol. Before any data is transferred, a secure connection is established between the two peers.
* **Handshake:** The connection is established using a handshake process that involves exchanging cryptographic keys and setting up the initial sequence numbers.

#### 3.2.2. Security

* **End-to-End Encryption:** All data transferred over STP is end-to-end encrypted using a symmetric encryption algorithm (e.g., AES-256). The encryption keys are negotiated during the handshake.
* **Authentication and Integrity:** Each STP packet is authenticated with a message authentication code (MAC) to ensure its integrity and to verify that it came from the expected sender.

#### 3.2.3. Congestion Control

* **LEDBAT Algorithm:** STP uses the LEDBAT congestion control algorithm. This algorithm is designed to be fair to other network traffic. It measures the one-way delay of packets and reduces the sending rate when the delay increases, indicating network congestion. When the network is not congested, it uses the available bandwidth to maximize throughput.

### 3.3. SAP (Secure Authentication Protocol)

SAP is a session layer protocol that runs on top of STP. It is responsible for authenticating peers and establishing secure sessions.

#### 3.3.1. Authentication

* **Public Key Cryptography:** SAP uses public key cryptography for authentication. Each peer has a public/private key pair. The public key is used to derive the peer's SIHP address, and the private key is used to sign communications to prove the peer's identity.
* **Challenge-Response:** The authentication process uses a challenge-response mechanism to prevent replay attacks.

#### 3.3.2. Key Exchange

* **Perfect Forward Secrecy:** SAP uses a key exchange protocol like Diffie-Hellman to establish a unique session key for each connection. This provides perfect forward secrecy, meaning that if a peer's long-term private key is compromised, past session keys cannot be decrypted.

## 4. Use Cases

* **Secure Peer-to-Peer File Sharing:** The protocol stack is ideal for building secure and anonymous P2P file-sharing applications.
* **Private Messaging:** It can be used to create private and censorship-resistant instant messaging and email systems.
* **Secure Remote Access:** The protocol can be used to build secure alternatives to VPNs and remote desktop solutions.
* **Secure Inter-Process Communication (IPC):** On a single machine, the protocol stack can be used to provide a secure communication channel between different processes, preventing them from snooping on or interfering with each other's data.

## 5. Security Analysis

### 5.1. Strengths

* **Strong Encryption:** The use of modern, strong encryption algorithms protects data from eavesdropping.
* **Anonymity:** The onion/garlic routing mechanism provides a high degree of anonymity.
* **Decentralization:** The decentralized design makes the network resilient to censorship and denial-of-service attacks.
* **Authentication:** The use of cryptographic identifiers and digital signatures prevents impersonation and man-in-the-middle attacks.

### 5.2. Potential Weaknesses and Mitigations

* **Timing Attacks:** An attacker who can observe both the entry and exit points of the network may be able to correlate traffic based on timing. This can be mitigated by introducing random delays at the relay nodes.
* **Sybil Attacks:** An attacker could create a large number of malicious nodes in the network to increase the probability of being selected as a relay. A reputation system could be implemented to mitigate this.
* **Denial-of-Service Attacks:** While the decentralized nature of the network makes it more resilient to DoS attacks, individual nodes can still be targeted. Rate limiting and other DoS mitigation techniques should be implemented at the node level.