---
title: "Using the Transport Layer Security (TLS) Cached Information Extension with TLS 1.3 and DTLS 1.3"
abbrev: "Cached Information for (D)TLS 1.3"
category: std

docname: draft-tschofenig-tls-cached-info-tls13-latest
submissiontype: IETF
ipr: trust200902
area: "Security"
workgroup: "Transport Layer Security"
keyword:
 - TLS
 - DTLS
 - cached_info
 - certificate

stand_alone: yes
smart_quotes: no
pi: [toc, sortrefs, symrefs]
v: 3

author:
 - name: Hannes Tschofenig
   org: University of the Bundeswehr Munich
   abbrev: UniBw M.
   city: Neubiberg
   region: Bavaria
   country: Germany
   code: 85579
   email: hannes.tschofenig@gmx.net

normative:
  RFC5246:
  RFC6234:
  RFC7924:
  RFC8879:
  RFC9147:
  RFC9846:
  RFC9849:

informative:
  RFC5705:
  RFC6066:
  RFC7250:
  RFC8744:
  RFC9190:
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      NIST: FIPS 204
      DOI: 10.6028/NIST.FIPS.204

--- abstract

The Transport Layer Security (TLS) Cached Information extension allows a
client to inform a server that it has cached the server's certificate chain,
thereby enabling the server to omit this information from the handshake.
RFC 7924 defines the extension for TLS/DTLS 1.2.

This document specifies the use of the extension with TLS 1.3 and DTLS 1.3.
It also defines functionality that allows a client that
uses mutual authentication to omit its own certificate chain.

--- middle

# Introduction

The TLS Cached Information extension {{RFC7924}} allows a client to inform
a server that it has cached information from an earlier handshake, namely
the server's Certificate message and the server's CertificateRequest
message. The client includes a fingerprint of the cached information in the
"cached_info" extension of the ClientHello. If the fingerprint matches the
information the server is about to send, the server sends the fingerprint
instead of the information. {{RFC7924}} describes the extension in terms of
the TLS 1.2 handshake.

This document specifies two mechanisms for TLS 1.3 {{RFC9846}} and DTLS 1.3
{{RFC9147}}:

1. The server omits its certificate chain. A client that has cached the
   certificate chain of a server informs the server in the ClientHello, and
   the server does not send the certificate chain again. This is the
   mechanism of {{RFC7924}}. The CertificateRequest message of the server
   is handled in the same way.

2. The client omits its certificate chain. This is relevant for mutual
   authentication (mTLS), where the client sends a certificate chain as
   well. The client identifies its certificate chain in the ClientHello. A
   server that has stored this certificate chain in an earlier handshake
   informs the client, and the client does not send the certificate chain
   again. {{RFC7924}} has no such mechanism.

For the first mechanism, this document specifies what is needed to use the
extension of {{RFC7924}} with TLS 1.3:

- which message carries the server's "cached_info" extension,

- how the Certificate message is encoded when the certificate chain is
  omitted,

- how the fingerprint is calculated, and

- how the extension interacts with features of TLS 1.3 that have no
  counterpart in TLS 1.2.

The extension itself, its code point, and the cached information types of
{{RFC7924}} are used as defined there. The fingerprint of a certificate
chain is the one defined in {{RFC7924}}, so that a certificate chain is
identified by the same fingerprint in all protocol versions. The use of the
extension with TLS 1.2 and DTLS 1.2 is not changed by this document.

For the second mechanism, this document defines three additional cached
information types with which the client's Certificate message is sent in
cached form (see {{client-cert}}). The types differ in what the ClientHello
reveals about the client and in the state the two sides keep.

Omitting certificates is not the only way to avoid sending them, and the
ways that exist differ in what an observer learns. {{choosing}} lists them,
separately for the server's and for the client's certificate chain, and
states which of them fits which deployment.

Omitting the certificate chain is of particular interest when post-quantum
signature algorithms are used. An ML-DSA-44 {{FIPS204}} public key is 1,312
bytes and a signature is 2,420 bytes. A certificate chain consisting of an
end-entity certificate and one intermediate CA certificate therefore exceeds
7 kilobytes for the public keys and signatures alone, and this data is not
reduced by certificate compression {{RFC8879}}.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

Unless stated otherwise, the term "TLS 1.3" also covers DTLS 1.3.

The following terms are used:

Full form:
: A handshake message encoded as specified in {{RFC9846}}.

Cached form:
: A handshake message in which the cached information is replaced by a
  fingerprint, as specified in {{cert}}, {{certreq}}, and {{client-cert}}.

Handle:
: A value that identifies a certificate chain of a client towards one
  server for one handshake (see {{client-handle}}).

Token:
: A value that a server issues to a client after a handshake and that
  identifies a certificate chain of the client towards that server in a
  later handshake (see {{client-token}}).

# Choosing a Mechanism {#choosing}

Several mechanisms keep certificates out of a handshake. They save a
similar number of bytes. They differ in what has to be in place beforehand,
in the state the two sides keep, and in what an observer of the ClientHello
learns. This section is a guide to the choice. It treats the server's and
the client's certificate chain separately, because a deployment can use a
different mechanism for each.

Session resumption {{RFC9846}} comes first in both cases: a resumed
handshake contains no certificates and no signatures, and it is smaller
than any handshake described in this document. The
mechanisms of this document are for the full handshakes that remain. These
occur when a ticket has expired (a ticket is valid for at most seven days,
and policy often allows less), when policy requires the peer to prove
possession of its private key again, or when one side has lost the session
state. Cached information is not a secret, unlike a resumption secret: it
can be kept for as long as the certificates are valid, and it can be kept
in storage that is not protected.

## Server Certificate Chain {#choosing-server}

| Situation | Mechanism | An observer of the ClientHello learns |
|---|---|---|
| The session can be resumed | Resumption, no Certificate message | a ticket that is used once |
| Full handshake. The client sends the name of the server in the clear, in the Server Name Indication (SNI) extension {{RFC6066}} | 'cert' type ({{cert}}) | the fingerprint of the server's chain, which identifies the server as the SNI extension already does |
| Full handshake. The client uses ECH {{RFC9849}} | 'cert' type in the ClientHelloInner ({{interaction}}) | nothing |
| Full handshake. The client sends no SNI extension and does not use ECH, and the identity of the server is not sensitive | 'cert' type ({{cert}}) | the fingerprint of the server's chain, which identifies the server to an observer that knows the chain |
| Full handshake. The client sends no SNI extension and does not use ECH, and observers are not to learn the identity of the server | Certificate message in full form | nothing |
{: #tab-server title="Mechanisms for the Server's Certificate Chain"}

TLS 1.3 encrypts the server's Certificate message. What a passive observer
learns about the identity of the server, it learns from the ClientHello,
and there from the SNI extension. {{RFC8744}} describes why the server name
is sensitive and lists the requirements for a mechanism that hides it. ECH
{{RFC9849}} is such a mechanism.

A fingerprint in the ClientHello is a second source of this information. An
observer can often obtain the certificate chain of a server, for example,
by connecting to the server itself, and can then compute the fingerprint. A
fingerprint that is sent in the clear therefore identifies the server to
such an observer, as the SNI extension does. This leads to the rows of
{{tab-server}}:

- A client that sends the SNI extension in the clear reveals nothing more
  with the fingerprint.

- A client that uses ECH sends the fingerprint in the ClientHelloInner,
  where it is encrypted together with the server name.

- A client that sends no SNI extension and does not use ECH reveals the
  identity of the server with the fingerprint, and would not reveal it
  otherwise. A client sends no SNI extension, for example, when it is
  configured with the address of its server and does not need to name it.
  Such a client offers the 'cert' type only if the identity of the server
  is not sensitive. This is the case, for example, in EAP-TLS {{RFC9190}}
  when the realm of the server is visible in the identity that the peer
  sends before the handshake starts.

## Client Certificate Chain {#choosing-client}

| Situation | Mechanism | State at the client | An observer of the ClientHello learns |
|---|---|---|---|
| The session can be resumed | Resumption, no Certificate message | ticket and secret | a ticket that is used once |
| Full handshake. Observers may recognize the client, for example, in a closed network | 'client_cert' type ({{client-fp}}) | none | the fingerprint of the client's chain, which is the same in every handshake |
| Full handshake. The client uses ECH | 'client_cert' type in the ClientHelloInner ({{interaction}}) | none | nothing |
| Full handshake. Observers are not to recognize the client, ECH is not available, and the server can update its store with every handshake | 'client_cert_handle' type ({{client-handle}}) | a handle of 32 bytes, replaced after every handshake | a value that is different in every handshake |
| Full handshake. Observers are not to recognize the client, ECH is not available, and the server is to keep nothing that changes with every handshake, for example, because it is a cluster of servers | 'client_cert_token' type ({{client-token}}) | a token of 60 bytes, replaced after every handshake | a value that is different in every handshake |
| None of the above | Certificate message in full form | none | nothing |
{: #tab-client title="Mechanisms for the Client's Certificate Chain"}

In all rows but the first and the last, the server stores the client's
certificate chain. {{tab-client-types}} compares the three types.

| | 'client_cert' | 'client_cert_handle' | 'client_cert_token' |
|---|---|---|---|
| Value in the ClientHello | fingerprint of the chain | handle derived from the previous handshake | token issued by the server after the previous handshake |
| State at the client | none | the handle, written after every handshake | the token, written after every handshake |
| State at the server | the chain | the chain and its current handle, written after every handshake | the chain, and one key for all clients |
| What the servers of a cluster have to share | nothing | the chains and the current handles | the key |
| Additional messages | none | none | one message from the server after the handshake |
| A party that reads the state of the server can | recognize clients by their fingerprint, as any observer can | recognize the next handshake of each client | recognize the clients in all handshakes recorded while the key was in use |
{: #tab-client-types title="The Types for the Client's Certificate Chain"}

The certificate of a client frequently identifies a device or a workload, and
TLS 1.3 encrypts it. The 'client_cert' type gives up part of that
protection: an observer who sees the fingerprint can link the handshakes of
a client and, if it knows the certificate, identify the client. This is
acceptable where the network already identifies the client by other means.
It is the simplest of the mechanisms, as the client keeps no state.

ECH {{RFC9849}} hides the fingerprint from a passive observer. It requires
that the client has an ECH configuration of the server before the
handshake, which is the case on the Web and is not the case, for example,
for EAP-TLS. The inner ClientHello is protected by a static key of the
server. {{privacy}} describes what follows from that.

The 'client_cert_handle' and the 'client_cert_token' type hide the client
without ECH. Both cost state at the client that changes with every
handshake: the client has to write the new handle or token to persistent
storage. They differ at the server. With the handle, the server replaces a
stored value after every handshake, and the servers of a cluster have to
see the same handles at all times. With the token, the server keeps a key
and nothing per handshake: the servers of a cluster share the key, and each
of them can keep its own store of certificate chains. In exchange, the
token is larger than the handle, the server sends one more message after
each handshake, and the key is a long-term secret whose disclosure allows
recorded handshakes to be linked ({{privacy-client}}).

A client offers at most one of the three types in a ClientHello
({{client-cert}}). A server can support all of them and serve each client
with the type that the client offers.

# Use with TLS 1.3 and DTLS 1.3 {#tls13}

## Negotiation {#negotiation}

A client includes the "cached_info" extension in the ClientHello as
specified in {{Section 3 of RFC7924}}.

A server that sends at least one handshake message in cached form, or that
asks the client to send its Certificate message in cached form, includes
the "cached_info" extension in the EncryptedExtensions message. The
extension MUST NOT be sent in the ServerHello or in a HelloRetryRequest.

In the EncryptedExtensions message, the server lists the cached information
types for which the corresponding handshake message is sent in cached form.
The following rules apply:

- The server MUST only include a type that the client has listed in the
  ClientHello.

- The server MUST only include the 'cert' or the 'cert_req' type if a
  fingerprint provided by the client for that type matches the fingerprint
  of the message the server would otherwise send in full form. The
  conditions for the types that refer to the client's Certificate message
  are given in {{client-cert}}.

- The server MUST NOT include a type more than once.

- If the server lists the 'cert' or the 'cert_req' type, it MUST send the
  corresponding handshake message, and it MUST send it in cached form. A
  server that does not send a Certificate message, for example, because it
  authenticates with a pre-shared key, MUST NOT list the 'cert' type. A
  server that does not send a CertificateRequest message MUST NOT list the
  'cert_req' type.

A client that receives a "cached_info" extension containing a type it did
not offer, or containing the same type more than once, MUST abort the
handshake with an "illegal_parameter" alert.

## Certificate Message {#cert}

In TLS 1.3, the Certificate message consists of a
certificate_request_context and a list of CertificateEntry structures. Each
CertificateEntry contains a certificate (or a raw public key {{RFC7250}})
and extensions that apply to it, such as a stapled OCSP response. The
certificates are static. The extensions are not necessarily so, and they
can depend on the extensions the client sent in the ClientHello.

The cached information of the 'cert' type therefore consists of the
certificates only. The extensions are not cached, and the server sends them
in every handshake.

When the server lists the 'cert' type, it sends its Certificate message in
the following cached form:

~~~ tls-presentation
struct {
    Extension extensions<0..2^16-1>;
} CachedCertificateEntry;

struct {
    opaque hash_value<1..255>;
    CachedCertificateEntry entries<0..2^24-1>;
} Certificate;
~~~
{: #fig-cert title="Cached Form of the Certificate Message"}

hash_value:
: The fingerprint, provided by the client, that matched. This field is
  used as defined in {{Section 4.1 of RFC7924}}.

entries:
: One CachedCertificateEntry for each CertificateEntry of the Certificate
  message in full form, in the same order. The extensions field of the i-th
  CachedCertificateEntry contains the extensions that the server would have
  sent in the i-th CertificateEntry. The rules of {{RFC9846}} regarding the
  extensions that may appear in a CertificateEntry apply unchanged.

The cached form does not contain a certificate_request_context. This field
is of zero length in the Certificate message that a server sends during the
handshake.

The server MUST send exactly as many CachedCertificateEntry structures as
there are CertificateEntry structures in the full form, even if all
extensions fields are empty.

The client processes the message as follows:

1. If the hash_value does not equal the hash_value of a 'cert' CachedObject
   that the client offered in the ClientHello, the client MUST abort the
   handshake with an "illegal_parameter" alert.

2. If the number of CachedCertificateEntry structures differs from the
   number of certificates in the cached information identified by the
   hash_value, the client MUST abort the handshake with an
   "illegal_parameter" alert. Cached information that consists of a raw
   public key corresponds to one CachedCertificateEntry.

3. The client combines the i-th cached certificate (or the cached raw
   public key) with the extensions of the i-th CachedCertificateEntry and
   continues the handshake as though it had received the resulting
   CertificateEntry structures in a Certificate message in full form.

The CertificateVerify message is not affected by this extension. It MUST be
sent and verified as specified in {{RFC9846}}.

## CertificateRequest Message {#certreq}

When the server lists the 'cert_req' type, it sends the CertificateRequest
message in the cached form defined in {{Section 4.2 of RFC7924}}:

~~~ tls-presentation
struct {
    opaque hash_value<1..255>;
} CertificateRequest;
~~~

The hash_value field contains the fingerprint, provided by the client, that
matched. If the hash_value does not equal the hash_value of a 'cert_req'
CachedObject that the client offered in the ClientHello, the client MUST
abort the handshake with an "illegal_parameter" alert. Otherwise, the client
continues the handshake as though it had received the cached
CertificateRequest message in full form.

## Client Certificate Message {#client-cert}

This document defines three cached information types that refer to the
Certificate message that the client sends during the handshake in response
to a CertificateRequest message:

~~~ tls-presentation
enum {
    cert(1), cert_req(2),
    client_cert(TBD1), client_cert_handle(TBD2),
    client_cert_token(TBD3), (255)
} CachedInformationType;
~~~

In contrast to the types of {{RFC7924}}, these types do not refer to
information that the client has cached. They refer to the client's own
certificate chain, which the server has stored in an earlier handshake (see
{{client-store}}). The types differ in the value that the client sends in
the hash_value field of the CachedObject in the ClientHello:

'client_cert':
: The fingerprint of the client's Certificate message (see {{client-fp}}).

'client_cert_handle':
: A handle that the client and the server derived in an earlier handshake
  (see {{client-handle}}).

'client_cert_token':
: A token that the server issued to the client after an earlier handshake
  (see {{client-token}}).

A client MUST NOT include CachedObjects of more than one of these types in
a ClientHello: the fingerprint would reveal what a handle or a token hides,
and a handle and a token serve the same purpose. A server that receives
CachedObjects of more than one of these types MUST ignore those of the
'client_cert' type and MUST use those of at most one of the other two.

The types apply to X.509 certificates. A client that authenticates with a
raw public key {{RFC7250}} does not offer them.

### Negotiation {#client-negotiation}

A server lists the 'client_cert', the 'client_cert_handle', or the
'client_cert_token' type in EncryptedExtensions only if all of the
following conditions hold:

- The client included a CachedObject of that type in the ClientHello.

- The server sends a CertificateRequest message in this handshake.

- The server has stored the certificate chain that the hash_value of the
  CachedObject identifies, and the chain was stored for that type (see
  {{client-store}}).

If the server lists one of these types, the client MUST send its
Certificate message in the cached form defined in {{client-cached-form}},
for the certificate chain that it identified in the ClientHello. A client
that cannot do so, for example, because the CertificateRequest message
leads it to select another certificate or none, MUST abort the handshake
with a "handshake_failure" alert.

If the server lists none of these types, the client sends its Certificate
message in full form.

### 'client_cert' Type {#client-fp}

The hash_value of a 'client_cert' CachedObject is the fingerprint of the
Certificate message that the client is going to send if the server requests
client authentication, calculated as specified in {{fingerprint-client}}.

The client computes the fingerprint from its certificate chain. It does
not keep state from one handshake to the next, and it does not need to know
whether the server has stored the chain. A client MAY therefore include the
CachedObject in every ClientHello that it sends to a server for which it
has enabled the type.

The fingerprint is the same in every handshake in which the client uses the
certificate chain. See {{privacy}}.

### 'client_cert_handle' Type {#client-handle}

The hash_value of a 'client_cert_handle' CachedObject is a handle of 32
bytes. A handle is derived by the client and by the server at the end of a
handshake, and it is offered by the client in the next handshake with that
server:

~~~
handle = TLS-Exporter("EXPERIMENTAL cached_info",
                      fingerprint, 32)
~~~

TLS-Exporter is the exporter of the handshake that has just completed
({{Section 7.5 of RFC9846}}). The context value, fingerprint, is the
fingerprint of the client's Certificate message as specified in
{{fingerprint-client}}. It is the fingerprint of the message in full form
also when the message was sent in cached form.

The following rules apply:

- A handle is derived from a handshake if and only if the client included a
  'client_cert_handle' CachedObject in the ClientHello, the handshake was
  not resumed, and the client was authenticated with a certificate in the
  handshake. Whether the server listed the type in EncryptedExtensions
  makes no difference: a handle is also derived when the client's
  Certificate message was sent in full form.

- The server stores the client's certificate chain under the new handle.
  The new handle replaces a handle that the server had stored for this
  certificate chain. The server MUST NOT accept the replaced handle
  afterwards.

- The client stores the new handle together with the identity of the
  server and with the fingerprint, and it discards the handle that it
  offered in the handshake.

- A client MUST only offer a handle to the server with which it was
  derived, and only when it is going to authenticate with the certificate
  chain for which it was derived.

- A client that includes the CachedObject and has no handle for the server
  and the certificate chain MUST set the hash_value to 32 bytes generated
  by a cryptographically secure random number generator. A first handshake
  is then not distinguishable from a later one, and the handshake yields a
  handle for the next.

- In case of a HelloRetryRequest, the client sends the same value in the
  second ClientHello.

- A client that set the hash_value to random bytes and receives the
  'client_cert_handle' type in EncryptedExtensions MUST abort the handshake
  with an "illegal_parameter" alert.

A server that does not know the handle it receives does not list the type,
and the client sends its Certificate message in full form. This happens,
for example, when the server has lost its state, when the client has been
restored from a backup, or when an earlier handshake completed on one side
only. No additional round trip is needed, and the handshake yields a new
handle.

A handle is not a credential. A party that learns a handle can cause the
server to list the type. It cannot complete the handshake without the
private key of the client, and it does not learn the certificate chain.

The server replaces the handle only when a handshake with client
authentication completes, not when the handle is offered. A ClientHello
that is replayed by an attacker therefore does not invalidate the handle of
the client.

### 'client_cert_token' Type {#client-token}

The hash_value of a 'client_cert_token' CachedObject is a token. A token is
issued by the server after a handshake, and it is offered by the client in
the next handshake with that server. Only the server interprets a token.
For the client and for an observer, it is a string of bytes.

The server issues a token with the CachedInfoToken message, which is a
post-handshake message:

~~~ tls-presentation
enum {
    cached_info_token(TBD4), (255)
} HandshakeType;

struct {
    CachedObject token;
} CachedInfoToken;
~~~
{: #fig-token title="CachedInfoToken Message"}

token:
: A CachedObject in the form that a client sends ({{Section 3 of
  RFC7924}}). Its type is 'client_cert_token', and its hash_value is the
  token that the client is to offer in its next handshake.

The following rules apply to the server:

- The server sends one CachedInfoToken message after a handshake if and
  only if the client included a 'client_cert_token' CachedObject in the
  ClientHello, the handshake was not resumed, and the client was
  authenticated with a certificate in the handshake. Whether the server
  listed the type in EncryptedExtensions makes no difference: a token is
  also issued when the client's Certificate message was sent in full form.

- The server sends the message after it has verified the client's Finished
  message. The message is protected with the application traffic keys, as
  the NewSessionTicket message is, and it is not part of the handshake
  transcript. In DTLS 1.3, it is acknowledged and retransmitted like other
  post-handshake messages {{RFC9147}}.

- A token identifies the client's certificate chain to the server. Parties
  other than the server MUST NOT be able to read a token, to produce a
  token that the server accepts, or to tell whether two tokens were issued
  for the same certificate chain. Every token that the server issues is
  different. {{client-token-format}} describes a construction with these
  properties.

- A server that cannot open the token it receives, or that has not stored
  the certificate chain the token identifies, does not list the type, and
  the client sends its Certificate message in full form. This happens, for
  example, when the server has changed its key, when it has dropped the
  chain from its store, or when the client had no token. No additional
  round trip is needed, and the handshake yields a new token.

- The server does not keep track of the tokens it has issued, and it
  accepts a token as often as it is offered. Offering each token once is
  the task of the client. A ClientHello that is replayed by an attacker
  does therefore not invalidate the token of the client.

The following rules apply to the client:

- The client stores the token of the last CachedInfoToken message it
  received on a connection together with the identity of the server and
  with the certificate chain with which it authenticated, in place of a
  token it held for that server and chain.

- A client MUST only offer a token to the server that issued it, and only
  when it is going to authenticate with the certificate chain for which
  the token was issued.

- A client SHOULD NOT offer a token that it has offered in a handshake
  that completed: an observer can link two handshakes with the same token.

- A client that includes the CachedObject and has no token to offer MUST
  set the hash_value to 60 bytes generated by a cryptographically secure
  random number generator. With a server that issues tokens of that length,
  a first handshake is then not distinguishable from a later one, and the
  handshake yields a token for the next.

- In case of a HelloRetryRequest, the client sends the same value in the
  second ClientHello.

- A client that set the hash_value to random bytes and receives the
  'client_cert_token' type in EncryptedExtensions MUST abort the handshake
  with an "illegal_parameter" alert.

- A client that receives a CachedInfoToken message although it did not
  include a 'client_cert_token' CachedObject in the ClientHello, or on a
  connection on which it was not authenticated with a certificate in a
  handshake that was not resumed, MUST abort the connection with an
  "unexpected_message" alert. A client that receives a CachedInfoToken
  message whose token field has another type than 'client_cert_token' MUST
  abort the connection with an "illegal_parameter" alert.

The token arrives after the handshake. A client that closes the connection
without having read from it, or that does not receive the message for
another reason, has no token for its next handshake and offers random
bytes.

A token is not a credential. A party that learns a token can cause the
server to list the type. It cannot complete the handshake without the
private key of the client, and it does not learn the certificate chain.

#### Format of the Token {#client-token-format}

The format of a token concerns the server only. A server SHOULD issue
tokens of 60 bytes, the length that a client without a token uses. The
following construction is RECOMMENDED:

~~~
token = nonce || AEAD-Encrypt(key, nonce, aad, fingerprint)
~~~

AEAD-Encrypt is AES-256-GCM. The key is a secret of 32 bytes that the
server generated at random and uses for this purpose only. The nonce is 12
bytes generated at random for every token. The associated data, aad, is a
single byte with the value of the 'client_cert_token' type. The plaintext
is the fingerprint of the client's Certificate message as specified in
{{fingerprint-client}}. The token is 12 + 32 + 16 = 60 bytes long.

A server that receives a token decrypts it and uses the resulting
fingerprint to look up the certificate chain in its store. A value that
does not decrypt, for example, the random bytes of a client without a
token, identifies no certificate chain.

A server that changes its key can no longer open the tokens issued under
the old key, and its clients send their Certificate message in full form
once. A server MAY keep a previous key for some time to open tokens with
it. It issues tokens under the current key only. The servers of a cluster
share the key. Each of them can keep its own store of certificate chains: a
server that does not have the chain a token identifies gets it in that
handshake.

### Cached Form {#client-cached-form}

The cached form of the client's Certificate message is the structure
defined in {{fig-cert}}.

hash_value:
: The fingerprint of the client's Certificate message as specified in
  {{fingerprint-client}}. This is the case for all three types: a handle
  or a token is not repeated, and the fingerprint is sent here, where it
  is encrypted.

entries:
: As specified in {{cert}}, for the CertificateEntry structures of the
  client's Certificate message in full form.

The server processes the message as follows:

1. If the hash_value does not equal the fingerprint of the stored
   certificate chain that the server selected when it listed the type, the
   server MUST abort the handshake with an "illegal_parameter" alert.

2. If the number of CachedCertificateEntry structures differs from the
   number of certificates in the stored certificate chain, the server MUST
   abort the handshake with an "illegal_parameter" alert.

3. The server combines the i-th stored certificate with the extensions of
   the i-th CachedCertificateEntry and continues the handshake as though it
   had received the resulting CertificateEntry structures in a Certificate
   message in full form. In particular, the server validates the
   certificate chain in every handshake (see {{security}}).

The client's CertificateVerify message is not affected. It MUST be sent and
verified as specified in {{RFC9846}}.

### Storing Certificate Chains at the Server {#client-store}

A server that supports one of these types stores the certificate chain of a
client when a handshake completes in which

- the client included a CachedObject of the type in the ClientHello,

- the handshake was not resumed, and

- the client was authenticated with the certificate chain, whether the
  Certificate message was sent in full form or in cached form.

For the 'client_cert' type, the stored chain is identified by its
fingerprint. For the 'client_cert_handle' type, it is identified by the
handle derived from the handshake. For the 'client_cert_token' type, it is
identified by its fingerprint as well, which the server accepts from a
token only.

A server MUST only select a stored certificate chain by a value of the type
for which the chain was stored. In particular, a chain that was stored for
the 'client_cert_handle' or the 'client_cert_token' type only MUST NOT be
selected by the fingerprint in a 'client_cert' CachedObject. Otherwise, a
party that knows the certificate of a client could learn from the server's
answer whether that client has connected to the server.

A server MUST NOT store a certificate chain from a handshake that did not
complete successfully.

A server can drop stored certificate chains at any time, for example, to
bound the size of the store. The effect is a Certificate message in full
form in the next handshake of the client concerned.

A deployment MAY provision the certificate chains of clients, and for the
'client_cert_handle' and the 'client_cert_token' type the initial handles
or tokens, by other means. An initial handle or token has to be delivered
to the client confidentially.

## Fingerprint Calculation {#fingerprint}

The fingerprint is the SHA-256 {{RFC6234}} hash of the input defined in
this section.

### 'cert' Type {#fingerprint-cert}

The fingerprint of the 'cert' type is calculated as specified in
{{Section 5 of RFC7924}}: the input is the Certificate handshake message in
the encoding of TLS 1.2 {{RFC5246}} {{RFC7250}}, including the handshake
message header.

~~~ tls-presentation
opaque ASN.1Cert<1..2^24-1>;

struct {
    HandshakeType msg_type;    /* certificate(11) */
    uint24 length;
    select (certificate_type) {
        case RawPublicKey:
          opaque ASN1_subjectPublicKeyInfo<1..2^24-1>;
        case X509:
          ASN.1Cert certificate_list<0..2^24-1>;
    };
} CertificateFingerprintInput;
~~~
{: #fig-fp-cert title="Fingerprint Input for the 'cert' Type"}

In TLS 1.3 and DTLS 1.3, this structure is derived from the Certificate
message in full form by omitting the certificate_request_context and the
extensions of every CertificateEntry:

- For the X.509 certificate type, the cert_data fields of the
  CertificateEntry structures, in the order in which they are sent, are the
  elements of certificate_list.

- For the RawPublicKey certificate type, the ASN1_subjectPublicKeyInfo
  field of the single CertificateEntry is used.

- The length field contains the number of bytes that follow it.

If the Certificate message was sent as a CompressedCertificate message
{{RFC8879}}, the input is derived from the uncompressed Certificate message.

As a consequence, the fingerprint does not depend on the extensions of the
CertificateEntry structures, and a certificate chain has the same
fingerprint in TLS 1.2, DTLS 1.2, TLS 1.3, and DTLS 1.3. A client can use a
certificate chain cached in a handshake of one of these versions in a
handshake of another.

### Types for the Client's Certificate Message {#fingerprint-client}

The fingerprint of the client's Certificate message is calculated as
specified in {{fingerprint-cert}}, with the client's Certificate message in
place of the server's. It is the value that a server would use for the same
certificate chain with the 'cert' type.

### 'cert_req' Type {#fingerprint-certreq}

The input for the 'cert_req' type is the CertificateRequest handshake
message in full form, in the representation that is used for the transcript
hash:

~~~ tls-presentation
struct {
    HandshakeType msg_type;    /* certificate_request(13) */
    uint24 length;
    opaque body[length];
} CertificateRequestFingerprintInput;
~~~
{: #fig-fp-certreq title="Fingerprint Input for the 'cert_req' Type"}

In DTLS 1.3, as for the transcript hash {{RFC9147}}, the input consists of
the msg_type, the length, and the body of the complete, reassembled
message. The message_seq, fragment_offset, and fragment_length fields of
the DTLS handshake header are not part of the input.

The encoding of the CertificateRequest message differs between TLS 1.2 and
TLS 1.3. A fingerprint of the 'cert_req' type is therefore specific to the
protocol version in which the message was received. A client that offers
several protocol versions in the ClientHello MAY include a 'cert_req'
CachedObject for each of these versions.

## Interaction with Other Features {#interaction}

Transcript:
: The transcript hash is computed over the handshake messages as they are
  sent, that is, over the messages in cached form.

Client authentication:
: The Certificate message sent by the client is sent in cached form only
  if the server lists the 'client_cert', the 'client_cert_handle', or the
  'client_cert_token' type (see {{client-cert}}). Otherwise, it is sent in
  full form.

Post-handshake authentication:
: This extension only applies to messages of the initial handshake.
  CertificateRequest messages sent after the handshake, and the Certificate
  messages sent in response, are always sent in full form. No handle is
  derived from them, and no token is issued for them.

HelloRetryRequest:
: As required by {{RFC9846}}, the client sends the "cached_info" extension
  unchanged in the second ClientHello.

Pre-shared keys:
: A client can offer a pre-shared key and the "cached_info" extension in
  the same ClientHello. If the server selects the pre-shared key and does
  not send a Certificate message, the rules in {{negotiation}} imply that it
  does not list the 'cert' type. It does not send a CertificateRequest
  message either and therefore does not list a type that refers to the
  client's Certificate message. A resumed handshake yields neither a
  handle nor a token. The handle or token that the client holds remains
  valid. A client that offers a pre-shared key SHOULD set the hash_value
  of a 'client_cert_token' CachedObject to random bytes
  ({{client-token}}) and keep its token for a handshake that is not
  resumed: a token that is offered in a resumed handshake has been seen by
  observers and is not replaced. If the server does not select the
  pre-shared key, the client then sends its Certificate message in full
  form.

Certificate compression:
: A Certificate message in cached form MUST NOT be sent as a
  CompressedCertificate message {{RFC8879}}.

Encrypted Client Hello:
: When Encrypted Client Hello (ECH) {{RFC9849}} is used, fingerprints that
  relate to the backend server, and CachedObjects of the types that refer
  to the client's Certificate message, MUST only be sent in the
  ClientHelloInner,
  and the "cached_info" extension MUST NOT be referenced by the
  "ech_outer_extensions" mechanism (see {{privacy}}). If the server rejects
  ECH, the handshake is completed with the client-facing server and none of
  these objects has been sent to it.

EAP-TLS:
: An EAP-TLS server sends an application data record after its last
  handshake message {{RFC9190}}. A CachedInfoToken message ({{client-token}})
  is therefore sent before that record. It can be sent in the same EAP
  request.

# Example {#example-flow}

{{fig-example}} shows a TLS 1.3 handshake in which the client has cached
the Certificate message of the server. In step (1), the client provides
the fingerprint in the ClientHello. In step (2), the server acknowledges
the 'cert' type in EncryptedExtensions. In step (3), the Certificate
message is sent in cached form.

~~~
Client                                            Server

ClientHello
 + key_share
 + signature_algorithms
 + cached_info=(cert)             // (1)
                         -------->
                                             ServerHello
                                             + key_share
                                   {EncryptedExtensions
                                  + cached_info=(cert)}  // (2)
                                          {Certificate}  // (3)
                                    {CertificateVerify}
                         <--------           {Finished}
{Finished}               -------->

[Application Data]       <------->   [Application Data]
~~~
{: #fig-example title="TLS 1.3 Exchange Using Cached Information"}

{{fig-example-client}} shows a handshake with mutual authentication in
which the server has also stored the certificate chain of the client. In
step (1), the client provides the fingerprint of the server's Certificate
message and either the fingerprint of its own or a handle. In step (2), the
server lists both types. In steps (3) and (4), both Certificate messages
are sent in cached form. If the client offered a handle, both sides derive
the handle for the next handshake in step (5).

~~~
Client                                            Server

ClientHello
 + key_share
 + signature_algorithms
 + cached_info=(cert,
     client_cert or
     client_cert_handle)          // (1)
                         -------->
                                             ServerHello
                                             + key_share
                                   {EncryptedExtensions
                           + cached_info=(cert,
                              client_cert or
                              client_cert_handle)}       // (2)
                                   {CertificateRequest}
                                          {Certificate}  // (3)
                                    {CertificateVerify}
                         <--------           {Finished}
{Certificate}                     // (4)
{CertificateVerify}
{Finished}               -------->

 derive handle                    // (5)     derive handle

[Application Data]       <------->   [Application Data]
~~~
{: #fig-example-client title="Both Certificate Messages in Cached Form"}

{{fig-example-token}} shows the same handshake with the
'client_cert_token' type. In step (1), the client offers the token from its
previous handshake with the server. In step (2), the server opens the
token, finds the certificate chain in its store, and lists the type. In
step (3), the client sends its Certificate message in cached form. In step
(4), after the handshake, the server issues the token for the next
handshake.

~~~
Client                                            Server

ClientHello
 + key_share
 + signature_algorithms
 + cached_info=(cert,
     client_cert_token)           // (1)
                         -------->
                                             ServerHello
                                             + key_share
                                   {EncryptedExtensions
                           + cached_info=(cert,
                              client_cert_token)}        // (2)
                                   {CertificateRequest}
                                          {Certificate}
                                    {CertificateVerify}
                         <--------           {Finished}
{Certificate}                     // (3)
{CertificateVerify}
{Finished}               -------->
                         <--------    [CachedInfoToken]  // (4)

[Application Data]       <------->   [Application Data]
~~~
{: #fig-example-token title="Client Certificate Chain Identified by a Token"}

{{example-encoding}} shows the encoding of the messages.

# Security Considerations {#security}

The security considerations of {{RFC7924}} apply.

This extension does not change how the server is authenticated. The server
proves possession of the private key that corresponds to the public key in
the end-entity certificate with the CertificateVerify message.

When a message is sent in cached form, the omitted information is not
included in the handshake transcript directly. It is represented by its
fingerprint, which is contained in the ClientHello and in the message in
cached form. The binding between the handshake and the certificate chain
therefore relies on the collision resistance of the hash function used for
the fingerprint.

As stated in {{Section 7 of RFC7924}}, a client MUST only cache information
from a handshake after the handshake has completed successfully.

A certificate chain that was valid when it was cached may have expired or
may have been revoked since. Using a Certificate message from the cache
MUST NOT weaken the authentication of the server: the client MUST apply the
same checks, as of the time of the current handshake, that it would apply to
a Certificate message received in full form. This includes the validity
periods of the certificates, their revocation status if the client checks
it, and the check of the server identity against the reference identity of
the current connection. The extensions received in the
CachedCertificateEntry structures, for example, a stapled OCSP response,
are processed as if they had been received in a Certificate message in full
form. Extensions received in an earlier handshake MUST NOT be used in their
place.

The same holds for the certificate chain of a client that the server has
stored. This extension does not change how the client is authenticated: the
client proves possession of its private key with the CertificateVerify
message in every handshake. Neither the fingerprint nor a handle or a
token authenticates the client. A server MUST validate a stored certificate
chain in every handshake in which it is used, as of the time of that
handshake, with the checks it applies to a Certificate message received in
full form, including the revocation status if the server checks it and the
authorization of the client. A server MUST NOT treat the fact that a chain
is in its store as evidence that the chain is valid.

A server stores a certificate chain only after a handshake in which the
client was authenticated with it. A party that cannot authenticate can
therefore not add to the store. A server SHOULD bound the size of the
store.

A server SHOULD compare a value received in a 'client_cert_handle'
CachedObject with the stored handles in a way that does not reveal, through
timing, how much of the value matched.

The handle is an output of the exporter of a handshake and can be computed
only by the two parties of that handshake. A party that reads the store of
the server learns the handles and can recognize the next handshake of each
client.

What a token protects is the privacy of the client, not its
authentication: a token that the server opens yields a fingerprint, with
which the server looks up a certificate chain that it then validates, and
the client proves possession of its private key as in any handshake. A
party that could produce tokens could find out which certificate chains
are in the store of the server. The authentication tag of the construction
in {{client-token-format}} prevents this. The key MUST be generated with a
cryptographically secure random number generator and MUST NOT be used for
another purpose. With nonces generated at random, a server SHOULD change
the key before it has issued 2^32 tokens under it.

# Privacy Considerations {#privacy}

{{choosing}} summarizes what an observer learns with each mechanism.

## Server Certificate Chain {#privacy-server}

The ClientHello is sent in the clear. The fingerprints it contains allow an
observer to correlate handshakes and, if the observer knows the certificate
chain in question, to learn which server certificate the client expects.
In TLS 1.3, the Certificate message is encrypted, and the fingerprint
reveals information about the server's identity that a passive observer
would otherwise only learn from the server name in the Server Name
Indication (SNI) extension {{RFC6066}}. A client that conceals the server
name by using ECH {{RFC9849}} sends the fingerprints in the ClientHelloInner
only, as required in {{interaction}}.

The server's "cached_info" extension is sent in EncryptedExtensions and is
therefore not visible to a passive observer.

A client SHOULD only offer fingerprints of information that it obtained
from the server it intends to connect to. Offering fingerprints of
information obtained from other servers allows servers to learn which other
servers the client has communicated with.

A server that provides a different certificate chain to each client could
use the fingerprint to recognize a client in later handshakes, in the same
way as with a session ticket. A client that offers a means to clear state
that can be used for tracking, such as session tickets, SHOULD clear the
cached information at the same time.

## Client Certificate Chain {#privacy-client}

TLS 1.3 encrypts the client's Certificate message. What the types of
{{client-cert}} add to the ClientHello is, without ECH, visible to an
observer.

With the 'client_cert' type, an observer sees the same fingerprint in every
handshake in which the client uses a certificate chain, with every server
for which the client has enabled the type. The observer can link these
handshakes. An observer that knows the certificate, for example, because
certificates are published or because it has seen the certificate in a TLS
1.2 handshake, can identify the client. A client SHOULD NOT use the
'client_cert' type without ECH unless the deployment accepts that observers
recognize the client. A client MUST only include a 'client_cert'
CachedObject in handshakes with servers to which it is going to present the
certificate chain.

The answer of the server reveals to the party that sent the ClientHello
whether the server has stored the certificate chain with that fingerprint.
A party that knows the certificate of a client, and that the server admits
to the handshake up to the EncryptedExtensions message, can thus learn
whether the client has authenticated to the server before. ECH does not
prevent this, as the party that probes is the client of the handshake. A
server for which this is a concern does not support the 'client_cert'
type.

With ECH, the fingerprint is sent in the ClientHelloInner and is not
visible to a passive observer. The ClientHelloInner is encrypted to a
static public key of the server: a party that obtains the corresponding
private key later can decrypt recorded handshakes and link them by the
fingerprint, which it cannot do with the handshakes themselves. If the ECH
configuration uses a key encapsulation mechanism that is not
quantum-resistant, the same holds for a party that records handshakes now
and has a quantum computer later.

With the 'client_cert_handle' type, the value in the ClientHello is
different in every handshake and can only be computed by the client and the
server of the previous handshake. The following is to be considered:

- A client that offers a handle, does not complete the handshake, and
  offers the same handle again can be linked across the two attempts. A
  client MAY send its Certificate message in full form after a failed
  handshake instead, by offering random bytes.

- A handle links a handshake to the previous handshake of the same client
  for the server. This does not tell the server anything it does not learn
  from the certificate.

- The server's answer is encrypted. The lengths of the client's flight
  reveal whether the Certificate message was sent in cached form, with
  any of the types.

With the 'client_cert_token' type, the value in the ClientHello is
different in every handshake as long as the client offers each token once,
and only the server can relate it to a certificate chain. What is listed
above for the handle holds for the token as well. In addition:

- The tokens of a server are protected by one key. A party that obtains
  the key can open the tokens in all handshakes that it recorded while the
  key was in use, link the handshakes of each client, and identify the
  clients whose certificates it knows. The handle has no counterpart: a
  party that reads the store of a server that uses handles can recognize
  the next handshake of each client and no earlier one. A server SHOULD
  change the key regularly and delete keys that it no longer uses.

- The CachedInfoToken message is encrypted. Its length shows an observer
  that the client offered the type and authenticated with a certificate.

- A server that issues tokens of another length than 60 bytes allows an
  observer to tell clients that have a token from clients that offer
  random bytes.

# IANA Considerations {#iana}

IANA is requested to add a reference to this document to the entry for
cached_info(25) in the "TLS ExtensionType Values" registry. The other
fields of the entry, including the value "CH, EE" in the "TLS 1.3" column,
remain unchanged.

IANA is requested to add the following entries to the "TLS
CachedInformationType Values" registry:

| Value | Description | Reference |
|---|---|---|
| TBD1 | client_cert | This document |
| TBD2 | client_cert_handle | This document |
| TBD3 | client_cert_token | This document |
{: #tab-iana title="New Cached Information Types"}

IANA is requested to add the following entry to the "TLS HandshakeType"
registry:

| Value | Description | DTLS-OK | Reference |
|---|---|---|---|
| TBD4 | cached_info_token | Y | This document |
{: #tab-iana-hs title="New Handshake Type"}

The exporter label used in {{client-handle}} begins with "EXPERIMENTAL" and
is used without registration {{RFC5705}}. A label to be registered in the
"TLS Exporter Labels" registry is to be chosen before publication.

--- back

# Example Encoding {#example-encoding}

This appendix uses the certificate from Appendix A of {{RFC7924}}, which is
560 bytes long. The server sends this certificate without further
certificates and without extensions in the CertificateEntry.

The TLS 1.3 Certificate handshake message in full form is 573 bytes long:

~~~
0b            msg_type = certificate
00 02 39      length = 569
00            length of certificate_request_context = 0
00 02 35      length of certificate_list = 565
00 02 30      length of cert_data = 560
30 82 02 2c ... 9e 57 45      cert_data (560 bytes)
00 00         length of extensions = 0
~~~

The input for the fingerprint is derived from this message as specified in
{{fingerprint-cert}} and is 570 bytes long:

~~~
0b            msg_type = certificate
00 02 36      length = 566
00 02 33      length of certificate_list = 563
00 02 30      length of certificate = 560
30 82 02 2c ... 9e 57 45      certificate (560 bytes)
~~~

The fingerprint is the SHA-256 hash over these 570 bytes:

~~~
08 6e ef b4 85 9a df e9 77 de fa c4 94 ff f6 b7
30 33 b4 ce 1f 86 b8 f2 a9 fc 0c 6b f9 86 05 af
~~~

This is the value given in Appendix A of {{RFC7924}}.

A client that has cached this certificate sends the following "cached_info"
extension in the ClientHello (40 bytes):

~~~
00 19         extension_type = cached_info
00 24         length of extension_data = 36
00 22         length of cached_info = 34
01            type = cert
20            length of hash_value = 32
08 6e ef b4 85 9a df e9 77 de fa c4 94 ff f6 b7
30 33 b4 ce 1f 86 b8 f2 a9 fc 0c 6b f9 86 05 af
~~~

A server that uses the cached form sends the following extension in
EncryptedExtensions (7 bytes):

~~~
00 19         extension_type = cached_info
00 03         length of extension_data = 3
00 01         length of cached_info = 1
01            type = cert
~~~

The Certificate handshake message in cached form is 42 bytes long:

~~~
0b            msg_type = certificate
00 00 26      length = 38
20            length of hash_value = 32
08 6e ef b4 85 9a df e9 77 de fa c4 94 ff f6 b7
30 33 b4 ce 1f 86 b8 f2 a9 fc 0c 6b f9 86 05 af
00 00 02      length of entries = 2
00 00         entry 1: length of extensions = 0
~~~

If the server stapled an OCSP response to the certificate, the extensions
of entry 1 would contain the "status_request" extension. The fingerprint
would not change.

A client that also offers an object for its own certificate chain appends a
second CachedObject. The extension is then 74 bytes long:

~~~
00 19         extension_type = cached_info
00 46         length of extension_data = 70
00 44         length of cached_info = 68
01            type = cert
20            length of hash_value = 32
08 6e ef b4 ... 86 05 af      fingerprint of the server's chain
TBD           type = client_cert or client_cert_handle
20            length of hash_value = 32
xx xx xx xx ... xx xx xx      fingerprint of the client's chain,
                              or handle
~~~

A server that uses the cached form for both Certificate messages sends the
following extension in EncryptedExtensions (8 bytes):

~~~
00 19         extension_type = cached_info
00 04         length of extension_data = 4
00 02         length of cached_info = 2
01            type = cert
TBD           type = client_cert or client_cert_handle
~~~

The client's Certificate message in cached form has the encoding shown
above for the server's, with the fingerprint of the client's certificate
chain.

With the 'client_cert_token' type, the second CachedObject of the
ClientHello carries a token of 60 bytes in place of the 32 bytes shown
above, and the extension is 102 bytes long. The server issues the token
for the next handshake in a CachedInfoToken message of 66 bytes:

~~~
TBD           msg_type = cached_info_token
00 00 3e      length = 62
TBD           type = client_cert_token
3c            length of hash_value = 60
xx xx xx xx ... xx xx xx      token
~~~

# Acknowledgments
{:numbered="false"}

TBD.
