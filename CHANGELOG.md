Forge ChangeLog
===============

## 2.0.0 - 2027-xx-xx

### Changed
- **BREAKING**: Node.js 22 or later is required. Older versions are no longer
  tested.
- Update the test tools. The unit tests use the current mocha, and run in
  Chromium, Firefox, and WebKit with esbuild and Playwright. This replaces the
  Karma, Browserify, and Sauce Labs setup.

## 1.7.0 - 2026-12-30

### Security
- **MODERATE**: Denial of service in TLS via many heartbeat requests in one
  record.
  - `forge.tls` didn't ignore the padding of a heartbeat message, and read more
    messages from it. A peer could send one record of 16 KiB with 5461 requests.
    Each one got its own encrypted response, about 18 times as much data in
    total, and blocked the event loop for up to a second. No client certificate
    is needed for this if the server doesn't require one. Now a record has one
    message, as in RFC 6520.
  - A client also answers several HelloRequest messages in one record only once.
  - Reported by @S1uMaker.
  - CVE ID: [CVE-TBD]()
  - GHSA ID: [GHSA-48r5-wwq4-2qgr](https://github.com/digitalbazaar/forge/security/advisories/GHSA-48r5-wwq4-2qgr)
- **MODERATE**: Denial of service in TLS via input after a connection ended.
  - After a TLS connection failed, `process()` still stored all data that it got
    but never read it. The same happened for a client after the server closed the
    connection. A peer could cause a failure before the handshake and then
    send data until the process ran out of memory or `process()` threw an error
    at about 512 MiB. Applications that close the socket in the `error`
    and `closed` handlers, `forge.tls.wrapSocket()`, and `forge.http` are not
    affected.
  - Reported by Raiders (@Raiders0786).
  - CVE ID: [CVE-TBD]()
  - GHSA ID: [GHSA-j6v4-636h-2898](https://github.com/digitalbazaar/forge/security/advisories/GHSA-j6v4-636h-2898)
- **MODERATE**: RC2 uses a fixed key if a key buffer is used more than once.
  - Creating an RC2 cipher with a key given as a byte buffer emptied the buffer.
    The next cipher that was created with the same buffer got an empty key,
    without an error, and encrypted data that anyone can decrypt. Keys given as
    strings are not affected.
  - **NOTE**: If you use RC2 with a key buffer for more than one cipher, treat
    the data that was encrypted after the first use as public, and encrypt it
    again. It can be decrypted with an empty string as the key.
  - **NOTE**: Creating a cipher to encrypt with an empty key now throws an error.
  - Reported by @notzenco.
  - CVE ID: [CVE-TBD]()
  - GHSA ID: [GHSA-5gg3-2xj6-mvj6](https://github.com/digitalbazaar/forge/security/advisories/GHSA-5gg3-2xj6-mvj6)
- **MODERATE**: Decrypting PKCS#7 messages reveals if the RSA padding is valid.
  - `decrypt()` of PKCS#7 `EnvelopedData` had different errors for an encrypted
    key with invalid PKCS#1 v1.5 padding and one with valid padding. An attacker
    who can send very many messages to an application, and can tell if it
    decrypted them, could decrypt a message that was sent to someone else
    (Bleichenbacher's attack). The private key is not revealed. Now decryption
    continues with another key if the padding is invalid, as in RFC 3218 and in
    OpenSSL.
  - **NOTE**: Decrypting with the wrong private key now has the error "Symmetric
    decryption failed." instead of "Encryption block is invalid.". In about 1 of
    256 cases there is no error, and the content is random data. Use
    `findRecipient()` to find the right recipient instead of trying keys.
  - **NOTE**: `decrypt()` of a private key still throws an error if the padding is
    invalid. Protocols that use it need their own protection, or RSA-OAEP.
  - Reported by @AmirWilayah, @notzenco and Raiders (@Raiders0786).
  - CVE ID: [CVE-TBD]()
  - GHSA ID: [GHSA-wvxr-g9gj-rrpp](https://github.com/digitalbazaar/forge/security/advisories/GHSA-wvxr-g9gj-rrpp)
- **MODERATE**: Alternative names in certificate requests can be hidden.
  - Two malformed forms of a `subjectAltName` extension were read without an
    error, but with other names than OpenSSL reads. An application that checks
    the names in a certificate request and then copies the extension to a
    certificate could issue a certificate for a name that it didn't see.
  - **NOTE**: `asn1.fromDer()` now throws an error for tag numbers above 30. It
    doesn't support them, and read wrong data before.
  - **NOTE**: Reading a certificate or a request now throws an error if
    `subjectAltName`, `issuerAltName` or `extKeyUsage` isn't a SEQUENCE, or if a
    mail address, DNS name or URI in it is constructed.
  - Reported by Raiders (@Raiders0786).
  - CVE ID: [CVE-TBD]()
  - GHSA ID: [GHSA-v6p7-jm4p-3j8h](https://github.com/digitalbazaar/forge/security/advisories/GHSA-v6p7-jm4p-3j8h)

### Fixed
- Fix using a TLS client connection again if data arrived after it was closed.
- `forge.rc2` doesn't change an IV given as a byte buffer anymore. It had the
  last encrypted block after its first use.
- Reject X.509 certificates and certification requests with additional elements
  after the signature. They were ignored, so anyone could add them without
  making the signature invalid. OpenSSL rejects such certificates too.
  - **NOTE**: Reading such a certificate or request now throws an error.
  - Reported by @S1uMaker.
- Read X.509 certificates with an `issuerUniqueID` or `subjectUniqueID` as in
  RFC 5280. The IDs and all extensions of such a certificate were ignored, so
  critical extensions and name constraints weren't checked for it. It couldn't
  be used as a CA certificate.
  - **NOTE**: Reading a certificate with unexpected elements between or after
    the fields of the `TBSCertificate` now throws an error. They were ignored
    too.
  - Reported by @helmipradita.
- `asn1.toDer()` doesn't remove a leading 0x00 or 0xFF byte from values with the
  context-specific tag 2 anymore. It did this for INTEGERs with the same tag
  number, and changed a `subjectUniqueID` when a certificate was written again.
- Reject more PEM data where OpenSSL skips the first message and reads a later
  one: with other text after the BEGIN or END marker of the first message, with
  characters in its body that aren't base64 or whitespace, or if the later
  message is after exactly 254 bytes on its line, or a multiple of that.
  - **NOTE**: Such data now throws an error. A malformed message without a later
    one, and several messages that are all indented, are still read.
  - Reported by Inanna Malick (@inanna-malick).
- Reject AES-GCM IVs and additional data given as an object with an invalid
  `read` offset. With an infinite offset, the IV was used like an empty one,
  which reveals the hash subkey. Don't use IVs from others, also with this fix:
  if an IV is used twice with the same key, AES-GCM isn't secure.
  - Reported by zx (@manus-use).
- Limit the sizes of RSA private keys: primes of at most 8192 bits, a public
  exponent within the limits for public keys, and `dP` and `dQ` smaller than
  their primes. A crafted private key could block for more than a minute.
  - **NOTE**: Using a private key above these limits now throws an error. Keys
    of up to 16384 bits with two primes of the same size still work.
  - Reported by Raiders (@Raiders0786).
- [x509] `setExtensions()` of a certificate doesn't change the given extensions
  anymore. If they were used again for another certificate, it got the encoded
  values of the first one, such as its alternative names and key identifier.
  - **NOTE**: `cert.extensions` is now a new array with copies of the given
    extensions.
  - Reported and fixed by @hikaru0706.
- [x509] `setAttributes()` and `addAttribute()` of a certification request don't
  change the given attributes and their extensions anymore either.
- [tls] Sockets from `forge.tls.wrapSocket()` call `closed` only once if the
  server closes the connection.
  - Reported by @ZeroOps-HQ.
- [http] Fix a TypeError if a server closes an idle connection or sends other
  data on it, or if a socket can't connect with `primeTlsSockets`.
- [http] Fix the default `Host` header, which was the whole origin such as
  `https://example.com`, and pass the default port to the socket if the URL has
  none.
- [tls] Fix `setSessionCache()` of sockets from `forge.tls.wrapSocket()`. It
  always threw an error.
- [tls] Read handshake messages that are split over several records. They only
  worked in one record, so connecting to a server with a certificate chain of
  more than 16 KiB failed. The size of a message is limited to 128 KiB.
- [tls] Call `error` once if `getPrivateKey` doesn't return a PEM-formatted
  private key. Some values caused a TypeError, others two calls.
- [x509] Read all flags of a `keyUsage` or `nsCertType` extension. If its bits
  were also valid ASN.1, it had no flags.
  - **NOTE**: Reading a certificate or a request with a constructed BIT STRING
    in such an extension now throws an error. OpenSSL reads its flags, but it
    isn't valid DER.
- [pem] Reject an encrypted message without a `DEK-Info` header. The check for
  it never ran.
- [pkcs7] `messageFromAsn1()` and `messageFromPem()` have an error message for a
  message without content, instead of a TypeError.
- [pkcs7] Fix a TypeError when writing a message with
  `unauthenticatedAttributes`.

## 1.6.0 - 2026-12-28

### Security
- **MODERATE**: Resumed TLS connections to a server can be replayed.
  - A `forge.tls` server used the same server random for every resumption of a
    session. A network attacker who recorded a resumed connection could send
    the same bytes to the server again. The server accepted them as a new
    connection of the same client, also with `verifyClient`, and processed
    the application data again. The attacker can't read or change the data.
    Only servers with a `sessionCache` are affected.
  - Reported by Bhabani Sankar Das (@007bsd).
  - CVE ID: [CVE-TBD]()
  - GHSA ID: [GHSA-77vm-jqgc-x9wh](https://github.com/digitalbazaar/forge/security/advisories/GHSA-77vm-jqgc-x9wh)
- **MODERATE**: Ed25519 signatures of UTF-8 messages cover other text in
  browsers.
  - Without a global `Buffer`, as in browsers, `ed25519.sign()` and
    `ed25519.verify()` ignored `encoding: 'utf8'` and used only the low byte of
    each character of a string message. The signature of a text with characters
    above U+00FF was also valid for another text. For example, a signature of
    "adm\u0169n" was valid for "admin". Someone who can choose a part of a
    signed text could get a signature for a text that the signer didn't see.
    Node.js, messages that are not strings, and the `md` option are not
    affected.
  - Reported by Bhabani Sankar Das (@007bsd).
  - CVE ID: [CVE-TBD]()
  - GHSA ID: [GHSA-v3vf-h8hh-9hjq](https://github.com/digitalbazaar/forge/security/advisories/GHSA-v3vf-h8hh-9hjq)
- **MODERATE**: Denial of service in RSA-KEM via a public key with a very small
  modulus.
  - `kem.encrypt()` of `forge.kem.rsa` never returned for an RSA public key
    with a modulus of 1 or 2, which blocks the event loop. The limits on public
    keys that were added in 1.4.5 were only checked later. Only applications
    that use RSA-KEM with public keys from others are affected.
  - Reported by Bhabani Sankar Das (@007bsd).
  - CVE ID: [CVE-TBD]()
  - GHSA ID: [GHSA-pfg3-2pqj-6j84](https://github.com/digitalbazaar/forge/security/advisories/GHSA-pfg3-2pqj-6j84)

### Fixed
- [tls] Use a new server random when a server resumes a session, as required by
  RFC 5246.
- [ed25519] Encode a string message with `encoding: 'utf8'` as UTF-8 if there
  is no global `Buffer`.
  - **NOTE**: In browsers, signatures of such messages with characters other
    than ASCII were not valid in Node.js or other implementations. They are
    now, but signatures that older versions made in a browser for such
    messages fail to verify.
- [docs] Use `forge.util.createBuffer()` to encode the password in the Ed25519
  seed example. `forge.util.ByteBuffer` has no encoding parameter.
- [kem] Reject RSA public keys with a modulus of less than 3.
- [pem] Reject a string in `pem.decode()` if its first message has other text
  or spaces before the BEGIN marker on the same line, and a later message has
  not. OpenSSL and Node.js skip the first message in this case, as with
  GHSA-2c5r-wgj8-9fr5 in 1.5.0. Reported by Bhabani Sankar Das (@007bsd).
  - **NOTE**: Such strings are now an error. Strings in which all messages are
    indented can still be read.
- [pem] Apply the checks of 1.5.0 for truncated and malformed messages also to
  a first message after a byte order mark.
- [x509] Reject chains with an rfc822Name constraint if an `emailAddress` in a
  subject has a constructed encoding, which can't be checked. In 1.5.0, such an
  address was not checked. Reported by Bhabani Sankar Das (@007bsd).
- [x509] Reject chains with a dNSName constraint if the common name has a
  constructed encoding and there are no DNS names in subjectAltName. Such a
  name was not checked.
- [util] Return `null` in `bytesFromIP()`, `bytesFromIPv4()` and
  `bytesFromIPv6()` for malformed IP addresses. Text after a number was
  ignored, so a certificate for `1.2.3.4evil` was issued for `1.2.3.4`, and some
  malformed IPv6 addresses were changed or had a wrong length. Reported by
  @inanna-malick.
  - **NOTE**: IPv4 addresses with leading zeros, such as `010.0.0.1`, are
    rejected too, since some software reads them as octal.
- [util] Fix `bytesFromIPv6()` for addresses with `::` at the start and seven
  groups, such as `::2:3:4:5:6:7:8`. The result had 14 bytes.
- [rsa] Reject private keys if the modulus is not the product of the two primes.
  Signing or decrypting with a key with a prime of 0, or with a very small
  modulus, never returned.
- [jsbn] Return zero from `BigInteger.modPow()` if the modulus is zero or
  negative, like `modInverse()`. It could loop forever.
- [asn1] Reject BMPStrings with an odd length. The first byte of the next value
  was read as a part of the string.
- [tls] Only use the cipher suites of the `cipherSuites` option. A server used
  any supported cipher suite that a client offered, and a client accepted one
  that it did not offer.
  - **NOTE**: A server that sets `cipherSuites` now refuses clients that offer
    none of these cipher suites. There is no change without the option.
- [tls] Only resume a session with its cipher suite, as required by RFC 5246.
- [tls] Do not send a heartbeat request before the first handshake is complete
  or after the connection is closed. The payload was not encrypted.
  `prepareHeartbeatRequest()` returns false now, like `prepare()`.
- [tls] Check the length of the premaster secret in a server.
- [tls] Keep the sessions of an object that is passed to
  `createSessionCache()` if there is no capacity. They were deleted. With a
  capacity, the cache could grow without a limit.

## 1.5.0 - 2026-12-27

### Security
- **HIGH**: Host name check of `forge.http` ignores the names in
  subjectAltName.
  - The default certificate check of `http.createClient()`, which `forge.xhr`
    uses too, compared the host of a URL only with the subject's common name.
    Name constraints don't apply to a common name if there are DNS names in
    subjectAltName. The holder of a CA certificate that is constrained to
    other names could issue a certificate that was accepted for any host. The
    `forge.tls` client example in the README had the same check. Applications
    that copied it should update their `verify` callback. `forge.http` and
    `forge.xhr` are not part of `require('node-forge')`.
  - Reported by @advisory-echo, Yash Verma (@Snakeyes156) and Lukasz Mikula
    (@0xluk3).
  - CVE ID: [CVE-2026-159117](https://www.cve.org/CVERecord?id=CVE-2026-159117)
  - GHSA ID: [GHSA-9qhm-wq3j-j774](https://github.com/digitalbazaar/forge/security/advisories/GHSA-9qhm-wq3j-j774)
- **HIGH**: Denial of service via many signature checks in certificate chain
  verification.
  - `pki.verifyCertificateChain()` checks each signature in a chain with the
    key of the next certificate, before it is known if the chain is trusted.
    Since 1.4.5 the time for one check is limited, but the number of checks
    was not. An untrusted chain of 47 certificates (64 KB) with large RSA
    public exponents blocks the event loop for 10 seconds or more. TLS peers
    can send such a chain to a `forge.tls` client, or to a server with
    `verifyClient` enabled.
  - Reported by Bhabani Sankar Das (@007bsd).
  - CVE ID: [CVE-2026-159083](https://www.cve.org/CVERecord?id=CVE-2026-159083)
  - GHSA ID: [GHSA-6jp5-wpxx-g65c](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6jp5-wpxx-g65c)
- **MODERATE**: Restrictions of an issuer in the CA store are not enforced.
  - `pki.verifyCertificateChain()` only checked the basicConstraints and
    keyUsage extensions of certificates in the chain. If the last certificate
    was issued by a certificate from the CA store that is not in the chain,
    these extensions of the issuer were ignored. The holder of the key of a
    certificate in the CA store that is not a CA, or of a CA below one with a
    pathLenConstraint, could issue certificates that should be rejected.
  - Reported by @iamatownboy, @Torch4084 and @m0nk3ygod.
  - CVE ID: [CVE-2026-159116](https://www.cve.org/CVERecord?id=CVE-2026-159116)
  - GHSA ID: [GHSA-j9p8-jr9h-jf4f](https://github.com/digitalbazaar/forge/security/advisories/GHSA-j9p8-jr9h-jf4f)
- **LOW**: Certificates can be changed without invalidating their signature
  through another encoding.
  - `cert.verify()` and `pki.verifyCertificateChain()` hashed a DER encoding
    of the parsed certificate instead of the received bytes, and did not
    compare its two signature algorithm fields. Without any key, a certificate
    could be changed to have the serial number 0005 instead of 05, or
    different bytes, and still verify. An application that finds revoked
    certificates by `serialNumber` or fingerprint could miss it. The names,
    key and extensions of a certificate could not be changed.
  - Reported by @inanna-malick and Bhabani Sankar Das (@007bsd).
  - CVE ID: [CVE-2026-159115](https://www.cve.org/CVERecord?id=CVE-2026-159115)
  - GHSA ID: [GHSA-4f24-j528-49r3](https://github.com/digitalbazaar/forge/security/advisories/GHSA-4f24-j528-49r3)
- **LOW**: PEM messages can be read differently than by other parsers.
  - `pem.decode()` could take the first message of a PEM string for the
    headers of a later one if a blank line follows it, and skipped a message
    that has no END line before the next BEGIN line, or that has an invalid
    character, such as a control character at the end of a line. In these
    cases it returned a later message, while OpenSSL and Node.js read the
    first one. An application that checks a certificate or CSR with node-forge
    and then passes the same PEM string, not the parsed object, to another
    parser can be made to use a certificate or CSR that was not checked.
  - Reported by Stephan Lipp (@sphl, Ada Logics), found with Anthropic's
    Claude.
  - CVE ID: [CVE-2026-159085](https://www.cve.org/CVERecord?id=CVE-2026-159085)
  - GHSA ID: [GHSA-2c5r-wgj8-9fr5](https://github.com/digitalbazaar/forge/security/advisories/GHSA-2c5r-wgj8-9fr5)
  - Anthropic ID: [ANT-2026-9GC21KRQ](https://red.anthropic.com/2026/cvd/findings/ANT-2026-9GC21KRQ)
- **LOW**: X.509 name constraints are not applied to SmtpUTF8Mailbox names.
  - `pki.verifyCertificateChain()` didn't check SmtpUTF8Mailbox otherNames
    (RFC 9598), the form for internationalized mail addresses, against
    rfc822Name constraints. A CA that is constrained to some mail domains
    could issue certificates for addresses in others. Only applications that
    read such names from `altNames` themselves are affected. Host names are
    not affected.
  - Reported by @m0nk3ygod and Andri Pétur Hafþórsson (@AndriGitDev).
  - CVE ID: [CVE-2026-159084](https://www.cve.org/CVERecord?id=CVE-2026-159084)
  - GHSA ID: [GHSA-8vcw-c7rf-mfwq](https://github.com/digitalbazaar/forge/security/advisories/GHSA-8vcw-c7rf-mfwq)

### Fixed
- [http] Check the host of a URL against the DNS names in subjectAltName, with
  support for wildcards such as `*.example.com`. The common name is only used
  if there are no DNS names.
  - **NOTE**: IP addresses must be in subjectAltName. Certificates that have
    the host only in the common name are rejected if they have other DNS names,
    or if the host is an IP address. Browsers, Node.js and OpenSSL do the same.
- [docs] Check subjectAltName in the `forge.tls` client example.
- [x509] Check the issuer of a certificate chain in the CA store, also if it is
  not in the chain: its basicConstraints must have the cA flag, its keyUsage the
  keyCertSign bit, and its pathLenConstraint must not be exceeded.
  - **NOTE**: Chains issued by such a certificate were accepted if they didn't
    include it, and are now rejected. Missing extensions and expired issuers in
    the CA store are still accepted.
- [x509] Limit the total work to verify signatures with the keys of a chain in
  `pki.verifyCertificateChain()`.
  - **NOTE**: The limit is about 480 certificates with 2048-bit keys, 120 with
    4096-bit keys, or 7 with 16384-bit keys, and fewer for keys with a public
    exponent larger than 65537. Longer chains are rejected.
- [x509] Count each attribute of a directoryName subtree for the limit on name
  constraint checks. An untrusted chain of 3.7 MB with long directory names
  could block `pki.verifyCertificateChain()` for 27 seconds.
- [x509] Verify the signatures of certificates and certification requests
  over the received bytes.
  - **NOTE**: Certificates and requests that were changed to another encoding
    after they were signed, for example with non-minimal lengths, fail to
    verify now. If they were signed that way, they now verify.
- [x509] Reject the signature of a certificate if its `signatureAlgorithm` and
  `signature` fields differ, as required by RFC 5280.
  `cert.siginfo.algorithmsDiffer` is `true` for such a certificate.
- [asn1] Keep the received bytes of a SEQUENCE in `asn1.fromDer()`, in the
  property `receivedBytes`. The property is not enumerable.
- [pem] End a PEM message at its first matching END line in `pem.decode()`, and
  reject a BEGIN line that follows another one with no END line between them,
  and a message with an invalid character.
  - **NOTE**: A string with a truncated message followed by another message, or
    with a malformed message, is now an error. Previously such a message was
    skipped.
- [x509] Apply rfc822Name constraints to SmtpUTF8Mailbox otherNames.
  - **NOTE**: Chains with an rfc822Name constraint are now rejected if such a
    name violates it, or can't be checked because it is malformed or its domain
    is not ASCII.
- [x509] Reject chains with a directoryName constraint if a name to check has
  an empty RelativeDistinguishedName. In 1.4.6, an excluded subtree didn't
  match a name that starts with one. Reported by @Dappzx.
- [x509] Decode an `emailAddress` in a subject by its string type before it is
  checked against rfc822Name constraints. An excluded subtree didn't match a
  UniversalString. Reported by Andri Pétur Hafþórsson (@AndriGitDev) and
  Bhabani Sankar Das (@007bsd).
- [x509] Check a common name against dNSName constraints also if it is not valid
  for its string type. Since 1.4.5, a host name such as "evil.com" in a
  UniversalString was not checked, although `cert.subject.getField('CN').value`
  is the host name.
- [x509] Read a malformed `basicConstraints` extension as one with no `cA`
  flag. For example, a context-specific type with the tag number of BOOLEAN
  was read as the flag. Reported by Bhabani Sankar Das (@007bsd).
- [x509] Ignore names in `subjectAltName` and `issuerAltName`, and OIDs in
  `extKeyUsage`, that have the wrong tag class, and reject an extension with
  such a `critical` flag. A `critical` flag that is not one byte is critical.
- [tls] Only resume a TLS session as a server if the client asks for the same
  host name (SNI) as when the session was established, as required by RFC 6066.
  Otherwise, a full handshake is done. Reported by Bhabani Sankar Das (@007bsd).
- [docs] Document that servers that share a session cache must accept the same
  client certificates.
- [tls] Return `false` from `prepare()` if the first handshake is not complete
  or the connection is closed. The data was passed to `tlsDataReady` without
  encryption.
- [tls] Ignore the result of `getSignature` if the connection was closed in the
  meantime. It caused an uncaught `TypeError` in a client.
- [tls] Send a new session ID to a client that asks to resume a session that a
  server does not have, also if the server has no session cache. The client
  took it as resumed, and failed.
- [tls] Don't call `connected` after `closed` if the peer closes the connection
  while the last handshake message is sent, and don't call `error` twice if a
  client certificate can't be sent.
- [util] Reject a misplaced "=" in `util.decode64()`, which is also used to
  read PEM.
  - **NOTE**: This includes text with too many "=" at the end, such as
    "QUJD=". It was decoded with additional bytes after the data. Text
    without padding, and base64 values that follow each other, are decoded as
    before. `pem.decode()` throws for a string with such a message, for example
    a PGP message with a checksum line.
- [asn1] Reject characters above 0xFF in `asn1.fromDer()`, and in
  `asn1.toDer()` for all types except BMPString. Such characters are not
  bytes, and were converted differently by the hash functions.
  - **NOTE**: Text in ASN.1 objects that are created with `asn1.create()` must
    be encoded, for example with `util.encodeUtf8()`. Subject, issuer and
    alternative names of certificates are encoded by node-forge.
- [pbe] Reject PBES2 and PKCS#12 PBE iteration counts below 1 or above 32
  bits. Some were read as 1.
- [pkcs12] Limit the sum of all iteration counts in a PKCS#12 file to 10 times
  `pbe.maxIterations`. A small file with many encrypted parts, each below the
  limit added in 1.4.5, could still block the event loop for hours.
  - **NOTE**: With the default of 1000000, the sum may be at most 10000000. For
    example, that is enough for 200 keys with 50000 iterations each.
- [x509] If both an `id` and a `name` are passed to `cert.getExtension()`,
  return only an extension that matches both. An extension without a name is
  still found by its `id`.
- [rsa] Fix an endless loop when signing or decrypting with a private key that
  has a very small prime `p`. Such a key can only come from an untrusted source.
- [aes] Reject typed arrays with elements of more than one byte, and a
  `DataView`, as the IV or additional data for AES-GCM. Only the low byte of
  each element was used, so different values gave the same result, and a
  `DataView` as additional data was ignored.
  - **NOTE**: Convert such a value `x` with
    `new Uint8Array(x.buffer, x.byteOffset, x.byteLength)`. To read data that
    was encrypted with one before, use `new Uint8Array(x)`, which has the same
    bytes as were used, or no additional data for a `DataView`.
- [x509] Ignore the unused bits of the BIT STRINGs in the `keyUsage` and
  `nsCertType` extensions. A certificate with nonzero unused bits could be
  read as if it had more key usages, such as `keyCertSign`. Values that are
  not a BIT STRING have no flags.
- [asn1] Return an invalid date from `asn1.utcTimeToDate()` and
  `asn1.generalizedTimeToDate()` for times that are out of range, such as
  month 13. They were adjusted to another date.
  `pki.verifyCertificateChain()` rejects certificates with such dates.
- [asn1] Read the minutes of a time offset such as `+0530`. They were wrong
  unless written as `+05'30'`. Certificates must use GMT, without an offset.
- [pkcs7] Reject a `signingTime` attribute that is not a valid date.
- [docs] Document that `forge.tls` does not check host names or extended key
  usage.

## 1.4.6 - 2026-12-26

### Security
- **HIGH**: Denial of service via long host names in X.509 name constraint
  checks.
  - The wildcard checks added in 1.4.5 for GHSA-v534-89xw-5wvm scanned a
    host name again for each `*` in a commonName, and for each excluded
    dNSName subtree. A certificate chain with a very long host name (hundreds
    of kilobytes), or a long one and many excluded subtrees, blocks
    `pki.verifyCertificateChain()` for seconds. The chain does not need to
    be trusted, so TLS peers can send one. Only 1.4.5 is affected.
  - Reported by @manus-pi.
  - CVE ID: [CVE-2026-161287](https://www.cve.org/CVERecord?id=CVE-2026-161287)
  - GHSA ID: [GHSA-54mv-5qqw-jjmg](https://github.com/digitalbazaar/forge/security/advisories/GHSA-54mv-5qqw-jjmg)
- **HIGH**: TLS certificate verification bypass when replies are processed
  synchronously.
  - When a TLS connection refused the certificate of its peer, it sent the
    fatal alert before it was marked as failed. If the `tlsDataReady` handler
    passes the reply of the peer to `process()` before it returns, a server
    that ignores the alert could complete the handshake, exchange application
    data, and have its session cached. Later connections that use the same
    session cache could then resume that session without verifying a
    certificate, even if they process replies asynchronously. Connections
    over `net.Socket`, as in the README, are not affected by themselves.
  - Reported by Stephan Lipp (@sphl, Ada Logics), found with Anthropic's
    Claude.
  - CVE ID: [CVE-2026-161286](https://www.cve.org/CVERecord?id=CVE-2026-161286)
  - GHSA ID: [GHSA-7v6x-962f-pq9p](https://github.com/digitalbazaar/forge/security/advisories/GHSA-7v6x-962f-pq9p)
  - Anthropic ID: [ANT-2026-TQT4E8CF](https://red.anthropic.com/2026/cvd/findings/ANT-2026-TQT4E8CF)
- **HIGH**: TLS server certificate verification bypass via sessions of other
  hosts.
  - A TLS client offered the first session in its session cache to any server.
    No certificate is verified when a session is resumed, so a host that the
    client connected to before could impersonate another one. Only clients
    that use one `tls.createSessionCache()` for connections to different
    hosts are affected.
  - Reported by:
    - Bhabani Sankar Das (@007bsd).
    - @inanna-malick.
  - CVE ID: [CVE-2026-161284](https://www.cve.org/CVERecord?id=CVE-2026-161284)
  - GHSA ID: [GHSA-wh4r-fjr5-fj52](https://github.com/digitalbazaar/forge/security/advisories/GHSA-wh4r-fjr5-fj52)
- **HIGH**: Certificates can be changed without invalidating their signature
  through a misplaced "=" in base64 data.
  - `util.decode64()`, which is also used to read PEM, decoded a "=" at the
    start of a group of four characters to a character above 0xFF. The hash
    functions can drop the high bits of such a character, while the
    parsers use them. By editing the PEM data of a certificate, without any
    key, an explicit `cA` value of FALSE could be read as TRUE, so that the
    holder of the certificate could issue others that
    `pki.verifyCertificateChain()` accepted. The value of a public key or
    signature could also be read differently.
  - Reported by Stephan Lipp (@sphl, Ada Logics), found with Anthropic's
    Claude.
  - CVE ID: [CVE-2026-161164](https://www.cve.org/CVERecord?id=CVE-2026-161164)
  - GHSA ID: [GHSA-q5xr-2c22-5qfr](https://github.com/digitalbazaar/forge/security/advisories/GHSA-q5xr-2c22-5qfr)
  - Anthropic ID: [ANT-2026-7MFTX9TZ](https://red.anthropic.com/2026/cvd/findings/ANT-2026-7MFTX9TZ)
- **MODERATE**: TLS client certificate requirement bypass via session
  resumption.
  - A TLS server with `verifyClient` set to `true` resumed sessions that were
    established without a client certificate. Only servers that share a
    session cache with a server that does not require a client certificate are
    affected.
  - Reported by @inanna-malick.
  - CVE ID: [CVE-2026-161283](https://www.cve.org/CVERecord?id=CVE-2026-161283)
  - GHSA ID: [GHSA-w9q8-q27m-pgqx](https://github.com/digitalbazaar/forge/security/advisories/GHSA-w9q8-q27m-pgqx)
- **MODERATE**: ASN.1 BMPString values accepted as OCTET STRINGs.
  - A BMPString was accepted in three places that require an OCTET STRING:
    chunked PKCS#7 data in a PKCS#12 file, the value of a certificate or CSR
    extension, and the certificate in a PKCS#12 certificate bag. It is read
    as a string of 16-bit characters, but the hash functions drop or misplace
    the high bits of characters above 0xFF, so a MAC or signature can match
    although the parsed data differs from what was authenticated. An attacker
    can change a certificate in a PKCS#12 file without the password and
    without failing the MAC check, get a changed certificate accepted by
    `pki.verifyCertificateChain()`, or get a CA that is built with node-forge
    and copies extensions from CSRs to sign names it did not check.
  - Reported by Stephan Lipp (@sphl, Ada Logics), found with Anthropic's
    Claude.
  - CVE ID: [CVE-2026-161285](https://www.cve.org/CVERecord?id=CVE-2026-161285)
  - GHSA ID: [GHSA-gf9w-p28v-g2cc](https://github.com/digitalbazaar/forge/security/advisories/GHSA-gf9w-p28v-g2cc)
  - Anthropic ID: [ANT-2026-MDASD9W3](https://red.anthropic.com/2026/cvd/findings/ANT-2026-MDASD9W3)
- **MODERATE**: Certificates can be issued for a different name if a name has
  characters above 0xFF.
  - Only the low byte of such a character was written for subject and issuer
    values without a `valueTagClass`, and for alternative names. For example,
    a certificate for "adm\u0169n" was issued for "admin". An application
    that checks requested names before it issues certificates with node-forge
    could sign a name that it would have refused.
  - Reported by Stephan Lipp (@sphl, Ada Logics), found with Anthropic's
    Claude.
  - CVE ID: [CVE-2026-159119](https://www.cve.org/CVERecord?id=CVE-2026-159119)
  - GHSA ID: [GHSA-v27q-xm59-5w47](https://github.com/digitalbazaar/forge/security/advisories/GHSA-v27q-xm59-5w47)
  - Anthropic ID: [ANT-2026-TPZ13JW4](https://red.anthropic.com/2026/cvd/findings/ANT-2026-TPZ13JW4)
- **LOW**: X.509 name constraints bypass via multi-valued RDNs.
  - directoryName constraints were compared without the boundaries of relative
    distinguished names (RDNs). A certificate with the subject
    `O=Good+OU=Evil` was accepted for a permitted subtree of `O=Good`, and
    an excluded RDN with more than one attribute was not found if a
    certificate had the attributes in another order.
  - Reported by @san3ncrypt3d.
  - CVE ID: [CVE-2026-159118](https://www.cve.org/CVERecord?id=CVE-2026-159118)
  - GHSA ID: [GHSA-cr65-7wx4-q5vw](https://github.com/digitalbazaar/forge/security/advisories/GHSA-cr65-7wx4-q5vw)

### Fixed
- [x509] Scan host names only once when checking wildcards against name
  constraints in `pki.verifyCertificateChain()`.
- [tls] Mark a connection as failed before sending a fatal alert, so that
  nothing more is processed. If sending the alert throws, still call the
  `error` handler and close the connection.
- [tls] Only resume a TLS session as a client if it was established with the
  same `virtualHost`, and as a server with `verifyClient` set to `true` if it
  was established with a client certificate. Otherwise, a full handshake is
  done. Without a `virtualHost`, a client only resumes a session if its ID is
  passed to `handshake()`.
- [tls] Don't add a session to a session cache twice.
- [util] Never decode a misplaced "=" to a character above 0xFF in
  `util.decode64()`. The result is now the same as with
  `util.binary.base64.decode()`.
- [pkcs12] Require the chunks of PKCS#7 data, and the certificate in a
  certificate bag, to be OCTET STRINGs.
- [x509] Require certificate and CSR extension values to be OCTET STRINGs.
- [x509] Check the ASN.1 types of RSASSA-PSS parameters. A parameter with
  another type is now treated as absent.
- [x509] Encode subject and issuer values with characters above 0xFF as
  UTF8Strings, unless they are BMPStrings. Encode such characters in
  alternative names and CRL distribution points as UTF-8.
- [x509] Compare directoryName constraints by RDN, with the attributes of an
  RDN in any order.
- [x509] Prefer current extensions over deprecated ones with the same name in
  `cert.getExtension()`, for example 2.5.29.19 over 2.5.29.10 for
  `basicConstraints`. A deprecated extension is still returned if it is the
  only one. Reported by @toyo99-rgb.
- [x509] Read RSASSA-PSS salt lengths of 128 or more correctly. Valid
  signatures of certificates and certification requests with such a salt length
  failed to verify.
- [x509] Reject certificates with validity dates that can't be parsed in
  `pki.verifyCertificateChain()`. Such dates were ignored.

## 1.4.5 - 2026-12-13

### Security
- **HIGH**: `basicConstraints` bypass via duplicate extensions in
  certificate chain verification.
  - `pki.verifyCertificateChain()` accepts certificates that contain the
    same extension more than once, which RFC 5280 forbids, and uses only the
    first copy. A certificate whose first `basicConstraints` and `keyUsage`
    extensions allow it to act as a CA is accepted as one, even if later
    copies say it is not a CA or set a `pathLenConstraint`. An attacker who
    obtains such a certificate from a trusted CA that copies extensions from
    certificate requests and adds its own can issue certificates for any
    name that node-forge accepts as valid. This is the same outcome as
    GHSA-5x38-2vff-x55p, with the current extension OIDs.
  - Reported by:
    - @Yeaseen.
    - @jpabeem.
    - EZO Labs Security (@superbot-helper).
    - @samsonmaximus.
    - Aditay Kumar (Aditya Sunny; @adityasunny06help-coder).
  - CVE ID: [CVE-2026-161320](https://www.cve.org/CVERecord?id=CVE-2026-161320)
  - GHSA ID: [GHSA-4f2g-8g52-xpr2](https://github.com/digitalbazaar/forge/security/advisories/GHSA-4f2g-8g52-xpr2)
- **HIGH**: X.509 name constraints of a trust anchor are not applied when the
  chain ends in a self-issued certificate.
  - `pki.verifyCertificateChain()` applies the nameConstraints of the trust
    anchor that issued the last certificate in the chain only if that
    certificate is not self-issued. A chain that ends in a certificate with
    the anchor's name, signed by the anchor, is verified without the
    anchor's constraints, so a name-constrained trust anchor can be used to
    issue certificates for names outside its permitted subtrees, or inside
    its excluded subtrees. Exploitation requires the private key of a
    name-constrained certificate in the CA store. This case was not covered
    by the fix for GHSA-3cc4-3294-vgjf in 1.4.3.
  - Reported by:
    - Bhabani Sankar Das (@007bsd).
    - @patchmyday.
    - Chris Purcell (@chrisdpurcell).
    - @jusso-dev.
  - CVE ID: [CVE-2026-161319](https://www.cve.org/CVERecord?id=CVE-2026-161319)
  - GHSA ID: [GHSA-m29p-c7xq-xwj3](https://github.com/digitalbazaar/forge/security/advisories/GHSA-m29p-c7xq-xwj3)
- **HIGH**: X.509 name constraints bypass via the deprecated subjectAltName
  extension OID.
  - node-forge parses an extension with the deprecated OID `2.5.29.7` as
    `subjectAltName`, and `cert.getExtension('subjectAltName')` returns the
    first such extension, but `pki.verifyCertificateChain()` checked only
    the names in `2.5.29.17` extensions against name constraints. A
    name-constrained CA can put a name outside its permitted subtrees, or
    inside its excluded subtrees, in a `2.5.29.7` extension before the
    `2.5.29.17` one, and the chain verifies while applications that look up
    the names by extension name get the unchecked name. Exploitation
    requires the private key of a name-constrained CA that chains to a
    trusted root. This case was not covered by the fix for
    GHSA-3cc4-3294-vgjf in 1.4.3.
  - Reported by:
    - @ceeditnetwork.
    - @zachary-satterly.
  - CVE ID: [CVE-2026-161318](https://www.cve.org/CVERecord?id=CVE-2026-161318)
  - GHSA ID: [GHSA-3749-gxg9-4qm7](https://github.com/digitalbazaar/forge/security/advisories/GHSA-3749-gxg9-4qm7)
- **HIGH**: ASN.1 quadratic parsing time via BIT STRING decoding.
  - By default `asn1.fromDer()` tries to decode the contents of each BIT
    STRING as ASN.1. That decode was bounded by the bytes left in the
    enclosing structure instead of by the BIT STRING's own length, so a BIT
    STRING whose contents start an indefinite length SEQUENCE made it read
    all of the following siblings before giving up. A sequence of such BIT
    STRINGs took quadratic time: an 80 KB input took over 13 seconds. This
    affects every API that parses DER or PEM input, such as
    `pki.certificateFromPem()` and certificates received in TLS. The fix
    for GHSA-rhr8-3pm8-cq29 in 1.4.1 limited the depth of this decode but
    not its length.
  - Reported by @superbot-helper.
  - CVE ID: [CVE-2026-161291](https://www.cve.org/CVERecord?id=CVE-2026-161291)
  - GHSA ID: [GHSA-hvfg-x766-5wj9](https://github.com/digitalbazaar/forge/security/advisories/GHSA-hvfg-x766-5wj9)
- **HIGH**: RSA public-key operations accept keys of any size.
  - The time `verify()` and `encrypt()` take on an RSA public key grows with
    the sizes of its public exponent and modulus, and neither was limited.
    The keys often come from untrusted input: `pki.verifyCertificateChain()`
    checks each certificate's signature with the issuer key from the chain
    before it decides whether the chain is trusted, and `forge.tls` does
    this for the peer's certificates during the handshake. A 2048-bit key
    with a 65537-bit public exponent (an 11 KB certificate) took about 2
    seconds per signature check, and larger keys took minutes, blocking
    the event loop. Public-key operations now use OpenSSL's limits.
  - Reported by:
    - Bhabani Sankar Das (@007bsd).
    - @AmirWilayah.
    - @samsonmaximus.
    - @wihansaem1991.
  - CVE ID: [CVE-2026-161304](https://www.cve.org/CVERecord?id=CVE-2026-161304)
  - GHSA ID: [GHSA-fmgx-xj44-xhxr](https://github.com/digitalbazaar/forge/security/advisories/GHSA-fmgx-xj44-xhxr)
- **HIGH**: Unbounded PBE iteration counts in PKCS#12 and encrypted private
  keys.
  - `pkcs12.pkcs12FromAsn1()` and `pki.decryptPrivateKeyInfo()` ran key
    derivation with the iteration count found in the data (PKCS#12 MAC,
    PBES2 and PKCS#12 PBE parameters) with no upper bound. Key derivation is
    synchronous, so a crafted file of a few hundred bytes could block the
    process for hours. A PKCS#12 MAC count too long for a JavaScript number
    was read as `Infinity`, and the loop never ended. The MAC key is
    derived before the MAC is compared, so the file doesn't need to match
    the application's password. Counts are now limited by
    `forge.pbe.maxIterations`.
  - Reported by @yueyueL, @manus-use, @lanjianchun, @shubtheone,
    @AmirWilayah, @lunathewanderer, @zzado, @jusso-dev, and Rafael Furtado
    Victor dos Santos (@Rafaelfurtadovs).
  - CVE ID: [CVE-2026-161292](https://www.cve.org/CVERecord?id=CVE-2026-161292)
  - GHSA ID: [GHSA-6pgf-8pq2-6hv6](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6pgf-8pq2-6hv6)
- **HIGH**: X.509 name constraints bypass via a trailing dot in host names.
  - `pki.verifyCertificateChain()` compared host names with name
    constraints literally, but a trailing dot only marks a fully qualified
    name: `evil.com.` is the same host as `evil.com`, and host name matching
    such as Node.js `tls.checkServerIdentity()` treats them as equal. A
    dNSName such as `evil.com.` or `www.evil.com.`, an rfc822Name such as
    `a@evil.com.`, a URI host such as `www.evil.com.`, or a commonName
    checked as a host name was accepted under a CA whose excluded subtrees
    contain `evil.com`. Exploitation requires the private key of a
    name-constrained CA that chains to a trusted root. This case was not
    covered by the fix for GHSA-3cc4-3294-vgjf in 1.4.3.
  - Reported by Aditay Kumar (Aditya Sunny; @adityasunny06help-coder).
  - CVE ID: [CVE-2026-161290](https://www.cve.org/CVERecord?id=CVE-2026-161290)
  - GHSA ID: [GHSA-g43v-85q5-vxpx](https://github.com/digitalbazaar/forge/security/advisories/GHSA-g43v-85q5-vxpx)
- **HIGH**: X.509 name constraints bypass via wildcard dNSNames.
  - `pki.verifyCertificateChain()` compared a wildcard dNSName such as
    `*.example.com` with excluded subtrees as written, so it was accepted
    under a CA whose excluded subtrees contain `bank.example.com`, although
    host name matching (RFC 6125, such as Node.js
    `tls.checkServerIdentity()`) accepts it for `bank.example.com`.
    Exploitation requires the private key of a name-constrained CA that
    chains to a trusted root, or a wildcard certificate issued by one. This
    case was not covered by the fix for GHSA-3cc4-3294-vgjf in 1.4.3.
  - Reported by Mercury-Redstone Research (@mercury-redstone-research).
  - CVE ID: [CVE-2026-161288](https://www.cve.org/CVERecord?id=CVE-2026-161288)
  - GHSA ID: [GHSA-v534-89xw-5wvm](https://github.com/digitalbazaar/forge/security/advisories/GHSA-v534-89xw-5wvm)
- **MODERATE**: X.509 name constraints bypass via directoryName string
  types.
  - `pki.verifyCertificateChain()` compared directoryName attribute values
    without decoding them by their ASN.1 string type. A name in a
    UniversalString, or a non-ASCII name in a BMPString or TeletexString,
    never matched a constraint for the same name in a UTF8String, so it was
    not excluded. Also, a uniformResourceIdentifier with a `\` in its
    authority was checked against a different host than the one WHATWG URL
    parsers read. A name-constrained CA can issue certificates for names its
    excluded subtrees should reject, or, for URIs, outside its permitted
    subtrees. Exploitation requires the private key of a name-constrained CA
    that chains to a trusted root, and an application that reads the names
    in their decoded form. This case was not covered by the fix for
    GHSA-3cc4-3294-vgjf in 1.4.3.
  - Reported by @AmirWilayah.
  - CVE ID: [CVE-2026-161317](https://www.cve.org/CVERecord?id=CVE-2026-161317)
  - GHSA ID: [GHSA-fx9c-v7fv-x2gr](https://github.com/digitalbazaar/forge/security/advisories/GHSA-fx9c-v7fv-x2gr)
- **MODERATE**: AES-GCM accepts an empty IV and IVs of unsupported types.
  - GCM mode checks only that an `iv` option is present. An empty IV is
    accepted, and so are values that `forge.util.createBuffer()` does not
    support, such as arrays of bytes, numbers, `undefined` or plain objects,
    which are read as an empty IV. With an empty IV, the tag of an empty
    message is the GHASH key, and with it an attacker can forge a message
    for any IV under the same key for which it has seen one message and its
    tag. Every message encrypted with an empty IV also uses the same
    keystream. Additional data of an unsupported type is read as empty,
    so it is not authenticated. This requires the application to pass such
    an IV or additional data when encrypting. IVs given as binary-encoded
    strings, byte buffers, ArrayBuffers or typed arrays (including Node.js
    Buffers) of one or more bytes are not affected.
  - Reported by Raiders (@Raiders0786).
  - CVE ID: [CVE-2026-161316](https://www.cve.org/CVERecord?id=CVE-2026-161316)
  - GHSA ID: [GHSA-x728-49rf-gm68](https://github.com/digitalbazaar/forge/security/advisories/GHSA-x728-49rf-gm68)
- **MODERATE**: TLS client crash on a TLS 1.1 record shorter than the
  explicit IV.
  - A TLS client that negotiated TLS 1.1 throws an uncaught `Error` from
    `process()` when it receives an encrypted record shorter than 16 bytes,
    before the record's MAC is checked. A malicious server, or an on-path
    attacker who injects a 5-byte record into an established connection,
    can terminate a Node.js process that passes socket data to `process()`
    without catching exceptions, including through `forge.tls.wrapSocket`.
    Servers, and TLS 1.0 connections, are not affected.
  - Reported by:
    - Bhabani Sankar Das (@007bsd).
    - EZO Labs Security (@superbot-helper).
    - @str1ng0.
  - CVE ID: [CVE-2026-161315](https://www.cve.org/CVERecord?id=CVE-2026-161315)
  - GHSA ID: [GHSA-mvv2-m5qf-cfcc](https://github.com/digitalbazaar/forge/security/advisories/GHSA-mvv2-m5qf-cfcc)
- **MODERATE**: TLS crash on resuming a session whose handshake did not
  complete.
  - A TLS connection with a `sessionCache` saves its session to the cache
    when it is closed, even if the handshake did not complete. Resuming such
    a session makes `process()` throw an uncaught `TypeError`. A client can
    crash a server by sending a ClientHello and a `close_notify` alert,
    followed by another ClientHello on the same or, with a shared cache, a
    new connection. A malicious server, or an on-path attacker, can make a
    client's next `handshake()` throw the same way. This terminates a
    Node.js process that doesn't catch these exceptions. Connections
    without a `sessionCache` are not affected.
  - Reported by:
    - @iamatownboy.
    - Bhabani Sankar Das (@007bsd).
  - CVE ID: [CVE-2026-161314](https://www.cve.org/CVERecord?id=CVE-2026-161314)
  - GHSA ID: [GHSA-7748-3pxh-4r6r](https://github.com/digitalbazaar/forge/security/advisories/GHSA-7748-3pxh-4r6r)
- **MODERATE**: Prototype pollution via form field names in `forge.form`.
  - `forge.form.serialize()` builds an object from a form's field names
    without own-property checks, so a field named `__proto__[x]`,
    `__proto__.x` or `constructor[prototype][x]` sets `x` on
    `Object.prototype`, and `constructor[x]` sets it on `Object`. Someone
    who can add a named input to a page that serializes a form with it, for
    example through HTML injection that can't run script, can change the
    page's application logic. `forge.form` needs jQuery and is only in the
    `forge.all` browser bundle; it is not loaded by `require('node-forge')`.
    This is the same class of issue as GHSA-6wvx-3r32-xmcg in `forge.http`.
  - Reported by @AmirWilayah.
  - CVE ID: [CVE-2026-161312](https://www.cve.org/CVERecord?id=CVE-2026-161312)
  - GHSA ID: [GHSA-c2f4-jhh5-6jxf](https://github.com/digitalbazaar/forge/security/advisories/GHSA-c2f4-jhh5-6jxf)
- **LOW**: Incomplete PKCS#7 padding validation in RC2 decryption.
  - RC2 decryption (`forge.rc2`) has its own padding code, which the fix for
    GHSA-2vgq-wchc-25w7 in 1.4.1 did not change. It only checked that the
    padding count was not larger than the output, so mismatched padding
    bytes, a zero count and counts larger than a block were accepted, and up
    to 255 bytes of plaintext could be removed. This affects encrypted
    private keys (PKCS#8 `pbewithSHAAnd40BitRC2-CBC`, and legacy PEM keys
    with `DEK-Info: RC2-*-CBC`) and PKCS#12 files that use RC2. CBC without
    a MAC never provides integrity, and this fix doesn't change that.
  - Reported by:
    - BlockCraft (@block-crafts).
    - @nicholaswilliamsons09.
  - CVE ID: [CVE-2026-161308](https://www.cve.org/CVERecord?id=CVE-2026-161308)
  - GHSA ID: [GHSA-2j99-9xr9-8qvj](https://github.com/digitalbazaar/forge/security/advisories/GHSA-2j99-9xr9-8qvj)
- **LOW**: Denial of Service in RSA key generation with an even public
  exponent or an invalid modulus size.
  - `pki.rsa.generateKeyPair()`, `pki.rsa.createKeyPairGenerationState()`
    and `pki.rsa.stepKeyPairGenerationState()` accept any public exponent
    `e`. With an even `e`, key generation never finishes and consumes 100%
    CPU until the process is stopped. Non-integer exponents loop the same
    way, and negative exponents, `1` and strings return unusable key pairs.
    Small modulus sizes (`bits`, e.g. below 24 with `e` = 3, or negative)
    and non-integer sizes also loop forever. The 1.4.1 fix for
    CVE-2026-118781 only covered the loop in `BigInteger.modInverse()` for
    negative exponents. Applications are affected only if they pass
    untrusted values as the RSA key generation exponent or size.
  - Reported by @superbot-helper.
  - CVE ID: [CVE-2026-161306](https://www.cve.org/CVERecord?id=CVE-2026-161306)
  - GHSA ID: [GHSA-ch2x-r546-f75q](https://github.com/digitalbazaar/forge/security/advisories/GHSA-ch2x-r546-f75q)
- **LOW**: ASN.1 OID arcs not validated as decimal numbers.
  - `asn1.oidToDer()` read each arc of an OID string with `parseInt()`, so
    arcs with trailing characters, a minus sign, spaces, leading zeros or no
    digits were encoded as a different OID, e.g. `1.2.840.113549.1.1.11abc`
    as sha256WithRSAEncryption (`1.2.840.113549.1.1.11`), `2.5.29.19abc` as
    basicConstraints, or `1.2.840.113549.1.1.-3` as
    `1.2.840.113549.1.1.4294967293`. This can bypass OID-based decisions an
    application makes on the string before node-forge encodes it, such as
    a requested certificate extension `id`. The fix for GHSA-4642-5mcj-2rqw
    in 1.4.1 only checked the range of the first two arcs.
  - Reported by:
    - @superbot-helper.
    - @manus-pi.
  - CVE ID: [CVE-2026-161305](https://www.cve.org/CVERecord?id=CVE-2026-161305)
  - GHSA ID: [GHSA-c8g7-6j84-27x3](https://github.com/digitalbazaar/forge/security/advisories/GHSA-c8g7-6j84-27x3)

### Added
- [pbe] Add `forge.pbe.maxIterations`, the maximum iteration count accepted
  when reading PKCS#12 MACs and PBES2 or PKCS#12 PBE parameters. The
  default is 1000000. Counts used when encrypting are not limited.
  - **NOTE**: PKCS#12 files and encrypted private keys that use more than
    1000000 iterations now fail to load with "... iteration count is greater
    than the maximum of 1000000 (pbe.maxIterations)." Common tools use far
    fewer (2048 for OpenSSL 3 and forge). Raise `forge.pbe.maxIterations`
    to read such files.

### Fixed
- [x509] Reject certificates with more than one instance of an extension in
  `pki.verifyCertificateChain()`, and reject critical extensions with the
  deprecated `basicConstraints` OIDs `2.5.29.10` and `2.5.29.13` as
  unsupported.
  - **NOTE**: Such certificates now fail verification with "Certificate has
    a duplicate extension." or "Certificate has an unsupported critical
    extension.". Go's crypto/x509 also rejects any duplicate extension, and
    OpenSSL rejects duplicates of the extensions it processes.
- [x509] Apply the nameConstraints of the trust anchor in
  `pki.verifyCertificateChain()` when the last certificate in the chain is
  self-issued but is not the anchor itself.
- [x509] Check the names in deprecated `2.5.29.7` subjectAltName extensions
  against name constraints in `pki.verifyCertificateChain()`.
- [x509] Decode directoryName attribute values by their string type before
  checking them against name constraints in `pki.verifyCertificateChain()`,
  and check commonName values of any string type as host names. Names that
  can't be decoded, and URIs whose authority has a `\`, a space, control or
  non-ASCII characters, or whose host has a `%`, are treated as names that
  can't be checked.
  - **NOTE**: When a chain has name constraints of the same type, such
    certificates now fail verification as unsupported, as they do in
    OpenSSL for undecodable names.
- [cipher] Require a non-empty GCM IV, and require the GCM IV and additional
  data to be a binary-encoded string, a byte buffer, an ArrayBuffer or a
  typed array.
  - **NOTE**: An empty IV, an array of bytes or any other type now throws
    "Invalid IV parameter.", and additional data of another type throws
    "Invalid additional data parameter.". A `null` or `undefined`
    `additionalData` still means none. Data encrypted with such an IV was
    encrypted with an empty IV and can no longer be decrypted (Node.js and
    Web Crypto also reject an empty GCM IV).
- [tls] Fail TLS 1.1 AES-CBC records shorter than the explicit IV with a
  `bad_record_mac` alert instead of throwing an uncaught `Error`.
- [tls] Only save a session to the session cache when its handshake
  completed.
- [tls] Start a new session on a server when the ClientHello has an empty
  session ID. With a `sessionCache`, the server resumed the first cached
  session, so the handshake failed and that session was removed from the
  cache.
- [form] Only use own properties of the result and of the name dictionary in
  `forge.form.serialize()`, and ignore the rest of a field name from a
  `__proto__` segment on.
  - **NOTE**: Fields whose names match inherited properties such as
    `toString` or `constructor` are now serialized as plain values, and are
    no longer combined with the inherited value or renamed through the
    dictionary's inherited properties.
- [rc2] Require valid PKCS#7 padding when decrypting: a count from 1 to the
  block size, and every padding byte equal to the count, as in CBC and ECB
  mode since 1.4.1.
  - **NOTE**: Data with other padding, such as ANSI X.923 or ISO 10126
    padding, used to decrypt because only the last byte was checked, and now
    fails. To decrypt it, pass a padding function to `finish()` and remove
    the padding in your code.
- [rsa] Require the RSA key generation public exponent to be an odd integer
  from 3 to 2^32 - 1 (RFC 8017 3.1), and convert large exponents correctly
  (exponents of 2^31 and above produced invalid keys).
  - **NOTE**: Other exponents now throw "Invalid RSA public exponent",
    including when a callback is given. Previously they looped forever or
    returned unusable keys. An unset or zero exponent still means 65537.
- [rsa] Require the RSA key generation modulus size (`bits`) to be an
  integer of at least 256 bits. Smaller and non-integer sizes could loop
  forever.
  - **NOTE**: Other sizes now throw "Invalid RSA modulus size", including
    when a callback is given. An unset or zero size still means 2048, and
    numeric strings are still accepted.
- [asn1] `asn1.oidToDer()` throws unless the OID string is two or more
  decimal arcs separated by dots, with no signs, spaces, leading zeros or
  other characters.
  - **NOTE**: Such strings used to be encoded from the digits at the start
    of each arc, and now throw "Invalid OID; expected two or more decimal
    arcs separated by dots.". This also applies to OIDs given to
    certificate, CSR, PKCS#7 and PKCS#12 functions, such as extension and
    attribute `id`s.
- [asn1] Only read a BIT STRING's own contents when `asn1.fromDer()` tries
  to decode them as ASN.1.
- [rsa] Limit RSA public keys in public-key operations (`verify()` and
  `encrypt()`) as OpenSSL does: a modulus of at most 16384 bits, and a
  public exponent less than the modulus and of at most 64 bits when the
  modulus is larger than 3072 bits.
  - **NOTE**: Using a public key outside these limits now throws an
    `Error` ("Invalid RSA public key; ..."). OpenSSL, and so Node.js
    `crypto`, refuses the same keys. In `pki.verifyCertificateChain()` the
    certificate fails with "Certificate signature is invalid.".
- [rsa] Reject RSA public keys whose public exponent is even or less than
  3 (RFC 8017 3.1) in public-key operations. With e = 1, encryption
  returned the padded message unchanged and anyone could make signatures
  that verify. Reported by @hsnyus-09.
  - **NOTE**: Using such a key now throws an `Error` ("Invalid RSA public
    key; the public exponent must be an odd number of at least 3.").
- [tls] Fail the handshake with a `bad_certificate` alert when the server
  certificate's RSA key can't encrypt the premaster secret (for example, a
  key that is too small or now rejected), instead of throwing from
  `handshake()` or `process()`.
- [pkcs12] Reject PKCS#12 MAC iteration counts above 2^53 - 1, which can't
  be read exactly. A count too long for a JavaScript number was read as
  `Infinity` and key derivation never finished.
- [x509] Compare host names in dNSName, rfc822Name and URI names, and in
  name constraint bases, without one trailing dot in
  `pki.verifyCertificateChain()`. A commonName with one trailing dot is
  checked as a host name.
  - **NOTE**: Host names with a trailing dot are now accepted under
    permitted subtrees that contain them. A host name that is `.` or ends
    with `..`, in a certificate or in a name constraint base, can't be
    compared and fails verification as unsupported when constraints of its
    type apply.
- [x509] Reject a dNSName with a wildcard in its left-most label in
  `pki.verifyCertificateChain()` when the wildcard can match a name in an
  excluded subtree, and check a commonName with such a wildcard as a host
  name.
  - **NOTE**: Any `*` in the left-most label counts as a wildcard that can
    match any one label, so some partial wildcards such as
    `www*.example.com` are now rejected under an excluded subtree such as
    `bank.example.com`. Wildcard commonNames of end-entity certificates
    without a dNSName subjectAltName are now checked against dNSName
    constraints.
- [x509] Encode registeredID (type 8) names in `subjectAltName` and
  `cRLDistributionPoints` extensions. Names given as `oid`, as parsed
  certificates have them, threw "oid.split is not a function", and names
  given as `value` threw "URI malformed" for OIDs with an arc above 127,
  such as `1.2.840.113549`.
- [pss] Verify RSASSA-PSS signatures with `saltLength: 0`. `verify()` took
  all of DB as the salt instead of an empty salt (RFC 8017 9.1.2 step 11),
  so valid signatures with an empty salt, including forge's own, were
  rejected. Reported by @trackoor
  ([#1170](https://github.com/digitalbazaar/forge/issues/1170)). From PR
  [#1172](https://github.com/digitalbazaar/forge/pull/1172) by
  @saruk-vedant (same fix in
  [#1173](https://github.com/digitalbazaar/forge/pull/1173) by @r00tkrnl).

## 1.4.4 - 2026-11-22

### Security
- **LOW**: RSA multi-prime private keys are read as two-prime keys.
  - `pki.privateKeyFromPem()` and `pki.privateKeyFromAsn1()` ignore the
    RSAPrivateKey version and any otherPrimeInfos, so a multi-prime key
    (RFC 8017 A.1.2) is read with only its first two primes. forge doesn't
    support multi-prime keys: signatures made with such a key are invalid,
    and each one reveals a factor of the modulus to anyone who sees it. Keys
    that forge or most other tools generate are two-prime and not
    affected. Replace multi-prime keys that were used to sign with forge.
  - Found while reviewing
    [#1143](https://github.com/digitalbazaar/forge/issues/1143).
  - CVE ID: [CVE-2026-140099](https://www.cve.org/CVERecord?id=CVE-2026-140099)
  - GHSA ID: [GHSA-w73w-hhm4-q25p](https://github.com/digitalbazaar/forge/security/advisories/GHSA-w73w-hhm4-q25p)

### Fixed
- [rsa] Reject RSAPrivateKeys with a version other than 0 or with
  otherPrimeInfos. Reported by @Jennifer-first
  ([#1143](https://github.com/digitalbazaar/forge/issues/1143)).
  - **NOTE**: Multi-prime keys, and keys with an invalid version, now fail
    to load with "Only two-prime RSAPrivateKey version 0 is supported."
    instead of loading and then producing invalid signatures and failing
    decryption.
- [rc2] Compute the effective key length mask as RFC 2268 defines it. Key
  expansion was wrong when the effective key size was not a multiple of 8
  bits, and two of the RFC 2268 test vectors failed. Reported by @Martomate
  ([#1120](https://github.com/digitalbazaar/forge/issues/1120)). From PR
  [#1150](https://github.com/digitalbazaar/forge/pull/1150) by
  @ArockiaRajamanickam.
  - **NOTE**: Output changes for effective key sizes that are not a multiple
    of 8 bits. Data encrypted with such sizes by earlier versions doesn't
    decrypt with this version (and didn't interoperate with other RC2
    implementations). The default (128) and other multiples of 8, including
    the 40 and 128 bit sizes used by PKCS#12, are unchanged.
- [util] Encode the low byte of characters over 0xff in `util.encode64()`,
  as Node.js does for 'binary' strings, instead of returning invalid base64.
  Input should still be a binary string (use `util.encodeUtf8()` for text).
  Reported in [#932](https://github.com/digitalbazaar/forge/issues/932).
  Based on PR [#933](https://github.com/digitalbazaar/forge/pull/933) by
  @wklaczynski.
- [ssh] Don't add a leading zero byte to integers with an odd number of hex
  digits in SSH and PuTTY key encoding. Integers such as the private
  exponent or primes in `ssh.privateKeyToPutty()` were sometimes encoded
  with an extra leading zero byte, which RFC 4251 doesn't allow, and PuTTY
  couldn't load several percent of the keys. Reported by @yammelvin
  ([#952](https://github.com/digitalbazaar/forge/issues/952)). From PR
  [#987](https://github.com/digitalbazaar/forge/pull/987) by @romeech91.
- [jsbn] Detect Node.js with `util.isNodejs` instead of a missing `navigator`
  global, which Node.js 21+ defines. jsbn used a browser code path with
  26-bit digits instead of 28-bit digits on Node.js 21+. Results are the
  same. Reported in [#1081](https://github.com/digitalbazaar/forge/issues/1081).
  From PR [#1082](https://github.com/digitalbazaar/forge/pull/1082) by
  @dhensby.
- [log] Don't fail to load when `URL` or `window.location.href` isn't
  available (for example in hybrid mobile runtimes and some test
  environments). Reported by @elshadsm
  ([#1117](https://github.com/digitalbazaar/forge/issues/1117)). From PR
  [#1153](https://github.com/digitalbazaar/forge/pull/1153) by @cpruijsen
  (similar fix in [#1103](https://github.com/digitalbazaar/forge/pull/1103)
  by @LaelLuo).
- [prng] Use the Node.js `crypto.randomBytes()` seed data as raw bytes. It
  was decoded as UTF-8, which turned many bytes into U+FFFD and reduced the
  entropy of each reseed of forge's PRNG (used by `forge.random` in Node.js)
  from about 256 to about 156 bits.

## 1.4.3 - 2026-11-03

### Security
- **HIGH**: X.509 certificate chain verification ignores name constraints.
  - `pki.verifyCertificateChain()` does not check the nameConstraints
    extension (RFC 5280 4.2.1.10). A non-critical nameConstraints extension
    in a CA certificate is ignored, so a name-constrained intermediate CA can
    issue certificates for names outside its permitted subtrees, or inside
    its excluded subtrees, and the chain verifies. Exploitation requires the
    private key of a name-constrained CA that chains to a trusted root. A
    critical nameConstraints extension is rejected as an unsupported critical
    extension.
  - Reported by @bhaswanthc.
  - CVE ID: [CVE-2026-125336](https://www.cve.org/CVERecord?id=CVE-2026-125336)
  - GHSA ID: [GHSA-3cc4-3294-vgjf](https://github.com/digitalbazaar/forge/security/advisories/GHSA-3cc4-3294-vgjf)
- **MODERATE**: TLS client crash on a handshake record without a session.
  - A TLS client throws an uncaught `TypeError` from `process()` when it
    receives a ServerHello while it has no session: after a `close_notify`
    alert or a call to `close()`, or before `handshake()` is called. A
    malicious server, or an on-path attacker, can terminate a Node.js process
    that passes socket data to `process()` without catching exceptions.
    Servers are not affected.
  - Reported by @manus-use.
  - CVE ID: [CVE-2026-125334](https://www.cve.org/CVERecord?id=CVE-2026-125334)
  - GHSA ID: [GHSA-j8rw-jp99-435v](https://github.com/digitalbazaar/forge/security/advisories/GHSA-j8rw-jp99-435v)
- **MODERATE**: ReDoS in `forge.http` response header parsing.
  - `forge.http` trims response header and `Set-Cookie` values with a
    regular expression that takes quadratic time on a long run of whitespace
    followed by another character. A server, or an on-path attacker, can
    block a `forge.http` client for minutes with one large header.
  - Reported by @manus-pi.
  - CVE ID: [CVE-2026-125333](https://www.cve.org/CVERecord?id=CVE-2026-125333)
  - GHSA ID: [GHSA-6cv4-p8m7-4r25](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6cv4-p8m7-4r25)
- **MODERATE**: TLS client crash on an unsupported ServerHello compression
  method.
  - A TLS client accepts any compression method in the ServerHello,
    although it only offers no compression. An unknown method makes
    `process()` throw an uncaught `Error` at ServerHelloDone, before the
    server is authenticated. A malicious server, or an on-path attacker, can
    terminate a Node.js process that passes socket data to `process()`
    without catching exceptions, including through `forge.tls.wrapSocket`.
    Servers are not affected.
  - Reported by @alienkeric.
  - CVE ID: [CVE-2026-125332](https://www.cve.org/CVERecord?id=CVE-2026-125332)
  - GHSA ID: [GHSA-w4xr-hqv8-ch44](https://github.com/digitalbazaar/forge/security/advisories/GHSA-w4xr-hqv8-ch44)
- **LOW**: Ed25519 signature verification accepts small-order public keys.
  - `ed25519.verify()` does not reject public keys of small order, such as
    the identity point. Under such a key, a signature with `S = 0` and a
    small-order `R` verifies for many or, with the identity key, all
    messages, without any private key. Applications are affected only if
    they verify signatures against a public key an attacker can choose and
    rely on the signature being bound to the message. Signatures made with
    keys from `ed25519.generateKeyPair()` or other honest key generation are
    not affected.
  - Reported by @analisaperlengkapan.
  - CVE ID: [CVE-2026-125335](https://www.cve.org/CVERecord?id=CVE-2026-125335)
  - GHSA ID: [GHSA-6889-vf6x-f3g5](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6889-vf6x-f3g5)

### Added
- [x509] Parse the nameConstraints extension (`2.5.29.30`) into
  `permittedSubtrees`, `excludedSubtrees` and `unsupportedSubtreeRange`. An
  invalid value is left unparsed.

### Fixed
- [ed25519] Reject small-order public keys in `ed25519.verify()`.
- [x509] Enforce nameConstraints in `verifyCertificateChain()` for the
  subject and subjectAltName rfc822Name, dNSName, directoryName,
  uniformResourceIdentifier and iPAddress names of each certificate, using
  the constraints of the CA certificates above it and of the trust anchor.
  Violations fail with `bad_certificate`, and the error has `nameType` and
  `nameValue`. Critical nameConstraints are no longer rejected as
  unsupported. As in OpenSSL:
  - The commonName values of an end-entity certificate without a dNSName
    subjectAltName are checked as dNSNames when they look like host names.
  - directoryName values are compared ignoring ASCII case and extra
    whitespace.
  - Constraints that can't be evaluated for a name of the same type, names
    that can't be checked against a constraint of the same type, and more
    than 2^20 name and subtree comparisons for a chain fail with
    `unsupported_certificate`.
  - **NOTE**: Chains with a non-critical nameConstraints extension that the
    names below it violate now fail verification. Chains with a critical
    nameConstraints extension now verify when the names are within the
    constraints, instead of always failing. A `verify` callback can still
    override any error.
- [tls] Ignore handshake messages received by a client without a session
  instead of throwing a `TypeError`.
- [http] Trim header and cookie values in linear time.
- [tls] Fail a client handshake with an `illegal_parameter` alert when the
  ServerHello selects a compression method other than none.

## 1.4.2 - 2026-10-27

### Fixed
- [pem] Convert non-string input to a string in `pem.decode()` as before
  1.4.1. The 1.4.1 PEM ReDoS fix (GHSA-7wch-p9px-956x) caused a `TypeError`
  for `Buffer` input, which is used by `node-jose`.
  ([#1165](https://github.com/digitalbazaar/forge/issues/1165))

## 1.4.1 - 2026-10-27

### Notes
- This release involved coordinating many security reports from many groups,
  people, and robots over too long period of time. Thank you for your reports
  and patience.
- Claude Code was used to help organize, track, untangle, merge, test,
  validate, fix, and improve it all. Further verification of fixes would be
  welcome.
- Tracking credits was challenging for some issues due to multiple email and
  GitHub reports, incomplete contact details, or combining of partial reports
  and fixes. Please let us know if there are credits changes needed here or in
  advisory data.

### Security
- **HIGH**: Signature forgery in RSA-PKCS due to ASN.1 extra field in
  DigestAlgorithm.
  - RSASSA PKCS#1 v1.5 signature verification accepts forged signatures for low
    public exponent keys (e=3). The fix for CVE-2026-33894 only checked the
    element count of the outer DigestInfo. Attackers can add "garbage" elements
    inside the nested DigestAlgorithm SEQUENCE in order to construct a
    signature that passes verification, enabling Bleichenbacher style forgery.
  - Reported by Geo (@geo-chen).
  - CVE ID: [CVE-2026-85393](https://www.cve.org/CVERecord?id=CVE-2026-85393)
  - GHSA ID: [GHSA-2g46-22mc-6gwp](https://github.com/digitalbazaar/forge/security/advisories/GHSA-2g46-22mc-6gwp)
- **HIGH**: Signature forgery in RSA-PKCS due to non-canonical DigestInfo
  encoding.
  - RSASSA PKCS#1 v1.5 signature verification accepts non-canonical DigestInfo
    encodings, such as NULL parameters with content, non-minimal length
    encodings, and non-canonical OIDs. These provide attackers space to
    construct forged signatures for low public exponent keys (e=3), similar to
    CVE-2026-33894 and CVE-2026-85393.
  - Reported by Oren Yomtov (@orenyomtov, Fireblocks), Bronson Yen (Calif.io,
    in collaboration with Claude and Anthropic Research), Kamil Hałajda,
    @pzartech, @antonlissone, and @Brechard.
  - CVE ID: [CVE-2026-119192](https://www.cve.org/CVERecord?id=CVE-2026-119192)
  - GHSA ID: [GHSA-6qrw-m8cv-hcxf](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6qrw-m8cv-hcxf)
- **HIGH**: ASN.1 resource exhaustion via BIT STRING decoding.
  - An Uncontrolled Recursion (CWE-674) and Uncontrolled Resource Consumption
    (CWE-400) vulnerability in node-forge versions 1.4.0 and below enables
    remote, unauthenticated attackers to exhaust CPU and memory with small
    crafted DER or PEM inputs (certificates, keys, and other structures parsed
    with `asn1.fromDer()`). By default `fromDer()` attempts to decode BIT
    STRING contents as ASN.1. That decode ignored the global `asn1.maxDepth`
    and the per-call `maxDepth` option, and BIT STRINGs nested in decoded BIT
    STRINGs were decoded too, with each level keeping a full copy of its
    decoded contents. Memory use grew quadratically with the nesting depth
    and can terminate the process from heap exhaustion. The `maxDepth` bypass
    is an incomplete fix of CVE-2025-66031.
  - Reported by:
    - Ethan Kim (cremit.io).
    - Youngjoon Kim (@acorn421) and Brian Lee (@hibrian827), Georgia Tech
      SSLab.
    - @arpitjain099.
    - Mike Read.
  - CVE ID: [CVE-2026-119191](https://www.cve.org/CVERecord?id=CVE-2026-119191)
  - GHSA ID: [GHSA-rhr8-3pm8-cq29](https://github.com/digitalbazaar/forge/security/advisories/GHSA-rhr8-3pm8-cq29)
- **HIGH**: Regular expression denial of service in PEM decoding.
  - An Inefficient Regular Expression Complexity (CWE-1333) vulnerability in
    node-forge versions 1.4.0 and below enables remote, unauthenticated
    attackers to block the event loop with small crafted inputs to
    `pem.decode()` and the APIs that parse PEM, such as
    `pki.certificateFromPem()` and `pki.privateKeyFromPem()`. The regular
    expression that splits PEM messages takes polynomial time on input
    without a matching END line; a 30 KB input took over 20 seconds. The
    regular expressions that parse encapsulated headers took quadratic time
    on long header lines.
  - Reported by:
    - Ahmed Mokhtari (@AhmedMokhtari), @mwlik, and @imenyoo2.
    - @offset.
    - @bibu123456.
    - @Mucahic.
  - CVE ID: [CVE-2026-118779](https://www.cve.org/CVERecord?id=CVE-2026-118779)
  - GHSA ID: [GHSA-7wch-p9px-956x](https://github.com/digitalbazaar/forge/security/advisories/GHSA-7wch-p9px-956x)
- **HIGH**: Denial of service in TLS record processing via call stack
  exhaustion.
  - `tls.createConnection()` connections handle received records recursively:
    each record handler calls `process()` again for the next buffered record.
    A peer can send one chunk of many small records, such as heartbeat
    records, which are accepted in every state including before the
    handshake, and `process()` throws `RangeError: Maximum call stack size
    exceeded`. In Node.js applications that call `process()` from a socket
    `data` handler, the exception is uncaught and terminates the process.
    Server and client connections are affected, and no authentication is
    required.
  - Reported by:
    - Ziyue Wang, Chenchen, Strick Sheng, Liyi Zhou, and Maurice Ng.
  - CVE ID: [CVE-2026-119187](https://www.cve.org/CVERecord?id=CVE-2026-119187)
  - GHSA ID: [GHSA-hqq3-7jhf-c5jx](https://github.com/digitalbazaar/forge/security/advisories/GHSA-hqq3-7jhf-c5jx)
- **HIGH**: Denial of service in TLS record processing via an interleaved
  record during a fragmented handshake message.
  - When a `tls.createConnection()` connection receives a record of another
    type (alert, change_cipher_spec, application data or heartbeat) while a
    handshake message is split across records, it reports the error and
    closes the connection, and then `process()` throws `TypeError: Cannot
    set properties of null`. A peer can trigger this with two small records
    before the handshake, without authentication, as a server or a client.
    In Node.js applications that call `process()` from a socket `data`
    handler, the exception is uncaught and terminates the process.
  - CVE ID: [CVE-2026-119188](https://www.cve.org/CVERecord?id=CVE-2026-119188)
  - GHSA ID: [GHSA-8hrf-8g6f-7xwp](https://github.com/digitalbazaar/forge/security/advisories/GHSA-8hrf-8g6f-7xwp)
- **HIGH**: PKCS#12 MAC forgery due to missing iteration count check.
  - `pkcs12.pkcs12FromAsn1()` accepts a PKCS#12 MAC iteration count of zero
    from the input. With fewer than one iteration, the PKCS#12 key derivation
    function (RFC 7292 Appendix B.2) does no hashing and returns a constant key
    that does not depend on the password or salt. An attacker who does not know
    the password can modify the contents of a PKCS#12/PFX file, such as
    replacing certificates or keys, and compute a MAC that verifies with any
    password. The PKCS#12 password-based encryption schemes
    (`pbeWithSHAAnd3-KeyTripleDES-CBC`, `pbewithSHAAnd40BitRC2-CBC`) are
    affected the same way: with zero iterations they use a constant key and
    IV, so a substituted encrypted private key decrypts with any password.
  - Reported by Thai (Calif.io), in collaboration with Claude and Anthropic
    Research.
  - CVE ID: [CVE-2026-118782](https://www.cve.org/CVERecord?id=CVE-2026-118782)
  - GHSA ID: [GHSA-jc66-7q78-782g](https://github.com/digitalbazaar/forge/security/advisories/GHSA-jc66-7q78-782g)
- **HIGH**: `basicConstraints` bypass via deprecated extension OIDs in
  certificate chain verification.
  - node-forge parses extensions with the deprecated OIDs `2.5.29.10` and
    `2.5.29.13` as `basicConstraints`, and `pki.verifyCertificateChain()`
    used the first extension with that name. A certificate with a forged
    deprecated-OID extension (`cA` TRUE) before its genuine `basicConstraints`
    extension (`cA` FALSE) is accepted as a CA, and the same technique can
    hide a `pathLenConstraint`. An attacker who obtains such a certificate
    from a trusted CA that copies extensions from certificate requests can
    issue certificates for any name that node-forge accepts as valid.
  - Reported by @nickcollisson-workos (WorkOS Security Team).
  - CVE ID: [CVE-2026-119190](https://www.cve.org/CVERecord?id=CVE-2026-119190)
  - GHSA ID: [GHSA-5x38-2vff-x55p](https://github.com/digitalbazaar/forge/security/advisories/GHSA-5x38-2vff-x55p)
- **MODERATE**: Denial of service in the TLS client when the server sends no
  certificate.
  - A NULL Pointer Dereference (CWE-476) vulnerability in node-forge versions
    1.4.0 and below lets a malicious TLS server, or an on-path attacker who
    removes the server's Certificate message, crash applications that use the
    forge TLS client. The client's check for a missing server certificate
    read the wrong property and never ran, so the handshake continued and
    `connection.process()` threw a `TypeError` instead of failing the
    connection.
  - Reported by @arpitjain099.
  - CVE ID: [CVE-2026-118778](https://www.cve.org/CVERecord?id=CVE-2026-118778)
  - GHSA ID: [GHSA-525v-9gp9-w22h](https://github.com/digitalbazaar/forge/security/advisories/GHSA-525v-9gp9-w22h)
- **MODERATE**: `pathLenConstraint` bypass in certificate chain verification.
  - `pki.verifyCertificateChain()` only enforces the `basicConstraints`
    `pathLenConstraint` of a CA certificate when that certificate also has a
    `keyUsage` extension. When a CA certificate with a `pathLenConstraint`
    lacks `keyUsage`, chains with more intermediate CA certificates below it
    than the constraint allows are accepted. The holder of such a constrained
    CA's key, or anyone it issues a CA certificate to, can create subordinate
    CAs whose certificates node-forge accepts as valid.
  - Reported by @offset, @eddieran, Zion Boggan (@zionboggan), and
    @EchoSkorJjj.
  - CVE ID: [CVE-2026-119189](https://www.cve.org/CVERecord?id=CVE-2026-119189)
  - GHSA ID: [GHSA-h46v-rmh6-fq4f](https://github.com/digitalbazaar/forge/security/advisories/GHSA-h46v-rmh6-fq4f)
- **MODERATE**: AES-GCM authentication bypass with an invalid tag length.
  - GCM mode does not validate the `tagLength` option. With a `tagLength` of
    `0` (or `null`, `false`, `''`, or `'0'`), the computed authentication tag is
    empty, and decryption with an empty or missing `tag` succeeds:
    `decipher.finish()` returns `true` for any ciphertext and additional data.
    An attacker can then forge or modify messages that the application accepts
    as authentic. This requires the application to pass such a `tagLength`,
    for example one derived from the length of a received tag. The default
    tag length of 128 bits is not affected.
  - CVE ID: [CVE-2026-119186](https://www.cve.org/CVERecord?id=CVE-2026-119186)
  - GHSA ID: [GHSA-5cwg-6vw7-rj6p](https://github.com/digitalbazaar/forge/security/advisories/GHSA-5cwg-6vw7-rj6p)
- **MODERATE**: Prototype pollution via `Set-Cookie` in `forge.http`.
  - A Prototype Pollution (CWE-1321) vulnerability in node-forge versions
    1.4.0 and below lets a malicious server add properties to
    `Object.prototype` and `Object`, or delete `Object.prototype`
    properties, in applications that use the `forge.http` client (included
    in the `forge.all` browser bundle, not loaded by `require('node-forge')`).
    Cookie names and paths from `Set-Cookie` headers were used as keys of a
    plain object with `in` checks, so `__proto__` and inherited names
    reached `Object.prototype`.
  - Reported by @arunmozhivarman-dtx and @Dremig.
  - CVE ID: [CVE-2026-118777](https://www.cve.org/CVERecord?id=CVE-2026-118777)
  - GHSA ID: [GHSA-6wvx-3r32-xmcg](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6wvx-3r32-xmcg)
- **LOW**: ASN.1 OID first arc truncation.
  - An Integer Overflow (CWE-190) vulnerability in node-forge versions 1.4.0
    and below lets `asn1.oidToDer()` encode an OID string with out of range
    first arcs as a different OID, e.g. `0.42.840.113549.1.1.1` or
    `4294977127.18.840.113549.1.1.1` as rsaEncryption
    (`1.2.840.113549.1.1.1`), which can bypass OID-based decisions made on
    the string. The fix for CVE-2025-66030 only checked the later arcs.
  - Reported by wzc.
  - CVE ID: [CVE-2026-118775](https://www.cve.org/CVERecord?id=CVE-2026-118775)
  - GHSA ID: [GHSA-4642-5mcj-2rqw](https://github.com/digitalbazaar/forge/security/advisories/GHSA-4642-5mcj-2rqw)
- **LOW**: Certificate signature verified with the issuer's signature scheme.
  - An Improper Verification of Cryptographic Signature (CWE-347)
    vulnerability in node-forge versions 1.4.0 and below lets a certificate
    labeled as signed with RSASSA-PSS pass chain verification with a PKCS#1
    v1.5 signature. `certificate.verify(child)` and `verifyCertificateChain()`
    chose the RSA padding scheme and PSS parameters from the issuer
    certificate instead of the child certificate. The signature must still
    be made with the issuer's key, so this only misleads applications that
    rely on a certificate's signature algorithm.
  - Reported by Brian Lee (@hibrian827, Georgia Tech SSLab, Team Atlanta).
  - CVE ID: [CVE-2026-118774](https://www.cve.org/CVERecord?id=CVE-2026-118774)
  - GHSA ID: [GHSA-9wg5-mj3p-v49q](https://github.com/digitalbazaar/forge/security/advisories/GHSA-9wg5-mj3p-v49q)
- **LOW**: Incomplete PKCS#7 padding validation in CBC and ECB decryption.
  - An Improper Validation of Integrity Check Value (CWE-354) vulnerability in
    node-forge versions 1.4.0 and below makes `decipher.finish()` accept
    malformed padding in CBC and ECB mode. Only the last byte was checked,
    against a limit of four blocks, so mismatched padding bytes, a zero count
    and counts larger than a block were accepted, and up to four blocks of
    plaintext could be removed. CBC and ECB without a MAC never provide
    integrity, and this fix doesn't change that; use AES-GCM or authenticate
    the ciphertext.
  - Reported by Oren Yomtov (@orenyomtov, Fireblocks), @zebbern, and Brian Lee
    (@hibrian827, Georgia Tech SSLab, Team Atlanta).
  - CVE ID: [CVE-2026-118776](https://www.cve.org/CVERecord?id=CVE-2026-118776)
  - GHSA ID: [GHSA-2vgq-wchc-25w7](https://github.com/digitalbazaar/forge/security/advisories/GHSA-2vgq-wchc-25w7)
- **LOW**: Certificate chain verification removes trusted certificates from
  the CA store.
  - When a CA store created with `pki.createCaStore()` holds two or more
    certificates with the same subject name, `pki.verifyCertificateChain()`
    permanently removes certificates with that subject from the store while
    looking for the issuer of a certificate. A peer that sends a certificate
    naming that subject as its issuer, even one with an invalid signature,
    makes all later verifications of chains issued by those CA certificates
    fail, for as long as the store is in use. Verifying valid chains has the
    same effect. Verification never incorrectly succeeds because of this.
  - Reported by @pravichandran15.
  - CVE ID: [CVE-2026-118780](https://www.cve.org/CVERecord?id=CVE-2026-118780)
  - GHSA ID: [GHSA-4487-j8r4-4g2f](https://github.com/digitalbazaar/forge/security/advisories/GHSA-4487-j8r4-4g2f)
- **LOW**: Denial of Service in `BigInteger.modInverse()` with negative inputs.
  - The 1.4.0 fix for CVE-2026-33891 only handled a zero input.
    `BigInteger.modInverse()` still enters an infinite loop when the value or
    the modulus is negative, causing the process to hang indefinitely and
    consume 100% CPU. In forge this is reachable when a negative public
    exponent `e` is passed to `pki.rsa.generateKeyPair()` or
    `pki.rsa.createKeyPairGenerationState()`. Keys parsed from DER, PEM or JWK
    cannot produce negative values. Applications are affected only if they
    pass untrusted values as the RSA key generation exponent or call
    `modInverse()` with negative values.
  - Reported by wzc.
  - CVE ID: [CVE-2026-118781](https://www.cve.org/CVERecord?id=CVE-2026-118781)
  - GHSA ID: [GHSA-h6cr-wjv9-3cpp](https://github.com/digitalbazaar/forge/security/advisories/GHSA-h6cr-wjv9-3cpp)

### Fixed
- [rsa] Require a canonical DER DigestInfo in RSASSA PKCS#1 v1.5 signature
  verification by re-encoding the expected DigestInfo and comparing bytes, as
  in RFC 8017 8.2.2. Based on work in PRs by @matthewscottconroy (#1159),
  @shaswata56 (#1160), @nitrog7 (#1161), and @RoastFried-RF (#1162).
- [asn1] Apply the `fromDer()` `maxDepth` recursion limit when decoding ASN.1
  from BIT STRING contents. Contents that would exceed the limit are kept as
  an undecoded BIT STRING value.
- [asn1] Only decode one level of BIT STRING contents in `fromDer()`. BIT
  STRINGs inside decoded BIT STRING contents are kept as undecoded BIT STRING
  values. Their bytes are unchanged by `toDer()`.
  - **NOTE**: Code that relied on nested BIT STRING decoding needs to decode
    the inner BIT STRING value (after its leading unused bits octet) with
    `asn1.fromDer()`. Common structures such as SubjectPublicKeyInfo only use
    one level.
- [pem] Find PEM messages and parse encapsulated headers in linear time.
  Messages are matched as before, except that a BEGIN line's label is the
  shortest one followed by `-----` (RFC 7468 labels can't contain `--`).
- [asn1] Reject OIDs whose first arc isn't 0, 1 or 2, or whose second arc is
  over 39 under 0 or 1, in `asn1.oidToDer()`.
- [asn1] Encode and decode a multi-byte first OID subidentifier (e.g.
  `2.999`) in base 128. From PR #1148 by @spokodev.
- [tls] Process received TLS records in a loop instead of recursively, so the
  number of records in one `process()` call no longer affects stack depth.
- [tls] Stop processing a record that interrupts a fragmented handshake
  message after failing the connection with an `unexpected_message` alert,
  instead of throwing a `TypeError`.
- [tls] Fail the TLS client handshake with an `insufficient_security` alert
  when the server sends no certificate, even if the `verify` callback
  accepts it, since the RSA key exchange needs the server certificate.
- [pkcs12] Reject PKCS#12 MAC iteration counts less than one.
- [pbe] Reject iteration counts less than one in the PKCS#12 key derivation
  function `pbe.generatePkcs12Key()` (also `pkcs12.generateKey()`), used for
  PKCS#12 MACs and PKCS#12 password-based encryption.
- [x509] Use only the RFC 5280 `basicConstraints` OID (`2.5.29.19`) in
  certificate chain verification, not the deprecated OIDs that are also
  parsed as `basicConstraints`.
- [x509] Enforce `basicConstraints` `pathLenConstraint` in chain verification
  for CA certificates without a `keyUsage` extension.
- [x509] Verify a certificate's signature with the padding scheme and
  parameters of its own signature algorithm, using the issuer's public key.
  PKCS#1 v1.5 certificates issued by an RSASSA-PSS certificate, and the
  reverse, failed verification before.
- [cipher] Validate the GCM `tagLength` option. Only the tag lengths defined by
  NIST SP 800-38D (128, 120, 112, 104, 96, 64, and 32 bits) are allowed;
  numeric strings such as `'128'` are still accepted. A `null` or `undefined`
  `tagLength` uses the default of 128 bits.
  - **NOTE**: Zero and other invalid tag lengths (such as `0`, `false`, `''`,
    `8`, or `256`), which produced empty or non-conformant tags, now throw an
    error. A `null` or `undefined` `tagLength`, which produced an empty tag
    when encrypting, now means the default of 128 bits. Data previously
    encrypted with an empty tag can no longer be decrypted, since accepting
    an empty tag is the authentication bypass.
- [cipher] Require valid PKCS#7 padding when decrypting in CBC and ECB mode:
  a count from 1 to the block size, and every padding byte equal to the
  count.
  - **NOTE**: Data with other padding, such as ANSI X.923, ISO 10126 or
    XML Encryption padding, used to decrypt because only the last byte was
    checked, and now fails. To decrypt it, set `decipher.mode.unpad = false`
    before `finish()` and remove the padding in your code.
- [http] Only use own properties of the cookie store, and ignore cookies
  named `__proto__` or with the path `__proto__`.
- [x509] Do not modify the CA store's list of certificates with the same
  subject when trying each of them as the issuer in
  `pki.verifyCertificateChain()`.
- [jsbn] Fix `BigInteger.modInverse` to also exit early with zero when the
  target object value or the modulus is negative, completing the 1.4.0 fix
  that only checked for zero.
- [tls] Ignore heartbeat requests received before the first handshake is
  complete, instead of answering them. Previously, unauthenticated peers
  could make a connection create and send a heartbeat response for every
  request before the handshake, at a significant CPU cost per request.

## 1.4.0 - 2026-03-24

### Security
- **HIGH**: Denial of Service in `BigInteger.modInverse()`
  - A Denial of Service (DoS) vulnerability exists due to an infinite loop in
    the `BigInteger.modInverse()` function (inherited from the bundled jsbn
    library). When `modInverse()` is called with a zero value as input, the
    internal Extended Euclidean Algorithm enters an unreachable exit condition,
    causing the process to hang indefinitely and consume 100% CPU.
  - Reported by Kr0emer.
  - CVE ID: [CVE-2026-33891](https://www.cve.org/CVERecord?id=CVE-2026-33891)
  - GHSA ID: [GHSA-5m6q-g25r-mvwx](https://github.com/digitalbazaar/forge/security/advisories/GHSA-5m6q-g25r-mvwx)
- **HIGH**: Signature forgery in RSA-PKCS due to ASN.1 extra field.
  - RSASSA PKCS#1 v1.5 signature verification accepts forged signatures for low
    public exponent keys (e=3). Attackers can forge signatures by stuffing
    "garbage" bytes within the ASN.1 structure in order to construct a
    signature that passes verification, enabling Bleichenbacher style forgery.
    This issue is similar to CVE-2022-24771, but adds bytes in an addition
    field within the ASN.1 structure, rather than outside of it.
  - Additionally, forge does not validate that signatures include a minimum of
    8 bytes of padding as defined by the specification, providing attackers
    additional space to construct Bleichenbacher forgeries.
  - Reported as part of a U.C. Berkeley security research project by:
    - Austin Chu, Sohee Kim, and Corban Villa.
  - CVE ID: [CVE-2026-33894](https://www.cve.org/CVERecord?id=CVE-2026-33894)
  - GHSA ID: [GHSA-ppp5-5v6c-4jwp](https://github.com/digitalbazaar/forge/security/advisories/GHSA-ppp5-5v6c-4jwp)
- **HIGH**: Signature forgery in Ed25519 due to missing S < L check.
  - Ed25519 signature verification accepts forged non-canonical signatures
    where the scalar S is not reduced modulo the group order (S >= L). A valid
    signature and its S + L variant both verify in forge, while Node.js
    crypto.verify (OpenSSL-backed) rejects the S + L variant, as defined by the
    specification. This class of signature malleability has been exploited in
    practice to bypass authentication and authorization logic (see
    CVE-2026-25793, CVE-2022-35961). Applications relying on signature
    uniqueness (i.e., dedup by signature bytes, replay tracking, signed-object
    canonicalization checks) may be bypassed.
  - Reported by:
    - Oren Yomtov (@orenyomtov, Fireblocks).
    - Austin Chu, Sohee Kim, and Corban Villa, as part of a U.C. Berkeley
      security research project.
  - CVE ID: [CVE-2026-33895](https://www.cve.org/CVERecord?id=CVE-2026-33895)
  - GHSA ID: [GHSA-q67f-28xg-22rw](https://github.com/digitalbazaar/forge/security/advisories/GHSA-q67f-28xg-22rw)
- **HIGH**: `basicConstraints` bypass in certificate chain verification.
  - `pki.verifyCertificateChain()` does not enforce RFC 5280 `basicConstraints`
    requirements when an intermediate certificate lacks both the
    `basicConstraints` and `keyUsage` extensions. This allows any leaf
    certificate (without these extensions) to act as a CA and sign other
    certificates, which node-forge will accept as valid.
  - Reported by Doruk Tan Ozturk (@peaktwilight) - doruk.ch
  - CVE ID: [CVE-2026-33896](https://www.cve.org/CVERecord?id=CVE-2026-33896)
  - GHSA ID: [GHSA-2328-f5f3-gj25](https://github.com/digitalbazaar/forge/security/advisories/GHSA-2328-f5f3-gj25)

### Added
- [oid] Added requested OID:
  - `2.5.4.65` / `pseudonym`

### Changed
- [jsbn] Update to `jsbn` 1.4. Sync partly back to original style for easier
  updates every decade or so.

### Fixed
- [jsbn] Fix `BigInteger.modInverse` to avoid an infinite loop and exit early
  with zero when the target object value is <= 0. Zero may not be strictly
  mathematically correct but aligns with current `jsbn` behavior returning zero
  in other situations. The alternate of a `RangeError` would diverge from the
  rest of the API.
- [rsa] Fix padding length check according to RFC 2313 8.1 note 6. Padding is
  required to be eight octets for block types 1 and 2.
- [rsa] Fix RFC 8017 DigestInfo parsing to require a sequence length of two.
- [ed25519] Add canonical signature scaler check for S < L.
- [x590] Add chain verification check for absent `basicConstraints` on non-leaf
  certificates.

## 1.3.3 - 2025-12-02

### Fixed
- [pkcs12] Make digestAlgorithm parameters optional to fix PKCS#12/PFX issues
  introduced in 1.3.2.

## 1.3.2 - 2025-11-25

### Security
- **HIGH**: ASN.1 Validator Desynchronization
  - An Interpretation Conflict (CWE-436) vulnerability in node-forge versions
    1.3.1 and below enables remote, unauthenticated attackers to craft ASN.1
    structures to desynchronize schema validations, yielding a semantic
    divergence that may bypass downstream cryptographic verifications and
    security decisions.
  - Reported by Hunter Wodzenski.
  - CVE ID: [CVE-2025-12816](https://www.cve.org/CVERecord?id=CVE-2025-12816)
  - GHSA ID: [GHSA-5gfm-wpxj-wjgq](https://github.com/digitalbazaar/forge/security/advisories/GHSA-5gfm-wpxj-wjgq)
- **HIGH**: ASN.1 Unbounded Recursion
  - An Uncontrolled Recursion (CWE-674) vulnerability in node-forge versions
    1.3.1 and below enables remote, unauthenticated attackers to craft deep
    ASN.1 structures that trigger unbounded recursive parsing. This leads to a
    Denial-of-Service (DoS) via stack exhaustion when parsing untrusted DER
    inputs.
  - Reported by Hunter Wodzenski.
  - CVE ID: [CVE-2025-66031](https://www.cve.org/CVERecord?id=CVE-2025-66031)
  - GHSA ID: [GHSA-554w-wpv2-vw27](https://github.com/digitalbazaar/forge/security/advisories/GHSA-554w-wpv2-vw27)
- **MODERATE**: ASN.1 OID Integer Truncation
  - An Integer Overflow (CWE-190) vulnerability in node-forge versions 1.3.1
    and below enables remote, unauthenticated attackers to craft ASN.1
    structures containing OIDs with oversized arcs. These arcs may be decoded
    as smaller, trusted OIDs due to 32-bit bitwise truncation, enabling the
    bypass of downstream OID-based security decisions.
  - Reported by Hunter Wodzenski.
  - CVE ID: [CVE-2025-66030](https://www.cve.org/CVERecord?id=CVE-2025-66030)
  - GHSA ID: [GHSA-65ch-62r8-g69g](https://github.com/digitalbazaar/forge/security/advisories/GHSA-65ch-62r8-g69g)

### Fixed
- [asn1] Fix for vulnerability identified by CVE-2025-12816 PKCS#12 MAC
  verification bypass due to missing macData enforcement and improper
  asn1.validate routine.
- [asn1] Add `fromDer()` max recursion depth check.
  - Add a `asn1.maxDepth` global configurable maximum depth of 256.
  - Add a `asn1.fromDer()` per-call `maxDepth` option.
  - **NOTE**: The default maximum is assumed to be higher than needed for valid
    data. If this assumption is false then this could be a breaking change.
    Please file an issue if there are use cases that need a higher maximum.
  - **NOTE**: The per-call `maxDepth` parameter has not been exposed up through
    all of the API stack due to the complexities involved. Please file an issue
    if there are use cases that require this instead of changing the default
    maximum.
- [asn1] Improve OID handling.
  - Error on parsed OID values larger than `2**32 - 1`.
  - Error on DER OID values larger than `2**53 - 1 `.

## 1.3.1 - 2022-03-29

### Fixed
- RFC 3447 and RFC 8017 allow for optional `DigestAlgorithm` `NULL` parameters
  for `sha*` algorithms and require `NULL` parameters for `md2` and `md5`
  algorithms.

## 1.3.0 - 2022-03-17

### Security
- Three RSA PKCS#1 v1.5 signature verification issues were reported by Moosa
  Yahyazadeh (moosa-yahyazadeh@uiowa.edu).
- **HIGH**: Leniency in checking `digestAlgorithm` structure can lead to
  signature forgery.
  - The code is lenient in checking the digest algorithm structure. This can
    allow a crafted structure that steals padding bytes and uses unchecked
    portion of the PKCS#1 encoded message to forge a signature when a low
    public exponent is being used. For more information, please see
    ["Bleichenbacher's RSA signature forgery based on implementation
    error"](https://mailarchive.ietf.org/arch/msg/openpgp/5rnE9ZRN1AokBVj3VqblGlP63QE/)
    by Hal Finney.
  - CVE ID: [CVE-2022-24771](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-24771)
  - GHSA ID: [GHSA-cfm4-qjh2-4765](https://github.com/digitalbazaar/forge/security/advisories/GHSA-cfm4-qjh2-4765)
- **HIGH**: Failing to check tailing garbage bytes can lead to signature
  forgery.
  - The code does not check for tailing garbage bytes after decoding a
    `DigestInfo` ASN.1 structure. This can allow padding bytes to be removed
    and garbage data added to forge a signature when a low public exponent is
    being used.  For more information, please see ["Bleichenbacher's RSA
    signature forgery based on implementation
    error"](https://mailarchive.ietf.org/arch/msg/openpgp/5rnE9ZRN1AokBVj3VqblGlP63QE/)
    by Hal Finney.
  - CVE ID: [CVE-2022-24772](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-24772)
  - GHSA ID: [GHSA-x4jg-mjrx-434g](https://github.com/digitalbazaar/forge/security/advisories/GHSA-x4jg-mjrx-434g)
- **MEDIUM**: Leniency in checking type octet.
  - `DigestInfo` is not properly checked for proper ASN.1 structure. This can
    lead to successful verification with signatures that contain invalid
    structures but a valid digest.
  - CVE ID: [CVE-2022-24773](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-24773)
  - GHSA ID: [GHSA-2r2c-g63r-vccr](https://github.com/digitalbazaar/forge/security/advisories/GHSA-2r2c-g63r-vccr)

### Fixed
- [asn1] Add fallback to pretty print invalid UTF8 data.
- [asn1] `fromDer` is now more strict and will default to ensuring all input
  bytes are parsed or throw an error. A new option `parseAllBytes` can disable
  this behavior.
  - **NOTE**: The previous behavior is being changed since it can lead to
    security issues with crafted inputs. It is possible that code doing custom
    DER parsing may need to adapt to this new behavior and optional flag.
- [rsa] Add and use a validator to check for proper structure of parsed ASN.1
  `RSASSA-PKCS-v1_5` `DigestInfo` data. Additionally check that the hash
  algorithm identifier is a known value from RFC 8017
  `PKCS1-v1-5DigestAlgorithms`. An invalid `DigestInfo` or algorithm identifier
  will now throw an error.
  - **NOTE**: The previous lenient behavior is being changed to be more strict
    since it could lead to security issues with crafted inputs. It is possible
    that code may have to handle the errors from these stricter checks.

### Added
- [oid] Added missing RFC 8017 PKCS1-v1-5DigestAlgorithms algorithm
  identifiers:
  - `1.2.840.113549.2.2` / `md2`
  - `2.16.840.1.101.3.4.2.4` / `sha224`
  - `2.16.840.1.101.3.4.2.5` / `sha512-224`
  - `2.16.840.1.101.3.4.2.6` / `sha512-256`

## 1.2.1 - 2022-01-11

### Fixed
- [tests]: Load entire module to improve top-level testing and coverage
  reporting.
- [log]: Refactor logging setup to avoid use of `URLSearchParams`.

## 1.2.0 - 2022-01-07

### Fixed
- [x509] 'Expected' and 'Actual' issuers were backwards in verification failure
  message.

### Added
- [oid,x509]: Added OID `1.3.14.3.2.29 / sha1WithRSASignature` for sha1 with
  RSA. Considered a deprecated equivalent to `1.2.840.113549.1.1.5 /
  sha1WithRSAEncryption`. See [discussion and
  links](https://github.com/digitalbazaar/forge/issues/825).

### Changed
- [x509]: Reduce duplicate code. Add helper function to create a signature
  digest given an signature algorithm OID. Add helper function to verify
  signatures.

## 1.1.0 - 2022-01-06

### Fixed
- [x509]: Correctly compute certificate issuer and subject hashes to match
  behavior of openssl.
- [pem]: Accept certificate requests with "NEW" in the label. "BEGIN NEW
  CERTIFICATE REQUEST" handled as "BEGIN CERTIFICATE REQUEST".

## 1.0.0 - 2022-01-04

### Notes
- **1.0.0**!
- This project is over a decade old! Time for a 1.0.0 release.
- The URL related changes may expose bugs in some of the networking related
  code (unrelated to the much wider used cryptography code). The automated and
  manual test coverage for this code is weak at best. Issues or patches to
  update the code or tests would be appreciated.

### Removed
- **SECURITY**, **BREAKING**: Remove `forge.debug` API. The API has the
  potential for prototype pollution. This API was only briefly used by the
  maintainers for internal project debug purposes and was never intended to be
  used with untrusted user inputs. This API was not documented or advertised
  and is being removed rather than fixed.
- **SECURITY**, **BREAKING**: Remove `forge.util.parseUrl()` (and
  `forge.http.parseUrl` alias) and use the [WHATWG URL
  Standard](https://url.spec.whatwg.org/). `URL` is supported by modern
  browsers and modern Node.js. This change is needed to address URL parsing
  security issues. If `forge.util.parseUrl()` is used directly or through
  `forge.xhr` or `forge.http` APIs, and support is needed for environments
  without `URL` support, then a polyfill must be used.
- **BREAKING**: Remove `forge.task` API. This API was never used, documented,
  or advertised by the maintainers. If anyone was using this API and wishes to
  continue development it in other project, please let the maintainers know.
  Due to use in the test suite, a modified version is located in
  `tests/support/`.
- **BREAKING**: Remove `forge.util.makeLink`, `forge.util.makeRequest`,
  `forge.util.parseFragment`, `forge.util.getQueryVariables`. Replace with
  `URL`, `URLSearchParams`, and custom code as needed.

### Changed
- **BREAKING**: Increase supported Node.js version to 6.13.0 for URL support.
- **BREAKING**: Renamed `master` branch to `main`.
- **BREAKING**: Release process updated to use tooling that prefixes versions
  with `v`. Other tools, scripts, or scanners may need to adapt.
- **BREAKING**: Remove docs related to Bower and
  [forge-dist](https://github.com/digitalbazaar/forge-dist). Install using
  [another method](./README.md#installation).

### Added
- OIDs for `surname`, `title`, and `givenName`.

### Fixed
- **BREAKING**: OID 2.5.4.5 name fixed from `serialName` to `serialNumber`.
  Depending on how applications used this id to name association it could cause
  compatibility issues.

## 0.10.0 - 2020-09-01

### Changed
- **BREAKING**: Node.js 4 no longer supported. The code *may* still work, and
  non-invasive patches to keep it working will be considered. However, more
  modern tools no longer support old Node.js versions making testing difficult.

### Removed
- **BREAKING**: Remove `util.getPath`, `util.setPath`, and `util.deletePath`.
  `util.setPath` had a potential prototype pollution security issue when used
  with unsafe inputs. These functions are not used by `forge` itself. They date
  from an early time when `forge` was targeted at providing general helper
  functions. The library direction changed to be more focused on cryptography.
  Many other excellent libraries are more suitable for general utilities. If
  you need a replacement for these functions, consider `get`, `set`, and `unset`
  from [lodash](https://lodash.com/). But also consider the potential similar
  security issues with those APIs.

## 0.9.2 - 2020-09-01

### Changed
- Added `util.setPath` security note to function docs and to README.

### Notes
- **SECURITY**: The `util.setPath` function has the potential to cause
  prototype pollution if used with unsafe input.
  - This function is **not** used internally by `forge`.
  - The rest of the library is unaffected by this issue.
  - **Do not** use unsafe input with this function.
  - Usage with known input should function as expected. (Including input
    intentionally using potentially problematic keys.)
  - No code changes will be made to address this issue in 0.9.x. The current
    behavior *could* be considered a feature rather than a security issue.
    0.10.0 will be released that removes `util.getPath` and `util.setPath`.
    Consider `get` and `set` from [lodash](https://lodash.com/) if you need
    replacements. But also consider the potential similar security issues with
    those APIs.
  - https://snyk.io/vuln/SNYK-JS-NODEFORGE-598677
  - https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-7720

## 0.9.1 - 2019-09-26

### Fixed
- Ensure DES-CBC given IV is long enough for block size.

## 0.9.0 - 2019-09-04

### Added
- Add ed25519.publicKeyFromAsn1 and ed25519.privateKeyFromAsn1 APIs.
- A few OIDs used in EV certs.

### Fixed
- Improve ed25519 NativeBuffer check.

## 0.8.5 - 2019-06-18

### Fixed
- Remove use of `const`.

## 0.8.4 - 2019-05-22

### Changed
- Replace all instances of Node.js `new Buffer` with `Buffer.from` and `Buffer.alloc`.

## 0.8.3 - 2019-05-15

### Fixed
- Use basic character set for code.

## 0.8.2 - 2019-03-18

### Fixed
- Fix tag calculation when continuing an AES-GCM block.

### Changed
- Switch to eslint.

## 0.8.1 - 2019-02-23

### Fixed
- Fix off-by-1 bug with kem random generation.

## 0.8.0 - 2019-01-31

### Fixed
- Handle creation of certificates with `notBefore` and `notAfter` dates less
  than Jan 1, 1950 or greater than or equal to Jan 1, 2050.

### Added
- Add OID 2.5.4.13 "description".
- Add OID 2.16.840.1.113730.1.13 "nsComment".
  - Also handle extension when creating a certificate.
- `pki.verifyCertificateChain`:
  - Add `validityCheckDate` option to allow checking the certificate validity
    period against an arbitrary `Date` or `null` for no check at all. The
    current date is used by default.
- `tls.createConnection`:
  - Add `verifyOptions` option that passes through to
    `pki.verifyCertificateChain`. Can be used for the above `validityCheckDate`
    option.

### Changed
- Support WebCrypto API in web workers.
- `rsa.generateKeyPair`:
  - Use `crypto.generateKeyPair`/`crypto.generateKeyPairSync` on Node.js if
    available (10.12.0+) and not in pure JS mode.
  - Use JS fallback in `rsa.generateKeyPair` if `prng` option specified since
    this isn't supported by current native APIs.
  - Only run key generation comparison tests if keys will be deterministic.
- PhantomJS is deprecated, now using Headless Chrome with Karma.
- **Note**: Using Headless Chrome vs PhantomJS may cause newer JS features to
  slip into releases without proper support for older runtimes and browsers.
  Please report such issues and they will be addressed.
- `pki.verifyCertificateChain`:
  - Signature changed to `(caStore, chain, options)`. Older `(caStore, chain,
    verify)` signature is still supported. New style is to to pass in a
    `verify` option.

## 0.7.6 - 2018-08-14

### Added
- Test on Node.js 10.x.
- Support for PKCS#7 detached signatures.

### Changed
- Improve webpack/browser detection.

## 0.7.5 - 2018-03-30

### Fixed
- Remove use of `const`.

## 0.7.4 - 2018-03-07

### Fixed
- Potential regex denial of service in form.js.

### Added
- Support for ED25519.
- Support for baseN/base58.

## 0.7.3 - 2018-03-05

- Re-publish with npm 5.6.0 due to file timestamp issues.

## 0.7.2 - 2018-02-27

### Added
- Support verification of SHA-384 certificates.
- `1.2.840.10040.4.3'`/`dsa-with-sha1` OID.

### Fixed
- Support importing PKCS#7 data with no certificates. RFC 2315 sec 9.1 states
  certificates are optional.
- `asn1.equals` loop bug.
- Fortuna implementation bugs.

## 0.7.1 - 2017-03-27

### Fixed

- Fix digestLength for hashes based on SHA-512.

## 0.7.0 - 2017-02-07

### Fixed

- Fix test looping bugs so all tests are run.
- Improved ASN.1 parsing. Many failure cases eliminated. More sanity checks.
  Better behavior in default mode of parsing BIT STRINGs. Better handling of
  parsed BIT STRINGs in `toDer()`. More tests.
- Improve X.509 BIT STRING handling by using new capture modes.

### Changed

- Major refactor to use CommonJS plus a browser build system.
- Updated tests, examples, docs.
- Updated dependencies.
- Updated flash build system.
- Improve OID mapping code.
- Change test servers from Python to JavaScript.
- Improve PhantomJS support.
- Move Bower/bundle support to
  [forge-dist](https://github.com/digitalbazaar/forge-dist).
- **BREAKING**: Require minimal digest algorithm dependencies from individual
  modules.
- Enforce currently supported bit param values for byte buffer access. May be
  **BREAKING** for code that depended on unspecified and/or incorrect behavior.
- Improve `asn1.prettyPrint()` BIT STRING display.

### Added

- webpack bundler support via `npm run build`:
  - Builds `.js`, `.min.js`, and basic sourcemaps.
  - Basic build: `forge.js`.
  - Build with extra utils and networking support: `forge.all.js`.
  - Build WebWorker support: `prime.worker.js`.
- Browserify support in package.json.
- Karma browser testing.
- `forge.options` field.
- `forge.options.usePureJavaScript` flag.
- `forge.util.isNodejs` flag (used to select "native" APIs).
- Run PhantomJS tests in Travis-CI.
- Add "Donations" section to README.
- Add IRC to "Contact" section of README.
- Add "Security Considerations" section to README.
- Add pbkdf2 usePureJavaScript test.
- Add rsa.generateKeyPair async and usePureJavaScript tests.
- Add .editorconfig support.
- Add `md.all.js` which includes all digest algorithms.
- Add asn1 `equals()` and `copy()`.
- Add asn1 `validate()` capture options for BIT STRING contents and value.

### Removed

- **BREAKING**: Can no longer call `forge({...})` to create new instances.
- Remove a large amount of old cruft.

### Migration from 0.6.x to 0.7.x

- (all) If you used the feature to create a new forge instance with new
  configuration options you will need to rework your code. That ability has
  been removed due to implementation complexity. The main rare use was to set
  the option to use pure JavaScript. That is now available as a library global
  flag `forge.options.usePureJavaScript`.
- (npm,bower) If you used the default main file there is little to nothing to
  change.
- (npm) If you accessed a sub-resource like `forge/js/pki` you should either
  switch to just using the main `forge` and access `forge.pki` or update to
  `forge/lib/pki`.
- (bower) If you used a sub-resource like `forge/js/pki` you should switch to
  just using `forge` and access `forge.pki`. The bower release bundles
  everything in one minified file.
- (bower) A configured workerScript like
  `/bower_components/forge/js/prime.worker.js` will need to change to
  `/bower_components/forge/dist/prime.worker.min.js`.
- (all) If you used the networking support or flash socket support, you will
  need to use a custom build and/or adjust where files are loaded from. This
  functionality is not included in the bower distribution by default and is
  also now in a different directory.
- (all) The library should now directly support building custom bundles with
  webpack, browserify, or similar.
- (all) If building a custom bundle ensure the correct dependencies are
  included. In particular, note there is now a `md.all.js` file to include all
  digest algorithms. Individual files limit what they include by default to
  allow smaller custom builds. For instance, `pbdkf2.js` has a `sha1` default
  but does not include any algorithm files by default. This allows the
  possibility to include only `sha256` without the overhead of `sha1` and
  `sha512`.

### Notes

- This major update requires updating the version to 0.7.x. The existing
  work-in-progress "0.7.x" branch will be painfully rebased on top of this new
  0.7.x and moved forward to 0.8.x or later as needed.
- 0.7.x is a start of simplifying forge based on common issues and what has
  appeared to be the most common usage. Please file issues with feedback if the
  changes are problematic for your use cases.

## 0.6.x - 2016 and earlier

- See Git commit log or https://github.com/digitalbazaar/forge.
