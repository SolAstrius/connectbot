/*
 * ConnectBot: simple, powerful, open-source SSH client for Android
 * Copyright 2026 Kenny Root
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.connectbot.util

import org.connectbot.data.entity.HostCertificateAuthority
import org.connectbot.sshlib.CertificateAuthorityVerifier
import org.connectbot.sshlib.KnownHostsPatterns
import org.connectbot.sshlib.PublicKey
import org.connectbot.sshlib.SshCertificate
import timber.log.Timber
import kotlin.io.encoding.Base64

/** Outcome of checking a server host key against trusted host certificate authorities. */
sealed interface HostCertificateCheck {
    /** The server presented a plain host key; pinning applies as usual. */
    data object NotACertificate : HostCertificateCheck

    /** A trusted authority certified this key for the hostname, and the certificate is valid now. */
    data class Trusted(val certificate: SshCertificate, val authority: HostCertificateAuthority) : HostCertificateCheck

    /**
     * The certificate cannot be trusted. Like OpenSSH, fall back to its [plainKey]: the pinned
     * key or the usual first-connection prompt decides.
     */
    data class Untrusted(val certificate: SshCertificate, val plainKey: PublicKey, val reason: Reason) : HostCertificateCheck

    enum class Reason {
        /** No trusted authority applies to this host, or a different one signed the certificate. */
        UNKNOWN_AUTHORITY,

        /** A trusted authority signed it, but not for this name, not now, or not validly. */
        INVALID,
    }
}

/** Trusted host certificate authorities, configured as OpenSSH `@cert-authority` lines. */
object HostCertificateTrust {
    const val MARKER = "@cert-authority"

    private val authorityKeyTypes = setOf(
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ssh-mldsa44-ed25519",
    )

    data class ParseResult(val authorities: List<HostCertificateAuthority>, val invalidLines: List<String>)

    /**
     * Parse `@cert-authority <patterns> <type> <base64> [comment]` lines. Blank and `#` comment lines are
     * ignored; any other line that is not a usable authority is returned in [ParseResult.invalidLines].
     */
    fun parse(text: String, now: Long = System.currentTimeMillis()): ParseResult {
        val authorities = mutableListOf<HostCertificateAuthority>()
        val invalid = mutableListOf<String>()
        text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }.forEach { line ->
            val authority = parseLine(line, now)
            if (authority == null) invalid.add(line) else authorities.add(authority)
        }
        return ParseResult(authorities, invalid)
    }

    private fun parseLine(line: String, now: Long): HostCertificateAuthority? {
        val fields = line.split(Regex("\\s+"), limit = 5)
        if (fields.size < 4 || fields[0] != MARKER) return null
        val (patterns, type, encoded) = Triple(fields[1], fields[2], fields[3])
        // Hashed host names cannot be matched against a hostname; OpenSSH skips them for authorities too.
        if (type !in authorityKeyTypes || patterns.split(',').any { it.isEmpty() || it.startsWith("|") }) return null
        val blob = try {
            Base64.decode(encoded)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (embeddedType(blob) != type) return null
        return HostCertificateAuthority(
            patterns = patterns,
            keyType = type,
            publicKey = blob,
            comment = fields.getOrElse(4) { "" },
            createdDate = now,
        )
    }

    private fun embeddedType(blob: ByteArray): String? {
        if (blob.size < 4) return null
        val length = ((blob[0].toInt() and 0xff) shl 24) or ((blob[1].toInt() and 0xff) shl 16) or
            ((blob[2].toInt() and 0xff) shl 8) or (blob[3].toInt() and 0xff)
        if (length !in 1..(blob.size - 4)) return null
        return blob.copyOfRange(4, 4 + length).toString(Charsets.US_ASCII)
    }

    /** The `known_hosts` line for [authority]. */
    fun line(authority: HostCertificateAuthority): String = buildString {
        append(MARKER).append(' ').append(authority.patterns).append(' ').append(authority.keyType).append(' ')
        append(Base64.encode(authority.publicKey))
        if (authority.comment.isNotEmpty()) append(' ').append(authority.comment)
    }

    /** Authorities whose patterns select [hostname] on [port], as `known_hosts` matches them. */
    fun authoritiesFor(authorities: List<HostCertificateAuthority>, hostname: String, port: Int): List<HostCertificateAuthority> = authorities.filter { KnownHostsPatterns.matches(it.patterns, hostname, port) }

    /** Check [key] presented by [hostname]:[port] against [authorities]. */
    suspend fun check(key: PublicKey, hostname: String, port: Int, authorities: List<HostCertificateAuthority>): HostCertificateCheck {
        val certificate = try {
            SshCertificate.decode(key.encoded)
        } catch (_: Exception) {
            return HostCertificateCheck.NotACertificate
        }
        val applicable = authoritiesFor(authorities, hostname, port)
        for (authority in applicable) {
            val authorityKey = PublicKey(authority.keyType, authority.publicKey)
            if (CertificateAuthorityVerifier(hostname, listOf(authorityKey)).verify(key)) {
                return HostCertificateCheck.Trusted(certificate, authority)
            }
        }
        val signedByApplicable = applicable.any { PublicKey(it.keyType, it.publicKey) == certificate.signatureKey }
        Timber.d("Host certificate for %s not trusted (authority applies: %s)", hostname, signedByApplicable)
        return HostCertificateCheck.Untrusted(
            certificate = certificate,
            plainKey = certificate.publicKey,
            reason = if (signedByApplicable) HostCertificateCheck.Reason.INVALID else HostCertificateCheck.Reason.UNKNOWN_AUTHORITY,
        )
    }
}
