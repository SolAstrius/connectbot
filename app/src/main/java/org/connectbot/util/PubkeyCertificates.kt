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

import org.connectbot.data.entity.Pubkey
import org.connectbot.sshlib.KeyFingerprint
import org.connectbot.sshlib.SshCertificate
import org.connectbot.sshlib.SshSigning
import timber.log.Timber
import java.security.KeyPair

/** Validity of a certificate's time window at a given moment. */
enum class CertificateValidity {
    NOT_YET_VALID,
    VALID,
    EXPIRED,
}

/** Display summary of an OpenSSH user certificate attached to a stored key. */
data class PubkeyCertificateInfo(
    val algorithm: String,
    val keyId: String,
    val serial: ULong,
    val principals: List<String>,
    /** Inclusive start in seconds since the epoch; zero means always. */
    val validAfter: ULong,
    /** Exclusive end in seconds since the epoch; [ULong.MAX_VALUE] means forever. */
    val validBefore: ULong,
    val authorityType: String,
    val authorityFingerprint: String,
    /** Whether the certificate certifies the stored key; null when the public key is not readable. */
    val matchesKey: Boolean?,
) {
    val expiresNever: Boolean get() = validBefore == ULong.MAX_VALUE
    val validFromStart: Boolean get() = validAfter == 0uL

    fun validity(nowSeconds: Long = System.currentTimeMillis() / 1000): CertificateValidity = PubkeyCertificates.validity(validAfter, validBefore, nowSeconds)
}

/**
 * OpenSSH user certificates for stored keys. Decoding checks structure only: the server verifies the
 * CA signature, principals, validity and options, so a certificate signed by any CA algorithm the
 * server trusts (including ML-DSA hybrids) can be presented without local support for that algorithm.
 */
object PubkeyCertificates {
    sealed interface ParseResult {
        data class Success(val text: String, val info: PubkeyCertificateInfo) : ParseResult
        data class Failure(val reason: FailureReason) : ParseResult
    }

    enum class FailureReason {
        MALFORMED,
        HOST_CERTIFICATE,
        WRONG_KEY,
    }

    /** The first non-comment line of pasted or imported text, which is what OpenSSH writes to `-cert.pub`. */
    fun normalize(text: String): String? = text.lineSequence()
        .map { it.trim() }
        .firstOrNull { it.isNotEmpty() && !it.startsWith("#") }

    /** Decode a stored or pasted certificate line. */
    fun decode(text: String): SshCertificate {
        val line = normalize(text) ?: throw IllegalArgumentException("Empty certificate")
        return SshCertificate.decode(line)
    }

    /**
     * Parse [text] for attachment to a key whose SSH public key blob is [keyBlob]. A certificate for a
     * different key or a host certificate is rejected; an unknown key blob is reported as unknown.
     */
    fun parse(text: String, keyBlob: ByteArray?): ParseResult {
        val line = normalize(text) ?: return ParseResult.Failure(FailureReason.MALFORMED)
        val certificate = try {
            SshCertificate.decode(line)
        } catch (e: Exception) {
            Timber.d(e, "Could not decode certificate")
            return ParseResult.Failure(FailureReason.MALFORMED)
        }
        if (certificate.type != SshCertificate.Type.USER) return ParseResult.Failure(FailureReason.HOST_CERTIFICATE)
        val info = describe(certificate, keyBlob)
        if (info.matchesKey == false) return ParseResult.Failure(FailureReason.WRONG_KEY)
        return ParseResult.Success(line, info)
    }

    /** Summarize a stored certificate, or return null if it no longer decodes. */
    fun describe(text: String, keyBlob: ByteArray?): PubkeyCertificateInfo? = try {
        describe(decode(text), keyBlob)
    } catch (e: Exception) {
        Timber.d(e, "Could not decode stored certificate")
        null
    }

    fun describe(certificate: SshCertificate, keyBlob: ByteArray?): PubkeyCertificateInfo {
        val authority = certificate.signatureKey
        return PubkeyCertificateInfo(
            algorithm = certificate.algorithmName,
            keyId = certificate.keyId,
            serial = certificate.serial,
            principals = certificate.principals,
            validAfter = certificate.validAfter,
            validBefore = certificate.validBefore,
            authorityType = authority.type,
            authorityFingerprint = KeyFingerprint.sha256(authority.encoded),
            matchesKey = keyBlob?.let { certificate.publicKey.encoded.contentEquals(it) },
        )
    }

    fun validity(validAfter: ULong, validBefore: ULong, nowSeconds: Long = System.currentTimeMillis() / 1000): CertificateValidity {
        val now = nowSeconds.coerceAtLeast(0).toULong()
        return when {
            now < validAfter -> CertificateValidity.NOT_YET_VALID
            now >= validBefore -> CertificateValidity.EXPIRED
            else -> CertificateValidity.VALID
        }
    }

    /**
     * The SSH wire-format public key of [pubkey], or null when it cannot be read without unlocking
     * the key (imported PEM keys) or the stored data is unreadable.
     */
    fun publicKeyBlob(pubkey: Pubkey): ByteArray? = try {
        when {
            pubkey.isFido2 -> pubkey.publicKey
            pubkey.type == "IMPORTED" -> null
            else -> SshSigning.encodePublicKey(KeyPair(PubkeyUtils.decodePublic(pubkey.publicKey, pubkey.type), null)).publicKeyBlob
        }
    } catch (e: Exception) {
        Timber.d(e, "Could not encode public key for certificate matching")
        null
    }
}
