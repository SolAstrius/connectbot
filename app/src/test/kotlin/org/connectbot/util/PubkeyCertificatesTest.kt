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

import org.assertj.core.api.Assertions.assertThat
import org.connectbot.sshlib.KeyFingerprint
import org.connectbot.util.CertificateFixtures.VALID_AFTER
import org.connectbot.util.CertificateFixtures.VALID_BEFORE
import org.junit.Test

class PubkeyCertificatesTest {
    private val keyBlob = CertificateFixtures.blob("id_ed25519.pub")

    @Test
    fun ed25519CertificateFromMldsaAuthority_isDescribed() {
        val result = PubkeyCertificates.parse(CertificateFixtures.certificate, keyBlob)

        assertThat(result).isInstanceOf(PubkeyCertificates.ParseResult.Success::class.java)
        val info = (result as PubkeyCertificates.ParseResult.Success).info
        assertThat(info.algorithm).isEqualTo("ssh-ed25519-cert-v01@openssh.com")
        assertThat(info.keyId).isEqualTo("phone")
        assertThat(info.serial).isEqualTo(42uL)
        assertThat(info.principals).containsExactly("admin", "sol")
        assertThat(info.validAfter).isEqualTo(VALID_AFTER.toULong())
        assertThat(info.validBefore).isEqualTo(VALID_BEFORE.toULong())
        assertThat(info.authorityType).isEqualTo("ssh-mldsa44-ed25519")
        // Matches `ssh-keygen -L` for the fixture.
        assertThat(info.authorityFingerprint).isEqualTo("SHA256:qfZ7RRKFgaP7hDPYU95nq7TYCN1oQHui5P3wSCJGK24")
        assertThat(info.authorityFingerprint)
            .isEqualTo(KeyFingerprint.sha256(CertificateFixtures.blob("ca-mldsa44-ed25519.pub")))
        assertThat(info.matchesKey).isTrue()
        assertThat(result.text).isEqualTo(CertificateFixtures.certificate.trim())
    }

    @Test
    fun validity_followsTheCertificateWindow() {
        val info = PubkeyCertificates.describe(CertificateFixtures.certificate, keyBlob)!!
        assertThat(info.validity(VALID_AFTER - 1)).isEqualTo(CertificateValidity.NOT_YET_VALID)
        assertThat(info.validity(VALID_AFTER)).isEqualTo(CertificateValidity.VALID)
        assertThat(info.validity(VALID_BEFORE - 1)).isEqualTo(CertificateValidity.VALID)
        assertThat(info.validity(VALID_BEFORE)).isEqualTo(CertificateValidity.EXPIRED)
        assertThat(info.expiresNever).isFalse()
        assertThat(PubkeyCertificates.describe(CertificateFixtures.text("expired-cert.pub"), keyBlob)!!.validity())
            .isEqualTo(CertificateValidity.EXPIRED)
    }

    @Test
    fun pastedText_mayIncludeBlankLinesCommentsAndTrailingComment() {
        val pasted = "\n# issued by the CA\n  ${CertificateFixtures.certificate.trim()} sol@phone  \n\n"
        val result = PubkeyCertificates.parse(pasted, keyBlob) as PubkeyCertificates.ParseResult.Success
        assertThat(result.text).isEqualTo("${CertificateFixtures.certificate.trim()} sol@phone")
        assertThat(result.info.keyId).isEqualTo("phone")
    }

    @Test
    fun certificateForAnotherKey_isRejected() {
        assertThat(PubkeyCertificates.parse(CertificateFixtures.certificate, CertificateFixtures.blob("other_ed25519.pub")))
            .isEqualTo(PubkeyCertificates.ParseResult.Failure(PubkeyCertificates.FailureReason.WRONG_KEY))
    }

    @Test
    fun hostCertificate_isRejected() {
        assertThat(PubkeyCertificates.parse(CertificateFixtures.text("host-cert.pub"), keyBlob))
            .isEqualTo(PubkeyCertificates.ParseResult.Failure(PubkeyCertificates.FailureReason.HOST_CERTIFICATE))
    }

    @Test
    fun publicKeysAndGarbage_areMalformed() {
        for (text in listOf("", "   \n", CertificateFixtures.text("id_ed25519.pub"), "ssh-ed25519-cert-v01@openssh.com AAAA")) {
            assertThat(PubkeyCertificates.parse(text, keyBlob))
                .isEqualTo(PubkeyCertificates.ParseResult.Failure(PubkeyCertificates.FailureReason.MALFORMED))
        }
    }

    @Test
    fun unknownKey_isAcceptedWithUnknownMatch() {
        val result = PubkeyCertificates.parse(CertificateFixtures.certificate, null) as PubkeyCertificates.ParseResult.Success
        assertThat(result.info.matchesKey).isNull()
    }

    @Test
    fun storedKey_publicKeyBlobMatchesOpenSshPublicKey() {
        assertThat(PubkeyCertificates.publicKeyBlob(CertificateFixtures.pubkey())).isEqualTo(keyBlob)
        assertThat(PubkeyCertificates.publicKeyBlob(CertificateFixtures.pubkey().copy(type = "IMPORTED"))).isNull()
    }
}
