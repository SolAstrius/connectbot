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

import kotlinx.coroutines.test.runTest
import org.assertj.core.api.Assertions.assertThat
import org.connectbot.sshlib.PublicKey
import org.junit.Test

class HostCertificateTrustTest {
    private val authorityLine = "@cert-authority *.example.test,!old.example.test,[git.example.test]:2222 ${CertificateFixtures.authorityKey} host-ca"

    private fun hostKey(name: String): PublicKey = CertificateFixtures.text(name).trim().split(' ').let {
        PublicKey(it[0], CertificateFixtures.blob(name))
    }

    @Test
    fun certAuthorityLines_parseWithPatternsAndComment() {
        val result = HostCertificateTrust.parse("# trusted CAs\n\n$authorityLine\n")
        assertThat(result.invalidLines).isEmpty()
        val authority = result.authorities.single()
        assertThat(authority.patterns).isEqualTo("*.example.test,!old.example.test,[git.example.test]:2222")
        assertThat(authority.keyType).isEqualTo("ssh-mldsa44-ed25519")
        assertThat(authority.publicKey).isEqualTo(CertificateFixtures.blob("ca-mldsa44-ed25519.pub"))
        assertThat(authority.comment).isEqualTo("host-ca")
        assertThat(HostCertificateTrust.line(authority)).isEqualTo(authorityLine)
    }

    @Test
    fun unusableLines_areReported() {
        val key = CertificateFixtures.authorityKey
        val ed25519 = CertificateFixtures.text("id_ed25519.pub").trim()
        val lines = listOf(
            "*.example.test $key",
            "@revoked *.example.test $key",
            "@cert-authority |1|abc=|def= $key",
            "@cert-authority *.example.test ssh-ed25519 not-base64!",
            "@cert-authority *.example.test ssh-ed25519 ${key.substringAfter(' ')}",
            "@cert-authority *.example.test ${CertificateFixtures.text("host-cert.pub").trim()}",
            "@cert-authority *.example.test",
        )
        val result = HostCertificateTrust.parse((lines + "@cert-authority db.example.test $ed25519").joinToString("\n"))
        assertThat(result.invalidLines).containsExactlyElementsOf(lines)
        assertThat(result.authorities.single().keyType).isEqualTo("ssh-ed25519")
    }

    @Test
    fun authorities_applyByKnownHostsPatternsAndPort() {
        val authority = HostCertificateTrust.parse(authorityLine).authorities
        assertThat(HostCertificateTrust.authoritiesFor(authority, "db.example.test", 22)).hasSize(1)
        assertThat(HostCertificateTrust.authoritiesFor(authority, "DB.example.test", 22)).hasSize(1)
        assertThat(HostCertificateTrust.authoritiesFor(authority, "old.example.test", 22)).isEmpty()
        assertThat(HostCertificateTrust.authoritiesFor(authority, "db.example.test", 2222)).isEmpty()
        assertThat(HostCertificateTrust.authoritiesFor(authority, "git.example.test", 2222)).hasSize(1)
        assertThat(HostCertificateTrust.authoritiesFor(authority, "example.test", 22)).isEmpty()
    }

    @Test
    fun mldsaHostCertificate_isTrustedOnlyForItsNameWhileValid() = withConscrypt {
        runTest {
            val authorities = HostCertificateTrust.parse(authorityLine).authorities
            val certificate = hostKey("host-mldsa-cert.pub")
            assertThat(certificate.type).isEqualTo("ssh-mldsa44-ed25519-cert")

            val trusted = HostCertificateTrust.check(certificate, "db.example.test", 22, authorities)
            assertThat(trusted).isInstanceOf(HostCertificateCheck.Trusted::class.java)
            assertThat((trusted as HostCertificateCheck.Trusted).certificate.keyId).isEqualTo("db")

            // Pattern matches, but db.example.test is the only principal.
            val wrongName = HostCertificateTrust.check(certificate, "web.example.test", 22, authorities) as HostCertificateCheck.Untrusted
            assertThat(wrongName.reason).isEqualTo(HostCertificateCheck.Reason.INVALID)
            assertThat(wrongName.plainKey.type).isEqualTo("ssh-mldsa44-ed25519")

            val expired = HostCertificateTrust.check(hostKey("host-mldsa-expired-cert.pub"), "db.example.test", 22, authorities) as HostCertificateCheck.Untrusted
            assertThat(expired.reason).isEqualTo(HostCertificateCheck.Reason.INVALID)

            val notApplicable = HostCertificateTrust.check(certificate, "db.example.test", 2222, authorities) as HostCertificateCheck.Untrusted
            assertThat(notApplicable.reason).isEqualTo(HostCertificateCheck.Reason.UNKNOWN_AUTHORITY)

            val otherCa = HostCertificateTrust.parse("@cert-authority *.example.test ${CertificateFixtures.text("id_ed25519.pub").trim()}").authorities
            val unknown = HostCertificateTrust.check(certificate, "db.example.test", 22, otherCa) as HostCertificateCheck.Untrusted
            assertThat(unknown.reason).isEqualTo(HostCertificateCheck.Reason.UNKNOWN_AUTHORITY)

            assertThat(HostCertificateTrust.check(hostKey("id_ed25519.pub"), "db.example.test", 22, authorities))
                .isEqualTo(HostCertificateCheck.NotACertificate)
        }
    }
}
