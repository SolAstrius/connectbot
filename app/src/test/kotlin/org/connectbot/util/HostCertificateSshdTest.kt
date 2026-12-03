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

import android.annotation.SuppressLint
import kotlinx.coroutines.runBlocking
import org.assertj.core.api.Assertions.assertThat
import org.connectbot.sshlib.ConnectResult
import org.connectbot.sshlib.HostKeyVerifier
import org.connectbot.sshlib.PublicKey
import org.connectbot.sshlib.SshClient
import org.connectbot.sshlib.SshClientConfig
import org.connectbot.sshlib.SshCryptoPolicy
import org.junit.After
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.security.Security
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * Host certificate trust against a local, unprivileged OpenSSH 10.6+ sshd presenting an ML-DSA host
 * certificate (ssh-mldsa44-ed25519-cert) signed by a throwaway ML-DSA host CA. The verifier below makes
 * the same decisions as ConnectBot's: a trusted certificate is accepted, otherwise the certificate's plain
 * key must be pinned, and certificate host-key algorithms are only requested when an authority applies.
 *
 * Set CONNECTBOT_LOCAL_SSHD to an sshd binary to run it; ssh-keygen must be on PATH.
 */
@SuppressLint("NewApi") // A JVM-only test that runs sshd.
class HostCertificateSshdTest {
    @get:Rule
    val folder = TemporaryFolder()

    // Tests that load ConnectBot's provider leave Conscrypt first in the JVM. Its ciphers do not
    // work with this test classpath, so take it out while connecting and put it back afterwards.
    private val displaced = Security.getProviders().withIndex().filter { it.value.javaClass.name.startsWith("org.conscrypt.") }

    @Before
    fun displaceConscrypt() {
        displaced.forEach { Security.removeProvider(it.value.name) }
    }

    @After
    fun restoreConscrypt() {
        displaced.forEach { Security.insertProviderAt(it.value, it.index + 1) }
    }

    private var sshd: Process? = null
    private var port = 0
    private val dir: File get() = folder.root

    private fun keygen(vararg args: String) {
        val process = ProcessBuilder(listOf("ssh-keygen", "-q") + args).directory(dir).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        check(process.waitFor() == 0) { output }
    }

    /** Start sshd with an ML-DSA host certificate for [principal]. */
    private fun startServer(principal: String) {
        val binary = System.getenv("CONNECTBOT_LOCAL_SSHD")
        assumeTrue("CONNECTBOT_LOCAL_SSHD is not set", !binary.isNullOrBlank())
        keygen("-t", "mldsa44-ed25519", "-N", "", "-C", "", "-f", "host_ca")
        keygen("-t", "mldsa44-ed25519", "-N", "", "-C", "", "-f", "other_ca")
        keygen("-t", "mldsa44-ed25519", "-N", "", "-C", "", "-f", "host_mldsa")
        keygen("-s", "host_ca", "-h", "-I", "server", "-n", principal, "-V", "-5m:+1h", "host_mldsa.pub")
        port = ServerSocket(0).use { it.localPort }
        File(dir, "sshd_config").writeText(
            """
            ListenAddress 127.0.0.1
            Port $port
            HostKey ${dir.absolutePath}/host_mldsa
            HostCertificate ${dir.absolutePath}/host_mldsa-cert.pub
            PidFile ${dir.absolutePath}/sshd.pid
            AuthorizedKeysFile none
            PasswordAuthentication no
            KbdInteractiveAuthentication no
            StrictModes no
            # The JVM test classpath mixes Conscrypt builds whose ML-KEM classes cannot load; the
            # host certificate checks do not depend on the key exchange.
            KexAlgorithms curve25519-sha256
            """.trimIndent() + "\n",
        )
        val process = ProcessBuilder(binary, "-D", "-e", "-f", File(dir, "sshd_config").absolutePath)
            .redirectErrorStream(true)
            .redirectOutput(File(dir, "sshd.log"))
            .start()
        sshd = process
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (System.nanoTime() < deadline) {
            check(process.isAlive) { File(dir, "sshd.log").readText() }
            if (runCatching { Socket("127.0.0.1", port).close() }.isSuccess) return
            Thread.sleep(50)
        }
        error("sshd did not start: " + File(dir, "sshd.log").readText())
    }

    @After
    fun stopServer() {
        sshd?.let {
            it.destroy()
            it.waitFor(5, TimeUnit.SECONDS)
            println(File(dir, "sshd.log").readText())
        }
    }

    private fun authorityLine(patterns: String, ca: String = "host_ca") = "@cert-authority $patterns " + File(dir, "$ca.pub").readText().trim()

    private fun plainHostKey(): PublicKey = File(dir, "host_mldsa.pub").readText().trim().split(' ').let {
        PublicKey(it[0], Base64.getDecoder().decode(it[1]))
    }

    private class Outcome(val result: ConnectResult, val checks: List<HostCertificateCheck>, val algorithm: String?)

    private fun connect(lines: String, pinned: Set<PublicKey> = emptySet()): Outcome = runBlocking {
        val authorities = HostCertificateTrust.parse(lines).authorities
        val checks = mutableListOf<HostCertificateCheck>()
        val client = SshClient(
            SshClientConfig {
                host = "127.0.0.1"
                port = this@HostCertificateSshdTest.port
                cryptoPolicy(SshCryptoPolicy.resolve())
                hostKeyVerifier = object : HostKeyVerifier {
                    override suspend fun verify(key: PublicKey): Boolean {
                        val check = HostCertificateTrust.check(key, "127.0.0.1", this@HostCertificateSshdTest.port, authorities)
                        checks.add(check)
                        return when (check) {
                            is HostCertificateCheck.Trusted -> true
                            is HostCertificateCheck.Untrusted -> check.plainKey in pinned
                            HostCertificateCheck.NotACertificate -> key in pinned
                        }
                    }
                }
                enableCertificateHostKeys(HostCertificateTrust.authoritiesFor(authorities, "127.0.0.1", this@HostCertificateSshdTest.port).isNotEmpty())
            },
        )
        try {
            val result = client.connect()
            Outcome(result, checks, client.connectionInfo?.serverHostKeyAlgorithm)
        } finally {
            client.disconnect()
        }
    }

    @Test
    fun trustedMldsaHostCertificate_isAcceptedWithoutPinning(): Unit = withConscrypt {
        startServer("127.0.0.1")
        val outcome = connect(authorityLine("[127.0.0.*]:$port"))
        assertThat(outcome.result).isEqualTo(ConnectResult.Success)
        assertThat(outcome.algorithm).isEqualTo("ssh-mldsa44-ed25519-cert")
        assertThat(outcome.checks).hasSize(1)
        assertThat(outcome.checks.single()).isInstanceOf(HostCertificateCheck.Trusted::class.java)
    }

    @Test
    fun wrongNameCertificate_fallsBackToThePinnedPlainKey(): Unit = withConscrypt {
        startServer("db.example.test")
        val unpinned = connect(authorityLine("[127.0.0.1]:$port"))
        assertThat(unpinned.result).isInstanceOf(ConnectResult.HostKeyRejected::class.java)
        assertThat((unpinned.checks.single() as HostCertificateCheck.Untrusted).reason).isEqualTo(HostCertificateCheck.Reason.INVALID)

        val pinned = connect(authorityLine("[127.0.0.1]:$port"), pinned = setOf(plainHostKey()))
        assertThat(pinned.result).isEqualTo(ConnectResult.Success)
    }

    @Test
    fun certificateFromUntrustedAuthority_isNotAccepted(): Unit = withConscrypt {
        startServer("127.0.0.1")
        val outcome = connect(authorityLine("[127.0.0.1]:$port", ca = "other_ca"))
        assertThat(outcome.result).isInstanceOf(ConnectResult.HostKeyRejected::class.java)
        assertThat((outcome.checks.single() as HostCertificateCheck.Untrusted).reason).isEqualTo(HostCertificateCheck.Reason.UNKNOWN_AUTHORITY)
    }

    @Test
    fun noApplicableAuthority_requestsThePlainHostKey(): Unit = withConscrypt {
        startServer("127.0.0.1")
        // Without a port the pattern does not apply to a non-default port, as in OpenSSH.
        val outcome = connect(authorityLine("127.0.0.1"), pinned = setOf(plainHostKey()))
        assertThat(outcome.result).isEqualTo(ConnectResult.Success)
        assertThat(outcome.algorithm).isEqualTo("ssh-mldsa44-ed25519")
        assertThat(outcome.checks.single()).isEqualTo(HostCertificateCheck.NotACertificate)
    }
}
