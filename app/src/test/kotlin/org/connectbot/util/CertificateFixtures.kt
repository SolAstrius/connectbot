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
import org.connectbot.sshlib.SshKeys
import java.security.KeyPair
import java.util.Base64
import java.util.UUID

/**
 * Throwaway test material made with OpenSSH 10.6:
 * `ssh-keygen -t mldsa44-ed25519 -f ca`, `ssh-keygen -t ed25519 -f id_ed25519`, then
 * `ssh-keygen -s ca -I phone -n admin,sol -V 20260101000000Z:20360101000000Z -z 42 id_ed25519.pub`.
 * `host-cert.pub` (-h) and `expired-cert.pub` certify the same key; `other_ed25519.pub` is unrelated.
 */
internal object CertificateFixtures {
    fun text(name: String): String = requireNotNull(CertificateFixtures::class.java.getResourceAsStream("/certificates/$name")) { name }
        .use { it.readBytes().toString(Charsets.UTF_8) }

    /** Wire-format blob of a public key or certificate line. */
    fun blob(name: String): ByteArray = Base64.getDecoder().decode(text(name).trim().split(' ')[1])

    val certificate: String get() = text("id_ed25519-cert.pub")
    val keyPair: KeyPair get() = SshKeys.decodePemPrivateKey(text("id_ed25519"))

    /** The certified key stored as ConnectBot stores imported OpenSSH keys. */
    fun pubkey(certificate: String? = null, id: UUID = UUID(0, 42)): Pubkey {
        val pair = keyPair
        return Pubkey(
            id = id,
            nickname = "phone",
            type = "Ed25519",
            privateKey = pair.private.encoded,
            publicKey = pair.public.encoded,
            encrypted = false,
            startup = false,
            confirmation = false,
            createdDate = 0,
            certificate = certificate,
        )
    }

    /** 2026-01-01T00:00:00Z and 2036-01-01T00:00:00Z. */
    const val VALID_AFTER = 1_767_225_600L
    const val VALID_BEFORE = 2_082_758_400L
}
