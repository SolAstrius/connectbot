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

package org.connectbot.ui.screens.pubkeylist

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.connectbot.data.PubkeyRepository
import org.connectbot.data.entity.Pubkey
import org.connectbot.di.CoroutineDispatchers
import org.connectbot.sshlib.SshKeys
import org.connectbot.sshlib.SshSigning
import org.connectbot.ui.screens.generatepubkey.GeneratePubkeyViewModel
import org.connectbot.ui.screens.generatepubkey.KeyType
import org.connectbot.util.BiometricAvailability
import org.connectbot.util.BiometricKeyManager
import org.connectbot.util.CertificateFixtures
import org.connectbot.util.PubkeyCertificates
import org.connectbot.util.PubkeyUtils
import org.connectbot.util.SshKeyType
import org.connectbot.util.withConscrypt
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.verify
import org.robolectric.RobolectricTestRunner
import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.Signature

/** OpenSSH 10.6 ssh-mldsa44-ed25519 user keys: import, generation, storage and certificates. */
@RunWith(RobolectricTestRunner::class)
@OptIn(ExperimentalCoroutinesApi::class)
class MldsaKeyTest {
    private val dispatcher = UnconfinedTestDispatcher()
    private val dispatchers = CoroutineDispatchers(default = dispatcher, io = dispatcher, main = dispatcher)
    private val repository = mock(PubkeyRepository::class.java)
    private val publicBlob = CertificateFixtures.blob("id_mldsa.pub")

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
        `when`(repository.observeAll()).thenReturn(MutableStateFlow(emptyList()))
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private suspend fun savedKey(): Pubkey {
        val captor = argumentCaptor<Pubkey>()
        verify(repository).save(captor.capture())
        return captor.firstValue
    }

    /** The stored key loads back, signs as ssh-mldsa44-ed25519 and matches the OpenSSH public key. */
    private fun assertUsable(pubkey: Pubkey, password: String?) {
        assertEquals(SshKeyType.MLDSA44_ED25519.storedName, pubkey.type)
        val pair = KeyPair(
            PubkeyUtils.decodePublic(pubkey.publicKey, pubkey.type),
            PubkeyUtils.decodePrivate(requireNotNull(pubkey.privateKey), pubkey.type, password),
        )
        val encoded = SshSigning.encodePublicKey(pair)
        assertEquals("ssh-mldsa44-ed25519", encoded.algorithmName)
        assertArrayEquals(encoded.publicKeyBlob, PubkeyCertificates.publicKeyBlob(pubkey))

        val data = "authentication request".toByteArray()
        val blob = ByteBuffer.wrap(SshSigning.signWithKeyPair("ssh-mldsa44-ed25519", pair, data))
        assertEquals("ssh-mldsa44-ed25519", String(ByteArray(blob.int).also(blob::get)))
        val verifier = Signature.getInstance("MLDSA44-Ed25519-SHA512")
        verifier.initVerify(pair.public)
        verifier.update(data)
        assertTrue(verifier.verify(ByteArray(blob.int).also(blob::get)))
    }

    @Test
    fun unencryptedOpenSshKey_importsAsMldsaKey() = withConscrypt {
        runTest {
            val model = PubkeyListViewModel(mock(Context::class.java), repository, dispatchers, mock(BiometricKeyManager::class.java))
            model.importKeyFromText(CertificateFixtures.text("id_mldsa"), "pq")
            val pending = requireNotNull(model.uiState.value.pendingNicknameConfirmation)
            assertEquals(SshKeyType.MLDSA44_ED25519.storedName, pending.type)
            model.confirmImportNickname("pq")
            val saved = savedKey()
            assertFalse(saved.encrypted)
            assertUsable(saved, null)
            assertArrayEquals(publicBlob, PubkeyCertificates.publicKeyBlob(saved))
        }
    }

    @Test
    fun encryptedOpenSshKey_importsAndIsReencryptedForStorage() = withConscrypt {
        runTest {
            val model = PubkeyListViewModel(mock(Context::class.java), repository, dispatchers, mock(BiometricKeyManager::class.java))
            model.importKeyFromText(CertificateFixtures.text("id_mldsa_enc"), "pq-encrypted")
            assertNotNull(model.uiState.value.pendingImport)
            model.completeImportWithPassword(nickname = "pq-encrypted", decryptPassword = "testpass", encrypt = true, encryptPassword = "stored")
            val saved = savedKey()
            assertTrue(saved.encrypted)
            assertUsable(saved, "stored")
            assertArrayEquals(publicBlob, PubkeyCertificates.publicKeyBlob(saved))
        }
    }

    @Test
    fun generatedKey_isStoredEncryptedLikeOtherSoftwareKeys() = withConscrypt {
        runTest {
            val biometrics = mock(BiometricKeyManager::class.java)
            `when`(biometrics.isBiometricAvailable()).thenReturn(BiometricAvailability.NO_HARDWARE)
            val model = GeneratePubkeyViewModel(repository, biometrics, dispatchers)
            assertTrue(model.uiState.value.mldsaAvailable)
            model.updateNickname("pq-generated")
            model.updateKeyType(KeyType.MLDSA44_ED25519)
            assertFalse(model.uiState.value.allowBitStrengthChange)
            assertFalse(model.uiState.value.keyTypeSupportsBiometric)
            model.updatePassword1("pw")
            model.updatePassword2("pw")
            var succeeded = false
            model.generateKey { succeeded = true }
            model.onEntropyGathered(ByteArray(32) { it.toByte() })
            assertTrue(succeeded)
            val saved = savedKey()
            assertTrue(saved.encrypted)
            assertUsable(saved, "pw")
            // The stored key exports as an OpenSSH private key that decodes to the same key.
            val pair = KeyPair(PubkeyUtils.decodePublic(saved.publicKey, saved.type), PubkeyUtils.decodePrivate(saved.privateKey!!, saved.type, "pw"))
            val exported = SshKeys.decodePemPrivateKey(SshKeys.encodeOpenSshPrivateKey(pair))
            assertArrayEquals(SshSigning.encodePublicKey(pair).publicKeyBlob, SshSigning.encodePublicKey(exported).publicKeyBlob)
        }
    }

    @Test
    fun mldsaCertificate_attachesToTheMldsaKey() = withConscrypt {
        val pubkey = Pubkey(
            nickname = "pq",
            type = SshKeyType.MLDSA44_ED25519.storedName,
            privateKey = null,
            publicKey = SshKeys.decodePemPrivateKey(CertificateFixtures.text("id_mldsa")).public.encoded,
            encrypted = false,
            startup = false,
            confirmation = false,
            createdDate = 0,
        )
        val result = PubkeyCertificates.parse(CertificateFixtures.text("id_mldsa-cert.pub"), PubkeyCertificates.publicKeyBlob(pubkey))
        val info = (result as PubkeyCertificates.ParseResult.Success).info
        assertEquals("ssh-mldsa44-ed25519-cert", info.algorithm)
        assertEquals("pq-phone", info.keyId)
        assertEquals(true, info.matchesKey)
    }
}
