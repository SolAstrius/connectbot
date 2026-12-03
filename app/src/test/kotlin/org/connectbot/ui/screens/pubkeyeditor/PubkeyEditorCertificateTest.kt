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

package org.connectbot.ui.screens.pubkeyeditor

import android.content.Context
import android.net.Uri
import androidx.lifecycle.SavedStateHandle
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.connectbot.data.PubkeyRepository
import org.connectbot.data.entity.KeyStorageType
import org.connectbot.data.entity.Pubkey
import org.connectbot.di.CoroutineDispatchers
import org.connectbot.util.CertificateFixtures
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.robolectric.RobolectricTestRunner
import java.io.File

@RunWith(RobolectricTestRunner::class)
@OptIn(ExperimentalCoroutinesApi::class)
class PubkeyEditorCertificateTest {
    private val dispatcher = UnconfinedTestDispatcher()
    private val dispatchers = CoroutineDispatchers(default = dispatcher, io = dispatcher, main = dispatcher)
    private val repository = mock(PubkeyRepository::class.java)

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private suspend fun editor(key: Pubkey): PubkeyEditorViewModel {
        `when`(repository.getById(key.id)).thenReturn(key)
        return PubkeyEditorViewModel(SavedStateHandle(mapOf("pubkeyId" to key.id.toString())), repository, dispatchers)
    }

    @Test
    fun pastedCertificateIsDescribedAndSavedWithTheKey() = runTest {
        val key = CertificateFixtures.pubkey()
        val model = editor(key)
        assertTrue(model.uiState.value.supportsCertificate)
        assertNull(model.uiState.value.certificate)

        model.showCertificateDialog()
        model.attachCertificate(CertificateFixtures.certificate)

        val state = model.uiState.value
        assertFalse(state.showCertificateDialog)
        assertTrue(state.hasUnsavedChanges)
        val info = requireNotNull(state.certificateInfo)
        assertEquals("phone", info.keyId)
        assertEquals(listOf("admin", "sol"), info.principals)
        assertEquals("ssh-mldsa44-ed25519", info.authorityType)
        assertEquals(true, info.matchesKey)

        model.save()
        verify(repository).save(key.copy(certificate = CertificateFixtures.certificate.trim()))
    }

    @Test
    fun rejectedCertificatesKeepTheDialogOpenWithAReason() = runTest {
        val model = editor(CertificateFixtures.pubkey())
        model.showCertificateDialog()

        model.attachCertificate(CertificateFixtures.text("host-cert.pub"))
        assertEquals(CertificateInputError.HOST_CERTIFICATE, model.uiState.value.certificateError)
        model.attachCertificate(CertificateFixtures.text("id_ed25519.pub"))
        assertEquals(CertificateInputError.MALFORMED, model.uiState.value.certificateError)

        assertTrue(model.uiState.value.showCertificateDialog)
        assertNull(model.uiState.value.certificate)
        assertFalse(model.uiState.value.hasUnsavedChanges)
        model.dismissCertificateDialog()
        assertNull(model.uiState.value.certificateError)
    }

    @Test
    fun certificateForAnotherKeyIsRejected() = runTest {
        val other = CertificateFixtures.pubkey().copy(
            publicKey = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair().public.encoded,
        )
        val model = editor(other)
        model.attachCertificate(CertificateFixtures.certificate)
        assertEquals(CertificateInputError.WRONG_KEY, model.uiState.value.certificateError)
        assertNull(model.uiState.value.certificate)
    }

    @Test
    fun storedCertificateLoadsAndCanBeRemoved() = runTest {
        val key = CertificateFixtures.pubkey(certificate = CertificateFixtures.certificate)
        val model = editor(key)
        assertEquals("phone", model.uiState.value.certificateInfo!!.keyId)
        assertFalse(model.uiState.value.hasUnsavedChanges)

        model.removeCertificate()
        assertNull(model.uiState.value.certificateInfo)
        model.save()
        verify(repository).save(key.copy(certificate = null))
    }

    @Test
    fun certificateFileIsImported() = runTest {
        val key = CertificateFixtures.pubkey()
        val model = editor(key)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val file = File(context.cacheDir, "id_ed25519-cert.pub").apply { writeText(CertificateFixtures.certificate) }

        model.importCertificate(context.contentResolver, Uri.fromFile(file))
        assertEquals("phone", model.uiState.value.certificateInfo?.keyId)

        model.importCertificate(context.contentResolver, Uri.fromFile(File(context.cacheDir, "missing")))
        assertEquals(CertificateInputError.READ_FAILED, model.uiState.value.certificateError)
    }

    @Test
    fun hardwareTokensDoNotOfferCertificates() = runTest {
        for (type in listOf(KeyStorageType.FIDO2_RESIDENT_KEY, KeyStorageType.PIV)) {
            val model = editor(CertificateFixtures.pubkey().copy(storageType = type, privateKey = null))
            assertFalse(model.uiState.value.supportsCertificate)
        }
        verify(repository, never()).save(CertificateFixtures.pubkey())
    }
}
