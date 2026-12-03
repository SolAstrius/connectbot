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

package org.connectbot.ui.screens.hostcertificateauthorities

import android.content.Context
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.connectbot.data.HostCertificateAuthorityRepository
import org.connectbot.data.entity.HostCertificateAuthority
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
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.verify
import org.robolectric.RobolectricTestRunner
import java.io.File

@RunWith(RobolectricTestRunner::class)
@OptIn(ExperimentalCoroutinesApi::class)
class HostCertificateAuthorityListViewModelTest {
    private val dispatcher = UnconfinedTestDispatcher()
    private val dispatchers = CoroutineDispatchers(default = dispatcher, io = dispatcher, main = dispatcher)
    private val repository = mock(HostCertificateAuthorityRepository::class.java)
    private val stored = MutableStateFlow<List<HostCertificateAuthority>>(emptyList())
    private val line = "@cert-authority *.example.test,10.0.0.* ${CertificateFixtures.authorityKey} host-ca"

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
        `when`(repository.observeAll()).thenReturn(stored)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun pastedAuthorityIsSavedAndListedWithItsFingerprint() = runTest {
        val model = HostCertificateAuthorityListViewModel(repository, dispatchers)
        model.showAddDialog()
        model.add(line)

        val captor = argumentCaptor<List<HostCertificateAuthority>>()
        verify(repository).addAll(captor.capture())
        val authority = captor.firstValue.single()
        assertEquals("*.example.test,10.0.0.*", authority.patterns)
        assertFalse(model.uiState.value.showAddDialog)

        stored.value = listOf(authority)
        val item = model.uiState.value.authorities.single()
        assertEquals("SHA256:qfZ7RRKFgaP7hDPYU95nq7TYCN1oQHui5P3wSCJGK24", item.fingerprint)
    }

    @Test
    fun anUnusableLineRejectsThePasteAndNamesTheLine() = runTest {
        val model = HostCertificateAuthorityListViewModel(repository, dispatchers)
        model.showAddDialog()
        model.add("$line\n*.example.test ssh-ed25519 AAAA")

        assertEquals(HostCertificateAuthorityError.INVALID, model.uiState.value.error)
        assertEquals(listOf("*.example.test ssh-ed25519 AAAA"), model.uiState.value.invalidLines)
        assertTrue(model.uiState.value.showAddDialog)
        verify(repository, never()).addAll(any())
    }

    @Test
    fun knownHostsFileImportKeepsOnlyAuthorities() = runTest {
        val model = HostCertificateAuthorityListViewModel(repository, dispatchers)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val file = File(context.cacheDir, "known_hosts").apply {
            writeText("db.example.test ${CertificateFixtures.text("id_ed25519.pub").trim()}\n$line\n")
        }
        model.import(context.contentResolver, Uri.fromFile(file))

        val captor = argumentCaptor<List<HostCertificateAuthority>>()
        verify(repository).addAll(captor.capture())
        assertEquals("ssh-mldsa44-ed25519", captor.firstValue.single().keyType)
        assertNull(model.uiState.value.error)
    }

    @Test
    fun deleteRemovesTheAuthority() = runTest {
        val model = HostCertificateAuthorityListViewModel(repository, dispatchers)
        val authority = HostCertificateAuthority(patterns = "*", keyType = "ssh-ed25519", publicKey = byteArrayOf(1))
        model.delete(authority)
        verify(repository).delete(authority)
    }
}
