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

import android.content.ContentResolver
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.connectbot.data.HostCertificateAuthorityRepository
import org.connectbot.data.entity.HostCertificateAuthority
import org.connectbot.di.CoroutineDispatchers
import org.connectbot.sshlib.KeyFingerprint
import org.connectbot.util.HostCertificateTrust
import timber.log.Timber
import javax.inject.Inject

data class HostCertificateAuthorityItem(
    val authority: HostCertificateAuthority,
    val fingerprint: String,
)

/** Why text could not be added as host certificate authorities. */
enum class HostCertificateAuthorityError {
    /** No line was a usable `@cert-authority` line, or some lines were not. */
    INVALID,
    READ_FAILED,
    SAVE_FAILED,
}

data class HostCertificateAuthorityListUiState(
    val authorities: List<HostCertificateAuthorityItem> = emptyList(),
    val isLoading: Boolean = true,
    val showAddDialog: Boolean = false,
    val error: HostCertificateAuthorityError? = null,
    /** Lines that were not usable authorities, shown with [HostCertificateAuthorityError.INVALID]. */
    val invalidLines: List<String> = emptyList(),
)

@HiltViewModel
class HostCertificateAuthorityListViewModel @Inject constructor(
    private val repository: HostCertificateAuthorityRepository,
    private val dispatchers: CoroutineDispatchers,
) : ViewModel() {
    private val _uiState = MutableStateFlow(HostCertificateAuthorityListUiState())
    val uiState: StateFlow<HostCertificateAuthorityListUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            repository.observeAll()
                .map { authorities -> authorities.map { HostCertificateAuthorityItem(it, KeyFingerprint.sha256(it.publicKey)) } }
                .flowOn(dispatchers.default)
                .catch { e ->
                    Timber.e(e, "Failed to load host certificate authorities")
                    _uiState.update { it.copy(isLoading = false) }
                }
                .collect { items -> _uiState.update { it.copy(authorities = items, isLoading = false) } }
        }
    }

    fun showAddDialog() {
        _uiState.update { it.copy(showAddDialog = true, error = null, invalidLines = emptyList()) }
    }

    fun dismissAddDialog() {
        _uiState.update { it.copy(showAddDialog = false, error = null, invalidLines = emptyList()) }
    }

    fun clearError() {
        _uiState.update { it.copy(error = null, invalidLines = emptyList()) }
    }

    /** Add pasted `@cert-authority` lines. Nothing is added unless every line is usable. */
    fun add(text: String) {
        viewModelScope.launch { addText(text) }
    }

    /** Add the `@cert-authority` lines of a `known_hosts`-style file chosen by the user. */
    fun import(resolver: ContentResolver, uri: Uri) {
        viewModelScope.launch {
            val text = try {
                withContext(dispatchers.io) {
                    resolver.openInputStream(uri)?.use { stream ->
                        val bytes = stream.readBytes()
                        require(bytes.size <= MAX_IMPORT_SIZE) { "File too large" }
                        String(bytes, Charsets.UTF_8)
                    }
                }
            } catch (e: Exception) {
                Timber.w(e, "Failed to read host certificate authorities")
                null
            }
            if (text == null) {
                _uiState.update { it.copy(error = HostCertificateAuthorityError.READ_FAILED) }
            } else {
                // A known_hosts file may mix pinned keys with authorities; take only the authorities.
                val authorityLines = text.lineSequence().filter { it.trim().startsWith(HostCertificateTrust.MARKER) }.joinToString("\n")
                addText(authorityLines)
            }
        }
    }

    private suspend fun addText(text: String) {
        val parsed = withContext(dispatchers.default) { HostCertificateTrust.parse(text) }
        if (parsed.authorities.isEmpty() || parsed.invalidLines.isNotEmpty()) {
            _uiState.update { it.copy(error = HostCertificateAuthorityError.INVALID, invalidLines = parsed.invalidLines) }
            return
        }
        try {
            withContext(dispatchers.io) { repository.addAll(parsed.authorities) }
            _uiState.update { it.copy(showAddDialog = false, error = null, invalidLines = emptyList()) }
        } catch (e: Exception) {
            Timber.e(e, "Failed to save host certificate authorities")
            _uiState.update { it.copy(error = HostCertificateAuthorityError.SAVE_FAILED) }
        }
    }

    fun delete(authority: HostCertificateAuthority) {
        viewModelScope.launch {
            try {
                withContext(dispatchers.io) { repository.delete(authority) }
            } catch (e: Exception) {
                Timber.e(e, "Failed to delete host certificate authority")
                _uiState.update { it.copy(error = HostCertificateAuthorityError.SAVE_FAILED) }
            }
        }
    }

    private companion object {
        const val MAX_IMPORT_SIZE = 256 * 1024
    }
}
