/*
 * ConnectBot: simple, powerful, open-source SSH client for Android
 * Copyright 2025-2026 Kenny Root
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

import android.content.ContentResolver
import android.net.Uri
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.connectbot.data.EntityIds
import org.connectbot.data.PubkeyRepository
import org.connectbot.data.entity.Fido2Transport
import org.connectbot.data.entity.Pubkey
import org.connectbot.di.CoroutineDispatchers
import org.connectbot.piv.YubiKeyPiv
import org.connectbot.util.PubkeyCertificateInfo
import org.connectbot.util.PubkeyCertificates
import org.connectbot.util.PubkeyUtils
import timber.log.Timber
import java.util.UUID
import javax.inject.Inject

data class PubkeyEditorUiState(
    val nickname: String = "",
    val keyType: String = "",
    val isEncrypted: Boolean = false,
    val oldPassword: String = "",
    val newPassword1: String = "",
    val newPassword2: String = "",
    val unlockAtStartup: Boolean = false,
    val confirmUse: Boolean = false,
    val isFido2: Boolean = false,
    val fido2Transport: Fido2Transport = Fido2Transport.USB,
    val isLoading: Boolean = true,
    val error: String? = null,
    val saveSuccess: Boolean = false,
    val isSaving: Boolean = false,
    val hasUnsavedChanges: Boolean = false,
    val wrongPassword: Boolean = false,
    val nicknameExists: Boolean = false,
    val isPiv: Boolean = false,
    val pivSlot: Int? = null,
    val canChangePassword: Boolean = true,
    /** OpenSSH user certificate line to save with the key, or null for none. */
    val certificate: String? = null,
    /** Summary of [certificate]; null when there is none or it cannot be read. */
    val certificateInfo: PubkeyCertificateInfo? = null,
    val certificateError: CertificateInputError? = null,
    val showCertificateDialog: Boolean = false,
) {
    /** Certificates are presented by keys that ConnectBot signs with directly. */
    val supportsCertificate: Boolean
        get() = !isFido2 && !isPiv

    val passwordMismatch: Boolean
        get() = newPassword1 != newPassword2 && newPassword2.isNotEmpty()

    val willBeEncrypted: Boolean
        get() = newPassword1.isNotEmpty()

    val canSave: Boolean
        get() = nickname.isNotEmpty() && !passwordMismatch && !wrongPassword &&
            !(willBeEncrypted && unlockAtStartup) && !nicknameExists
}

/** Why pasted or imported certificate text was not attached. */
enum class CertificateInputError {
    MALFORMED,
    HOST_CERTIFICATE,
    WRONG_KEY,
    READ_FAILED,
}

@HiltViewModel
class PubkeyEditorViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val repository: PubkeyRepository,
    private val dispatchers: CoroutineDispatchers,
) : ViewModel() {

    private val pubkeyId: UUID = EntityIds.parse(savedStateHandle.get<String>("pubkeyId"))

    private val _uiState = MutableStateFlow(PubkeyEditorUiState())
    val uiState: StateFlow<PubkeyEditorUiState> = _uiState.asStateFlow()

    private var originalPubkey: Pubkey? = null

    /** SSH public key blob of the edited key, used to check that certificates certify it. */
    private var keyBlob: ByteArray? = null

    init {
        loadPubkey()
    }

    private fun loadPubkey() {
        viewModelScope.launch {
            try {
                val pubkey = withContext(dispatchers.io) {
                    repository.getById(pubkeyId)
                }

                if (pubkey != null) {
                    originalPubkey = pubkey
                    val certificateInfo = withContext(dispatchers.default) {
                        keyBlob = PubkeyCertificates.publicKeyBlob(pubkey)
                        pubkey.certificate?.let { PubkeyCertificates.describe(it, keyBlob) }
                    }
                    _uiState.update {
                        it.copy(
                            nickname = pubkey.nickname,
                            keyType = if (pubkey.isPiv) YubiKeyPiv.algorithmLabel(pubkey.type, pubkey.publicKey).orEmpty() else pubkey.type,
                            isEncrypted = pubkey.encrypted,
                            isPiv = pubkey.isPiv,
                            pivSlot = pubkey.pivSlot,
                            canChangePassword = pubkey.canExportPrivateKey,
                            unlockAtStartup = pubkey.startup,
                            confirmUse = pubkey.confirmation,
                            isFido2 = pubkey.isFido2,
                            fido2Transport = pubkey.fido2Transport ?: Fido2Transport.USB,
                            certificate = pubkey.certificate,
                            certificateInfo = certificateInfo,
                            isLoading = false,
                            hasUnsavedChanges = false,
                        )
                    }
                } else {
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            error = "Public key not found",
                        )
                    }
                }
            } catch (e: Exception) {
                Timber.e(e, "Failed to load pubkey")
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        error = "Failed to load public key: ${e.message}",
                    )
                }
            }
        }
    }

    fun updateNickname(nickname: String) {
        _uiState.update { it.copy(nickname = nickname, hasUnsavedChanges = true) }
        checkNicknameExists(nickname)
    }

    private fun checkNicknameExists(nickname: String) {
        val originalNickname = originalPubkey?.nickname ?: ""

        // Don't check if it's the same as the original nickname
        if (nickname.isEmpty() || nickname == originalNickname) {
            _uiState.update { it.copy(nicknameExists = false) }
            return
        }

        viewModelScope.launch {
            try {
                val exists = withContext(dispatchers.io) {
                    repository.getByNickname(nickname) != null
                }
                _uiState.update { it.copy(nicknameExists = exists) }
            } catch (e: Exception) {
                Timber.e(e, "Failed to check if nickname exists")
            }
        }
    }

    fun updateOldPassword(password: String) {
        if (!_uiState.value.canChangePassword) return
        _uiState.update { it.copy(oldPassword = password, wrongPassword = false, hasUnsavedChanges = true) }
    }

    fun updateNewPassword1(password: String) {
        if (!_uiState.value.canChangePassword) return
        _uiState.update { it.copy(newPassword1 = password, hasUnsavedChanges = true) }
    }

    fun updateNewPassword2(password: String) {
        if (!_uiState.value.canChangePassword) return
        _uiState.update { it.copy(newPassword2 = password, hasUnsavedChanges = true) }
    }

    fun updateUnlockAtStartup(checked: Boolean) {
        _uiState.update { it.copy(unlockAtStartup = checked, hasUnsavedChanges = true) }
    }

    fun updateConfirmUse(checked: Boolean) {
        _uiState.update { it.copy(confirmUse = checked, hasUnsavedChanges = true) }
    }

    fun updateFido2Transport(transport: Fido2Transport) {
        _uiState.update { it.copy(fido2Transport = transport) }
    }

    fun showCertificateDialog() {
        _uiState.update { it.copy(showCertificateDialog = true, certificateError = null) }
    }

    fun dismissCertificateDialog() {
        _uiState.update { it.copy(showCertificateDialog = false, certificateError = null) }
    }

    /** Attach pasted certificate text, closing the dialog if it is accepted. */
    fun attachCertificate(text: String) {
        viewModelScope.launch { applyCertificate(text) }
    }

    private suspend fun applyCertificate(text: String) {
        when (val result = withContext(dispatchers.default) { PubkeyCertificates.parse(text, keyBlob) }) {
            is PubkeyCertificates.ParseResult.Success -> _uiState.update {
                it.copy(
                    certificate = result.text,
                    certificateInfo = result.info,
                    certificateError = null,
                    showCertificateDialog = false,
                    hasUnsavedChanges = true,
                )
            }

            is PubkeyCertificates.ParseResult.Failure -> _uiState.update {
                it.copy(
                    certificateError = when (result.reason) {
                        PubkeyCertificates.FailureReason.MALFORMED -> CertificateInputError.MALFORMED
                        PubkeyCertificates.FailureReason.HOST_CERTIFICATE -> CertificateInputError.HOST_CERTIFICATE
                        PubkeyCertificates.FailureReason.WRONG_KEY -> CertificateInputError.WRONG_KEY
                    },
                )
            }
        }
    }

    /** Attach a certificate read from a `-cert.pub` file chosen by the user. */
    fun importCertificate(resolver: ContentResolver, uri: Uri) {
        viewModelScope.launch {
            val text = try {
                withContext(dispatchers.io) {
                    resolver.openInputStream(uri)?.use { stream ->
                        // Certificates are a few kilobytes; ML-DSA authorities make them larger.
                        String(stream.readNBytesCompat(MAX_CERTIFICATE_FILE_SIZE), Charsets.UTF_8)
                    }
                }
            } catch (e: Exception) {
                Timber.w(e, "Failed to read certificate file")
                null
            }
            if (text == null) {
                _uiState.update { it.copy(certificateError = CertificateInputError.READ_FAILED) }
            } else {
                applyCertificate(text)
            }
        }
    }

    fun removeCertificate() {
        _uiState.update {
            it.copy(certificate = null, certificateInfo = null, certificateError = null, hasUnsavedChanges = true)
        }
    }

    fun clearCertificateError() {
        _uiState.update { it.copy(certificateError = null) }
    }

    fun save() {
        val pubkey = originalPubkey ?: return
        val state = _uiState.value
        if (state.isSaving || !state.hasUnsavedChanges || !state.canSave) return

        _uiState.update { it.copy(isSaving = true, error = null) }
        viewModelScope.launch {
            try {
                val saved = withContext(dispatchers.io) {
                    if (pubkey.isPiv) {
                        repository.save(pubkey.copy(nickname = state.nickname))
                        return@withContext true
                    }

                    // Handle password change if needed
                    // Password needs to be changed if:
                    // 1. Key is encrypted and user provided old password (removing or changing password)
                    // 2. Key is not encrypted but user provided new password (adding password)
                    val needsPasswordChange = pubkey.canExportPrivateKey &&
                        (
                            (state.isEncrypted && state.oldPassword.isNotEmpty()) ||
                                (!state.isEncrypted && state.newPassword1.isNotEmpty())
                            )

                    var newPrivateKey = pubkey.privateKey
                    var newEncrypted = pubkey.encrypted

                    if (needsPasswordChange) {
                        val oldPassword = if (state.isEncrypted) state.oldPassword else ""
                        val newPassword = state.newPassword1

                        val privateKeyData = pubkey.privateKey
                        if (privateKeyData == null) {
                            withContext(dispatchers.main) {
                                _uiState.update { it.copy(wrongPassword = true) }
                            }
                            return@withContext false
                        }

                        try {
                            // Decode with old password
                            val privateKeyObj = PubkeyUtils.decodePrivate(
                                privateKeyData,
                                pubkey.type,
                                oldPassword,
                            )

                            if (privateKeyObj == null) {
                                withContext(dispatchers.main) {
                                    _uiState.update { it.copy(wrongPassword = true) }
                                }
                                return@withContext false
                            }

                            // Re-encode with new password
                            newPrivateKey = PubkeyUtils.getEncodedPrivate(privateKeyObj, newPassword)
                            newEncrypted = newPassword.isNotEmpty()
                        } catch (_: Exception) {
                            withContext(dispatchers.main) {
                                _uiState.update { it.copy(wrongPassword = true) }
                            }
                            return@withContext false
                        }
                    }

                    // Create updated pubkey with immutable copy
                    val updatedPubkey = pubkey.copy(
                        nickname = state.nickname,
                        privateKey = newPrivateKey,
                        encrypted = newEncrypted,
                        startup = state.unlockAtStartup,
                        confirmation = state.confirmUse,
                        fido2Transport = if (state.isFido2) state.fido2Transport else pubkey.fido2Transport,
                        certificate = state.certificate,
                    )

                    // Save to database
                    repository.save(updatedPubkey)

                    Timber.d("Public key saved successfully")
                    true
                }

                if (saved) {
                    _uiState.update { it.copy(saveSuccess = true, hasUnsavedChanges = false) }
                }
            } catch (e: Exception) {
                Timber.e(e, "Failed to save pubkey")
                _uiState.update {
                    it.copy(error = "Failed to save: ${e.message}")
                }
            } finally {
                _uiState.update { it.copy(isSaving = false) }
            }
        }
    }
}

private const val MAX_CERTIFICATE_FILE_SIZE = 64 * 1024

private fun java.io.InputStream.readNBytesCompat(limit: Int): ByteArray {
    val output = java.io.ByteArrayOutputStream()
    val buffer = ByteArray(8192)
    while (output.size() < limit) {
        val read = read(buffer, 0, minOf(buffer.size, limit - output.size()))
        if (read < 0) break
        output.write(buffer, 0, read)
    }
    return output.toByteArray()
}
