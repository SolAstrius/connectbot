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

package org.connectbot

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import dagger.hilt.android.testing.HiltAndroidRule
import dagger.hilt.android.testing.HiltAndroidTest
import org.connectbot.ui.screens.pubkeyeditor.CertificateInputError
import org.connectbot.ui.screens.pubkeyeditor.PubkeyEditorScreenContent
import org.connectbot.ui.screens.pubkeyeditor.PubkeyEditorUiState
import org.connectbot.ui.theme.ConnectBotTheme
import org.connectbot.util.PubkeyCertificateInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@HiltAndroidTest
@RunWith(AndroidJUnit4::class)
class PubkeyEditorScreenTest {
    @get:Rule(order = 0)
    val hiltRule = HiltAndroidRule(this)

    @get:Rule(order = 1)
    val composeTestRule = createAndroidComposeRule<HiltComponentActivity>()

    @Before
    fun setUp() {
        hiltRule.inject()
    }

    @Test
    fun pubkeyEditorScreen_displaysTitle() {
        composeTestRule.setContent {
            ConnectBotTheme {
                PubkeyEditorScreenContent(
                    uiState = PubkeyEditorUiState(isLoading = false),
                    onNavigateBack = {},
                    onNicknameChange = {},
                    onOldPasswordChange = {},
                    onNewPassword1Change = {},
                    onNewPassword2Change = {},
                    onUnlockAtStartupChange = {},
                    onConfirmUseChange = {},
                    onFido2TransportChange = {},
                    onSave = {},
                )
            }
        }

        composeTestRule
            .onNodeWithText("Pubkeys")
            .assertIsDisplayed()
    }

    @Test
    fun pubkeyEditorScreen_hasBackButton() {
        var backCalled = false

        composeTestRule.setContent {
            ConnectBotTheme {
                PubkeyEditorScreenContent(
                    uiState = PubkeyEditorUiState(isLoading = false),
                    onNavigateBack = { backCalled = true },
                    onNicknameChange = {},
                    onOldPasswordChange = {},
                    onNewPassword1Change = {},
                    onNewPassword2Change = {},
                    onUnlockAtStartupChange = {},
                    onConfirmUseChange = {},
                    onFido2TransportChange = {},
                    onSave = {},
                )
            }
        }

        composeTestRule
            .onNodeWithContentDescription("Navigate up")
            .performClick()

        assertTrue(backCalled)
    }

    @Test
    fun pubkeyEditorScreen_displaysNicknameField() {
        composeTestRule.setContent {
            ConnectBotTheme {
                PubkeyEditorScreenContent(
                    uiState = PubkeyEditorUiState(isLoading = false),
                    onNavigateBack = {},
                    onNicknameChange = {},
                    onOldPasswordChange = {},
                    onNewPassword1Change = {},
                    onNewPassword2Change = {},
                    onUnlockAtStartupChange = {},
                    onConfirmUseChange = {},
                    onFido2TransportChange = {},
                    onSave = {},
                )
            }
        }

        composeTestRule
            .onNodeWithText("Nickname:", useUnmergedTree = true)
            .assertExists()
    }

    @Test
    fun pubkeyEditorScreen_showsSaveForValidEdits() {
        composeTestRule.setContent {
            ConnectBotTheme {
                PubkeyEditorScreenContent(
                    uiState = PubkeyEditorUiState(
                        isLoading = false,
                        nickname = "key",
                        hasUnsavedChanges = true,
                    ),
                    onNavigateBack = {},
                    onNicknameChange = {},
                    onOldPasswordChange = {},
                    onNewPassword1Change = {},
                    onNewPassword2Change = {},
                    onUnlockAtStartupChange = {},
                    onConfirmUseChange = {},
                    onFido2TransportChange = {},
                    onSave = {},
                )
            }
        }

        composeTestRule.onNodeWithContentDescription("Save").assertIsDisplayed()
    }

    @Test
    fun pubkeyEditorScreen_hidesPasswordControlsForHardwareKeys() {
        composeTestRule.setContent {
            ConnectBotTheme {
                PubkeyEditorScreenContent(
                    uiState = PubkeyEditorUiState(
                        isLoading = false,
                        nickname = "hardware",
                        canChangePassword = false,
                    ),
                    onNavigateBack = {},
                    onNicknameChange = {},
                    onOldPasswordChange = {},
                    onNewPassword1Change = {},
                    onNewPassword2Change = {},
                    onUnlockAtStartupChange = {},
                    onConfirmUseChange = {},
                    onFido2TransportChange = {},
                    onSave = {},
                )
            }
        }

        composeTestRule.onNodeWithText("Nickname:", useUnmergedTree = true).assertExists()
        composeTestRule.onNodeWithText("Change password").assertDoesNotExist()
    }

    private fun setEditor(
        uiState: PubkeyEditorUiState,
        onPasteCertificate: () -> Unit = {},
        onAttachCertificate: (String) -> Unit = {},
    ) {
        composeTestRule.setContent {
            ConnectBotTheme {
                PubkeyEditorScreenContent(
                    uiState = uiState,
                    onNavigateBack = {},
                    onNicknameChange = {},
                    onOldPasswordChange = {},
                    onNewPassword1Change = {},
                    onNewPassword2Change = {},
                    onUnlockAtStartupChange = {},
                    onConfirmUseChange = {},
                    onFido2TransportChange = {},
                    onSave = {},
                    onPasteCertificate = onPasteCertificate,
                    onAttachCertificate = onAttachCertificate,
                )
            }
        }
    }

    @Test
    fun pubkeyEditorScreen_showsAttachedCertificate() {
        setEditor(
            PubkeyEditorUiState(
                isLoading = false,
                nickname = "phone",
                keyType = "Ed25519",
                certificate = "ssh-ed25519-cert-v01@openssh.com AAAA",
                certificateInfo = PubkeyCertificateInfo(
                    algorithm = "ssh-ed25519-cert-v01@openssh.com",
                    keyId = "phone",
                    serial = 42uL,
                    principals = listOf("admin", "sol"),
                    validAfter = 0uL,
                    validBefore = ULong.MAX_VALUE,
                    authorityType = "ssh-mldsa44-ed25519",
                    authorityFingerprint = "SHA256:qfZ7RRKFgaP7hDPYU95nq7TYCN1oQHui5P3wSCJGK24",
                    matchesKey = true,
                ),
            ),
        )

        composeTestRule.onNodeWithText("Key ID: phone").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithText("Principals: admin, sol").assertExists()
        composeTestRule.onNodeWithText("Valid: always to forever").assertExists()
        composeTestRule.onNodeWithText("Signed by: ssh-mldsa44-ed25519 SHA256:qfZ7RRKFgaP7hDPYU95nq7TYCN1oQHui5P3wSCJGK24").assertExists()
        composeTestRule.onNodeWithText("Matches this key and is currently valid.").assertExists()
        composeTestRule.onNodeWithText("Remove").assertExists()
    }

    @Test
    fun pubkeyEditorScreen_pasteButtonOpensDialog() {
        var pasteRequested = false
        setEditor(PubkeyEditorUiState(isLoading = false, nickname = "phone"), onPasteCertificate = { pasteRequested = true })
        composeTestRule.onNodeWithText("No certificate attached", substring = true).performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithText("Paste certificate").performScrollTo().performClick()
        assertTrue(pasteRequested)
    }

    @Test
    fun pubkeyEditorScreen_dialogAttachesPastedText() {
        var attached: String? = null
        setEditor(PubkeyEditorUiState(isLoading = false, nickname = "phone", showCertificateDialog = true), onAttachCertificate = { attached = it })
        composeTestRule.onNodeWithTag("certificate_input").performTextInput("ssh-ed25519-cert-v01@openssh.com AAAA")
        composeTestRule.onNodeWithText("Attach").performClick()
        assertEquals("ssh-ed25519-cert-v01@openssh.com AAAA", attached)
    }

    @Test
    fun pubkeyEditorScreen_dialogShowsRejectionReason() {
        setEditor(
            PubkeyEditorUiState(
                isLoading = false,
                nickname = "phone",
                showCertificateDialog = true,
                certificateError = CertificateInputError.WRONG_KEY,
            ),
        )
        composeTestRule.onNodeWithText("This certificate is for a different key.").assertIsDisplayed()
    }
}
