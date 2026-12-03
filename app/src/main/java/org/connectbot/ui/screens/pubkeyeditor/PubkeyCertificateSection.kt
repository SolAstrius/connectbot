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

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.connectbot.R
import org.connectbot.ui.PreviewScreen
import org.connectbot.ui.theme.ConnectBotTheme
import org.connectbot.util.CertificateValidity
import org.connectbot.util.PubkeyCertificateInfo
import java.text.DateFormat
import java.util.Date

/** Shows the key's OpenSSH user certificate, or the actions to attach one. */
@Composable
fun PubkeyCertificateSection(
    certificate: String?,
    info: PubkeyCertificateInfo?,
    error: CertificateInputError?,
    onPaste: () -> Unit,
    onImport: () -> Unit,
    onRemove: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = stringResource(R.string.pubkey_certificate_title),
            style = MaterialTheme.typography.titleMedium,
        )

        Spacer(modifier = Modifier.height(8.dp))

        when {
            certificate == null -> Text(
                text = stringResource(R.string.pubkey_certificate_none),
                style = MaterialTheme.typography.bodyMedium,
            )

            info == null -> Text(
                text = stringResource(R.string.pubkey_certificate_status_unreadable),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium,
            )

            else -> CertificateDetails(info)
        }

        if (error != null) {
            Text(
                text = stringResource(error.messageRes()),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("certificate_error"),
            )
        }

        Spacer(modifier = Modifier.height(8.dp))

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onPaste) {
                Text(
                    stringResource(
                        if (certificate == null) R.string.pubkey_certificate_paste else R.string.pubkey_certificate_replace,
                    ),
                )
            }
            OutlinedButton(onClick = onImport) {
                Text(stringResource(R.string.pubkey_certificate_import))
            }
            if (certificate != null) {
                TextButton(onClick = onRemove) {
                    Text(stringResource(R.string.pubkey_certificate_remove))
                }
            }
        }
    }
}

@Composable
private fun CertificateDetails(info: PubkeyCertificateInfo, modifier: Modifier = Modifier) {
    val dateFormat = remember { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT) }
    val start = if (info.validFromStart) {
        stringResource(R.string.pubkey_certificate_valid_always)
    } else {
        dateFormat.format(Date(info.validAfter.toEpochMillis()))
    }
    val end = if (info.expiresNever) {
        stringResource(R.string.pubkey_certificate_valid_forever)
    } else {
        dateFormat.format(Date(info.validBefore.toEpochMillis()))
    }
    val validity = remember(info) { info.validity() }

    Column(modifier = modifier) {
        Text(stringResource(R.string.pubkey_certificate_key_id, info.keyId), style = MaterialTheme.typography.bodyMedium)
        Text(
            text = if (info.principals.isEmpty()) {
                stringResource(R.string.pubkey_certificate_principals_any)
            } else {
                stringResource(R.string.pubkey_certificate_principals, info.principals.joinToString(", "))
            },
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(stringResource(R.string.pubkey_certificate_validity, start, end), style = MaterialTheme.typography.bodyMedium)
        Text(
            text = stringResource(R.string.pubkey_certificate_authority, info.authorityType, info.authorityFingerprint),
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
        )

        Spacer(modifier = Modifier.height(4.dp))

        val (status, isProblem) = when {
            validity == CertificateValidity.EXPIRED -> R.string.pubkey_certificate_status_expired to true
            validity == CertificateValidity.NOT_YET_VALID -> R.string.pubkey_certificate_status_not_yet_valid to true
            info.matchesKey == null -> R.string.pubkey_certificate_status_unknown_key to false
            else -> R.string.pubkey_certificate_status_valid to false
        }
        Text(
            text = stringResource(status),
            color = if (isProblem) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.testTag("certificate_status"),
        )
    }
}

/** Dialog for pasting the contents of an OpenSSH `-cert.pub` file. */
@Composable
fun PubkeyCertificateDialog(
    error: CertificateInputError?,
    onAttach: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var text by rememberSaveable { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.pubkey_certificate_dialog_title)) },
        text = {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text(stringResource(R.string.pubkey_certificate_dialog_label)) },
                isError = error != null,
                supportingText = error?.let { { Text(stringResource(it.messageRes())) } },
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 120.dp, max = 240.dp)
                    .testTag("certificate_input"),
            )
        },
        confirmButton = {
            TextButton(onClick = { onAttach(text) }, enabled = text.isNotBlank()) {
                Text(stringResource(R.string.pubkey_certificate_dialog_attach))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.button_cancel))
            }
        },
    )
}

private fun ULong.toEpochMillis(): Long = if (this > (Long.MAX_VALUE / 1000).toULong()) Long.MAX_VALUE else toLong() * 1000

private fun CertificateInputError.messageRes(): Int = when (this) {
    CertificateInputError.MALFORMED -> R.string.pubkey_certificate_error_malformed
    CertificateInputError.HOST_CERTIFICATE -> R.string.pubkey_certificate_error_host
    CertificateInputError.WRONG_KEY -> R.string.pubkey_certificate_error_wrong_key
    CertificateInputError.READ_FAILED -> R.string.pubkey_certificate_error_read
}

@PreviewScreen
@Composable
private fun PubkeyCertificateSectionPreview() {
    ConnectBotTheme {
        PubkeyCertificateSection(
            certificate = "ssh-ed25519-cert-v01@openssh.com AAAA...",
            info = PubkeyCertificateInfo(
                algorithm = "ssh-ed25519-cert-v01@openssh.com",
                keyId = "phone",
                serial = 7uL,
                principals = listOf("admin"),
                validAfter = 1_780_000_000uL,
                validBefore = 1_790_000_000uL,
                authorityType = "ssh-mldsa44-ed25519",
                authorityFingerprint = "SHA256:lbGPdBXKBW5qqs6nmvhdDNol5x/YAusU6hLJrQ4iLgY",
                matchesKey = true,
            ),
            error = null,
            onPaste = {},
            onImport = {},
            onRemove = {},
        )
    }
}
