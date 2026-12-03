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

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import org.connectbot.R
import org.connectbot.data.entity.HostCertificateAuthority
import org.connectbot.ui.PreviewScreen
import org.connectbot.ui.theme.ConnectBotTheme
import java.util.UUID

@Composable
fun HostCertificateAuthorityListScreen(
    onNavigateBack: () -> Unit,
    modifier: Modifier = Modifier,
    viewModel: HostCertificateAuthorityListViewModel = hiltViewModel(),
) {
    val uiState by viewModel.uiState.collectAsState()
    val contentResolver = LocalContext.current.contentResolver
    val importFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { viewModel.import(contentResolver, it) }
    }

    HostCertificateAuthorityListScreenContent(
        uiState = uiState,
        onNavigateBack = onNavigateBack,
        onAddClick = viewModel::showAddDialog,
        onImportClick = { importFile.launch(arrayOf("*/*")) },
        onAdd = viewModel::add,
        onDismissAdd = viewModel::dismissAddDialog,
        onDelete = viewModel::delete,
        onErrorShow = viewModel::clearError,
        modifier = modifier,
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HostCertificateAuthorityListScreenContent(
    uiState: HostCertificateAuthorityListUiState,
    onNavigateBack: () -> Unit,
    onAddClick: () -> Unit,
    onImportClick: () -> Unit,
    onAdd: (String) -> Unit,
    onDismissAdd: () -> Unit,
    onDelete: (HostCertificateAuthority) -> Unit,
    modifier: Modifier = Modifier,
    onErrorShow: () -> Unit = {},
) {
    val snackbarHostState = remember { SnackbarHostState() }
    var pendingDelete by remember { mutableStateOf<HostCertificateAuthorityItem?>(null) }
    val errorMessage = uiState.error?.let { stringResource(it.messageRes()) }

    // Errors outside the add dialog, such as a failed file import, go to the snackbar.
    val currentOnErrorShown by rememberUpdatedState(onErrorShow)
    LaunchedEffect(uiState.error, uiState.showAddDialog) {
        if (errorMessage != null && !uiState.showAddDialog) {
            snackbarHostState.showSnackbar(errorMessage)
            currentOnErrorShown()
        }
    }

    if (uiState.showAddDialog) {
        AddHostCertificateAuthorityDialog(
            error = uiState.error,
            invalidLines = uiState.invalidLines,
            onAdd = onAdd,
            onDismiss = onDismissAdd,
        )
    }

    pendingDelete?.let { item ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text(stringResource(R.string.host_ca_delete_title)) },
            text = { Text(stringResource(R.string.host_ca_delete_message, item.authority.patterns, item.fingerprint)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingDelete = null
                        onDelete(item.authority)
                    },
                ) {
                    Text(stringResource(R.string.host_ca_delete_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDelete = null }) {
                    Text(stringResource(android.R.string.cancel))
                }
            },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.host_ca_title)) },
                navigationIcon = {
                    IconButton(onClick = onNavigateBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.button_navigate_up))
                    }
                },
                actions = {
                    IconButton(onClick = onImportClick) {
                        Icon(Icons.Default.FileOpen, stringResource(R.string.host_ca_import_file))
                    }
                    IconButton(onClick = onAddClick, modifier = Modifier.testTag(HOST_CA_ADD_TAG)) {
                        Icon(Icons.Default.Add, stringResource(R.string.host_ca_add))
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        modifier = modifier,
    ) { padding ->
        Box(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize(),
        ) {
            when {
                uiState.isLoading -> CircularProgressIndicator(modifier = Modifier.align(Alignment.Center))

                uiState.authorities.isEmpty() -> Text(
                    text = stringResource(R.string.host_ca_empty),
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier
                        .align(Alignment.Center)
                        .padding(24.dp),
                )

                else -> LazyColumn(
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxSize(),
                ) {
                    items(uiState.authorities, key = { it.authority.id }) { item ->
                        HostCertificateAuthorityListItem(item = item, onDelete = { pendingDelete = item })
                    }
                }
            }
        }
    }
}

@Composable
private fun HostCertificateAuthorityListItem(
    item: HostCertificateAuthorityItem,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
) {
    ListItem(
        supportingContent = {
            SelectionContainer {
                Text(
                    text = buildString {
                        append(item.authority.keyType)
                        append('\n')
                        append(item.fingerprint)
                        if (item.authority.comment.isNotEmpty()) {
                            append('\n')
                            append(item.authority.comment)
                        }
                    },
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        trailingContent = {
            IconButton(onClick = onDelete) {
                Icon(Icons.Default.Delete, stringResource(R.string.host_ca_delete))
            }
        },
        modifier = modifier,
    ) {
        Text(item.authority.patterns)
    }
}

@Composable
private fun AddHostCertificateAuthorityDialog(
    error: HostCertificateAuthorityError?,
    invalidLines: List<String>,
    onAdd: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var text by rememberSaveable { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.host_ca_add_title)) },
        text = {
            Column {
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    label = { Text(stringResource(R.string.host_ca_add_label)) },
                    isError = error != null,
                    supportingText = {
                        Text(
                            when {
                                error == HostCertificateAuthorityError.INVALID && invalidLines.isNotEmpty() ->
                                    stringResource(R.string.host_ca_error_invalid_line, invalidLines.first().take(MAX_SHOWN_LINE))

                                error != null -> stringResource(error.messageRes())

                                else -> stringResource(R.string.host_ca_add_help)
                            },
                        )
                    },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 120.dp, max = 240.dp)
                        .testTag(HOST_CA_INPUT_TAG),
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onAdd(text) }, enabled = text.isNotBlank()) {
                Text(stringResource(R.string.host_ca_add_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

private fun HostCertificateAuthorityError.messageRes(): Int = when (this) {
    HostCertificateAuthorityError.INVALID -> R.string.host_ca_error_invalid
    HostCertificateAuthorityError.READ_FAILED -> R.string.host_ca_error_read
    HostCertificateAuthorityError.SAVE_FAILED -> R.string.host_ca_error_save
}

internal const val HOST_CA_ADD_TAG = "host_ca_add"
internal const val HOST_CA_INPUT_TAG = "host_ca_input"
private const val MAX_SHOWN_LINE = 60

@PreviewScreen
@Composable
private fun HostCertificateAuthorityListScreenPreview() {
    ConnectBotTheme {
        HostCertificateAuthorityListScreenContent(
            uiState = HostCertificateAuthorityListUiState(
                authorities = listOf(
                    HostCertificateAuthorityItem(
                        authority = HostCertificateAuthority(
                            id = UUID(0, 1),
                            patterns = "*.example.com,[git.example.com]:2222",
                            keyType = "ssh-mldsa44-ed25519",
                            publicKey = byteArrayOf(),
                            comment = "host-ca",
                        ),
                        fingerprint = "SHA256:exampleFingerprint",
                    ),
                ),
                isLoading = false,
            ),
            onNavigateBack = {},
            onAddClick = {},
            onImportClick = {},
            onAdd = {},
            onDismissAdd = {},
            onDelete = {},
        )
    }
}
