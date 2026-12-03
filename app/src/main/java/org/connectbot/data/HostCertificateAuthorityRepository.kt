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

package org.connectbot.data

import kotlinx.coroutines.flow.Flow
import org.connectbot.data.dao.HostCertificateAuthorityDao
import org.connectbot.data.entity.HostCertificateAuthority
import javax.inject.Inject
import javax.inject.Singleton

/** Trusted SSH host certificate authorities. */
@Singleton
class HostCertificateAuthorityRepository @Inject constructor(
    private val dao: HostCertificateAuthorityDao,
) {
    fun observeAll(): Flow<List<HostCertificateAuthority>> = dao.observeAll()

    suspend fun getAll(): List<HostCertificateAuthority> = dao.getAll()

    /** Add [authorities]; returns how many were new. */
    suspend fun addAll(authorities: List<HostCertificateAuthority>): Int = dao.insertAll(authorities).count { it != -1L }

    suspend fun delete(authority: HostCertificateAuthority) = dao.delete(authority)
}
