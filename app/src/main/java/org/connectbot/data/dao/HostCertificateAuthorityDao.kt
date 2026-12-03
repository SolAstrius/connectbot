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

package org.connectbot.data.dao

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow
import org.connectbot.data.entity.HostCertificateAuthority

/** Data Access Object for trusted SSH host certificate authorities. */
@Dao
interface HostCertificateAuthorityDao {
    @Query("SELECT * FROM host_certificate_authorities ORDER BY patterns, created_date")
    fun observeAll(): Flow<List<HostCertificateAuthority>>

    @Query("SELECT * FROM host_certificate_authorities ORDER BY patterns, created_date")
    suspend fun getAll(): List<HostCertificateAuthority>

    /** Insert authorities, skipping ones already trusted for the same patterns. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAll(authorities: List<HostCertificateAuthority>): List<Long>

    @Delete
    suspend fun delete(authority: HostCertificateAuthority)
}
