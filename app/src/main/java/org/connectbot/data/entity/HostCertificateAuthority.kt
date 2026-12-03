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

package org.connectbot.data.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import java.util.UUID

/**
 * A certificate authority trusted to sign SSH host certificates, as an OpenSSH
 * `@cert-authority <patterns> <key>` line in `known_hosts` would declare it.
 *
 * [patterns] uses `known_hosts` syntax: comma-separated wildcards, `!` negation and
 * `[host]:port` for non-default ports. [publicKey] is the authority's SSH wire-format key.
 */
@Entity(
    tableName = "host_certificate_authorities",
    indices = [Index(value = ["patterns", "public_key"], unique = true)],
)
data class HostCertificateAuthority(
    @PrimaryKey
    val id: UUID = UUID.randomUUID(),

    val patterns: String,

    @ColumnInfo(name = "key_type")
    val keyType: String,

    @ColumnInfo(name = "public_key", typeAffinity = ColumnInfo.BLOB)
    val publicKey: ByteArray,

    val comment: String = "",

    @ColumnInfo(name = "created_date")
    val createdDate: Long = System.currentTimeMillis(),
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HostCertificateAuthority) return false
        return id == other.id && patterns == other.patterns && keyType == other.keyType &&
            publicKey.contentEquals(other.publicKey) && comment == other.comment && createdDate == other.createdDate
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + patterns.hashCode()
        result = 31 * result + keyType.hashCode()
        result = 31 * result + publicKey.contentHashCode()
        result = 31 * result + comment.hashCode()
        result = 31 * result + createdDate.hashCode()
        return result
    }
}
