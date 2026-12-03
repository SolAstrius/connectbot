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

package org.connectbot.data.migration

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.test.runTest
import org.connectbot.data.ConnectBotDatabase
import org.connectbot.data.sync.SyncDatabase
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
class PubkeyCertificateMigrationTest {
    @Test
    fun version20KeysSurviveAndCertificateEditsSync() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val name = "pubkey-certificate-migration"
        context.deleteDatabase(name)
        val schema = JSONObject(File("schemas/org.connectbot.data.ConnectBotDatabase/20.json").readText()).getJSONObject("database")
        val existingId = UUID.randomUUID()
        context.openOrCreateDatabase(name, Context.MODE_PRIVATE, null).use { db ->
            val entities = schema.getJSONArray("entities")
            for (i in 0 until entities.length()) {
                val entity = entities.getJSONObject(i)
                val table = entity.getString("tableName")
                db.execSQL(entity.getString("createSql").replace("\${TABLE_NAME}", table))
                val indices = entity.optJSONArray("indices") ?: JSONArray()
                for (j in 0 until indices.length()) {
                    db.execSQL(indices.getJSONObject(j).getString("createSql").replace("\${TABLE_NAME}", table))
                }
            }
            db.execSQL(
                "INSERT INTO pubkeys (id, nickname, type, private_key, public_key, encrypted, startup, confirmation, " +
                    "created_date, storage_type, allow_backup) VALUES (?, 'Existing', 'Ed25519', X'01', X'02', 0, 0, 0, 1, 'EXPORTABLE', 1)",
                arrayOf(existingId.toString()),
            )
            // An existing sync trigger must be rebuilt with the new portable column.
            db.execSQL("CREATE TRIGGER sync_pubkeys_update BEFORE UPDATE ON pubkeys BEGIN SELECT 1; END")
            db.version = 20
        }

        val database = Room.databaseBuilder(context, ConnectBotDatabase::class.java, name).addMigrations(ConnectBotDatabase.MIGRATION_19_20).build()
        try {
            val dao = database.pubkeyDao()
            val existing = requireNotNull(dao.getById(existingId))
            assertEquals(21, database.openHelper.writableDatabase.version)
            assertNull(existing.certificate)
            assertTrue(existing.privateKey!!.contentEquals(byteArrayOf(1)))

            val db = database.openHelper.writableDatabase
            SyncDatabase.install(db)
            val certificate = "ssh-ed25519-cert-v01@openssh.com AAAA test"
            dao.update(existing.copy(certificate = certificate))
            assertEquals(certificate, dao.getById(existingId)!!.certificate)
            db.query("SELECT operation FROM sync_outbox WHERE kind='pubkeys'").use { cursor ->
                assertTrue(cursor.moveToFirst())
                assertEquals("put", cursor.getString(0))
            }
        } finally {
            database.close()
            context.deleteDatabase(name)
        }
    }
}
