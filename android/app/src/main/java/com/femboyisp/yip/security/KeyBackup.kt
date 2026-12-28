package com.femboyisp.yip.security

import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.RouteMode
import org.json.JSONArray
import org.json.JSONObject

/** A key-backup call that Rust refused, with its message. */
class KeyBackupException(message: String) : Exception(message)

/**
 * Maps the app's profiles to and from the JSON that yip-core's key backup
 * expects (#114), and builds requests. Pure: it never loads the native
 * library, so it is unit-tested on the JVM.
 *
 * The backup is the desktop app's sealed `.yipkeys` format. The recovery
 * phrase is never stored anywhere.
 */
object KeyBackupJson {
    private fun JSONObject.putIfNotBlank(key: String, value: String) {
        if (value.isNotBlank()) put(key, value)
    }

    /** The profile under yip-core's `NativeProfile` field names. */
    fun toNative(p: Profile): JSONObject = JSONObject().apply {
        put("id", p.id)
        put("name", p.name)
        put("network_id", p.networkId)
        putIfNotBlank("overlay_ip", p.overlayIp)
        putIfNotBlank("endpoint", p.endpoint)
        put("route_mode", p.routeMode.wireValue)
        putIfNotBlank("ca_public", p.caPublic)
        putIfNotBlank("cert", p.memberCertHex)
        putIfNotBlank("roots", p.rootsHex)
        putIfNotBlank("local_private", p.localPrivateHex)
        putIfNotBlank("local_pq_seed", p.localPqSeedHex)
        putIfNotBlank("member_sign_private", p.memberSignPrivateHex)
        putIfNotBlank("obf_psk", p.obfPskHex)
        putIfNotBlank("control_url", p.controlUrl)
        putIfNotBlank("control_ticket", p.controlTicket)
        // `nodeId` is the peer-directory ID (#111), not yip-ctrl's node ID.
        putIfNotBlank("directory_node_id", p.nodeId)
        put("relays", JSONArray(p.relays))
    }

    private fun JSONObject.str(key: String): String =
        if (isNull(key)) "" else optString(key, "")

    /** A restored profile as the app stores it. */
    fun fromNative(o: JSONObject): Profile {
        val mode = o.str("route_mode").ifBlank { RouteMode.MESH_ONLY.wireValue }
        val routeMode = RouteMode.entries.firstOrNull { it.wireValue == mode }
            ?: throw KeyBackupException("Unknown route mode in the backup")
        return Profile(
            id = o.getString("id"),
            name = o.getString("name"),
            networkId = o.getString("network_id"),
            overlayIp = o.str("overlay_ip"),
            endpoint = o.str("endpoint"),
            routeMode = routeMode,
            caPublic = o.str("ca_public"),
            memberCertHex = o.str("cert"),
            rootsHex = o.str("roots"),
            localPrivateHex = o.str("local_private"),
            localPqSeedHex = o.str("local_pq_seed"),
            memberSignPrivateHex = o.str("member_sign_private"),
            obfPskHex = o.str("obf_psk"),
            controlUrl = o.str("control_url"),
            controlTicket = o.str("control_ticket"),
            nodeId = o.str("directory_node_id"),
            relays = buildList {
                val arr = o.optJSONArray("relays") ?: JSONArray()
                for (i in 0 until arr.length()) add(arr.getString(i))
            }
        )
    }

    fun profiles(list: List<Profile>): JSONArray = JSONArray().apply {
        list.forEach { put(toNative(it)) }
    }

    /** The value of an `{"ok":true}` reply; throws the error of any other. */
    fun unwrap(reply: String?): Any? {
        if (reply.isNullOrEmpty()) throw KeyBackupException("Key backup is unavailable in this build")
        val obj = JSONObject(reply)
        if (obj.optBoolean("ok", false)) return obj.opt("value")
        throw KeyBackupException(obj.optString("error", "Key backup failed"))
    }

    fun request(op: String, build: JSONObject.() -> Unit = {}): JSONObject =
        JSONObject().apply {
            put("op", op)
            build()
        }
}

/** A sealed backup file ready to save. */
data class SealedBackupFile(val fileName: String, val contents: String, val fingerprint: String)

/** One quiz question: the 1-based word slot and four choices. */
data class BackupQuizQuestion(val slot: Int, val options: List<String>)

/** Whether a profile's current keys are in a verified backup. */
data class BackupStatus(val backedUp: Boolean, val verifiedAt: String?)

/** A profile restored from a backup, for the app to save. */
data class RestoredProfile(val profile: Profile, val status: JSONObject)

/**
 * The key-backup calls (#114), over the shared Rust code. Every call does
 * crypto (Argon-free but a BIP-39 seed derivation): run them off the main
 * thread.
 */
object KeyBackup {
    private fun call(request: JSONObject): Any? =
        KeyBackupJson.unwrap(KeystoreVault.runKeyBackup(request.toString()))

    fun generatePhrase(): String =
        (call(KeyBackupJson.request("generate_phrase")) as JSONObject).getString("phrase")

    fun quiz(phrase: String): List<BackupQuizQuestion> {
        val v = call(KeyBackupJson.request("quiz") { put("phrase", phrase) }) as JSONObject
        val qs = v.getJSONArray("questions")
        return (0 until qs.length()).map { i ->
            val q = qs.getJSONObject(i)
            val opts = q.getJSONArray("options")
            BackupQuizQuestion(q.getInt("slot"), (0 until opts.length()).map { opts.getString(it) })
        }
    }

    fun seal(
        profile: Profile,
        phrase: String,
        passphrase: String,
        answers: List<Pair<Int, String>>
    ): SealedBackupFile {
        val v = call(KeyBackupJson.request("seal") {
            put("profile", KeyBackupJson.toNative(profile))
            put("phrase", phrase)
            put("passphrase", passphrase)
            put("quiz_answers", JSONArray().apply {
                answers.forEach { (slot, word) -> put(JSONArray().put(slot).put(word)) }
            })
        }) as JSONObject
        return SealedBackupFile(
            v.getString("file_name"),
            v.getString("contents"),
            v.getString("fingerprint")
        )
    }

    /** Reopens the saved file with the retyped phrase; returns the status to store. */
    fun verify(profile: Profile, backup: String, phrase: String, passphrase: String): JSONObject =
        call(KeyBackupJson.request("verify") {
            put("profile", KeyBackupJson.toNative(profile))
            put("backup", backup)
            put("phrase", phrase)
            put("passphrase", passphrase)
        }) as JSONObject

    fun status(profile: Profile, stored: JSONObject?): BackupStatus {
        val v = call(KeyBackupJson.request("status") {
            put("profile", KeyBackupJson.toNative(profile))
            if (stored != null) put("stored", stored)
        }) as JSONObject
        return BackupStatus(
            v.optBoolean("backed_up", false),
            if (v.isNull("verified_at")) null else v.optString("verified_at")
        )
    }

    fun preview(backup: String, phrase: String, passphrase: String, profiles: List<Profile>): JSONObject =
        call(KeyBackupJson.request("preview") {
            put("backup", backup)
            put("phrase", phrase)
            put("passphrase", passphrase)
            put("profiles", KeyBackupJson.profiles(profiles))
        }) as JSONObject

    fun restore(
        backup: String,
        phrase: String,
        passphrase: String,
        preview: JSONObject,
        replaceExisting: Boolean,
        profiles: List<Profile>
    ): RestoredProfile {
        val existing = preview.optJSONObject("existing")
        val v = call(KeyBackupJson.request("restore") {
            put("backup", backup)
            put("phrase", phrase)
            put("passphrase", passphrase)
            put("backup_hash", preview.getString("backup_hash"))
            put("existing_profile_hash", existing?.getString("profile_hash") ?: JSONObject.NULL)
            put("replace_existing", replaceExisting)
            put("profiles", KeyBackupJson.profiles(profiles))
        }) as JSONObject
        return RestoredProfile(
            KeyBackupJson.fromNative(v.getJSONObject("profile")),
            v.getJSONObject("status")
        )
    }
}
