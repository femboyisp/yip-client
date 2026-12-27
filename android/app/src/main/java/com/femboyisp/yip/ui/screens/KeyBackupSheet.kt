package com.femboyisp.yip.ui.screens

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import android.app.Activity
import android.content.ContextWrapper
import android.view.View
import android.view.WindowManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Checkbox
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.VpnRepository
import com.femboyisp.yip.security.BackupQuizQuestion
import com.femboyisp.yip.security.KeyBackup
import com.femboyisp.yip.security.KeystoreVault
import com.femboyisp.yip.security.SealedBackupFile
import com.femboyisp.yip.ui.theme.CardBorder
import com.femboyisp.yip.ui.theme.ConnectedGreen
import com.femboyisp.yip.ui.theme.DisconnectedRed
import com.femboyisp.yip.ui.theme.NeonOrange
import com.femboyisp.yip.ui.theme.OledBlack
import com.femboyisp.yip.ui.theme.TextPrimary
import com.femboyisp.yip.ui.theme.TextSecondary
import com.femboyisp.yip.ui.theme.WarningYellow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

private enum class BackupStep { MENU, PHRASE, QUIZ, SAVE, VERIFY, DONE, RESTORE_OPEN, RESTORE_PREVIEW }

/** Largest backup file read (matches yip-core's MAX_BACKUP_BYTES). */
private const val MAX_BACKUP_BYTES = 256 * 1024

private fun readText(context: Context, uri: Uri): String {
    val bytes = context.contentResolver.openInputStream(uri)?.use { input ->
        val buf = input.readNBytesCompat(MAX_BACKUP_BYTES + 1)
        buf
    } ?: throw IllegalStateException("Could not open the file")
    if (bytes.size > MAX_BACKUP_BYTES) throw IllegalStateException("The file is too large to be a key backup")
    return String(bytes, Charsets.UTF_8)
}

private fun java.io.InputStream.readNBytesCompat(limit: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(8192)
    while (out.size() < limit) {
        val n = read(buf, 0, minOf(buf.size, limit - out.size()))
        if (n < 0) break
        out.write(buf, 0, n)
    }
    return out.toByteArray()
}

/**
 * For the phrase and passphrase fields: a password keyboard (keyboards do not
 * learn or suggest from it), no autocorrect, no capitalisation. The phrase
 * field has no visual transformation, so the typed words stay visible.
 */
private val SecretKeyboard = KeyboardOptions(
    capitalization = KeyboardCapitalization.None,
    autoCorrectEnabled = false,
    keyboardType = KeyboardType.Password
)

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

/**
 * Keeps the phrase out of screenshots, screen recordings and the recent-apps
 * thumbnail while the sheet is open. The sheet's own window is secured by
 * its caller; this covers the activity window under it. A FLAG_SECURE set by
 * someone else is left in place.
 */
@Composable
private fun SecureActivityWindow() {
    val context = LocalContext.current
    val view = LocalView.current
    // Keep autofill services away from the phrase and passphrase fields.
    DisposableEffect(view) {
        val before = view.importantForAutofill
        view.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        onDispose { view.importantForAutofill = before }
    }
    DisposableEffect(context) {
        val window = context.findActivity()?.window
        val alreadySecure = window != null &&
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        if (window != null && !alreadySecure) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        onDispose {
            if (window != null && !alreadySecure) {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }
}

/**
 * Key backup and restore (#114), over the desktop app's `.yipkeys` format.
 * The phrase lives only in this composable's memory: it is never stored,
 * never put on the clipboard, and gone when the sheet closes.
 */
@Composable
fun KeyBackupSheet(
    repository: VpnRepository,
    activeProfile: Profile?,
    onStatusChanged: () -> Unit,
    onClose: () -> Unit
) {
    SecureActivityWindow()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var step by remember { mutableStateOf(BackupStep.MENU) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }

    var phrase by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var quiz by remember { mutableStateOf<List<BackupQuizQuestion>>(emptyList()) }
    val answers = remember { mutableStateListOf<String?>() }
    var sealed by remember { mutableStateOf<SealedBackupFile?>(null) }
    var savedUri by remember { mutableStateOf<Uri?>(null) }
    var retyped by remember { mutableStateOf("") }
    var retypedPass by remember { mutableStateOf("") }

    var backupText by remember { mutableStateOf("") }
    var preview by remember { mutableStateOf<JSONObject?>(null) }
    var snapshot by remember { mutableStateOf<List<Profile>>(emptyList()) }
    var confirmReplace by remember { mutableStateOf(false) }
    var restoredDone by remember { mutableStateOf(false) }

    fun launchStep(block: suspend () -> Unit) {
        busy = true
        error = null
        scope.launch {
            try {
                block()
            } catch (e: Exception) {
                error = e.message ?: "Failed"
            } finally {
                busy = false
            }
        }
    }

    val createDoc = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val file = sealed ?: return@rememberLauncherForActivityResult
        if (uri == null) return@rememberLauncherForActivityResult
        launchStep {
            withContext(Dispatchers.IO) {
                context.contentResolver.openOutputStream(uri, "wt")?.use {
                    it.write(file.contents.toByteArray(Charsets.UTF_8))
                } ?: throw IllegalStateException("Could not write the file")
            }
            savedUri = uri
            step = BackupStep.VERIFY
        }
    }

    val openDoc = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        launchStep {
            backupText = withContext(Dispatchers.IO) { readText(context, uri) }
            step = BackupStep.RESTORE_OPEN
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp)
    ) {
        Title("Key backup")
        error?.let { Body(it, DisconnectedRed) }
        notice?.let { Body(it, WarningYellow) }

        when (step) {
            BackupStep.MENU -> {
                Body(
                    "A backup is a file holding this profile's private keys, locked with a new " +
                        "24-word recovery phrase. You need both the file and the phrase to restore. " +
                        "The phrase is shown once and never stored on this phone."
                )
                val canBackup = activeProfile != null &&
                    activeProfile.localPrivateHex.isNotBlank() &&
                    activeProfile.memberSignPrivateHex.isNotBlank()
                if (canBackup) {
                    ActionButton("BACK UP \"${activeProfile!!.name}\"", enabled = !busy) {
                        launchStep {
                            phrase = withContext(Dispatchers.Default) { KeyBackup.generatePhrase() }
                            step = BackupStep.PHRASE
                        }
                    }
                } else {
                    Body("The selected profile holds no private keys, so there is nothing to back up.")
                }
                ActionButton("RESTORE FROM A BACKUP FILE", enabled = !busy) {
                    openDoc.launch(arrayOf("*/*"))
                }
            }

            BackupStep.PHRASE -> {
                Body("Write these 24 words down on paper, in order. They are not copied anywhere.")
                PhraseBox(phrase)
                ActionButton("I WROTE THEM DOWN", enabled = !busy) {
                    launchStep {
                        quiz = withContext(Dispatchers.Default) { KeyBackup.quiz(phrase) }
                        answers.clear()
                        repeat(quiz.size) { answers.add(null) }
                        step = BackupStep.QUIZ
                    }
                }
            }

            BackupStep.QUIZ -> {
                Body("Pick the right word for each position.")
                quiz.forEachIndexed { i, q ->
                    Body("Word #${q.slot}")
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        q.options.forEach { opt ->
                            Chip(opt, selected = answers.getOrNull(i) == opt) { answers[i] = opt }
                        }
                    }
                }
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it },
                    label = { Text("Optional extra passphrase") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = SecretKeyboard,
                    singleLine = false,
                    modifier = Modifier.fillMaxWidth()
                )
                ActionButton("SEAL THE KEYS", enabled = !busy && answers.none { it == null }) {
                    val profile = activeProfile ?: return@ActionButton
                    launchStep {
                        val picked = quiz.mapIndexed { i, q -> q.slot to (answers[i] ?: "") }
                        sealed = withContext(Dispatchers.Default) {
                            KeyBackup.seal(profile, phrase, passphrase, picked)
                        }
                        step = BackupStep.SAVE
                    }
                }
                ActionButton("START OVER WITH A NEW PHRASE", enabled = !busy) {
                    phrase = ""
                    passphrase = ""
                    step = BackupStep.MENU
                }
            }

            BackupStep.SAVE -> {
                Body("Save the backup file somewhere off this phone (a drive or another device).")
                ActionButton("SAVE BACKUP FILE", enabled = !busy) {
                    sealed?.let { createDoc.launch(it.fileName) }
                }
            }

            BackupStep.VERIFY -> {
                Body(
                    "Type the 24 words again from your paper copy. The saved file is read back " +
                        "and opened with them; only then is this profile marked as backed up."
                )
                OutlinedTextField(
                    value = retyped,
                    onValueChange = { retyped = it },
                    label = { Text("Recovery phrase") },
                    keyboardOptions = SecretKeyboard,
                    singleLine = false,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = retypedPass,
                    onValueChange = { retypedPass = it },
                    label = { Text("Extra passphrase, if you set one") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = SecretKeyboard,
                    singleLine = false,
                    modifier = Modifier.fillMaxWidth()
                )
                ActionButton("VERIFY SAVED FILE", enabled = !busy && retyped.isNotBlank()) {
                    val uri = savedUri ?: return@ActionButton
                    // Verify against the profile as it is now, not as it was sealed.
                    val profile = repository.profiles.value.firstOrNull { it.id == activeProfile?.id }
                        ?: run { error = "The profile was removed"; return@ActionButton }
                    launchStep {
                        withContext(Dispatchers.IO) {
                            val text = readText(context, uri)
                            val status = KeyBackup.verify(profile, text, retyped.trim(), retypedPass)
                            KeystoreVault.saveBackupStatus(context, profile.id, status)
                        }
                        phrase = ""
                        retyped = ""
                        passphrase = ""
                        retypedPass = ""
                        onStatusChanged()
                        step = BackupStep.DONE
                    }
                }
            }

            BackupStep.DONE -> {
                if (!restoredDone) {
                    Body("Verified. Keep the file and the paper copy in different places.", ConnectedGreen)
                }
                ActionButton("CLOSE", enabled = true, onClick = onClose)
            }

            BackupStep.RESTORE_OPEN -> {
                OutlinedTextField(
                    value = retyped,
                    onValueChange = { retyped = it },
                    label = { Text("Recovery phrase") },
                    keyboardOptions = SecretKeyboard,
                    singleLine = false,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = retypedPass,
                    onValueChange = { retypedPass = it },
                    label = { Text("Extra passphrase, if set") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = SecretKeyboard,
                    singleLine = false,
                    modifier = Modifier.fillMaxWidth()
                )
                ActionButton("OPEN BACKUP", enabled = !busy && retyped.isNotBlank()) {
                    launchStep {
                        val profiles = repository.profiles.value
                        preview = withContext(Dispatchers.Default) {
                            KeyBackup.preview(backupText, retyped.trim(), retypedPass, profiles)
                        }
                        snapshot = profiles
                        confirmReplace = false
                        step = BackupStep.RESTORE_PREVIEW
                    }
                }
            }

            BackupStep.RESTORE_PREVIEW -> {
                val pv = preview ?: return@Column
                RestorePreview(pv)
                val existing = pv.optJSONObject("existing")
                val similar = pv.optJSONArray("similar_profiles")
                val needsConfirm = existing?.optBoolean("needs_confirmation") == true
                if (similar != null && similar.length() > 0) {
                    Body(
                        "Other profiles share this backup's name or network. Check it is the one you meant.",
                        WarningYellow
                    )
                }
                if (needsConfirm) {
                    Row(
                        modifier = Modifier.clickable { confirmReplace = !confirmReplace },
                        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically
                    ) {
                        Checkbox(checked = confirmReplace, onCheckedChange = { confirmReplace = it })
                        Body("Replace \"${existing!!.optString("profile_name")}\" with the backup")
                    }
                }
                ActionButton("RESTORE", enabled = !busy && (!needsConfirm || confirmReplace)) {
                    launchStep {
                        val (reconnect, statusError) = withContext(Dispatchers.IO) {
                            val restored = KeyBackup.restore(
                                backupText, retyped.trim(), retypedPass, pv, confirmReplace, snapshot
                            )
                            val profile = restored.profile
                            val r = repository.saveRestoredProfile(snapshot, profile)
                            // The profile is saved now: a status failure must
                            // not read as a failed restore.
                            val statusErr = try {
                                KeystoreVault.saveBackupStatus(context, profile.id, restored.status)
                                null
                            } catch (e: Exception) {
                                e.message ?: "unknown error"
                            }
                            r to statusErr
                        }
                        retyped = ""
                        retypedPass = ""
                        onStatusChanged()
                        notice = listOfNotNull(
                            if (reconnect) {
                                "Restored. This profile is connected: disconnect and connect again to use the restored keys."
                            } else {
                                "Restored."
                            },
                            statusError?.let { "The backup status could not be saved ($it), so the profile may read as not backed up." }
                        ).joinToString(" ")
                        restoredDone = true
                        step = BackupStep.DONE
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(24.dp))
    }
}

@Composable
private fun RestorePreview(pv: JSONObject) {
    Body("Backup of \"${pv.optString("profile_name")}\", network ${pv.optString("network_id")}")
    Body("Made ${pv.optString("created_at")}, key fingerprint ${pv.optString("fingerprint")}")
    val settings = pv.optJSONArray("settings")
    if (settings != null) {
        for (i in 0 until settings.length()) {
            val s = settings.getJSONObject(i)
            Body("${s.optString("field").uppercase()}: ${s.optString("value")}")
        }
    }
    val reset = pv.optJSONArray("reset_settings")
    if (reset != null && reset.length() > 0) {
        Body("Some settings in this backup are invalid. The keys are restored; these are reset:", WarningYellow)
        for (i in 0 until reset.length()) Body(reset.getString(i), WarningYellow)
    }
    val unknown = pv.optJSONArray("unknown_fields")
    if (unknown != null && unknown.length() > 0) {
        val names = (0 until unknown.length()).joinToString(", ") { unknown.getString(it) }
        Body("Made by a newer app. This version drops these settings: $names", WarningYellow)
    }
    if (pv.optJSONObject("existing") == null) {
        val extra = pv.optJSONArray("extra_secrets")
        if (extra != null && extra.length() > 0) {
            val names = (0 until extra.length()).joinToString(", ") { extra.getString(it) }
            Body("Besides the private keys, this backup also holds: $names (not shown).")
        }
    }
    if (pv.optBoolean("directory_node_id_missing")) {
        Body(
            "This backup has no peer-directory ID. After restoring, enrol the profile again so it appears in the yipmesh.tech directory.",
            WarningYellow
        )
    }
    val notKept = pv.optJSONArray("not_kept")
    if (notKept != null && notKept.length() > 0) {
        Body("Not kept on this phone (this app has no such setting):", WarningYellow)
        for (i in 0 until notKept.length()) {
            val d = notKept.getJSONObject(i)
            Body("${d.optString("field").uppercase()}: backup ${d.optString("backup")}, kept ${d.optString("current")}", WarningYellow)
        }
    }
    val existing = pv.optJSONObject("existing")
    if (existing != null) {
        Body(
            if (existing.optBoolean("same_keys")) {
                "A profile with this id exists with the same keys."
            } else {
                "A profile with this id exists with DIFFERENT keys. Restoring replaces them."
            },
            if (existing.optBoolean("same_keys")) TextSecondary else DisconnectedRed
        )
        val diffs = existing.optJSONArray("differences")
        if (diffs != null) {
            for (i in 0 until diffs.length()) {
                val d = diffs.getJSONObject(i)
                Body("${d.optString("field").uppercase()}: now ${d.optString("current")}, backup ${d.optString("backup")}")
            }
        }
    }
}

@Composable
internal fun Title(text: String) {
    Text(text, color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 18.sp)
    Spacer(modifier = Modifier.height(8.dp))
}

@Composable
internal fun Body(text: String, color: Color = TextSecondary) {
    Text(text, color = color, fontSize = 13.sp, modifier = Modifier.padding(vertical = 4.dp))
}

@Composable
private fun PhraseBox(phrase: String) {
    val words = phrase.split(" ")
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(OledBlack)
            .border(1.dp, CardBorder, RoundedCornerShape(12.dp))
            .padding(16.dp)
    ) {
        words.chunked(3).forEachIndexed { row, chunk ->
            Text(
                chunk.mapIndexed { i, w -> "${row * 3 + i + 1}. $w" }.joinToString("   "),
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                color = TextPrimary
            )
        }
    }
}

@Composable
private fun Chip(text: String, selected: Boolean, onClick: () -> Unit) {
    Text(
        text,
        color = if (selected) OledBlack else TextPrimary,
        fontFamily = FontFamily.Monospace,
        fontSize = 12.sp,
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(if (selected) NeonOrange else Color.Transparent)
            .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp)
    )
}

@Composable
internal fun ActionButton(text: String, enabled: Boolean, onClick: () -> Unit) {
    Spacer(modifier = Modifier.height(10.dp))
    Text(
        text,
        color = if (enabled) NeonOrange else TextSecondary,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Bold,
        fontSize = 12.sp,
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .border(1.dp, CardBorder, RoundedCornerShape(10.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(12.dp)
    )
}
