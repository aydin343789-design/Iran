package ir.iran.mesh

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build

/**
 * Restarts MeshForegroundService after device reboot or app update when background mesh
 * is enabled by the user. Never reads or persists static node IDs from SharedPreferences;
 * the service always boots with a fresh rotating ephemeral session identifier.
 */
class MeshBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val prefs = context.getSharedPreferences(MeshForegroundService.PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(MeshForegroundService.KEY_BACKGROUND_ENABLED, false)) {
            return
        }
        val svc = Intent(context, MeshForegroundService::class.java).apply {
            this.action = MeshForegroundService.ACTION_START
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(svc)
        } else {
            context.startService(svc)
        }
    }
}
