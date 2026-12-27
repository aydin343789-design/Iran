package ir.iran.mesh

import android.os.Bundle
import com.getcapacitor.BridgeActivity

/**
 * Main Capacitor Android Activity registering IranMeshCapacitorPlugin before WebView loads.
 */
class MainActivity : BridgeActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        registerPlugin(IranMeshCapacitorPlugin::class.java)
        super.onCreate(savedInstanceState)
    }
}
