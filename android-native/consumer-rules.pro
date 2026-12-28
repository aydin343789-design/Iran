# Consumer ProGuard / R8 keep rules for ir.iran.mesh library module.
# Ensures Capacitor plugin discovery, @PluginMethod reflection, Foreground Service,
# Boot Receiver, and Android Keystore crypto helpers remain intact in release APKs.

-keep class ir.iran.mesh.IranMeshCapacitorPlugin {
    public <init>(...);
    @com.getcapacitor.PluginMethod public *** *(com.getcapacitor.PluginCall);
    @com.getcapacitor.annotation.PermissionCallback private *** *(com.getcapacitor.PluginCall);
}

-keep class ir.iran.mesh.MainActivity {
    public <init>();
    protected void onCreate(android.os.Bundle);
}

-keep class ir.iran.mesh.MeshForegroundService {
    public <init>();
    *;
}

-keep class ir.iran.mesh.MeshBootReceiver {
    public <init>();
    public void onReceive(android.content.Context, android.content.Intent);
}

-keep class ir.iran.mesh.MeshNativePlugin { *; }
-keep class ir.iran.mesh.MeshNativePlugin$Listener { *; }
-keep class ir.iran.mesh.KeystoreCryptoVault { *; }
-keep class ir.iran.mesh.IranMeshRouter { *; }
-keep class ir.iran.mesh.IranMeshRouter$* { *; }
-keep class ir.iran.mesh.MeshDatabase { *; }
-keep class ir.iran.mesh.MeshDatabase$* { *; }
-keep class ir.iran.mesh.BleMeshEngine { *; }
-keep class ir.iran.mesh.WifiDirectMeshEngine { *; }
-keep class ir.iran.mesh.IranAlertNotifier { *; }

-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
