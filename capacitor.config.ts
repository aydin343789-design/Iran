export default {
  appId: 'ir.iran.mesh',
  appName: 'ایران',
  webDir: 'dist',
  server: {
    androidScheme: 'https',
  },
  android: {
    allowMixedContent: false,
    backgroundColor: '#0e1721',
  },
  plugins: {
    IranMesh: {
      foregroundServiceEnabled: true,
    },
  },
};
