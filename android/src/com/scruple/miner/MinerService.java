package com.scruple.miner;

import android.app.*;
import android.content.*;
import android.os.*;
import java.io.*;

public class MinerService extends Service {
    public static final String ACTION_LOG = "com.scruple.miner.LOG";
    public static boolean isRunning = false;
    private java.lang.Process minerProcess;
    private PowerManager.WakeLock wakeLock;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) return START_NOT_STICKY;
        String pool = intent.getStringExtra("pool");
        String addr = intent.getStringExtra("addr");
        String threads = intent.getStringExtra("threads");

        createNotificationChannel();
        Notification notif = new Notification.Builder(this, "scruple_miner")
                .setContentTitle("Scruple (XSL) Miner Active")
                .setContentText("Mining to " + pool)
                .setSmallIcon(android.R.drawable.ic_media_play)
                .build();
        startForeground(1, notif);

        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ScrupleMiner::WakeLock");
        wakeLock.acquire();

        isRunning = true;
        new Thread(() -> runMiner(pool, addr, threads)).start();
        return START_STICKY;
    }

    private void runMiner(String pool, String addr, String threads) {
        try {
            File certFile = new File(getFilesDir(), "cacert.pem");
            if (!certFile.exists()) {
                try (InputStream in = getAssets().open("cacert.pem");
                     FileOutputStream out = new FileOutputStream(certFile)) {
                    byte[] buf = new byte[8192];
                    int len;
                    while ((len = in.read(buf)) > 0) out.write(buf, 0, len);
                }
            }

            String binPath = getApplicationInfo().nativeLibraryDir + "/libscruple.so";
            ProcessBuilder pb = new ProcessBuilder(binPath, "mine", "--pool", pool, "--to", addr, "--threads", threads);
            pb.environment().put("SSL_CERT_FILE", certFile.getAbsolutePath());
            pb.redirectErrorStream(true);
            minerProcess = pb.start();

            BufferedReader reader = new BufferedReader(new InputStreamReader(minerProcess.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null) {
                Intent i = new Intent(ACTION_LOG);
                i.setPackage(getPackageName());
                i.putExtra("line", line);
                sendBroadcast(i);
            }
        } catch (Exception e) {
            Intent i = new Intent(ACTION_LOG);
            i.setPackage(getPackageName());
            i.putExtra("line", "[ERROR] " + e.getMessage());
            sendBroadcast(i);
        } finally {
            isRunning = false;
            stopSelf();
        }
    }

    @Override
    public void onDestroy() {
        isRunning = false;
        if (minerProcess != null) minerProcess.destroy();
        if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    private void createNotificationChannel() {
        NotificationChannel ch = new NotificationChannel("scruple_miner", "Scruple Miner", NotificationManager.IMPORTANCE_LOW);
        getSystemService(NotificationManager.class).createNotificationChannel(ch);
    }
}
