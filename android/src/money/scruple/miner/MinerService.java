package money.scruple.miner;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.concurrent.TimeUnit;

public class MinerService extends Service {
    public static final String ACTION_LOG = "money.scruple.miner.LOG";
    public static final String ACTION_STATE = "money.scruple.miner.STATE";
    public static volatile boolean isRunning = false;

    private final Object lock = new Object();
    private volatile java.lang.Process minerProcess;
    private PowerManager.WakeLock wakeLock;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) {
            broadcastState(false);
            stopSelf();
            return START_NOT_STICKY;
        }

        String pool = intent.getStringExtra("pool");
        String addr = intent.getStringExtra("addr");
        String threads = intent.getStringExtra("threads");
        if (pool == null || addr == null || threads == null) {
            broadcastState(false);
            stopSelf();
            return START_NOT_STICKY;
        }

        synchronized (lock) {
            if (isRunning) {
                broadcastLog("[WARN] Miner is already running; ignoring duplicate start.");
                broadcastState(true);
                return START_NOT_STICKY;
            }
            isRunning = true;
        }

        createNotificationChannel();
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent contentIntent = PendingIntent.getActivity(
                this, 0, openIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification notif = new Notification.Builder(this, "scruple_miner")
                .setContentTitle("Scruple (XSL) Miner Active")
                .setContentText("Mining to " + pool)
                .setSmallIcon(android.R.drawable.ic_media_play)
                .setContentIntent(contentIntent)
                .setOngoing(true)
                .build();

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, notif);
        }

        synchronized (lock) {
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            if (wakeLock == null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ScrupleMiner::WakeLock");
            }
            if (!wakeLock.isHeld()) {
                wakeLock.acquire();
            }
        }

        broadcastState(true);
        Thread worker = new Thread(() -> runMiner(pool, addr, threads), "scruple-miner-proc");
        worker.start();
        return START_NOT_STICKY;
    }

    private void ensureCertBundle(File certFile) throws Exception {
        PackageInfo pInfo = getPackageManager().getPackageInfo(getPackageName(), 0);
        long appVersionCode = pInfo.getLongVersionCode();
        SharedPreferences prefs = getSharedPreferences("miner_internal", MODE_PRIVATE);
        long extractedVersion = prefs.getLong("cacert_version_code", -1L);

        if (!certFile.exists() || certFile.length() == 0 || extractedVersion != appVersionCode) {
            File tmpFile = new File(getFilesDir(), "cacert.pem.tmp");
            try (InputStream in = getAssets().open("cacert.pem");
                 FileOutputStream out = new FileOutputStream(tmpFile)) {
                byte[] buf = new byte[8192];
                int len;
                while ((len = in.read(buf)) > 0) {
                    out.write(buf, 0, len);
                }
                out.getFD().sync();
            }
            if (!tmpFile.renameTo(certFile)) {
                tmpFile.delete();
                throw new IllegalStateException("Failed to atomically install cacert.pem");
            }
            prefs.edit().putLong("cacert_version_code", appVersionCode).apply();
        }
    }

    private void runMiner(String pool, String addr, String threads) {
        try {
            File certFile = new File(getFilesDir(), "cacert.pem");
            ensureCertBundle(certFile);

            String binPath = getApplicationInfo().nativeLibraryDir + "/libscruple.so";
            ProcessBuilder pb = new ProcessBuilder(binPath, "mine", "--pool", pool, "--to", addr, "--threads", threads);
            pb.environment().put("SSL_CERT_FILE", certFile.getAbsolutePath());
            pb.redirectErrorStream(true);

            java.lang.Process proc;
            synchronized (lock) {
                if (!isRunning) {
                    return;
                }
                proc = pb.start();
                minerProcess = proc;
            }

            try (BufferedReader reader = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    broadcastLog(line);
                }
            }

            int code = proc.waitFor();
            if (code != 0) {
                broadcastLog("[ERROR] Miner exited with code " + code);
            }
        } catch (Exception e) {
            broadcastLog("[ERROR] " + e.getMessage());
        } finally {
            synchronized (lock) {
                minerProcess = null;
                isRunning = false;
                if (wakeLock != null && wakeLock.isHeld()) {
                    wakeLock.release();
                }
            }
            broadcastState(false);
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
    }

    private void broadcastLog(String line) {
        Intent i = new Intent(ACTION_LOG);
        i.setPackage(getPackageName());
        i.putExtra("line", line);
        sendBroadcast(i);
    }

    private void broadcastState(boolean running) {
        Intent i = new Intent(ACTION_STATE);
        i.setPackage(getPackageName());
        i.putExtra("running", running);
        sendBroadcast(i);
    }

    @Override
    public void onDestroy() {
        java.lang.Process procToStop;
        synchronized (lock) {
            isRunning = false;
            procToStop = minerProcess;
            minerProcess = null;
        }
        if (procToStop != null) {
            procToStop.destroy();
            try {
                if (!procToStop.waitFor(2, TimeUnit.SECONDS)) {
                    procToStop.destroyForcibly();
                }
            } catch (InterruptedException e) {
                procToStop.destroyForcibly();
                Thread.currentThread().interrupt();
            }
        }
        synchronized (lock) {
            if (wakeLock != null && wakeLock.isHeld()) {
                wakeLock.release();
            }
        }
        broadcastState(false);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void createNotificationChannel() {
        NotificationChannel ch = new NotificationChannel("scruple_miner", "Scruple Miner", NotificationManager.IMPORTANCE_LOW);
        getSystemService(NotificationManager.class).createNotificationChannel(ch);
    }
}
