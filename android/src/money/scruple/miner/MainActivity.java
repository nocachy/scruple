package money.scruple.miner;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.net.URI;

public class MainActivity extends Activity implements View.OnClickListener {
    private EditText poolInput, addrInput, threadsInput;
    private TextView logView;
    private ScrollView scrollView;
    private Button toggleBtn;
    private LogReceiver logReceiver;
    private BroadcastReceiver stateReceiver;
    private boolean isStarting = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 101);
        }

        SharedPreferences prefs = getSharedPreferences("miner", MODE_PRIVATE);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(32, 32, 32, 32);
        root.setBackgroundColor(Color.parseColor("#121212"));

        TextView title = new TextView(this);
        title.setText("Scruple (XSL) Pool Miner");
        title.setTextColor(Color.WHITE);
        title.setTextSize(20f);
        root.addView(title);

        poolInput = makeInput("Pool URL (e.g. wss://pool.example.com/ws)", prefs.getString("pool", ""), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        addrInput = makeInput("Wallet Address (e.g. xsl1...)", prefs.getString("addr", ""), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        threadsInput = makeInput("Threads (e.g. 4)", prefs.getString("threads", "4"), InputType.TYPE_CLASS_NUMBER);
        root.addView(poolInput);
        root.addView(addrInput);
        root.addView(threadsInput);

        toggleBtn = new Button(this);
        toggleBtn.setOnClickListener(this);
        root.addView(toggleBtn);

        scrollView = new ScrollView(this);
        logView = new TextView(this);
        logView.setTextColor(Color.parseColor("#00FF88"));
        logView.setTextSize(12f);
        logView.setTypeface(Typeface.MONOSPACE);
        scrollView.addView(logView);
        root.addView(scrollView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT));

        setContentView(root);

        logReceiver = new LogReceiver(logView, scrollView);
        stateReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                isStarting = false;
                syncButtonState(intent.getBooleanExtra("running", MinerService.isRunning));
            }
        };

        registerCompatReceiver(logReceiver, new IntentFilter(MinerService.ACTION_LOG));
        registerCompatReceiver(stateReceiver, new IntentFilter(MinerService.ACTION_STATE));
        syncButtonState(MinerService.isRunning);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!isStarting) {
            syncButtonState(MinerService.isRunning);
        }
    }

    private void syncButtonState(boolean running) {
        toggleBtn.setEnabled(true);
        toggleBtn.setText(running ? "STOP MINING" : "START MINING");
    }

    private void registerCompatReceiver(BroadcastReceiver receiver, IntentFilter filter) {
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(receiver, filter);
        }
    }

    @Override
    public void onClick(View v) {
        if (MinerService.isRunning) {
            toggleBtn.setEnabled(false);
            stopService(new Intent(this, MinerService.class));
            logReceiver.appendLine("[UI] Stopping miner...");
            return;
        }

        if (isStarting) {
            return;
        }

        String p = poolInput.getText().toString().trim();
        String a = addrInput.getText().toString().trim();
        String t = threadsInput.getText().toString().trim();

        if (!isValidPoolUrl(p)) {
            logReceiver.appendLine("[UI ERROR] Pool URL must start with ws:// or wss://");
            return;
        }
        if (a.isEmpty()) {
            logReceiver.appendLine("[UI ERROR] Wallet address cannot be empty.");
            return;
        }
        int threadCount;
        try {
            threadCount = Integer.parseInt(t);
        } catch (NumberFormatException e) {
            threadCount = 0;
        }
        if (threadCount <= 0) {
            logReceiver.appendLine("[UI ERROR] Threads must be a positive integer.");
            return;
        }

        String normalizedThreads = String.valueOf(threadCount);
        getSharedPreferences("miner", MODE_PRIVATE).edit()
                .putString("pool", p)
                .putString("addr", a)
                .putString("threads", normalizedThreads)
                .apply();

        isStarting = true;
        toggleBtn.setEnabled(false);
        toggleBtn.setText("STARTING...");

        Intent svc = new Intent(this, MinerService.class);
        svc.putExtra("pool", p);
        svc.putExtra("addr", a);
        svc.putExtra("threads", normalizedThreads);
        startForegroundService(svc);
        logReceiver.appendLine("[UI] Starting miner...");
    }

    private static boolean isValidPoolUrl(String url) {
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme();
            return ("ws".equalsIgnoreCase(scheme) || "wss".equalsIgnoreCase(scheme))
                    && uri.getHost() != null
                    && !uri.getHost().isEmpty();
        } catch (Exception e) {
            return false;
        }
    }

    private EditText makeInput(String hint, String defVal, int inputType) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setText(defVal);
        et.setSingleLine(true);
        et.setInputType(inputType);
        et.setTextColor(Color.WHITE);
        et.setHintTextColor(Color.GRAY);
        return et;
    }

    @Override
    protected void onDestroy() {
        unregisterReceiver(logReceiver);
        unregisterReceiver(stateReceiver);
        super.onDestroy();
    }
}
