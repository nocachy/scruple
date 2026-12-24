package com.scruple.miner;

import android.app.Activity;
import android.content.*;
import android.graphics.Color;
import android.os.Bundle;
import android.view.View;
import android.widget.*;

public class MainActivity extends Activity implements View.OnClickListener {
    private EditText poolInput, addrInput, threadsInput;
    private TextView logView;
    private ScrollView scrollView;
    private Button toggleBtn;
    private LogReceiver logReceiver;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (android.os.Build.VERSION.SDK_INT >= 33) {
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

        poolInput = makeInput("Pool URL (wss://...)", prefs.getString("pool", "wss://xsl.nostrwat.ch/ws"));
        addrInput = makeInput("Wallet Address (xsl1p...)", prefs.getString("addr", "xsl1p6zna2534cal4eh4qzmrvd9pls5wxl4d7ud37y6yxln37yzvshtgsx7w7gt"));
        threadsInput = makeInput("Threads (e.g. 4)", prefs.getString("threads", "4"));
        root.addView(poolInput);
        root.addView(addrInput);
        root.addView(threadsInput);

        toggleBtn = new Button(this);
        toggleBtn.setText(MinerService.isRunning ? "STOP MINING" : "START MINING");
        toggleBtn.setOnClickListener(this);
        root.addView(toggleBtn);

        scrollView = new ScrollView(this);
        logView = new TextView(this);
        logView.setTextColor(Color.parseColor("#00FF88"));
        logView.setTextSize(12f);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        scrollView.addView(logView);
        root.addView(scrollView, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.MATCH_PARENT));

        setContentView(root);
        logReceiver = new LogReceiver(logView, scrollView);
        registerReceiver(logReceiver, new IntentFilter(MinerService.ACTION_LOG), Context.RECEIVER_NOT_EXPORTED);
    }

    @Override
    public void onClick(View v) {
        if (MinerService.isRunning) {
            stopService(new Intent(this, MinerService.class));
            toggleBtn.setText("START MINING");
            logView.append("[UI] Stopped miner.\n");
        } else {
            String p = poolInput.getText().toString().trim();
            String a = addrInput.getText().toString().trim();
            String t = threadsInput.getText().toString().trim();
            getSharedPreferences("miner", MODE_PRIVATE).edit().putString("pool", p).putString("addr", a).putString("threads", t).apply();

            Intent svc = new Intent(this, MinerService.class);
            svc.putExtra("pool", p);
            svc.putExtra("addr", a);
            svc.putExtra("threads", t);
            startForegroundService(svc);
            toggleBtn.setText("STOP MINING");
            logView.append("[UI] Starting miner...\n");
        }
    }

    private EditText makeInput(String hint, String defVal) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setText(defVal);
        et.setTextColor(Color.WHITE);
        et.setHintTextColor(Color.GRAY);
        return et;
    }

    @Override
    protected void onDestroy() {
        unregisterReceiver(logReceiver);
        super.onDestroy();
    }
}
