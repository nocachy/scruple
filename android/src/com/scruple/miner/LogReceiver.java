package com.scruple.miner;

import android.content.*;
import android.widget.*;

public class LogReceiver extends BroadcastReceiver {
    private final TextView logView;
    private final ScrollView scrollView;

    public LogReceiver(TextView logView, ScrollView scrollView) {
        this.logView = logView;
        this.scrollView = scrollView;
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        String line = intent.getStringExtra("line");
        if (line != null) {
            logView.append(line + "\n");
            scrollView.fullScroll(ScrollView.FOCUS_DOWN);
        }
    }
}
