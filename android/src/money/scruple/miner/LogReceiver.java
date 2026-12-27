package money.scruple.miner;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.ArrayDeque;

public class LogReceiver extends BroadcastReceiver {
    private static final int MAX_LINES = 300;
    private final TextView logView;
    private final ScrollView scrollView;
    private final ArrayDeque<String> lines = new ArrayDeque<>(MAX_LINES);

    public LogReceiver(TextView logView, ScrollView scrollView) {
        this.logView = logView;
        this.scrollView = scrollView;
    }

    public void appendLine(String line) {
        if (line == null) return;
        if (lines.size() >= MAX_LINES) {
            lines.removeFirst();
        }
        lines.addLast(line);

        StringBuilder sb = new StringBuilder();
        for (String l : lines) {
            sb.append(l).append('\n');
        }
        logView.setText(sb.toString());
        scrollView.post(() -> scrollView.scrollTo(0, logView.getBottom()));
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        appendLine(intent.getStringExtra("line"));
    }
}
