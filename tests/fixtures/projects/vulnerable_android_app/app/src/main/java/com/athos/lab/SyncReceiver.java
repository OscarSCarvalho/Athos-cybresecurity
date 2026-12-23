package com.athos.lab;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Receiver exportado sem permissão (falha proposital). */
public class SyncReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
    }
}
