package com.example.lspreadevice;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** 开机/安装更新后以 LSP 自身 root 权限恢复系统属性（不依赖 GUI、不依赖网易云进程）。 */
public class BootRestoreReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        PropRestore.restore();
    }
}
