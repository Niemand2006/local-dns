package de.localdns.app.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.widget.RemoteViews
import de.localdns.app.MainActivity
import de.localdns.app.R
import de.localdns.app.data.ConfigStore
import de.localdns.app.data.LocalDnsApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.text.NumberFormat
import java.util.Locale

class LocalDnsWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        updateAllAsync(context, togglePause = false)
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        when (intent.action) {
            ACTION_REFRESH -> updateAllAsync(context, togglePause = false)
            ACTION_TOGGLE_PAUSE -> updateAllAsync(context, togglePause = true)
        }
    }

    private fun updateAllAsync(context: Context, togglePause: Boolean) {
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val mgr = AppWidgetManager.getInstance(context)
                val ids = mgr.getAppWidgetIds(ComponentName(context, LocalDnsWidgetProvider::class.java))
                if (ids.isEmpty()) return@launch

                val cfg = ConfigStore(context).load()
                val views = RemoteViews(context.packageName, R.layout.widget_localdns)
                bindClickIntents(context, views)

                if (!cfg.isConfigured) {
                    views.setTextViewText(R.id.widget_status, "Einrichten")
                    views.setTextColor(R.id.widget_status, Color.parseColor("#FBBF24"))
                    views.setTextViewText(R.id.widget_total, "—")
                    views.setTextViewText(R.id.widget_blocked, "—")
                    views.setTextViewText(R.id.widget_ratio, "Tippen zum Setup")
                    ids.forEach { mgr.updateAppWidget(it, views) }
                    return@launch
                }

                try {
                    val api = LocalDnsApi(cfg)
                    var st = api.fetchStatus()
                    if (togglePause) {
                        st = if (st.blockingActive && st.pauseRemainingSec <= 0) {
                            api.pauseBlocking(300)
                        } else {
                            api.pauseBlocking(0)
                        }
                    }

                    val nf = NumberFormat.getIntegerInstance(Locale.GERMANY)
                    views.setTextViewText(R.id.widget_total, nf.format(st.totalQueries))
                    views.setTextViewText(R.id.widget_blocked, nf.format(st.blockedQueries))
                    views.setTextViewText(
                        R.id.widget_ratio,
                        String.format(Locale.GERMANY, "%.1f%% blockiert", st.blockRatio)
                    )

                    if (st.blockingActive && st.pauseRemainingSec <= 0) {
                        views.setTextViewText(R.id.widget_status, "● Aktiv")
                        views.setTextColor(R.id.widget_status, Color.parseColor("#34D399"))
                        views.setTextViewText(R.id.widget_btn_pause, "⏸ 5m Pause")
                    } else {
                        val mins = ((st.pauseRemainingSec + 59) / 60).coerceAtLeast(1)
                        val label = if (st.pauseRemainingSec > 0) "⏸ ${mins}m" else "⏸ Pausiert"
                        views.setTextViewText(R.id.widget_status, label)
                        views.setTextColor(R.id.widget_status, Color.parseColor("#FBBF24"))
                        views.setTextViewText(R.id.widget_btn_pause, "▶ Fortsetzen")
                    }
                } catch (_: Exception) {
                    views.setTextViewText(R.id.widget_status, "Offline")
                    views.setTextColor(R.id.widget_status, Color.parseColor("#FB7185"))
                }

                ids.forEach { mgr.updateAppWidget(it, views) }
            } finally {
                pendingResult.finish()
            }
        }
    }

    private fun bindClickIntents(context: Context, views: RemoteViews) {
        val openApp = PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        views.setOnClickPendingIntent(R.id.widget_title, openApp)
        views.setOnClickPendingIntent(R.id.widget_total, openApp)

        val refreshIntent = PendingIntent.getBroadcast(
            context,
            1,
            Intent(context, LocalDnsWidgetProvider::class.java).setAction(ACTION_REFRESH),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        views.setOnClickPendingIntent(R.id.widget_btn_refresh, refreshIntent)

        val pauseIntent = PendingIntent.getBroadcast(
            context,
            2,
            Intent(context, LocalDnsWidgetProvider::class.java).setAction(ACTION_TOGGLE_PAUSE),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        views.setOnClickPendingIntent(R.id.widget_btn_pause, pauseIntent)
    }

    companion object {
        const val ACTION_REFRESH = "de.localdns.app.ACTION_WIDGET_REFRESH"
        const val ACTION_TOGGLE_PAUSE = "de.localdns.app.ACTION_WIDGET_TOGGLE_PAUSE"

        fun requestRefreshAll(context: Context) {
            val intent = Intent(context, LocalDnsWidgetProvider::class.java).setAction(ACTION_REFRESH)
            context.sendBroadcast(intent)
        }
    }
}
