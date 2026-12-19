package de.localdns.app

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import de.localdns.app.service.LocalDnsVpnService
import de.localdns.app.ui.LocalDnsApp
import de.localdns.app.ui.LocalDnsTheme
import de.localdns.app.ui.MainViewModel

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                startDoHVpnService()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            LocalDnsTheme {
                LocalDnsApp(
                    vm = vm,
                    onToggleVpn = { enable ->
                        if (enable) {
                            val prep = VpnService.prepare(this)
                            if (prep != null) {
                                vpnPermissionLauncher.launch(prep)
                            } else {
                                startDoHVpnService()
                            }
                        } else {
                            stopDoHVpnService()
                        }
                    }
                )
            }
        }
    }

    private fun startDoHVpnService() {
        val intent = Intent(this, LocalDnsVpnService::class.java).setAction(LocalDnsVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun stopDoHVpnService() {
        val intent = Intent(this, LocalDnsVpnService::class.java).setAction(LocalDnsVpnService.ACTION_STOP)
        startService(intent)
    }
}
