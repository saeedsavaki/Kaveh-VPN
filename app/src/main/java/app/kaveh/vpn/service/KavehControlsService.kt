package app.kaveh.vpn.service

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.service.controls.Control
import android.service.controls.ControlsProviderService
import android.service.controls.DeviceTypes
import android.service.controls.actions.ControlAction
import android.service.controls.templates.ControlTemplate
import android.service.controls.templates.StatelessTemplate
import app.kaveh.vpn.MainActivity
import app.kaveh.vpn.R
import java.util.concurrent.Flow
import java.util.function.Consumer

/**
 * Device Controls entry (bottom panel, like WhiteVPN had).
 * Android Controls API (API 30+): app provides the control, user
 * enables it in the panel. Tapping opens Kaveh (VPN permission flow
 * lives in the app). Samsung One UI exact steps must be verified on
 * Saeid's A17 — not claimed tested.
 */
class KavehControlsService : ControlsProviderService() {

    private fun control(): Control {
        val intent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE)
        val builder = Control.StatefulBuilder(CONTROL_ID, intent)
            .setTitle("Kaveh")
            .setSubtitle(VpnUiPush.widgetStatus(VpnState.phase,
                VpnState.killSwitchHeld))
            .setDeviceType(DeviceTypes.TYPE_GENERIC_ON_OFF)
            .setStatus(Control.STATUS_OK)
            .setControlTemplate(StatelessTemplate(CONTROL_ID))
        if (Build.VERSION.SDK_INT >= 33) {
            builder.setCustomIcon(
                Icon.createWithResource(this, R.drawable.derafsh))
        }
        return builder.build()
    }

    private fun publisher(): Flow.Publisher<Control> =
        Flow.Publisher { subscriber ->
            subscriber.onSubscribe(object : Flow.Subscription {
                override fun request(n: Long) {
                    if (n > 0) subscriber.onNext(control())
                }
                override fun cancel() {}
            })
        }

    override fun createPublisherForAllAvailable():
            Flow.Publisher<Control> = publisher()

    override fun createPublisherFor(controlIds: MutableList<String>):
            Flow.Publisher<Control> = publisher()

    override fun performControlAction(controlId: String,
                                      action: ControlAction,
                                      consumer: Consumer<Int>) {
        // Stateless: system launches the PendingIntent (opens app).
        consumer.accept(ControlAction.RESPONSE_OK)
    }

    companion object { const val CONTROL_ID = "kaveh_vpn" }
}
